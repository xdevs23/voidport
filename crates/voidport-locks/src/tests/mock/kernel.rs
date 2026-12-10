// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{HashMap, HashSet};
use std::sync::mpsc;

use rustix::io::Errno;

use crate::runtime::{put_entry, remove_entry};
use crate::types::{FlockMode, HostLockToken, LockConflict, LockKind, LockRange, ranges_overlap};

use super::{FlockOp, MockCmd, MockFileId, WaitEvent};

struct MockRecordWaiter {
    file: MockFileId,
    token: HostLockToken,
    kind: LockKind,
    range: LockRange,
    interrupt_id: u64,
    reply: mpsc::SyncSender<Result<(), Errno>>,
}

struct MockFlockWaiter {
    file: MockFileId,
    token: HostLockToken,
    mode: FlockMode,
    interrupt_id: u64,
    reply: mpsc::SyncSender<Result<(), Errno>>,
}

#[derive(Default)]
struct MockFileState {
    records: HashMap<HostLockToken, Vec<(LockKind, LockRange)>>,
    flocks: HashMap<HostLockToken, FlockMode>,
    flock_ops: HashMap<HostLockToken, Vec<FlockOp>>,
}

impl MockFileState {
    fn record_conflict(
        &self,
        token: HostLockToken,
        kind: LockKind,
        held: LockRange,
    ) -> Option<(LockKind, LockRange)> {
        if kind == LockKind::Unlock {
            return None;
        }
        self.records
            .iter()
            .filter(|&(&other, _)| other != token)
            .flat_map(|(_, ranges)| ranges.iter().copied())
            .filter(|&(k, span)| {
                ranges_overlap(span, held) && (kind == LockKind::Write || k == LockKind::Write)
            })
            .min_by_key(|&(_, span)| span.start)
    }

    fn apply_record(&mut self, token: HostLockToken, kind: LockKind, held: LockRange) {
        let cur = self.records.entry(token).or_default();
        let mut out = Vec::with_capacity(cur.len() + 2);
        for &(k, span) in cur.iter() {
            if span.end < held.start || span.start > held.end {
                out.push((k, span));
                continue;
            }
            if span.start < held.start {
                out.push((k, LockRange::new(span.start, held.start - 1)));
            }
            if span.end > held.end {
                out.push((k, LockRange::new(held.end + 1, span.end)));
            }
        }
        if kind != LockKind::Unlock {
            out.push((kind, held));
        }
        out.sort_unstable_by_key(|&(_, span)| span.start);
        out.dedup_by(|&mut (k, span), (last, joined)| {
            let adj = *last == k && joined.end.checked_add(1) == Some(span.start);
            if adj {
                joined.end = span.end;
            }
            adj
        });
        if out.is_empty() {
            remove_entry(&mut self.records, &token);
        } else {
            *cur = out;
        }
    }

    fn flock_conflict(&self, token: HostLockToken, mode: FlockMode) -> bool {
        self.flocks
            .iter()
            .any(|(&other, &held)| other != token && mode.conflicts_with(held))
    }
}

pub(super) struct MockKernel {
    fd_files: HashMap<HostLockToken, MockFileId>,
    files: HashMap<MockFileId, MockFileState>,
    record_waiters: Vec<MockRecordWaiter>,
    flock_waiters: Vec<MockFlockWaiter>,
    grant_on_cancel: bool,
    events: tokio::sync::mpsc::UnboundedSender<WaitEvent>,
    ended_interrupts: HashSet<u64>,
}

fn send_reply<T>(tx: &mpsc::SyncSender<T>, value: T) {
    if tx.send(value).is_err() {
        tracing::trace!("mock reply receiver dropped");
    }
}

fn emit_event(tx: &tokio::sync::mpsc::UnboundedSender<WaitEvent>, ev: WaitEvent) {
    if tx.send(ev).is_err() {
        tracing::trace!("mock event receiver dropped");
    }
}

impl MockKernel {
    pub(super) fn new(events: tokio::sync::mpsc::UnboundedSender<WaitEvent>) -> Self {
        Self {
            fd_files: HashMap::new(),
            files: HashMap::new(),
            record_waiters: Vec::new(),
            flock_waiters: Vec::new(),
            grant_on_cancel: false,
            events,
            ended_interrupts: HashSet::new(),
        }
    }

    pub(super) fn run(mut self, rx: &mpsc::Receiver<MockCmd>) {
        while let Ok(cmd) = rx.recv() {
            if !self.handle_cmd(cmd) {
                break;
            }
        }
    }

    fn file_of(&self, token: HostLockToken) -> Result<MockFileId, Errno> {
        self.fd_files.get(&token).copied().ok_or(Errno::BADF)
    }

    fn handle_cmd(&mut self, cmd: MockCmd) -> bool {
        match cmd {
            MockCmd::OpenFd { token, file, reply } => {
                put_entry(&mut self.fd_files, token, file);
                send_reply(&reply, ());
            }
            MockCmd::OfdSet { .. } | MockCmd::OfdGet { .. } | MockCmd::OfdSetWaiting { .. } => {
                self.handle_record_cmd(cmd);
            }
            MockCmd::FlockSet { .. }
            | MockCmd::FlockUnlock { .. }
            | MockCmd::FlockSetWaiting { .. } => self.handle_flock_cmd(cmd),
            MockCmd::Interrupt {
                interrupt_id,
                cancelled,
            } => self.handle_interrupt(interrupt_id, cancelled),
            MockCmd::SetGrantOnCancel { enabled, reply } => {
                self.grant_on_cancel = enabled;
                send_reply(&reply, ());
            }
            MockCmd::QueryRecords { token, reply } => {
                let ranges = self
                    .fd_files
                    .get(&token)
                    .and_then(|f| self.files.get(f))
                    .and_then(|s| s.records.get(&token))
                    .cloned()
                    .unwrap_or_default();
                send_reply(&reply, ranges);
            }
            MockCmd::QueryFlock { token, reply } => {
                let mode = self
                    .fd_files
                    .get(&token)
                    .and_then(|f| self.files.get(f))
                    .and_then(|s| s.flocks.get(&token))
                    .copied();
                send_reply(&reply, mode);
            }
            MockCmd::QueryFlockOps { token, reply } => {
                let ops = self
                    .fd_files
                    .get(&token)
                    .and_then(|f| self.files.get(f))
                    .and_then(|s| s.flock_ops.get(&token))
                    .cloned()
                    .unwrap_or_default();
                send_reply(&reply, ops);
            }
            MockCmd::Shutdown => return false,
        }
        true
    }

    fn handle_record_cmd(&mut self, cmd: MockCmd) {
        match cmd {
            MockCmd::OfdSet {
                token,
                writable,
                kind,
                range,
                reply,
            } => {
                let res = self
                    .file_of(token)
                    .and_then(|file| self.try_ofd_set(file, token, writable, kind, range));
                send_reply(&reply, res);
                if res.is_ok()
                    && let Ok(file) = self.file_of(token)
                {
                    self.pump_records(file);
                }
            }
            MockCmd::OfdGet {
                token,
                kind,
                range,
                reply,
            } => {
                let res = self.file_of(token).and_then(|file| {
                    range.as_held().map(|held| {
                        self.files
                            .get(&file)
                            .and_then(|f| f.record_conflict(token, kind, held))
                            .map(|(k, span)| LockConflict {
                                kind: k,
                                range: span.from_held(),
                                pid: -1,
                            })
                    })
                });
                send_reply(&reply, res);
            }
            MockCmd::OfdSetWaiting {
                token,
                writable,
                kind,
                range,
                interrupt_id,
                reply,
            } => {
                if self.ended_interrupts.contains(&interrupt_id) {
                    send_reply(&reply, Err(Errno::INTR));
                    return;
                }
                let file = match self.file_of(token) {
                    Ok(f) => f,
                    Err(e) => {
                        send_reply(&reply, Err(e));
                        return;
                    }
                };
                match self.try_ofd_set(file, token, writable, kind, range) {
                    Ok(()) => {
                        send_reply(&reply, Ok(()));
                        self.pump_records(file);
                    }
                    Err(e) if e == Errno::AGAIN => {
                        emit_event(&self.events, WaitEvent::RecordEntered { token, kind });
                        self.record_waiters.push(MockRecordWaiter {
                            file,
                            token,
                            kind,
                            range,
                            interrupt_id,
                            reply,
                        });
                    }
                    Err(e) => send_reply(&reply, Err(e)),
                }
            }
            _ => {}
        }
    }

    fn handle_flock_cmd(&mut self, cmd: MockCmd) {
        match cmd {
            MockCmd::FlockSet { token, mode, reply } => {
                let res = self
                    .file_of(token)
                    .and_then(|file| self.try_flock_set(file, token, mode));
                send_reply(&reply, res);
                if let Ok(file) = self.file_of(token) {
                    self.pump_flocks(file);
                }
            }
            MockCmd::FlockUnlock { token, reply } => {
                let res = self.file_of(token);
                if let Ok(file) = res {
                    let f = self.files.entry(file).or_default();
                    f.flock_ops.entry(token).or_default().push(FlockOp::Unlock);
                    remove_entry(&mut f.flocks, &token);
                    send_reply(&reply, Ok(()));
                    self.pump_flocks(file);
                } else if let Err(errno) = res {
                    send_reply(&reply, Err(errno));
                }
            }
            MockCmd::FlockSetWaiting {
                token,
                mode,
                interrupt_id,
                reply,
            } => {
                if self.ended_interrupts.contains(&interrupt_id) {
                    send_reply(&reply, Err(Errno::INTR));
                    return;
                }
                let file = match self.file_of(token) {
                    Ok(f) => f,
                    Err(e) => {
                        send_reply(&reply, Err(e));
                        return;
                    }
                };
                match self.try_flock_set(file, token, mode) {
                    Ok(()) => {
                        send_reply(&reply, Ok(()));
                        self.pump_flocks(file);
                    }
                    Err(e) if e == Errno::AGAIN => {
                        emit_event(&self.events, WaitEvent::FlockEntered { token, mode });
                        self.flock_waiters.push(MockFlockWaiter {
                            file,
                            token,
                            mode,
                            interrupt_id,
                            reply,
                        });
                    }
                    Err(e) => send_reply(&reply, Err(e)),
                }
            }
            _ => {}
        }
    }

    fn try_ofd_set(
        &mut self,
        file: MockFileId,
        token: HostLockToken,
        writable: bool,
        kind: LockKind,
        range: LockRange,
    ) -> Result<(), Errno> {
        if kind == LockKind::Write && !writable {
            return Err(Errno::BADF);
        }
        let held = range.as_held()?;
        let state = self.files.entry(file).or_default();
        if state.record_conflict(token, kind, held).is_some() {
            return Err(Errno::AGAIN);
        }
        state.apply_record(token, kind, held);
        Ok(())
    }

    fn try_flock_set(
        &mut self,
        file: MockFileId,
        token: HostLockToken,
        mode: FlockMode,
    ) -> Result<(), Errno> {
        let state = self.files.entry(file).or_default();
        state
            .flock_ops
            .entry(token)
            .or_default()
            .push(FlockOp::Set(mode));
        if state.flock_conflict(token, mode) {
            remove_entry(&mut state.flocks, &token);
            return Err(Errno::AGAIN);
        }
        put_entry(&mut state.flocks, token, mode);
        Ok(())
    }

    fn handle_interrupt(&mut self, interrupt_id: u64, cancelled: bool) {
        if !self.ended_interrupts.insert(interrupt_id) {
            tracing::trace!(interrupt_id, "interrupt already recorded");
        }
        if let Some(pos) = self
            .record_waiters
            .iter()
            .position(|w| w.interrupt_id == interrupt_id)
        {
            let w = self.record_waiters.remove(pos);
            if !cancelled {
                emit_event(&self.events, WaitEvent::RecordPreempted { token: w.token });
            }
            if cancelled && self.grant_on_cancel {
                if let Ok(held) = w.range.as_held() {
                    self.files
                        .entry(w.file)
                        .or_default()
                        .apply_record(w.token, w.kind, held);
                }
                send_reply(&w.reply, Ok(()));
            } else {
                send_reply(&w.reply, Err(Errno::INTR));
            }
            return;
        }
        if let Some(pos) = self
            .flock_waiters
            .iter()
            .position(|w| w.interrupt_id == interrupt_id)
        {
            let w = self.flock_waiters.remove(pos);
            if !cancelled {
                emit_event(&self.events, WaitEvent::FlockPreempted { token: w.token });
            }
            if cancelled && self.grant_on_cancel {
                put_entry(
                    &mut self.files.entry(w.file).or_default().flocks,
                    w.token,
                    w.mode,
                );
                send_reply(&w.reply, Ok(()));
            } else {
                send_reply(&w.reply, Err(Errno::INTR));
            }
        }
    }

    fn pump_records(&mut self, file: MockFileId) {
        let mut i = 0;
        while i < self.record_waiters.len() {
            if self.record_waiters[i].file != file {
                i += 1;
                continue;
            }
            let (token, kind, range) = (
                self.record_waiters[i].token,
                self.record_waiters[i].kind,
                self.record_waiters[i].range,
            );
            let Ok(held) = range.as_held() else {
                let w = self.record_waiters.remove(i);
                send_reply(&w.reply, Err(Errno::INVAL));
                continue;
            };
            let free = self
                .files
                .get(&file)
                .is_none_or(|f| f.record_conflict(token, kind, held).is_none());
            if free {
                let w = self.record_waiters.remove(i);
                self.files
                    .entry(file)
                    .or_default()
                    .apply_record(token, kind, held);
                send_reply(&w.reply, Ok(()));
            } else {
                i += 1;
            }
        }
    }

    fn pump_flocks(&mut self, file: MockFileId) {
        let mut i = 0;
        while i < self.flock_waiters.len() {
            if self.flock_waiters[i].file != file {
                i += 1;
                continue;
            }
            let (token, mode) = (self.flock_waiters[i].token, self.flock_waiters[i].mode);
            let free = self
                .files
                .get(&file)
                .is_none_or(|f| !f.flock_conflict(token, mode));
            if free {
                let w = self.flock_waiters.remove(i);
                put_entry(&mut self.files.entry(file).or_default().flocks, token, mode);
                send_reply(&w.reply, Ok(()));
            } else {
                i += 1;
            }
        }
    }
}
