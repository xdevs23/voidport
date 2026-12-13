// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashMap;

use rustix::io::Errno;
use tokio::sync::oneshot;
use voidport_actor::{OomError, Reply, try_reserve_map};

use crate::release::Released;
use crate::runtime::{LockServices, WaitTarget, put_entry, remove_entry};
use crate::types::{
    FlockMode, HandleId, HostLockBackend, LockError, SessionId, SynthesizedFlockRequest, WaitMode,
};

struct SynthesizedWaiter {
    wait_id: u64,
    session: SessionId,
    handle: HandleId,
    mode: FlockMode,
    released: Released,
    reply: Reply<Result<(), LockError>>,
    done_tx: oneshot::Sender<()>,
}

enum SynthesizedOutcome {
    Acquired { changed: bool },
    Blocked { dropped_prior: bool },
}

#[derive(Default)]
struct SynthesizedDir {
    holders: HashMap<(SessionId, HandleId), FlockMode>,
    waiters: Vec<SynthesizedWaiter>,
}

impl SynthesizedDir {
    fn is_empty(&self) -> bool {
        self.holders.is_empty() && self.waiters.is_empty()
    }

    fn in_the_way(&self, key: (SessionId, HandleId), mode: FlockMode) -> bool {
        self.holders
            .iter()
            .any(|(&other, &held)| other != key && mode.conflicts_with(held))
    }

    fn try_lock(
        &mut self,
        key: (SessionId, HandleId),
        mode: FlockMode,
    ) -> Result<SynthesizedOutcome, OomError> {
        if self.holders.get(&key) == Some(&mode) {
            return Ok(SynthesizedOutcome::Acquired { changed: false });
        }
        if !self.holders.contains_key(&key) {
            try_reserve_map(&mut self.holders, 1)?;
        }
        let prior = self.holders.remove(&key);
        if self.in_the_way(key, mode) {
            return Ok(SynthesizedOutcome::Blocked {
                dropped_prior: prior.is_some(),
            });
        }
        put_entry(&mut self.holders, key, mode);
        Ok(SynthesizedOutcome::Acquired { changed: true })
    }

    fn pump<B: HostLockBackend>(&mut self, svc: &mut LockServices<'_, B>) {
        loop {
            let parked = std::mem::take(&mut self.waiters);
            let mut progressed = false;
            for waiter in parked {
                if waiter.released.is_released() || waiter.reply.is_closed() {
                    svc.unregister_waiter(waiter.wait_id);
                    drop(waiter.done_tx);
                    waiter.reply.send(Err(LockError::Os(Errno::BADF)));
                    continue;
                }
                let key = (waiter.session, waiter.handle);
                if let Err(oom) = self.waiters.try_reserve(1) {
                    svc.unregister_waiter(waiter.wait_id);
                    drop(waiter.done_tx);
                    waiter.reply.send(Err(LockError::Oom(OomError::from(oom))));
                    continue;
                }
                match self.try_lock(key, waiter.mode) {
                    Ok(SynthesizedOutcome::Acquired { changed }) => {
                        svc.unregister_waiter(waiter.wait_id);
                        drop(waiter.done_tx);
                        waiter.reply.send(Ok(()));
                        if changed {
                            progressed = true;
                        }
                    }
                    Ok(SynthesizedOutcome::Blocked { dropped_prior }) => {
                        if dropped_prior {
                            progressed = true;
                        }
                        self.waiters.push(waiter);
                    }
                    Err(oom) => {
                        svc.unregister_waiter(waiter.wait_id);
                        drop(waiter.done_tx);
                        waiter.reply.send(Err(LockError::Oom(oom)));
                    }
                }
            }
            if !progressed {
                break;
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct SynthesizedFlocks {
    dirs: HashMap<u64, SynthesizedDir>,
    total_waiters: usize,
}

impl SynthesizedFlocks {
    fn update_dir(&mut self, ino: u64, f: impl FnOnce(&mut SynthesizedDir)) {
        if let Some(dir) = self.dirs.get_mut(&ino) {
            let before = dir.waiters.len();
            f(dir);
            let after = dir.waiters.len();
            self.total_waiters = self.total_waiters - before + after;
        }
    }

    pub(crate) fn place<B: HostLockBackend>(
        &mut self,
        req: SynthesizedFlockRequest,
        reply: Reply<Result<(), LockError>>,
        svc: &mut LockServices<'_, B>,
    ) {
        if req.released.is_released() {
            reply.send(Err(LockError::Os(Errno::BADF)));
            return;
        }
        if !self.dirs.contains_key(&req.ino) {
            if let Err(oom) = try_reserve_map(&mut self.dirs, 1) {
                reply.send(Err(LockError::Oom(oom)));
                return;
            }
            put_entry(&mut self.dirs, req.ino, SynthesizedDir::default());
        }
        let ino = req.ino;
        self.update_dir(ino, |dir| {
            if req.wait.is_blocking() {
                if let Err(oom) = svc.reserve_waiter_slot() {
                    reply.send(Err(LockError::Oom(oom)));
                    return;
                }
                if let Err(oom) = dir.waiters.try_reserve(1) {
                    reply.send(Err(LockError::Oom(OomError::from(oom))));
                    return;
                }
            }

            let key = (req.session, req.handle);
            match dir.try_lock(key, req.mode) {
                Ok(SynthesizedOutcome::Acquired { changed }) => {
                    reply.send(Ok(()));
                    if changed {
                        dir.pump(svc);
                    }
                }
                Ok(SynthesizedOutcome::Blocked { dropped_prior }) if req.wait == WaitMode::Try => {
                    reply.send(Err(LockError::Os(Errno::AGAIN)));
                    if dropped_prior {
                        dir.pump(svc);
                    }
                }
                Ok(SynthesizedOutcome::Blocked { dropped_prior }) => {
                    match svc.register_waiter(WaitTarget::Synthesized(ino), &req.released) {
                        Ok((wait_id, done_tx)) => {
                            dir.waiters.push(SynthesizedWaiter {
                                wait_id,
                                session: req.session,
                                handle: req.handle,
                                mode: req.mode,
                                released: req.released,
                                reply,
                                done_tx,
                            });
                        }
                        Err(oom) => reply.send(Err(LockError::Oom(oom))),
                    }
                    if dropped_prior {
                        dir.pump(svc);
                    }
                }
                Err(oom) => reply.send(Err(LockError::Oom(oom))),
            }
        });
        self.prune_if_empty(ino);
    }

    pub(crate) fn unlock<B: HostLockBackend>(
        &mut self,
        ino: u64,
        session: SessionId,
        handle: HandleId,
        released: &Released,
        svc: &mut LockServices<'_, B>,
    ) -> Result<(), LockError> {
        if released.is_released() {
            return Err(LockError::Os(Errno::BADF));
        }
        self.update_dir(ino, |dir| {
            if dir.holders.remove(&(session, handle)).is_some() {
                dir.pump(svc);
            }
        });
        self.prune_if_empty(ino);
        Ok(())
    }

    pub(crate) fn release_handle<B: HostLockBackend>(
        &mut self,
        ino: u64,
        session: SessionId,
        handle: HandleId,
        svc: &mut LockServices<'_, B>,
    ) {
        self.update_dir(ino, |dir| {
            let mut i = 0;
            while i < dir.waiters.len() {
                if dir.waiters[i].session == session && dir.waiters[i].handle == handle {
                    let waiter = dir.waiters.remove(i);
                    svc.unregister_waiter(waiter.wait_id);
                    drop(waiter.done_tx);
                    waiter.reply.send(Err(LockError::Os(Errno::BADF)));
                } else {
                    i += 1;
                }
            }
            if dir.holders.remove(&(session, handle)).is_some() {
                dir.pump(svc);
            }
        });
        self.prune_if_empty(ino);
    }

    pub(crate) fn on_waiter_released<B: HostLockBackend>(
        &mut self,
        ino: u64,
        wait_id: u64,
        svc: &mut LockServices<'_, B>,
    ) {
        self.update_dir(ino, |dir| {
            if let Some(pos) = dir.waiters.iter().position(|w| w.wait_id == wait_id) {
                let waiter = dir.waiters.remove(pos);
                svc.unregister_waiter(wait_id);
                drop(waiter.done_tx);
                waiter.reply.send(Err(LockError::Os(Errno::BADF)));
            }
        });
        self.prune_if_empty(ino);
    }

    pub(crate) fn disconnect_session<B: HostLockBackend>(
        &mut self,
        session: SessionId,
        svc: &mut LockServices<'_, B>,
    ) {
        let mut total = self.total_waiters;
        self.dirs.retain(|_, dir| {
            let before_waiters = dir.waiters.len();
            let before_holders = dir.holders.len();
            dir.holders.retain(|&(s, _), _| s != session);
            let mut i = 0;
            while i < dir.waiters.len() {
                if dir.waiters[i].session == session {
                    let waiter = dir.waiters.remove(i);
                    svc.unregister_waiter(waiter.wait_id);
                    drop(waiter.done_tx);
                    waiter.reply.send(Err(LockError::Os(Errno::BADF)));
                } else {
                    i += 1;
                }
            }
            if dir.holders.len() != before_holders {
                dir.pump(svc);
            }
            total = total - before_waiters + dir.waiters.len();
            !dir.is_empty()
        });
        self.total_waiters = total;
    }

    pub(crate) fn cancel_for_stop(&mut self, pending: &mut Vec<Reply<Result<(), LockError>>>) {
        for (_, mut dir) in self.dirs.drain() {
            for waiter in dir.waiters.drain(..) {
                drop(waiter.done_tx);
                pending.push(waiter.reply);
            }
        }
        self.total_waiters = 0;
    }

    pub(crate) fn waiting_count(&self) -> usize {
        debug_assert_eq!(
            self.total_waiters,
            self.dirs
                .values()
                .map(|dir| dir.waiters.len())
                .sum::<usize>()
        );
        self.total_waiters
    }

    fn prune_if_empty(&mut self, ino: u64) {
        if self.dirs.get(&ino).is_some_and(SynthesizedDir::is_empty) {
            remove_entry(&mut self.dirs, &ino);
        }
    }
}
