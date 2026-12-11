// SPDX-License-Identifier: GPL-2.0

use kernel::prelude::*;
use kernel::sync::{Arc, MutexGuard};
use voidport_proto::ops::dax::WindowAccess;
use voidport_session::dax_admission::FileExtent;

use super::admission::nanos_since;
use super::extents::{Extent, ExtentId, Phase};
use super::{CopyMeasured, Cover, DaxFile, DaxMount, Pinned, ReadOnlyMaps, State, Zap};
use crate::clock::now;
use crate::session::window::MapFailed;
use crate::stats::{self, Event};
use crate::task::NoFsScope;

pub(crate) struct PinRequest<'a> {
    pub(crate) file: &'a DaxFile,
    pub(crate) offset: u64,
    pub(crate) file_end: u64,
    pub(crate) access: WindowAccess,
    pub(crate) truncations: u64,
}

impl DaxMount {
    pub(crate) fn pin_ready(
        &self,
        file: &DaxFile,
        offset: u64,
        file_end: u64,
        access: WindowAccess,
    ) -> Option<Pinned<'_>> {
        if !self.maps(offset, file_end) {
            return None;
        }
        let mut state = self.state.lock();
        if state.revoked {
            return None;
        }
        let id = state.extents.covering(file.node_id, offset)?;
        let extent = state.extents.get(id)?;
        if extent.phase != Phase::Ready
            || !extent.grants(access)
            || !self.lives(extent)
            || !self.fills(file)
        {
            return None;
        }
        self.pin_at(&mut state, id, file, file_end)
    }

    fn fills(&self, file: &DaxFile) -> bool {
        match file.cover {
            Cover::Lease => self.gate.may_fill(file.node_id),
            Cover::WindowRecall => self.gate.window_lets_fill(),
        }
    }

    pub(crate) fn truncations(&self) -> u64 {
        self.state.lock().truncations
    }

    pub(crate) fn pin<'a>(
        self: &'a Arc<Self>,
        request: &PinRequest<'_>,
        writes: impl Fn() -> u64,
        mut drop_range: impl FnMut(u64, u64) -> Result,
    ) -> Result<Pinned<'a>> {
        let &PinRequest {
            file,
            offset,
            file_end,
            access,
            truncations,
        } = request;
        let _scope = NoFsScope::enter();
        if !self.maps(offset, file_end) {
            return Err(EINVAL);
        }
        let probes_read_only_maps = access == WindowAccess::Read && !file.window_shared;
        let mut relieved_host_after_eio = false;
        let mut dropped_range: Option<(FileExtent, u64)> = None;
        let mut state = self.state.lock();
        loop {
            if state.revoked {
                return Err(ENODEV);
            }
            if let Some(id) = state.extents.covering(file.node_id, offset) {
                let Some(extent) = state.extents.get(id) else {
                    continue;
                };
                let (ready, usable, in_use) = (
                    extent.phase == Phase::Ready,
                    self.lives(extent) && extent.grants(access),
                    extent.active_io != 0,
                );
                state = if !ready || (!usable && in_use) {
                    self.wait(state)?
                } else if !usable {
                    self.take_back(state, id, Zap::FilePages)
                } else if self.fills(file) {
                    return self.pin_at(&mut state, id, file, file_end).ok_or(EIO);
                } else {
                    self.wait_to_fill(state, file)?
                };
                continue;
            }
            if state.truncations != truncations {
                return Err(EAGAIN);
            }
            if probes_read_only_maps && state.read_only_maps == ReadOnlyMaps::Unsupported {
                return Err(crate::errno::eopnotsupp());
            }
            let seen = self.window.changes();
            let neighbors = state.extents.neighbors(file.node_id, offset);
            let geometry = self.window.geometry();
            let range = self
                .window
                .largest_free_block()
                .and_then(|largest_free_block| {
                    geometry.opportunistic_range(offset, file_end, neighbors, largest_free_block)
                });
            let Some(range) = range else {
                state = self.make_room(state, seen)?;
                continue;
            };
            let current_writes = writes();
            if dropped_range.is_none_or(|(done, at)| {
                at != current_writes || range.offset() < done.offset() || range.end() > done.end()
            }) {
                drop(state);
                drop_range(range.offset(), range.end())?;
                dropped_range = Some((range, current_writes));
                state = self.state.lock();
                continue;
            }
            let Some(window_extent) = self.window.reserve(range.length())? else {
                continue;
            };
            if self.window.is_full() {
                self.queue_take_back_idle();
            }
            let id = state.extents.insert(Extent {
                node_id: file.node_id,
                file: range,
                mapping: Some(file.mapping),
                access,
                cover: file.cover,
                phase: Phase::Mapping,
                mapped: None,
                active_io: 0,
                referenced: true,
            })?;
            let sessions_ended = state.sessions_ended;
            drop(state);
            let epoch = self.gate.epoch();
            if !self.fills(file) {
                state = self.state.lock();
                drop(state.extents.remove(id));
                drop(window_extent);
                self.changed.notify_all();
                dropped_range = None;
                state = self.wait_to_fill(state, file)?;
                continue;
            }
            let started = now();
            let mapped = self.session.map_window(
                file.node_id,
                file.handle,
                range.offset(),
                window_extent,
                access,
            );
            let map_nanos = nanos_since(started);
            state = self.state.lock();
            self.changed.notify_all();
            if state.extents.get(id).is_none() {
                let revoked = state.revoked;
                drop(state);
                if let Ok(mapped) = mapped {
                    if !revoked && self.session.window_mapping_lives(&mapped) {
                        self.session.unmap_window(mapped);
                    } else {
                        mapped.abandon();
                    }
                }
                state = self.state.lock();
                continue;
            }
            if state.revoked {
                drop(state.extents.remove(id));
                if let Ok(mapped) = mapped {
                    mapped.abandon();
                }
                return Err(ENODEV);
            }
            let same_session = state.sessions_ended == sessions_ended;
            let error = match mapped {
                Ok(mapped) => {
                    stats::record(Event::DaxMapped {
                        bytes: range.length(),
                    });
                    state.price.record_map(map_nanos);
                    if probes_read_only_maps
                        && same_session
                        && state.read_only_maps == ReadOnlyMaps::Untried
                    {
                        state.read_only_maps = ReadOnlyMaps::Work;
                    }
                    if !self.session.window_mapping_lives(&mapped) {
                        drop(state.extents.remove(id));
                        drop(state);
                        mapped.abandon();
                        state = self.state.lock();
                        continue;
                    }
                    match state.extents.get_mut(id) {
                        Some(extent) => {
                            extent.mapped = Some(mapped);
                            extent.phase = Phase::Ready;
                        }
                        None => {
                            mapped.abandon();
                            continue;
                        }
                    }
                    return self.pin_at(&mut state, id, file, file_end).ok_or(EIO);
                }
                Err(MapFailed::Refused(error)) if error == EAGAIN => {
                    drop(state.extents.remove(id));
                    drop(state);
                    self.changed.notify_all();
                    if self.gate.may_fill(file.node_id) {
                        self.gate.wait_for_recall(file.node_id, epoch)?;
                    } else {
                        self.gate.wait_to_fill(&self.session, file.node_id)?;
                    }
                    state = self.state.lock();
                    continue;
                }
                Err(MapFailed::Refused(error))
                    if access == WindowAccess::Read && error == crate::errno::eopnotsupp() =>
                {
                    if same_session {
                        state.read_only_maps = ReadOnlyMaps::Unsupported;
                    }
                    error
                }
                Err(MapFailed::Refused(error)) if error == ENOSPC || error == ENOMEM => {
                    drop(state.extents.remove(id));
                    if kernel::current!().signal_pending() {
                        return Err(ERESTARTSYS);
                    }
                    state = self.relieve_host(state, error)?;
                    continue;
                }
                Err(MapFailed::Refused(error)) if error == EIO && !relieved_host_after_eio => {
                    drop(state.extents.remove(id));
                    relieved_host_after_eio = true;
                    state = self.relieve_host(state, error)?;
                    continue;
                }
                Err(failed) => failed.into(),
            };
            drop(state.extents.remove(id));
            return Err(error);
        }
    }

    fn pin_at<'a>(
        &'a self,
        state: &mut State,
        id: ExtentId,
        file: &DaxFile,
        file_end: u64,
    ) -> Option<Pinned<'a>> {
        let extent = state.extents.get_mut(id)?;
        let span = extent.mapped.as_ref()?.span().clone();
        extent.active_io += 1;
        extent.referenced = true;
        extent.mapping = Some(file.mapping);
        if file.cover == Cover::Lease {
            extent.cover = Cover::Lease;
        }
        Some(Pinned {
            dax: self,
            id,
            file: extent.file,
            file_end,
            span,
            copy: None,
        })
    }

    pub(super) fn unpin(&self, id: ExtentId, copy: Option<CopyMeasured>) {
        let mut guard = self.state.lock();
        let state = &mut *guard;
        if let Some(copy) = copy {
            state.price.record_copy(copy.bytes, copy.nanos);
        }
        let revoked = state.revoked;
        let Some(extent) = state.extents.get_mut(id) else {
            return;
        };
        extent.active_io -= 1;
        if extent.active_io != 0 {
            return;
        }
        if extent.phase == Phase::Ready && (revoked || !self.lives(extent) || self.unshared(extent))
        {
            let _scope = NoFsScope::enter();
            guard = self.take_back(guard, id, Zap::FilePages);
        }
        drop(guard);
        self.changed.notify_all();
        self.window.report_idle();
    }

    pub(super) fn lives(&self, extent: &Extent) -> bool {
        extent
            .mapped
            .as_ref()
            .is_some_and(|mapped| self.session.window_mapping_lives(mapped))
    }

    pub(super) fn wait<'a>(
        &self,
        mut state: MutexGuard<'a, State>,
    ) -> Result<MutexGuard<'a, State>> {
        if self.changed.wait_interruptible(&mut state) {
            return Err(ERESTARTSYS);
        }
        Ok(state)
    }

    fn wait_to_fill<'a>(
        &'a self,
        state: MutexGuard<'a, State>,
        file: &DaxFile,
    ) -> Result<MutexGuard<'a, State>> {
        drop(state);
        match file.cover {
            Cover::Lease => self.gate.wait_to_fill(&self.session, file.node_id),
            Cover::WindowRecall => self.gate.wait_for_window(&self.session),
        }?;
        Ok(self.state.lock())
    }

    fn make_room<'a>(
        &'a self,
        mut state: MutexGuard<'a, State>,
        seen: u64,
    ) -> Result<MutexGuard<'a, State>> {
        if let Some(id) = state.extents.clock_victim() {
            return Ok(self.take_back(state, id, Zap::FilePages));
        }
        drop(state);
        if !self.window.reclaim_idle() {
            self.window.wait_for_change(seen)?;
        }
        Ok(self.state.lock())
    }

    fn relieve_host<'a>(
        &'a self,
        mut state: MutexGuard<'a, State>,
        error: Error,
    ) -> Result<MutexGuard<'a, State>> {
        if let Some(id) = state.extents.clock_victim() {
            return Ok(self.take_back(state, id, Zap::FilePages));
        }
        drop(state);
        if self.window.reclaim_idle() {
            Ok(self.state.lock())
        } else {
            Err(error)
        }
    }
}
