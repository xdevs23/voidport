// SPDX-License-Identifier: GPL-2.0

//! Pinning the extent that maps a byte of a file: the one the mount has, or
//! one the server maps now. A new extent maps the range of the byte that the
//! largest free block of the window holds without an eviction
//! ([`voidport_session::dax_admission::TileGeometry::opportunistic_range`]),
//! and while no free block holds a page, an idle extent is taken back first.

use kernel::prelude::*;
use kernel::sync::{Arc, MutexGuard};
use voidport_proto::ops::dax::WindowAccess;

use super::admission::nanos_since;
use super::extents::{Extent, ExtentId, Phase};
use super::{CopyMeasured, Cover, DaxFile, DaxMount, Pinned, ReadOnlyMaps, State, Zap};
use crate::clock::now;
use crate::session::window::MapFailed;
use crate::stats::{self, Event};
use crate::task::NoFsScope;

impl DaxMount {
    /// Pins the extent that maps the byte at `offset` of `file`, whose size
    /// is `file_end`, mapped for `access`, only when the mount has it ready
    /// and the fills of the file go ahead as [`Self::fills`] tells. Never
    /// waits.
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

    /// Whether the fills of `file` go ahead, which [`Self::pin`] waits for.
    /// [`Self::pin`] waits for every file while the window of the grants
    /// lapses, since the server then takes back the ranges a session still
    /// maps after a window recall. Only for a file whose extents a lease
    /// covers ([`Cover::Lease`]) does it wait for the recalls of the file
    /// too: the window recalls of the server cover the other extents.
    fn fills(&self, file: &DaxFile) -> bool {
        match file.cover {
            Cover::Lease => self.gate.may_fill(file.node_id),
            Cover::WindowRecall => self.gate.window_lets_fill(),
        }
    }

    /// How many truncations of the files of the mount began to take extents
    /// back, which [`Self::pin`] compares.
    pub(crate) fn truncations(&self) -> u64 {
        self.state.lock().truncations
    }

    /// Pins the extent that maps the byte at `offset` of `file`, whose size
    /// is `file_end` when [`Self::truncations`] returned `truncations`, mapped
    /// for `access`: the one the mount has, or one the server maps now. An
    /// extent mapped for reading only, and one whose connection ended, is
    /// taken back first. While no free block of the
    /// window holds a page, an idle extent is taken back: the one of the
    /// mount the clock picks, or else one of another mount on the device.
    /// Without an idle extent, the pin waits until an extent of the window is
    /// free or idle. A map the server refuses with `ENOSPC` or `ENOMEM` takes
    /// an idle extent back and maps again, while one is left. The backend
    /// channel of vhost 0.17.0 drops the error of the frontend, so the server
    /// refuses a map the host had no room for, such as one past the memory
    /// slots of KVM or the `vm.max_map_count` of the frontend, with `EIO`, as
    /// it refuses every other failure of the frontend. The first map of the
    /// pin refused with `EIO` takes an idle extent back and maps once more,
    /// which frees the one host mapping that a full host lacked, and the pin
    /// fails with `EIO` once a map is refused with `EIO` again. Once the map
    /// left the window full, an idle extent is taken back ahead, off the path
    /// of the pin. While the fills of the file wait as [`Self::fills`] tells,
    /// the call waits with them.
    /// A map that the server refuses with `EAGAIN`, since it recalls the
    /// file, waits until the recall it sent first arrived, and the fills of
    /// the file go on. A map whose extent a lapse took back meanwhile is
    /// unmapped, and the pin starts again. A signal ends the waits and the
    /// maps again after `ENOSPC` or `ENOMEM` with `ERESTARTSYS`. `EINVAL`
    /// for a byte past the last whole page of the file, `EOPNOTSUPP` for
    /// `access` for reading only once the server answered a map for reading
    /// only with it, `ENODEV` once the device is being removed or the server
    /// maps nothing for the session, and `EAGAIN` before it adds an extent
    /// once a truncation began after `truncations`, whose take-back may have
    /// passed the extent, and which `file_end` may no longer bound.
    pub(crate) fn pin<'a>(
        self: &'a Arc<Self>,
        file: &DaxFile,
        offset: u64,
        file_end: u64,
        access: WindowAccess,
        truncations: u64,
    ) -> Result<Pinned<'a>> {
        let _scope = NoFsScope::enter();
        if !self.maps(offset, file_end) {
            return Err(EINVAL);
        }
        let probes_read_only_maps = access == WindowAccess::Read && !file.window_shared;
        let mut relieved_host_after_eio = false;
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
            // The extent is in the mount before the gate is read, so a
            // recall that arrives after the read finds the extent and waits
            // until the server mapped it, and one that arrived before stops
            // the map.
            let epoch = self.gate.epoch();
            if !self.fills(file) {
                state = self.state.lock();
                drop(state.extents.remove(id));
                drop(window_extent);
                self.changed.notify_all();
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
                // A lapse or the removal of the device took the extent back
                // while the server mapped it.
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
                        // The carrier ended after the reply, and the server
                        // took the range back with its channel.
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

    /// Pins the ready extent `id`, which now maps `file`, whose size is
    /// `file_end`, for the inode of the caller.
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

    /// Ends a pin of the extent `id`, which copied as `copy` measured. The
    /// last pin of an extent that the server no longer maps for the mount,
    /// since its connection ended or the device is being removed, takes it
    /// back at once, as it takes back one covered by window recalls whose
    /// file no shared mapping maps through the window any more, such as one a
    /// fault mapped with the lock of its mapping released.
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

    /// Whether the server still maps the range of `extent` for the mount.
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

    /// Waits, with the lock released, until the fills of `file` go ahead as
    /// [`Self::fills`] tells, and returns the lock.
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

    /// Makes room for a map while no free block of the window holds a page:
    /// takes back the idle extent of the mount that the clock picks, or else
    /// one of another mount on the device, or else waits until an extent of
    /// the window is free or idle after [`crate::virtio::ShmWindow::changes`]
    /// returned `seen`. Returns the lock, which it releases meanwhile.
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

    /// Takes back an idle extent for a map the server refused with `error`,
    /// which the host may have had no room for: the one of the mount that the
    /// clock picks, or else one of another mount on the device. `error` once
    /// no extent of the window is idle. Returns the lock, which it releases
    /// meanwhile.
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
