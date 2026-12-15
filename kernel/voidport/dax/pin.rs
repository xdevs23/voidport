// SPDX-License-Identifier: GPL-2.0

use kernel::prelude::*;
use kernel::sync::atomic::Full;
use kernel::sync::barrier::smp_mb;
use kernel::sync::{Arc, MutexGuard};
use voidport_proto::ops::dax::WindowAccess;
use voidport_transport::clock::now;
use voidport_transport::task::NoFsScope;

use super::admission::nanos_since;
use super::extents::{Extent, ExtentId, LiveExtent, Phase, SlotWaiter};
use super::{
    detach_mapping, CopyMeasured, Cover, DaxFile, DaxMount, PendingExtent, Pinned, ReadOnlyMaps,
    State, TruncationEpoch, Zap,
};
use crate::node::VoidportInode;
use crate::session::window::MapFailed;
use crate::stats::{self, Event};

pub(crate) struct PinRequest<'a> {
    pub(crate) inode: VoidportInode<'a>,
    pub(crate) file: &'a DaxFile,
    pub(crate) offset: u64,
    pub(crate) file_end: u64,
    pub(crate) access: WindowAccess,
    pub(crate) truncations: TruncationEpoch,
    pub(crate) fatal_only: bool,
}

impl DaxMount {
    pub(crate) fn pin_ready<'a>(
        self: &'a Arc<Self>,
        inode: VoidportInode<'_>,
        file: &DaxFile,
        offset: u64,
        file_end: u64,
        access: WindowAccess,
    ) -> Option<Pinned<'a>> {
        if self.is_revoked() || !self.maps(offset, file_end) {
            return None;
        }
        let slot = inode.node().dax_extents().lookup(offset)?;
        if !slot.grants(access)
            || (file.writable_vma && !slot.is_writable_vma())
            || (file.cover == Cover::Lease && !slot.is_lease_covered())
            || !slot.try_pin()
        {
            return None;
        }
        // SAFETY: `slot.try_pin()` succeeded, so `active_io >= 1` prevents
        // `take_mapped` until this pin is released.
        let lives = unsafe { slot.mapped_ref() }
            .is_some_and(|mapped| self.session.window_mapping_lives(mapped));
        if !lives || self.is_revoked() || !self.fills(file) {
            self.unpin(slot, None);
            return None;
        }
        slot.mark_referenced();
        Some(Pinned {
            dax: self,
            slot: Some(slot),
            file_end,
            copy: None,
        })
    }

    pub(crate) fn claim_pending<'a>(
        self: &'a Arc<Self>,
        inode: VoidportInode<'_>,
        mut pending: PendingExtent,
        file: &DaxFile,
        offset: u64,
        file_end: u64,
        access: WindowAccess,
    ) -> Option<Pinned<'a>> {
        let id = pending.take_id()?;
        let mut state = self.state.lock();
        let usable = {
            let revoked = self.is_revoked();
            let mapped = self.maps(offset, file_end);
            let extent = state.extents.get_mut(id)?;
            extent.pending_faults = extent.pending_faults.saturating_sub(1);
            !revoked
                && mapped
                && extent.node_id == file.node_id
                && extent.file.offset() <= offset
                && offset < extent.file.end()
                && extent.phase == Phase::Ready
                && !extent.cancelled
                && extent.grants(access)
                && self.lives(extent)
                && self.fills(file)
        };
        usable
            .then(|| self.pin_at(&mut state, id, inode, file, file_end))
            .flatten()
    }

    fn fills(&self, file: &DaxFile) -> bool {
        match file.cover {
            Cover::Lease => self.gate.may_fill(file.node_id),
            Cover::WindowRecall => self.gate.window_lets_fill(),
        }
    }

    pub(crate) fn truncations(&self, inode: VoidportInode<'_>) -> TruncationEpoch {
        TruncationEpoch {
            global: self.state.lock().global_truncations,
            file: inode.dax_truncations(),
        }
    }

    pub(crate) fn pin<'a>(
        self: &'a Arc<Self>,
        request: &PinRequest<'_>,
        has_pages: impl Fn(u64, u64) -> bool,
        mut drop_range: impl FnMut(u64, u64) -> Result,
    ) -> Result<Pinned<'a>> {
        let &PinRequest {
            inode,
            file,
            offset,
            file_end,
            access,
            truncations,
            fatal_only,
        } = request;
        let _scope = NoFsScope::enter();
        let probes_read_only_maps = access == WindowAccess::Read && !file.window_shared;
        let mut relieved_host_after_eio = false;
        let mut state = self.state.lock();
        loop {
            if self.is_revoked() {
                drop(state);
                if self.try_reattach() {
                    state = self.state.lock();
                    continue;
                }
                return Err(ENODEV);
            }
            if !self.maps(offset, file_end) {
                return Err(EINVAL);
            }
            if let Some(id) = state.extents.covering(file.node_id, offset) {
                let Some(extent) = state.extents.get(id) else {
                    continue;
                };
                let ready = extent.phase == Phase::Ready;
                let usable =
                    ready && !extent.cancelled && self.lives(extent) && extent.grants(access);
                state = if !ready {
                    self.wait(state, fatal_only)?
                } else if !usable {
                    match extent.slot.clone() {
                        Some(slot) if slot.try_close_idle() => {
                            self.take_back_closed(state, id, Zap::FilePages)
                        }
                        Some(slot) => {
                            let waiter = SlotWaiter::new(&slot);
                            if slot.try_close_idle() {
                                drop(waiter);
                                self.take_back_closed(state, id, Zap::FilePages)
                            } else {
                                self.wait(state, fatal_only)?
                            }
                        }
                        None => self.wait(state, fatal_only)?,
                    }
                } else if self.fills(file) {
                    return self
                        .pin_at(&mut state, id, inode, file, file_end)
                        .ok_or(EIO);
                } else {
                    self.wait_to_fill(state, file)?
                };
                continue;
            }
            if state.global_truncations != truncations.global
                || inode.dax_truncations() != truncations.file
            {
                return Err(EAGAIN);
            }
            if probes_read_only_maps && state.read_only_maps == ReadOnlyMaps::Unsupported {
                return Err(voidport_transport::errno::eopnotsupp());
            }
            let seen = state.window.changes();
            let geometry = state.geometry;
            let largest_free_block = state.window.largest_free_block();
            let neighbors = state.extents.neighbors(file.node_id, offset);
            let range = largest_free_block.and_then(|largest_free_block| {
                geometry.opportunistic_range(offset, file_end, neighbors, largest_free_block)
            });
            let Some(range) = range else {
                state = self.make_room(state, seen)?;
                continue;
            };
            if has_pages(range.offset(), range.end()) {
                let signalled = if fatal_only {
                    voidport_transport::task::fatal_signal_pending()
                } else {
                    kernel::current!().signal_pending()
                };
                if signalled {
                    return Err(ERESTARTSYS);
                }
                drop(state);
                drop_range(range.offset(), range.end())?;
                state = self.state.lock();
                continue;
            }
            let Some(window_extent) = state.window.reserve(range.length())? else {
                continue;
            };
            if state.window.is_full() {
                self.queue_take_back_idle();
            }
            let id = state.extents.insert(Extent {
                node_id: file.node_id,
                file: range,
                mapping: Some(file.mapping),
                writable_on_inode: false,
                access,
                initial_cover: file.cover,
                phase: Phase::Mapping,
                slot: None,
                pending_faults: 0,
                cancelled: false,
            })?;
            let sessions_ended = state.sessions_ended;
            drop(state);
            let epoch = self.gate.epoch();
            if !self.fills(file) {
                state = self.state.lock();
                drop(self.remove_extent(&mut state, id));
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
            let cancelled = state.extents.get(id).is_none_or(|extent| extent.cancelled);
            if self.is_revoked() || cancelled {
                let revoked = self.is_revoked();
                drop(self.remove_extent(&mut state, id));
                self.changed.notify_all();
                drop(state);
                if let Ok(mapped) = mapped {
                    if !revoked && self.session.window_mapping_lives(&mapped) {
                        self.session.unmap_window(mapped);
                    } else {
                        mapped.abandon();
                    }
                }
                if revoked {
                    return Err(ENODEV);
                }
                state = self.state.lock();
                continue;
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
                        drop(self.remove_extent(&mut state, id));
                        self.changed.notify_all();
                        drop(state);
                        mapped.abandon();
                        state = self.state.lock();
                        continue;
                    }
                    let window = state.window.clone();
                    let span = mapped.span().clone();
                    let allocated = match state.extents.get(id) {
                        Some(extent) => LiveExtent::new(id, extent, window, span),
                        None => {
                            self.changed.notify_all();
                            mapped.abandon();
                            continue;
                        }
                    };
                    let slot = match allocated {
                        Ok(slot) => slot,
                        Err(error) => {
                            drop(self.remove_extent(&mut state, id));
                            self.changed.notify_all();
                            drop(state);
                            if self.session.window_mapping_lives(&mapped) {
                                self.session.unmap_window(mapped);
                            } else {
                                mapped.abandon();
                            }
                            return Err(error);
                        }
                    };
                    // SAFETY: `slot` is freshly created and has not been
                    // published to any other thread yet.
                    unsafe { slot.install_mapped(mapped) };
                    if let Some(extent) = state.extents.get_mut(id) {
                        extent.slot = Some(slot);
                        extent.phase = Phase::Ready;
                    }
                    self.changed.notify_all();
                    return self
                        .pin_at(&mut state, id, inode, file, file_end)
                        .ok_or(EIO);
                }
                Err(MapFailed::Refused(error)) if error == EAGAIN => {
                    drop(self.remove_extent(&mut state, id));
                    self.changed.notify_all();
                    drop(state);
                    if self.gate.may_fill(file.node_id) {
                        self.gate.wait_for_recall(file.node_id, epoch)?;
                    } else {
                        self.gate.wait_to_fill(&self.session, file.node_id)?;
                    }
                    state = self.state.lock();
                    continue;
                }
                Err(MapFailed::Refused(error))
                    if access == WindowAccess::Read
                        && error == voidport_transport::errno::eopnotsupp() =>
                {
                    if same_session {
                        state.read_only_maps = ReadOnlyMaps::Unsupported;
                    }
                    error
                }
                Err(MapFailed::Refused(error)) if error == ENOSPC || error == ENOMEM => {
                    drop(self.remove_extent(&mut state, id));
                    self.changed.notify_all();
                    let signalled = if fatal_only {
                        voidport_transport::task::fatal_signal_pending()
                    } else {
                        kernel::current!().signal_pending()
                    };
                    if signalled {
                        return Err(ERESTARTSYS);
                    }
                    state = self.relieve_host(state, error)?;
                    continue;
                }
                Err(MapFailed::Refused(error)) if error == EIO && !relieved_host_after_eio => {
                    drop(self.remove_extent(&mut state, id));
                    self.changed.notify_all();
                    relieved_host_after_eio = true;
                    state = self.relieve_host(state, error)?;
                    continue;
                }
                Err(failed) => failed.into(),
            };
            drop(self.remove_extent(&mut state, id));
            self.changed.notify_all();
            return Err(error);
        }
    }

    fn pin_at<'a>(
        self: &'a Arc<Self>,
        state: &mut State,
        id: ExtentId,
        inode: VoidportInode<'_>,
        file: &DaxFile,
        file_end: u64,
    ) -> Option<Pinned<'a>> {
        let extent = state.extents.get_mut(id)?;
        let slot = extent.slot.clone()?;
        if !slot.try_pin() {
            return None;
        }
        slot.mark_referenced();
        if extent.mapping != Some(file.mapping) {
            // SAFETY: caller holds `self.state`, so any previously attached
            // mapping belongs to a live, initialised inode.
            unsafe { detach_mapping(extent) };
            extent.mapping = Some(file.mapping);
        }
        if file.writable_vma && !slot.is_writable_vma() {
            slot.mark_writable_vma();
        }
        if (file.writable_vma || slot.is_writable_vma()) && !extent.writable_on_inode {
            extent.writable_on_inode = true;
            inode.add_writable_dax_extent();
        }
        if file.cover == Cover::Lease && !slot.is_lease_covered() {
            slot.mark_lease_covered();
        }
        inode.node().dax_extents().insert(slot.clone());
        Some(Pinned {
            dax: self,
            slot: Some(slot),
            file_end,
            copy: None,
        })
    }

    pub(super) fn unpin(self: &Arc<Self>, slot: Arc<LiveExtent>, copy: Option<CopyMeasured>) {
        if let Some(copy) = copy {
            self.record_copy_fast(copy);
        }
        // SAFETY: this `Pinned` holds `active_io >= 1` until `slot.unpin()`,
        // so `mapped` cannot be taken concurrently.
        let lives = unsafe { slot.mapped_ref() }
            .is_some_and(|mapped| self.session.window_mapping_lives(mapped));
        let (remaining, closing) = slot.unpin();
        if remaining != 0 {
            return;
        }
        smp_mb(Full);
        let has_waiters = slot.has_waiters();
        if !closing && !has_waiters && !self.is_revoked() && lives && slot.is_lease_covered() {
            slot.window().report_idle();
            return;
        }
        let should_retire = {
            let state = self.state.lock();
            !state.unmounted
                && state.extents.get(slot.id()).is_some_and(|extent| {
                    extent.phase == Phase::Ready
                        && (self.is_revoked()
                            || extent.cancelled
                            || !self.lives(extent)
                            || self.unshared(extent))
                })
        };
        if closing || has_waiters || slot.has_waiters() {
            self.changed.notify_all();
        }
        if should_retire {
            self.queue_take_back_idle();
        }
        slot.window().report_idle();
    }

    pub(super) fn move_pin_to_pending(
        self: &Arc<Self>,
        slot: Arc<LiveExtent>,
        copy: Option<CopyMeasured>,
    ) -> Option<PendingExtent> {
        if let Some(copy) = copy {
            self.record_copy_fast(copy);
        }
        let mut guard = self.state.lock();
        let state = &mut *guard;
        let (revoked, unmounted) = (self.is_revoked(), state.unmounted);
        let (pending, should_retire) = match state.extents.get_mut(slot.id()) {
            Some(extent) => {
                let retiring =
                    revoked || extent.cancelled || !self.lives(extent) || self.unshared(extent);
                let pending = if extent.phase == Phase::Ready && !retiring {
                    extent.pending_faults += 1;
                    Some(PendingExtent {
                        dax: self.clone(),
                        id: Some(slot.id()),
                    })
                } else {
                    None
                };
                let should_retire = !unmounted && extent.phase == Phase::Ready && retiring;
                (pending, should_retire)
            }
            None => (None, false),
        };
        let (remaining, closing) = slot.unpin();
        drop(guard);
        if remaining != 0 {
            return pending;
        }
        smp_mb(Full);
        if closing || slot.has_waiters() {
            self.changed.notify_all();
        }
        if should_retire {
            self.queue_take_back_idle();
        }
        slot.window().report_idle();
        pending
    }

    pub(super) fn release_pending(&self, id: ExtentId) {
        let mut state = self.state.lock();
        if let Some(extent) = state.extents.get_mut(id) {
            extent.pending_faults = extent.pending_faults.saturating_sub(1);
        }
    }

    pub(super) fn lives(&self, extent: &Extent) -> bool {
        extent.phase == Phase::Ready
            && extent.slot.as_ref().is_some_and(|slot| {
                // SAFETY: caller holds `self.state` lock while `extent.phase`
                // is `Phase::Ready`, so `take_mapped` cannot run concurrently.
                unsafe { slot.mapped_ref() }
                    .is_some_and(|mapped| self.session.window_mapping_lives(mapped))
            })
    }

    pub(super) fn wait<'a>(
        &self,
        state: MutexGuard<'a, State>,
        fatal_only: bool,
    ) -> Result<MutexGuard<'a, State>> {
        let (state, signalled) = self.changed.wait_signalled(state, fatal_only);
        if signalled {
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
            return Ok(self.take_back_closed(state, id, Zap::FilePages));
        }
        let window = state.window.clone();
        drop(state);
        if !window.reclaim_idle() {
            window.wait_for_change(seen)?;
        }
        Ok(self.state.lock())
    }

    fn relieve_host<'a>(
        &'a self,
        mut state: MutexGuard<'a, State>,
        error: Error,
    ) -> Result<MutexGuard<'a, State>> {
        if let Some(id) = state.extents.clock_victim() {
            return Ok(self.take_back_closed(state, id, Zap::FilePages));
        }
        let window = state.window.clone();
        drop(state);
        if window.reclaim_idle() {
            Ok(self.state.lock())
        } else {
            Err(error)
        }
    }
}
