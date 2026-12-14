// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::AsFd;

use rustix::fs::{OFlags, StatVfsMountFlags};
use tokio::sync::oneshot;
use voidport_actor::{IoPoolError, Reply, try_reserve_map, try_reserve_vec};
use voidport_host::{HostIdentity, LeaseError, LeaseKind, open_without_waiting};
use voidport_proto::ops::recall::Grants;

use crate::actor::{CoherenceActor, ReleaseNotify, ReleaseOp};
use crate::delegation::{DelegationEntry, DelegationState as Ds, OwnChangeWait, OwnChangeWaiter};
use crate::idle::IdleKey;
use crate::lease::{BreakTarget, LeaseState as Ls};
use crate::msg::{
    AcquireDelegationReq, CoherenceMsg, Ctx, DelegOpenDone, DelegationReply, DirWriteSlots,
    GuardSlot, Key, deliver_slot,
};
use crate::recalls::TrackedItem;
use crate::store::{SharedFd, put_map};
use crate::types::{
    Access, AttrGrantPolicy, CoherenceError, Coverage, DaxWindowBackend, DelegationGrant, Delivery,
    Holding, NoticeSink, OwnChangeGuard, ServerWriteGuard, SessionId,
};

enum FileWriter {
    None,
    OwnIdleWriteLease,
    Active,
}

enum OwnAction {
    None,
    Drop,
    Immediate,
    Recall,
}

impl<N: NoticeSink, D: DaxWindowBackend> CoherenceActor<N, D> {
    fn sync_deleg_idle(&mut self, k: Key) {
        let kind = self.deleg(k).and_then(DelegationEntry::idle_kind);
        self.sync_idle(IdleKey::Delegation(k), kind);
    }

    fn file_writer_state(&self, k: Key) -> FileWriter {
        let mut own_idle = false;
        for &s in self.leases.inner.sessions_slice(k.1) {
            let Some(e) = self.lease((s, k.1)) else {
                continue;
            };
            let writer = match &e.state {
                Ls::Opening { .. } => true,
                Ls::Open {
                    fd: Some(_),
                    access,
                }
                | Ls::Waiting {
                    fd: Some(_),
                    access,
                    ..
                } => Access::of(*access).write,
                Ls::Acquiring { access, kind, .. } => {
                    *kind == LeaseKind::Write || Access::of(*access).write
                }
                Ls::Held { lease, .. } | Ls::Recalling { lease, .. } => {
                    lease.kind == LeaseKind::Write || Access::of(lease.access).write
                }
                _ => false,
            };
            if !writer {
                continue;
            }
            if s != k.0
                || e.handles > 0
                || !matches!(e.state, Ls::Held { .. })
                || self.dax.has_slot_matching(k.1, |slot| slot.key.0 == k.0)
            {
                return FileWriter::Active;
            }
            own_idle = true;
        }
        if own_idle {
            FileWriter::OwnIdleWriteLease
        } else {
            FileWriter::None
        }
    }

    fn record_grant_on(&mut self, k: Key, holding: Holding, grant: DelegationGrant) -> bool {
        let (watched, mgen) = (self.mounts_watched(), self.delegations.mount_generation);
        let ok = self
            .deleg_mut(k)
            .is_some_and(|e| e.record_grant(holding, grant, watched, mgen));
        if ok {
            self.sync_deleg_idle(k);
        }
        ok
    }

    fn delegation_base_blocked(&self, k: Key, parent_id: Option<HostIdentity>) -> bool {
        self.is_stopping()
            || !self.mounts_watched()
            || self.delegations.has_mounts_recalling()
            || self.recalls.delivery(k.0) != Delivery::Possible
            || self.delegations.has_server_writers(k.1)
            || self.delegations.has_all_own_changes(k.1)
            || parent_id.is_some_and(|p| {
                self.delegations.has_server_writers(p) || self.delegations.has_all_own_changes(p)
            })
    }

    fn complete_delegation_reply(
        &mut self,
        k: Key,
        holding: Holding,
        no_atime: bool,
        reply: DelegationReply,
    ) {
        match reply {
            DelegationReply::Holding(reply) => reply.send(Some(holding)),
            DelegationReply::Record {
                grant,
                require_no_atime,
                reply,
            } => {
                let allowed = !require_no_atime || no_atime;
                reply.send(allowed && self.record_grant_on(k, holding, grant));
            }
            DelegationReply::Lookup {
                parent,
                child_is_directory,
                child_attributes,
                reply,
            } => {
                let mut grants = Grants::NONE;
                let entry_grant = DelegationGrant::EntryName {
                    of_a_directory: child_is_directory,
                };
                if parent.is_none_or(|(pid, ph)| self.record_grant_on((k.0, pid), ph, entry_grant))
                    && self.record_grant_on(k, holding, DelegationGrant::OwnName)
                {
                    grants |= Grants::NAMES;
                }
                if child_attributes.allows(no_atime)
                    && self.record_grant_on(k, holding, DelegationGrant::Attributes)
                {
                    grants |= Grants::ATTRIBUTES;
                }
                reply.send(grants);
            }
            DelegationReply::HoldingWithNoAtime(reply) | DelegationReply::LookupChild(reply) => {
                reply.send(Some((holding, no_atime)));
            }
        }
    }

    fn on_idle_write_delegation(&mut self, k: Key, ctx: &mut Ctx) {
        if self
            .deleg(k)
            .is_some_and(|e| e.retired || e.own_changes > 0)
        {
            return;
        }
        if let Some(Ls::Held {
            idle_deleg_seen, ..
        }) = self.lease_mut(k).map(|e| &mut e.state)
            && !*idle_deleg_seen
        {
            *idle_deleg_seen = true;
            return;
        }
        self.start_lease_recall(k, ctx);
        if let Some(Ls::Recalling { for_delegation, .. }) = self.lease_mut(k).map(|e| &mut e.state)
        {
            *for_delegation = true;
        }
    }

    pub(crate) fn handle_acquire_delegation(&mut self, req: AcquireDelegationReq, ctx: &mut Ctx) {
        let (k, coverage, parent_id) = (req.key, req.coverage, req.parent_id);
        let blocked = self.delegation_base_blocked(k, parent_id)
            || (coverage == Coverage::HostLease
                && (!self.host_supports_deleg() || self.signal_tid().is_none()));
        if blocked {
            return req.reply.send_none();
        }
        let cur_mount_gen = self.delegations.mount_generation;
        if let DelegationReply::Lookup {
            parent: Some((parent_identity, parent_holding)),
            child_attributes: AttrGrantPolicy::Never,
            ..
        } = &req.reply
            && !self
                .deleg((k.0, *parent_identity))
                .is_some_and(|e| e.holds(*parent_holding, self.mounts_watched(), cur_mount_gen))
        {
            return req.reply.send_none();
        }
        match self.file_writer_state(k) {
            FileWriter::None => {}
            FileWriter::OwnIdleWriteLease => {
                if !req.reply.is_lookup() {
                    self.on_idle_write_delegation(k, ctx);
                }
                return req.reply.send_none();
            }
            FileWriter::Active => return req.reply.send_none(),
        }
        let Ok(entry) = self.delegations.get_or_insert(k, req.node_id, coverage) else {
            return req.reply.send_none();
        };
        if entry.retired || entry.own_changes > 0 {
            return req.reply.send_none();
        }
        if let Ds::Held {
            holding,
            mount_gen,
            no_atime,
            ..
        } = entry.state
            && mount_gen == cur_mount_gen
        {
            return self.complete_delegation_reply(k, holding, no_atime, req.reply);
        }
        if entry.is_live() {
            return req.reply.send_none();
        }
        if coverage == Coverage::Immutable {
            let holding = self
                .recalls
                .track(k.0, TrackedItem::Delegation(k.1))
                .ok()
                .map(|()| Holding(self.delegations.inner.next_seq()));
            let Some(holding) = holding else {
                return req.reply.send_none();
            };
            if let Some(e) = self.deleg_mut(k) {
                e.state = Ds::held(None, None, holding, cur_mount_gen, true);
            }
            return self.complete_delegation_reply(k, holding, true, req.reply);
        }
        let Some(signal_tid) = self.signal_tid() else {
            return req.reply.send_none();
        };
        let self_gen = self.delegations.change_gen(k.1);
        let parent_gen = parent_id.map_or(0, |p| self.delegations.change_gen(p));
        let op = self.delegations.inner.next_seq();
        if let Some(entry) = self.deleg_mut(k) {
            entry.state = Ds::Acquiring {
                op,
                parent_id,
                self_gen,
                parent_gen,
                mount_gen: cur_mount_gen,
                reply: req.reply,
            };
        }
        let pinned = req.pinned;
        self.run_in_pool(
            ctx,
            k.0.fair_key(),
            move || {
                let owned = open_without_waiting(pinned.as_fd(), OFlags::RDONLY)
                    .map_err(LeaseError::Unavailable)?;
                voidport_host::lease::delegate(owned.as_fd(), signal_tid)?;
                let no_atime = rustix::fs::fstatvfs(owned.as_fd()).is_ok_and(|vfs| {
                    vfs.f_flag
                        .intersects(StatVfsMountFlags::NOATIME | StatVfsMountFlags::RDONLY)
                });
                Ok(DelegOpenDone {
                    fd: owned,
                    no_atime,
                })
            },
            move |result| CoherenceMsg::DelegationAcquireFinished(k, op, result),
        );
    }

    pub(crate) fn handle_delegation_acquire_finished(
        &mut self,
        k: Key,
        op: u64,
        result: Result<Result<DelegOpenDone, LeaseError>, IoPoolError>,
        ctx: &mut Ctx,
    ) {
        let Some(Ds::Acquiring {
            parent_id,
            self_gen,
            parent_gen,
            mount_gen,
            reply,
            ..
        }) = self
            .deleg_mut(k)
            .filter(|e| matches!(e.state, Ds::Acquiring { op: cur, .. } if cur == op))
            .map(|e| std::mem::replace(&mut e.state, Ds::Free))
        else {
            if let Ok(Ok(done)) = result {
                let fd = self.wrap_fd(done.fd, false, k, ctx);
                self.release_host_fd(k.0, fd, ReleaseOp::Undelegate, None, None, ctx);
            }
            return self.advance_stop(ctx);
        };
        let Ok(Ok(done)) = result else {
            reply.send_none();
            self.drain_own_change_waiters_on(k.1, ctx);
            return self.advance_stop(ctx);
        };
        let fd = self.wrap_fd(done.fd, false, k, ctx);
        let invalid = self.delegation_base_blocked(k, parent_id)
            || !matches!(self.file_writer_state(k), FileWriter::None)
            || self.delegations.change_gen(k.1) != self_gen
            || parent_id.is_some_and(|p| self.delegations.change_gen(p) != parent_gen)
            || self.delegations.mount_generation != mount_gen
            || self.deleg(k).is_none_or(|e| e.retired || e.own_changes > 0);
        if invalid {
            return self.abort_deleg_fd(k, fd, reply, ctx);
        }
        let raw_fd = fd.as_raw_fd();
        if self
            .recalls
            .track(k.0, TrackedItem::Delegation(k.1))
            .and_then(|()| self.leases.register_fd(raw_fd, BreakTarget::Delegation(k)))
            .is_err()
        {
            self.recalls.untrack(k.0, TrackedItem::Delegation(k.1));
            return self.abort_deleg_fd(k, fd, reply, ctx);
        }
        let holding = Holding(self.delegations.inner.next_seq());
        if let Some(entry) = self.deleg_mut(k) {
            entry.state = Ds::held(Some(fd), Some(raw_fd), holding, mount_gen, done.no_atime);
        }
        self.sync_deleg_idle(k);
        self.dispatch_break_check(BreakTarget::Delegation(k), raw_fd, ctx);
        self.complete_delegation_reply(k, holding, done.no_atime, reply);
        self.advance_stop(ctx);
    }

    fn abort_deleg_fd(&mut self, k: Key, fd: SharedFd, reply: DelegationReply, ctx: &mut Ctx) {
        if let Some(e) = self.deleg_mut(k) {
            e.undelegating += 1;
        }
        self.release_host_fd(
            k.0,
            fd,
            ReleaseOp::Undelegate,
            Some(ReleaseNotify::Delegation(k)),
            None,
            ctx,
        );
        reply.send_none();
        self.drain_own_change_waiters_on(k.1, ctx);
        self.delegations.prune(k);
        self.advance_stop(ctx);
    }

    fn parent_blocked(&self, id: HostIdentity) -> bool {
        self.is_stopping()
            || !self.mounts_watched()
            || self.delegations.has_mounts_recalling()
            || self.delegations.has_server_writers(id)
            || self.delegations.has_all_own_changes(id)
    }

    pub(crate) fn handle_begin_parent_acquire(
        &mut self,
        parent: HostIdentity,
        lookup_check: Option<(SessionId, Holding)>,
        reply: Reply<Option<(u64, bool)>>,
    ) {
        if self.parent_blocked(parent) {
            return reply.send(None);
        }
        let held = lookup_check.is_none_or(|(session, holding)| {
            self.deleg((session, parent)).is_some_and(|e| {
                e.holds(
                    holding,
                    self.mounts_watched(),
                    self.delegations.mount_generation,
                )
            })
        });
        if self.delegations.inc_parent_watcher(parent).is_err() {
            return reply.send(None);
        }
        reply.send(Some((self.delegations.change_gen(parent), held)));
    }

    pub(crate) fn handle_end_parent_acquire(
        &mut self,
        parent: HostIdentity,
        expected_gen: u64,
        lookup_record: Option<(SessionId, Holding, DelegationGrant)>,
        reply: Reply<(bool, bool)>,
    ) {
        let valid =
            !self.parent_blocked(parent) && self.delegations.change_gen(parent) == expected_gen;
        self.delegations.dec_parent_watcher(parent);
        if !valid {
            return reply.send((false, false));
        }
        let recorded = lookup_record.is_some_and(|(session, holding, grant)| {
            self.record_grant_on((session, parent), holding, grant)
        });
        reply.send((true, recorded));
    }

    pub(crate) fn handle_rollback_ungranted_delegation(
        &mut self,
        k: Key,
        holding: Holding,
        ctx: &mut Ctx,
    ) {
        if self.deleg(k).is_some_and(|e| {
            matches!(
                e.state,
                Ds::Held {
                    holding: cur,
                    granted,
                    ..
                } if cur == holding && granted.is_empty()
            )
        }) {
            self.drop_delegation(k, ctx);
        }
    }

    pub(crate) fn handle_record_delegation_grant(
        &mut self,
        k: Key,
        holding: Holding,
        grant: DelegationGrant,
        reply: Reply<bool>,
    ) {
        reply.send(self.record_grant_on(k, holding, grant));
    }

    pub(crate) fn start_own_change(
        &mut self,
        k: Key,
        wait: OwnChangeWait,
        ctx: &mut Ctx,
    ) -> Result<GuardSlot<OwnChangeGuard>, CoherenceError> {
        if self.is_stopping() {
            return Err(CoherenceError::Stopping);
        }
        self.delegations
            .bump_change_gen(k.1)
            .map_err(CoherenceError::Oom)?;
        let self_invalidated = wait.is_self_invalidated();
        let entry = self
            .delegations
            .get_or_insert(k, 0, Coverage::HostLease)
            .map_err(CoherenceError::Oom)?;
        if let Err(oom) = try_reserve_vec(&mut entry.own_change_waiters, 1) {
            self.delegations.prune(k);
            return Err(CoherenceError::Oom(oom));
        }
        if self_invalidated && let Err(oom) = self.delegations.inc_all_own_changes(k.1) {
            self.delegations.prune(k);
            return Err(CoherenceError::Oom(oom));
        }
        let Some(entry) = self.deleg_mut(k) else {
            if self_invalidated {
                self.delegations.dec_all_own_changes(k.1);
            }
            return Err(CoherenceError::Stopping);
        };
        entry.own_changes += 1;
        let node_id = entry.node_id;
        let (dropped_grants, action) = match &entry.state {
            Ds::Held { granted, .. } if self_invalidated => (*granted, OwnAction::Drop),
            Ds::Held { .. } if entry.can_drop_silently_for_own_change() => {
                (Grants::NONE, OwnAction::Drop)
            }
            Ds::Held { .. } if entry.coverage == Coverage::Immutable => {
                (Grants::NONE, OwnAction::Immediate)
            }
            Ds::Held { .. } => (Grants::NONE, OwnAction::Recall),
            _ => (Grants::NONE, OwnAction::None),
        };
        if self_invalidated {
            for other_s in self.delegations.inner.sessions_on(k.1) {
                if other_s != k.0 {
                    self.start_delegation_recall((other_s, k.1), None, ctx);
                }
            }
        }
        match action {
            OwnAction::Drop => self.drop_delegation(k, ctx),
            OwnAction::Recall => self.start_delegation_recall(k, None, ctx),
            OwnAction::None | OwnAction::Immediate => {}
        }
        let ready = matches!(action, OwnAction::Immediate)
            || match wait {
                OwnChangeWait::SelfBusy => self.deleg(k).is_none_or(|e| !e.is_busy()),
                OwnChangeWait::AllBusy => !self.has_delegation_on(k.1, DelegationEntry::is_busy),
                OwnChangeWait::AllLive => !self.has_delegation_on(k.1, DelegationEntry::is_live),
            };
        if ready {
            return Ok(GuardSlot::Ready(Self::own_change_guard(
                k,
                node_id,
                dropped_grants,
                self_invalidated,
                ctx,
            )));
        }
        if let Some(entry) = self.deleg_mut(k) {
            let (tx, rx) = oneshot::channel();
            entry.own_change_waiters.push(OwnChangeWaiter {
                reply: tx,
                node_id,
                dropped_grants,
                wait,
            });
            return Ok(GuardSlot::Pending(rx));
        }
        if self_invalidated {
            self.delegations.dec_all_own_changes(k.1);
        }
        Err(CoherenceError::Stopping)
    }

    fn own_change_guard(
        k: Key,
        node_id: u64,
        dropped_grants: Grants,
        self_invalidated: bool,
        ctx: &Ctx,
    ) -> OwnChangeGuard {
        OwnChangeGuard {
            session: k.0,
            identity: k.1,
            node_id,
            dropped_grants,
            self_invalidated,
            committed: false,
            actor: ctx.weak_self(),
        }
    }

    fn has_delegation_on(&self, id: HostIdentity, pred: fn(&DelegationEntry) -> bool) -> bool {
        self.delegations
            .inner
            .sessions_slice(id)
            .iter()
            .any(|&s| self.deleg((s, id)).is_some_and(pred))
    }

    pub(crate) fn drain_own_change_waiters_on(&mut self, id: HostIdentity, ctx: &Ctx) {
        let stopping = self.is_stopping();
        let any_busy = self.has_delegation_on(id, DelegationEntry::is_busy);
        let any_live = self.has_delegation_on(id, DelegationEntry::is_live);
        for s in self.delegations.inner.sessions_on(id) {
            let k = (s, id);
            let mut dec_all_own = 0usize;
            if let Some(entry) = self.deleg_mut(k) {
                let self_busy = entry.is_busy();
                let mut i = 0;
                while i < entry.own_change_waiters.len() {
                    if stopping
                        || entry.own_change_waiters[i]
                            .wait
                            .is_ready(self_busy, any_busy, any_live)
                    {
                        let w = entry.own_change_waiters.swap_remove(i);
                        if stopping {
                            entry.own_changes = entry.own_changes.saturating_sub(1);
                            dec_all_own += usize::from(w.wait.is_self_invalidated());
                            deliver_slot(w.reply, Err(CoherenceError::Stopping));
                        } else {
                            deliver_slot(
                                w.reply,
                                Ok(Self::own_change_guard(
                                    k,
                                    w.node_id,
                                    w.dropped_grants,
                                    w.wait.is_self_invalidated(),
                                    ctx,
                                )),
                            );
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            for _ in 0..dec_all_own {
                self.delegations.dec_all_own_changes(id);
            }
            self.delegations.prune(k);
        }
    }

    pub(crate) fn start_server_write(
        &mut self,
        identity: HostIdentity,
        ctx: &mut Ctx,
    ) -> Result<GuardSlot<ServerWriteGuard>, CoherenceError> {
        if self.is_stopping() {
            return Err(CoherenceError::Stopping);
        }
        self.delegations
            .bump_change_gen(identity)
            .and_then(|()| self.delegations.inc_server_writer(identity))
            .map_err(CoherenceError::Oom)?;
        let mut waiting = false;
        for s in self.leases.inner.sessions_on(identity) {
            let k = (s, identity);
            if self
                .lease(k)
                .is_some_and(|e| e.current_fd().is_some() || matches!(e.state, Ls::Held { .. }))
            {
                self.start_lease_recall(k, ctx);
                waiting = true;
            }
        }
        waiting |= self.recall_immutable_delegations_on(identity, ctx);
        if !waiting {
            return Ok(GuardSlot::Ready(ServerWriteGuard {
                identity,
                actor: ctx.weak_self(),
            }));
        }
        let (tx, rx) = oneshot::channel();
        let reserved = if let Some(list) = self.delegations.pending_server_writes.get_mut(&identity)
        {
            try_reserve_vec(list, 1).map(|()| list.push(tx))
        } else {
            let mut list = Vec::new();
            try_reserve_map(&mut self.delegations.pending_server_writes, 1)
                .and_then(|()| try_reserve_vec(&mut list, 1))
                .map(|()| {
                    list.push(tx);
                    put_map(&mut self.delegations.pending_server_writes, identity, list);
                })
        };
        if let Err(oom) = reserved {
            self.delegations.dec_server_writer(identity);
            return Err(CoherenceError::Oom(oom));
        }
        Ok(GuardSlot::Pending(rx))
    }

    pub(crate) fn start_own_dir_write(
        &mut self,
        session: SessionId,
        parent: HostIdentity,
        victim: Option<(HostIdentity, bool)>,
        ctx: &mut Ctx,
    ) -> Result<DirWriteSlots, CoherenceError> {
        let parent_own = self.start_own_change((session, parent), OwnChangeWait::AllBusy, ctx)?;
        let parent_write = self.start_server_write(parent, ctx)?;
        let victim_own = victim
            .map(|(id, wait)| {
                let mode = if wait {
                    OwnChangeWait::AllBusy
                } else {
                    OwnChangeWait::AllLive
                };
                self.start_own_change((session, id), mode, ctx)
            })
            .transpose()?;
        Ok((parent_own, parent_write, victim_own))
    }

    pub(crate) fn try_complete_server_writes(&mut self, id: HostIdentity, ctx: &Ctx) {
        if !self.delegations.pending_server_writes.contains_key(&id) {
            return;
        }
        let busy_lease = self.leases.inner.sessions_slice(id).iter().any(|&s| {
            self.lease((s, id)).is_some_and(|e| {
                matches!(
                    e.state,
                    Ls::Held { .. } | Ls::Recalling { .. } | Ls::Acquiring { .. }
                )
            })
        });
        let busy_deleg = self.delegations.inner.sessions_slice(id).iter().any(|&s| {
            self.deleg((s, id))
                .is_some_and(|e| e.coverage == Coverage::Immutable && e.is_live())
        });
        if busy_lease || busy_deleg {
            return;
        }
        if let Some(waiters) = self.delegations.pending_server_writes.remove(&id) {
            for reply in waiters {
                if self.is_stopping() {
                    self.delegations.dec_server_writer(id);
                    deliver_slot(reply, Err(CoherenceError::Stopping));
                } else {
                    deliver_slot(
                        reply,
                        Ok(ServerWriteGuard {
                            identity: id,
                            actor: ctx.weak_self(),
                        }),
                    );
                }
            }
        }
    }
}
