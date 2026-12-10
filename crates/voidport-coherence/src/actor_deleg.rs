// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::{AsFd, OwnedFd};

use rustix::fs::OFlags;
use voidport_actor::{IoPoolError, Reply, try_reserve_map, try_reserve_vec};
use voidport_host::{HostIdentity, LeaseError, LeaseKind, open_without_waiting};

use crate::actor::{CoherenceActor, ReleaseOp};
use crate::delegation::{DelegationEntry, DelegationState as Ds};
use crate::idle::IdleKey;
use crate::lease::{BreakTarget, LeaseState as Ls};
use crate::msg::{AcquireDelegationReq, CoherenceMsg, Ctx, Key};
use crate::recalls::TrackedItem;
use crate::store::{SharedFd, put_map};
use crate::types::{
    Access, CoherenceError, Coverage, DaxWindowBackend, DelegationGrant, Delivery, Holding,
    NoticeSink, OwnChangeGuard, ServerWriteGuard,
};

impl<N: NoticeSink, D: DaxWindowBackend> CoherenceActor<N, D> {
    fn sync_deleg_idle(&mut self, k: Key) {
        let kind = self.deleg(k).and_then(DelegationEntry::idle_kind);
        self.sync_idle(IdleKey::Delegation(k), kind);
    }

    fn has_file_writer(&self, id: HostIdentity) -> bool {
        self.leases.inner.sessions_slice(id).iter().any(|&s| {
            self.lease((s, id)).is_some_and(|e| match &e.state {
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
            })
        })
    }

    fn delegation_blocked(&self, k: Key, parent_id: Option<HostIdentity>) -> bool {
        self.is_stopping()
            || !self.mounts_watched()
            || self.delegations.mounts_recalling > 0
            || self.recalls.delivery(k.0) != Delivery::Possible
            || self.delegations.has_server_writers(k.1)
            || self.has_file_writer(k.1)
            || parent_id.is_some_and(|p| self.delegations.has_server_writers(p))
    }

    pub(crate) fn handle_acquire_delegation(&mut self, req: AcquireDelegationReq, ctx: &mut Ctx) {
        let (k, coverage, parent_id) = (req.key, req.coverage, req.parent_id);
        let blocked = self.delegation_blocked(k, parent_id)
            || (coverage == Coverage::HostLease
                && (!self.host_supports_deleg() || self.signal_tid().is_none()));
        if blocked {
            return req.reply.send(None);
        }
        let cur_mount_gen = self.delegations.mount_generation;
        let Ok(entry) = self.delegations.get_or_insert(k, req.node_id, coverage) else {
            return req.reply.send(None);
        };
        if entry.retired || entry.own_changes > 0 {
            return req.reply.send(None);
        }
        if let Ds::Held {
            holding, mount_gen, ..
        } = entry.state
            && mount_gen == cur_mount_gen
        {
            return req.reply.send(Some(holding));
        }
        if entry.is_live() {
            return req.reply.send(None);
        }
        if coverage == Coverage::Immutable {
            let holding = self
                .recalls
                .track(k.0, TrackedItem::Delegation(k.1))
                .ok()
                .map(|()| Holding(self.delegations.inner.next_seq()));
            if let (Some(holding), Some(e)) = (holding, self.deleg_mut(k)) {
                e.state = Ds::held(None, None, holding, cur_mount_gen);
            }
            return req.reply.send(holding);
        }
        let Some(signal_tid) = self.signal_tid() else {
            return req.reply.send(None);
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
            move || {
                let owned = open_without_waiting(pinned.as_fd(), OFlags::RDONLY)
                    .map_err(LeaseError::Unavailable)?;
                voidport_host::lease::delegate(owned.as_fd(), signal_tid)?;
                Ok(owned)
            },
            move |result| CoherenceMsg::DelegationAcquireFinished(k, op, result),
        );
    }

    pub(crate) fn handle_delegation_acquire_finished(
        &mut self,
        k: Key,
        op: u64,
        result: Result<Result<OwnedFd, LeaseError>, IoPoolError>,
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
            if let Ok(Ok(owned)) = result {
                let fd = self.wrap_fd(owned, false, k, ctx);
                self.release_host_fd(fd, ReleaseOp::Undelegate, None, None, ctx);
            }
            return self.advance_stop(ctx);
        };
        let Ok(Ok(owned)) = result else {
            reply.send(None);
            self.drain_own_change_waiters(k, ctx);
            return self.advance_stop(ctx);
        };
        let fd = self.wrap_fd(owned, false, k, ctx);
        let invalid = self.delegation_blocked(k, parent_id)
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
            entry.state = Ds::held(Some(fd), Some(raw_fd), holding, mount_gen);
        }
        self.sync_deleg_idle(k);
        self.dispatch_break_check(BreakTarget::Delegation(k), raw_fd, ctx);
        reply.send(Some(holding));
        self.advance_stop(ctx);
    }

    fn abort_deleg_fd(
        &mut self,
        k: Key,
        fd: SharedFd,
        reply: Reply<Option<Holding>>,
        ctx: &mut Ctx,
    ) {
        self.release_host_fd(fd, ReleaseOp::Undelegate, Some(k), None, ctx);
        reply.send(None);
        self.delegations.prune(k);
        self.advance_stop(ctx);
    }

    pub(crate) fn handle_record_delegation_grant(
        &mut self,
        k: Key,
        holding: Holding,
        grant: DelegationGrant,
        reply: Reply<bool>,
    ) {
        let (watched, mgen) = (self.mounts_watched(), self.delegations.mount_generation);
        let ok = self
            .deleg_mut(k)
            .is_some_and(|e| e.record_grant(holding, grant, watched, mgen));
        if ok {
            self.sync_deleg_idle(k);
        }
        reply.send(ok);
    }

    pub(crate) fn handle_give_way_to_own_change(
        &mut self,
        k: Key,
        reply: Reply<Result<OwnChangeGuard, CoherenceError>>,
        ctx: &mut Ctx,
    ) {
        if self.is_stopping() {
            return reply.send(Err(CoherenceError::Stopping));
        }
        if let Err(oom) = self.delegations.bump_change_gen(k.1) {
            return reply.send(Err(CoherenceError::Oom(oom)));
        }
        let entry = match self.delegations.get_or_insert(k, 0, Coverage::HostLease) {
            Ok(e) => e,
            Err(oom) => return reply.send(Err(CoherenceError::Oom(oom))),
        };
        entry.own_changes += 1;
        let (silent_drop, start_recall) = match &entry.state {
            Ds::Free => {
                return reply.send(Ok(OwnChangeGuard {
                    session: k.0,
                    identity: k.1,
                    actor: ctx.weak_self(),
                }));
            }
            Ds::Held { .. } if entry.can_drop_silently_for_own_change() => (true, false),
            Ds::Held { .. } if entry.coverage == Coverage::Immutable => {
                return reply.send(Ok(OwnChangeGuard {
                    session: k.0,
                    identity: k.1,
                    actor: ctx.weak_self(),
                }));
            }
            Ds::Held { .. } => (false, true),
            Ds::Acquiring { .. } | Ds::Recalling { .. } => (false, false),
        };
        if let Err(oom) = try_reserve_vec(&mut entry.own_change_waiters, 1) {
            entry.own_changes = entry.own_changes.saturating_sub(1);
            return reply.send(Err(CoherenceError::Oom(oom)));
        }
        entry.own_change_waiters.push(reply);
        if silent_drop {
            self.drop_delegation(k, true, ctx);
        } else if start_recall {
            self.start_delegation_recall(k, None, ctx);
        }
    }

    pub(crate) fn drain_own_change_waiters(&mut self, k: Key, ctx: &Ctx) {
        let stopping = self.is_stopping();
        let Some(entry) = self.deleg_mut(k) else {
            return;
        };
        if entry.is_live() {
            return;
        }
        for reply in std::mem::take(&mut entry.own_change_waiters) {
            if stopping {
                entry.own_changes = entry.own_changes.saturating_sub(1);
                reply.send(Err(CoherenceError::Stopping));
            } else {
                reply.send(Ok(OwnChangeGuard {
                    session: k.0,
                    identity: k.1,
                    actor: ctx.weak_self(),
                }));
            }
        }
        self.delegations.prune(k);
    }

    pub(crate) fn handle_begin_server_write(
        &mut self,
        identity: HostIdentity,
        reply: Reply<Result<ServerWriteGuard, CoherenceError>>,
        ctx: &mut Ctx,
    ) {
        if self.is_stopping() {
            return reply.send(Err(CoherenceError::Stopping));
        }
        if let Err(oom) = self
            .delegations
            .bump_change_gen(identity)
            .and_then(|()| self.delegations.inc_server_writer(identity))
        {
            return reply.send(Err(CoherenceError::Oom(oom)));
        }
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
            reply.send(Ok(ServerWriteGuard {
                identity,
                actor: ctx.weak_self(),
            }));
        } else if let Some(list) = self.delegations.pending_server_writes.get_mut(&identity) {
            if let Err(oom) = try_reserve_vec(list, 1) {
                self.delegations.dec_server_writer(identity);
                return reply.send(Err(CoherenceError::Oom(oom)));
            }
            list.push(reply);
        } else {
            let mut list = Vec::new();
            if let Err(oom) = try_reserve_map(&mut self.delegations.pending_server_writes, 1)
                .and_then(|()| try_reserve_vec(&mut list, 1))
            {
                self.delegations.dec_server_writer(identity);
                return reply.send(Err(CoherenceError::Oom(oom)));
            }
            list.push(reply);
            put_map(&mut self.delegations.pending_server_writes, identity, list);
        }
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
                    reply.send(Err(CoherenceError::Stopping));
                } else {
                    reply.send(Ok(ServerWriteGuard {
                        identity: id,
                        actor: ctx.weak_self(),
                    }));
                }
            }
        }
    }
}
