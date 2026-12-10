// SPDX-License-Identifier: AGPL-3.0-only

use voidport_host::HostIdentity;

use crate::actor::{CoherenceActor, ReleaseOp};
use crate::delegation::{DelegationEntry, DelegationState};
use crate::idle::IdleKey;
use crate::msg::{Ctx, Key};
use crate::recalls::{RecallCovers, RecallSpec, RecallTarget, TrackedItem};
use crate::store::ignore_bool;
use crate::types::{CoherenceError, Coverage, DaxWindowBackend, NoticeSink};

impl<N: NoticeSink, D: DaxWindowBackend> CoherenceActor<N, D> {
    pub(crate) fn recall_immutable_delegations_on(
        &mut self,
        id: HostIdentity,
        ctx: &mut Ctx,
    ) -> bool {
        let mut recalled = false;
        for s in self.delegations.inner.sessions_on(id) {
            let k = (s, id);
            if self
                .deleg(k)
                .is_some_and(|e| e.coverage == Coverage::Immutable && e.is_live())
            {
                self.start_delegation_recall(k, None, ctx);
                recalled |= self.deleg(k).is_some_and(DelegationEntry::is_live);
            }
        }
        recalled
    }

    pub(crate) fn start_delegation_recall(
        &mut self,
        k: Key,
        mount_gen: Option<u64>,
        ctx: &mut Ctx,
    ) {
        let Some((node_id, granted)) = self.deleg(k).and_then(|e| match e.state {
            DelegationState::Held { granted, .. } => Some((e.node_id, granted)),
            _ => None,
        }) else {
            return;
        };
        if granted.is_empty() {
            return self.drop_delegation(k, false, ctx);
        }
        self.idle.remove(IdleKey::Delegation(k));
        let spec = RecallSpec {
            session: k.0,
            node_id,
            covers: RecallCovers::Grants(granted),
            target: RecallTarget::Delegation(k),
        };
        let Ok(recall_id) = self
            .recalls
            .open_recall(spec, &self.sink, ctx, ctx.weak_self())
        else {
            return self.drop_delegation(k, true, ctx);
        };
        if mount_gen.is_some() {
            self.delegations.mounts_recalling += 1;
        }
        if let Some(e) = self.deleg_mut(k)
            && let DelegationState::Held {
                fd, registered_fd, ..
            } = std::mem::replace(&mut e.state, DelegationState::Free)
        {
            e.state = DelegationState::Recalling {
                fd,
                registered_fd,
                recall_id,
                mount_gen,
            };
        }
    }

    pub(crate) fn drop_delegation(&mut self, k: Key, notify_own_change: bool, ctx: &mut Ctx) {
        ignore_bool(self.clear_delegation(k, notify_own_change, None, ctx));
    }

    pub(crate) fn clear_delegation(
        &mut self,
        k: Key,
        notify_own_change: bool,
        evict_id: Option<u64>,
        ctx: &mut Ctx,
    ) -> bool {
        let Some(entry) = self.deleg_mut(k) else {
            return false;
        };
        let (fd, registered_fd, cancel_rid, mount_gen) =
            match std::mem::replace(&mut entry.state, DelegationState::Free) {
                DelegationState::Free => return false,
                DelegationState::Acquiring { reply, .. } => {
                    reply.send(None);
                    (None, None, None, None)
                }
                DelegationState::Held {
                    fd, registered_fd, ..
                } => (fd, registered_fd, None, None),
                DelegationState::Recalling {
                    fd,
                    registered_fd,
                    recall_id,
                    mount_gen,
                } => (fd, registered_fd, Some(recall_id), mount_gen),
            };
        if mount_gen.is_some() {
            self.delegations.mounts_recalling = self.delegations.mounts_recalling.saturating_sub(1);
        }
        self.leases.unregister_fd(registered_fd);
        self.recalls.untrack(k.0, TrackedItem::Delegation(k.1));
        self.idle.remove(IdleKey::Delegation(k));
        if let Some(rid) = cancel_rid
            && self.recalls.cancel_recall(k.0, rid)
        {
            self.wake_session_page_fills(k.0, ctx);
        }
        let released = if let Some(fd) = fd {
            self.release_host_fd(
                fd,
                ReleaseOp::Undelegate,
                notify_own_change.then_some(k),
                evict_id,
                ctx,
            );
            true
        } else {
            if notify_own_change {
                self.drain_own_change_waiters(k, ctx);
            }
            false
        };
        self.wake_identity(k.1, ctx);
        self.delegations.prune(k);
        released
    }

    pub(crate) fn settle_delegation_recall(&mut self, k: Key, recall_id: u64, ctx: &mut Ctx) {
        if self
            .deleg(k)
            .is_some_and(|e| matches!(e.state, DelegationState::Recalling { recall_id: cur, .. } if cur == recall_id))
        {
            self.drop_delegation(k, true, ctx);
            self.advance_stop(ctx);
        }
    }

    pub(crate) fn disconnect_delegation(&mut self, k: Key, ctx: &mut Ctx) {
        if let Some(entry) = self.deleg_mut(k) {
            (entry.own_changes, entry.retired) = (0, false);
            for w in entry.own_change_waiters.drain(..) {
                w.send(Err(CoherenceError::Stopping));
            }
        }
        self.drop_delegation(k, false, ctx);
        self.delegations.prune(k);
    }

    pub(crate) fn handle_mounts_changed(&mut self, ctx: &mut Ctx) {
        self.delegations.mount_generation = self.delegations.mount_generation.wrapping_add(1);
        let gen_id = self.delegations.mount_generation;
        for k in self.delegations.inner.all_keys().unwrap_or_default() {
            self.start_delegation_recall(k, Some(gen_id), ctx);
        }
    }

    pub(crate) fn fail_all_delegations_on_stop(&mut self) {
        for (id, waiters) in std::mem::take(&mut self.delegations.pending_server_writes) {
            for reply in waiters {
                self.delegations.dec_server_writer(id);
                reply.send(Err(CoherenceError::Stopping));
            }
        }
        for k in self.delegations.inner.all_keys().unwrap_or_default() {
            if let Some(e) = self.deleg_mut(k) {
                for w in e.own_change_waiters.drain(..) {
                    e.own_changes = e.own_changes.saturating_sub(1);
                    w.send(Err(CoherenceError::Stopping));
                }
            }
        }
    }

    pub(crate) fn evict_idle_delegation(
        &mut self,
        k: Key,
        evict_id: Option<u64>,
        ctx: &mut Ctx,
    ) -> (bool, bool) {
        let Some(e) = self.deleg(k).filter(|e| e.coverage != Coverage::Immutable) else {
            return (false, false);
        };
        match e.state {
            DelegationState::Held {
                fd: Some(_),
                granted,
                ..
            } if granted.is_empty() => (self.clear_delegation(k, false, evict_id, ctx), false),
            DelegationState::Held { fd: Some(_), .. } => {
                self.start_delegation_recall(k, None, ctx);
                (false, true)
            }
            _ => (false, false),
        }
    }
}
