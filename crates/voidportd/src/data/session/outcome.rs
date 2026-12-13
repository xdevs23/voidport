// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;

use rustix::io::Errno;
use voidport_actor::{ActorContext, Reply, try_reserve_deque};
use voidport_host::HostIdentity;
use voidport_proto::ops::handshake::RemovedNames;
use voidport_rules::Name;
use voidport_transport::subscribe::{RecallCovers, RecallNotice, RemovedName};

use super::actor::SessionActor;
use super::msg::{EndedWaitReply, OutcomeMsg, SessionMsg};
use super::{CancelTarget, RequestOutcome};
use crate::data::node::GivenName;
use crate::data::{
    ResultTraceExt as _, del_map, del_set, put_map, put_set, shrink_map_if_sparse,
    shrink_set_if_sparse,
};

impl SessionActor {
    pub(super) fn on_register_cancel(
        &mut self,
        connection_id: u64,
        request_id: u64,
        target: CancelTarget,
    ) {
        let conn_closed = !self
            .connections
            .get(&connection_id)
            .is_some_and(|slot| slot.open && !slot.closing);
        if conn_closed {
            target.trigger();
        } else if self.pending_cancels.remove(&(connection_id, request_id)) {
            shrink_set_if_sparse(&mut self.pending_cancels);
            target.trigger();
        } else {
            put_map(
                &mut self.in_flight_cancels,
                (connection_id, request_id),
                target,
            );
        }
    }

    pub(super) fn on_unregister_cancel(&mut self, connection_id: u64, request_id: u64) {
        del_map(&mut self.in_flight_cancels, &(connection_id, request_id));
        del_set(&mut self.pending_cancels, &(connection_id, request_id));
        if let Some(slot) = self.connections.get_mut(&connection_id) {
            slot.completed_watermark = Some(
                slot.completed_watermark
                    .map_or(request_id, |prev| prev.max(request_id)),
            );
        }
        shrink_map_if_sparse(&mut self.in_flight_cancels);
        shrink_set_if_sparse(&mut self.pending_cancels);
    }

    pub(super) fn on_cancel_request(&mut self, connection_id: u64, request_id: u64) {
        if let Some(target) = self.in_flight_cancels.remove(&(connection_id, request_id)) {
            target.trigger();
            shrink_map_if_sparse(&mut self.in_flight_cancels);
            return;
        }
        let Some(slot) = self
            .connections
            .get(&connection_id)
            .filter(|slot| slot.open && !slot.closing)
        else {
            return;
        };
        let completed = slot.kept_replies.contains_key(&request_id)
            || slot.not_started.contains(&request_id)
            || (!slot.in_flight_settled.contains(&request_id)
                && slot
                    .completed_watermark
                    .is_some_and(|done| request_id <= done));
        if !completed {
            put_set(&mut self.pending_cancels, (connection_id, request_id));
        }
    }

    pub(super) fn clear_connection_cancels(&mut self, connection_id: u64) {
        let keys: Vec<(u64, u64)> = self
            .in_flight_cancels
            .keys()
            .copied()
            .filter(|(cid, _)| *cid == connection_id)
            .collect();
        for key in keys {
            if let Some(target) = self.in_flight_cancels.remove(&key) {
                target.trigger();
            }
        }
        self.pending_cancels
            .retain(|(cid, _)| *cid != connection_id);
        shrink_map_if_sparse(&mut self.in_flight_cancels);
        shrink_set_if_sparse(&mut self.pending_cancels);
    }

    pub(super) fn on_cancel_connection(&mut self, connection_id: u64) {
        if let Some(slot) = self.connections.get_mut(&connection_id) {
            slot.closing = true;
        }
        self.clear_connection_cancels(connection_id);
    }

    pub(super) fn on_cancel_all_waits(&mut self) {
        for (_, target) in self.in_flight_cancels.drain() {
            target.trigger();
        }
        self.in_flight_cancels.shrink_to_fit();
    }

    pub(super) fn on_push_recall(&mut self, notice: RecallNotice) {
        if matches!(
            notice.covers,
            RecallCovers::Grants(g)
                if g.contains(voidport_proto::ops::recall::Grants::PAGES)
        ) {
            self.in_flight_cancels.retain(|_, target| {
                if target.readahead_node == Some(notice.node_id) {
                    target.trigger();
                    false
                } else {
                    !target.is_closed()
                }
            });
        }
        if let Err(err) = try_reserve_deque(&mut self.notices.recalls.owed, 1) {
            tracing::warn!(%err, "OOM queuing recall notice");
        } else {
            self.notices.recalls.owed.push_back(notice);
        }
        let q = self.active_queue();
        self.notices.pump_recalls(q.as_ref());
    }

    pub(super) fn on_push_removed_name(
        &mut self,
        parent_host: HostIdentity,
        name: &Name,
        identity: Option<HostIdentity>,
        silent: bool,
    ) {
        if self.removed_names != RemovedNames::Asked {
            return;
        }
        let taken = self
            .nodes
            .take_removed_names_for_entry(parent_host, name, identity);
        if !silent {
            if let Err(err) = try_reserve_deque(&mut self.notices.names.owed, taken.len()) {
                tracing::warn!(%err, "OOM queuing removed-name notices");
            } else {
                for (parent, removed_name) in taken {
                    self.notices.names.owed.push_back(RemovedName {
                        parent,
                        name: removed_name.as_bytes().to_vec(),
                    });
                }
            }
            let q = self.active_queue();
            self.notices.pump_names(q.as_ref());
        }
    }

    pub(super) fn on_push_unnamed(
        &mut self,
        identity: HostIdentity,
        exclude_parent: Option<HostIdentity>,
        exclude_name: Option<&Name>,
    ) {
        self.nodes.mark_unnamed_identity(identity);
        self.read_writer
            .unindex_nodes(self.nodes.ids_for_host(identity));
        if self.removed_names != RemovedNames::Asked {
            return;
        }
        if let (Some(ep), Some(en)) = (exclude_parent, exclude_name) {
            drop(
                self.nodes
                    .take_removed_names_for_entry(ep, en, Some(identity)),
            );
        }
        let removed = self.nodes.take_all_names_for_identity(identity);
        if let Err(err) = try_reserve_deque(&mut self.notices.names.owed, removed.len()) {
            tracing::warn!(%err, "OOM queuing unnamed notices");
        } else {
            for (parent, removed_name) in removed {
                self.notices.names.owed.push_back(RemovedName {
                    parent,
                    name: removed_name.as_bytes().to_vec(),
                });
            }
        }
        let q = self.active_queue();
        self.notices.pump_names(q.as_ref());
    }

    pub(super) fn on_rename_given_name(
        &mut self,
        identity: HostIdentity,
        old_parent: HostIdentity,
        old_name: &Name,
        new_given: &GivenName,
    ) {
        if self.removed_names == RemovedNames::Asked {
            self.nodes
                .rename_given_name(identity, old_parent, old_name, new_given);
        }
    }

    pub(super) fn on_record_read(&mut self, connection_id: u64, request_id: u64, settled: bool) {
        if let Some(slot) = self.connections.get_mut(&connection_id) {
            slot.last_read = Some(
                slot.last_read
                    .map_or(request_id, |prev| prev.max(request_id)),
            );
            slot.kept_replies.clear();
            slot.not_started.clear();
            if settled {
                put_set(&mut slot.in_flight_settled, request_id);
            }
        }
    }

    pub(super) fn on_keep_reply(
        &mut self,
        connection_id: u64,
        request_id: u64,
        reply_bytes: Arc<[u8]>,
        is_intr: bool,
    ) {
        del_map(&mut self.in_flight_cancels, &(connection_id, request_id));
        del_set(&mut self.pending_cancels, &(connection_id, request_id));
        if let Some(slot) = self.connections.get_mut(&connection_id) {
            del_set(&mut slot.in_flight_settled, &request_id);
            let prev_watermark = slot.completed_watermark;
            slot.completed_watermark =
                Some(prev_watermark.map_or(request_id, |prev| prev.max(request_id)));
            if !self.pending_cancels.is_empty()
                && let Some(prev) = prev_watermark
            {
                self.pending_cancels.retain(|(cid, rid)| {
                    *cid != connection_id || *rid > prev || slot.in_flight_settled.contains(rid)
                });
            }
            if slot.closing && is_intr {
                put_set(&mut slot.not_started, request_id);
            } else {
                put_map(&mut slot.kept_replies, request_id, reply_bytes);
            }
        }
        shrink_map_if_sparse(&mut self.in_flight_cancels);
        shrink_set_if_sparse(&mut self.pending_cancels);
    }

    pub(super) fn on_wait_connection_ended(
        &mut self,
        caller_connection_id: u64,
        connection_id: u64,
        reply: EndedWaitReply,
    ) {
        if connection_id == 0 || connection_id > self.next_conn {
            reply.send(Err(Errno::NOENT));
        } else if let Some(slot) = self.connections.get_mut(&connection_id) {
            slot.closing = true;
            if slot.open {
                slot.close_tx.send_modify(|c| *c = true);
            }
            let target_ended = slot.ended_tx.subscribe();
            let caller_close = self
                .connections
                .get(&caller_connection_id)
                .map(|caller| caller.close_tx.subscribe());
            reply.send(Ok((target_ended, caller_close)));
        } else {
            reply.send(Err(Errno::STALE));
        }
    }

    pub(super) fn on_query_outcome(
        &self,
        connection_id: u64,
        request_id: u64,
        reply: Reply<Result<RequestOutcome, Errno>>,
    ) {
        let Some(slot) = self.connections.get(&connection_id) else {
            return reply.send(Err(
                if connection_id == 0 || connection_id > self.next_conn {
                    Errno::NOENT
                } else {
                    Errno::STALE
                },
            ));
        };
        let outcome = if slot.last_read.is_none_or(|last| request_id > last)
            || slot.not_started.contains(&request_id)
            || slot.in_flight_settled.contains(&request_id)
        {
            RequestOutcome::NotStarted
        } else if let Some(bytes) = slot.kept_replies.get(&request_id) {
            RequestOutcome::Replied(Arc::clone(bytes))
        } else {
            RequestOutcome::Applied
        };
        reply.send(Ok(outcome));
    }

    pub(super) fn on_retire_connection(
        &mut self,
        connection_id: u64,
        reply: Reply<()>,
        ctx: &mut ActorContext<SessionMsg>,
    ) {
        if let Some(mut slot) = self.connections.remove(&connection_id)
            && let Some(runner) = slot.queue_runner.take()
        {
            ctx.spawn(async move {
                runner
                    .stop()
                    .await
                    .or_trace("notification runner stopped with error");
            });
        }
        shrink_map_if_sparse(&mut self.connections);
        reply.send(());
    }

    pub(super) fn handle_outcome(&mut self, msg: OutcomeMsg, ctx: &mut ActorContext<SessionMsg>) {
        match msg {
            OutcomeMsg::RecordRead {
                connection_id,
                request_id,
                settled,
            } => self.on_record_read(connection_id, request_id, settled),
            OutcomeMsg::KeepReply {
                connection_id,
                request_id,
                reply_bytes,
                is_intr,
            } => self.on_keep_reply(connection_id, request_id, reply_bytes, is_intr),
            OutcomeMsg::WaitConnectionEnded {
                caller_connection_id,
                connection_id,
                reply,
            } => self.on_wait_connection_ended(caller_connection_id, connection_id, reply),
            OutcomeMsg::QueryOutcome {
                connection_id,
                request_id,
                reply,
            } => self.on_query_outcome(connection_id, request_id, reply),
            OutcomeMsg::RetireConnection {
                connection_id,
                reply,
            } => self.on_retire_connection(connection_id, reply, ctx),
        }
    }
}
