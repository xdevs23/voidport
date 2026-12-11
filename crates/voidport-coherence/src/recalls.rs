// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Instant;

use tokio::sync::oneshot;
use voidport_actor::{OomError, Reply, WeakActorHandle, try_push_vec, try_reserve_map};
use voidport_host::HostIdentity;
use voidport_proto::ops::recall::Grants;
use voidport_session::Window;

use crate::msg::{CoherenceMsg, Ctx, Key, send_to};
use crate::store::{
    del_btree, del_set, ignore_bool, put_btree, put_map, put_set, shrink_map_if_sparse,
};
use crate::types::{CoherenceError, Delivery, NoticeSink, SessionId};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum RecallCovers {
    Grants(Grants),
    WindowFrom(u64),
}

#[derive(Clone, Copy)]
pub(crate) struct RecallSpec {
    pub(crate) session: SessionId,
    pub(crate) node_id: u64,
    pub(crate) covers: RecallCovers,
    pub(crate) target: RecallTarget,
}

#[derive(Clone, Copy)]
struct RecallNotice {
    recall_id: u64,
    node_id: u64,
    covers: RecallCovers,
}

impl RecallNotice {
    fn emit<N: NoticeSink>(self, sink: &N, session: SessionId) {
        match self.covers {
            RecallCovers::Grants(g) => sink.send_recall(session, self.recall_id, self.node_id, g),
            RecallCovers::WindowFrom(from) => {
                sink.send_window_recall(session, self.recall_id, self.node_id, from);
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum RecallTarget {
    Lease(Key),
    StalePages(Key),
    Delegation(Key),
    Window(HostIdentity),
    Synthesized,
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub(crate) enum TrackedItem {
    Lease(HostIdentity),
    Delegation(HostIdentity),
    Dax(HostIdentity),
}

#[derive(Clone, Copy, Default)]
enum WindowGrant {
    #[default]
    Never,
    Window(Instant, Window),
    Withheld(Option<(Instant, Window)>),
    Relinquished,
}

pub(crate) struct OpenRecall {
    notice: RecallNotice,
    pub(crate) target: RecallTarget,
    cancel: Option<oneshot::Sender<()>>,
}

type PendingRenew = (
    Option<Window>,
    Reply<Result<Option<Window>, CoherenceError>>,
);

#[derive(Default)]
struct SessionRecalls {
    connected: bool,
    last_recall_id: u64,
    open: BTreeMap<u64, OpenRecall>,
    grant: WindowGrant,
    lapsed: bool,
    renew_waiters: Vec<PendingRenew>,
    tracked: HashSet<TrackedItem>,
}

impl SessionRecalls {
    fn delivery(&self) -> Delivery {
        if self.lapsed {
            return Delivery::Impossible;
        }
        match (self.connected, self.grant) {
            (_, WindowGrant::Withheld(_) | WindowGrant::Relinquished)
            | (false, WindowGrant::Never) => Delivery::Impossible,
            (true, WindowGrant::Window(..)) => Delivery::Possible,
            _ => Delivery::Pending,
        }
    }

    fn window_passed(&self) -> Instant {
        match self.grant {
            WindowGrant::Window(at, w) | WindowGrant::Withheld(Some((at, w))) => {
                w.surely_passed_from(at)
            }
            _ => Instant::now(),
        }
    }

    fn linger_until(&self) -> Option<Instant> {
        if self.lapsed {
            return None;
        }
        let deadline = match self.grant {
            WindowGrant::Window(at, w) | WindowGrant::Withheld(Some((at, w))) => {
                w.surely_passed_from(at)
            }
            WindowGrant::Never | WindowGrant::Withheld(None) | WindowGrant::Relinquished => {
                return None;
            }
        };
        (deadline > Instant::now()).then_some(deadline)
    }

    fn drain_renew_waiters(&mut self) -> bool {
        let mut granted_any = false;
        if self.open.is_empty() {
            for (window, reply) in std::mem::take(&mut self.renew_waiters) {
                let granted = self.apply_grant(window);
                granted_any |= granted.is_some();
                reply.send(Ok(granted));
            }
        }
        granted_any
    }

    fn apply_grant(&mut self, window: Option<Window>) -> Option<Window> {
        if matches!(self.grant, WindowGrant::Relinquished) {
            return None;
        }
        if let Some(win) = window {
            self.grant = WindowGrant::Window(Instant::now(), win);
            return Some(win);
        }
        self.grant = match self.grant {
            WindowGrant::Never => WindowGrant::Withheld(None),
            WindowGrant::Window(at, w) => WindowGrant::Withheld(Some((at, w))),
            other => other,
        };
        None
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OpenRecallError {
    Disconnected,
    Oom,
}

#[derive(Default)]
pub(crate) struct RecallsState {
    sessions: HashMap<SessionId, SessionRecalls>,
    disconnected: HashSet<SessionId>,
}

impl RecallsState {
    fn entry_mut(&mut self, session: SessionId) -> Result<&mut SessionRecalls, OomError> {
        if !self.sessions.contains_key(&session) {
            try_reserve_map(&mut self.sessions, 1)?;
            put_map(&mut self.sessions, session, SessionRecalls::default());
        }
        self.sessions.get_mut(&session).ok_or_else(OomError::new)
    }

    pub(crate) fn is_disconnected(&self, s: SessionId) -> bool {
        self.disconnected.contains(&s)
    }

    pub(crate) fn is_connected(&self, s: SessionId) -> bool {
        !self.disconnected.contains(&s) && self.sessions.get(&s).is_some_and(|e| e.connected)
    }

    pub(crate) fn has_active_window(&self, s: SessionId) -> bool {
        !self.disconnected.contains(&s)
            && self.sessions.get(&s).is_some_and(|e| {
                !e.lapsed
                    && matches!(
                        e.grant,
                        WindowGrant::Window(..) | WindowGrant::Withheld(Some(..))
                    )
            })
    }

    pub(crate) fn delivery(&self, s: SessionId) -> Delivery {
        if self.disconnected.contains(&s) {
            Delivery::Impossible
        } else {
            self.sessions
                .get(&s)
                .map_or(Delivery::Impossible, SessionRecalls::delivery)
        }
    }

    pub(crate) fn total_open(&self) -> usize {
        self.sessions.values().map(|s| s.open.len()).sum()
    }

    pub(crate) fn track(&mut self, session: SessionId, item: TrackedItem) -> Result<(), OomError> {
        if !self.disconnected.contains(&session) {
            let e = self.entry_mut(session)?;
            e.tracked.try_reserve(1)?;
            put_set(&mut e.tracked, item);
        }
        Ok(())
    }

    pub(crate) fn untrack(&mut self, session: SessionId, item: TrackedItem) {
        if let Some(e) = self.sessions.get_mut(&session) {
            del_set(&mut e.tracked, &item);
        }
    }

    pub(crate) fn subscribe<N: NoticeSink>(
        &mut self,
        s: SessionId,
        sink: &N,
    ) -> Result<(), OomError> {
        del_set(&mut self.disconnected, &s);
        let e = self.entry_mut(s)?;
        (e.connected, e.lapsed) = (true, false);
        for notice in e.open.values().map(|o| o.notice).collect::<Vec<_>>() {
            notice.emit(sink, s);
        }
        Ok(())
    }

    pub(crate) fn unsubscribe(&mut self, s: SessionId) {
        if let Some(e) = self.sessions.get_mut(&s) {
            e.connected = false;
        }
    }

    pub(crate) fn renew(
        &mut self,
        s: SessionId,
        window: Option<Window>,
        reply: Reply<Result<Option<Window>, CoherenceError>>,
    ) -> Result<bool, OomError> {
        if self.disconnected.contains(&s) {
            reply.send(Ok(None));
            return Ok(false);
        }
        let e = self.entry_mut(s)?;
        if matches!(e.grant, WindowGrant::Relinquished) {
            reply.send(Ok(None));
            Ok(false)
        } else if e.open.is_empty() {
            let granted = e.apply_grant(window);
            reply.send(Ok(granted));
            Ok(granted.is_some())
        } else {
            try_push_vec(&mut e.renew_waiters, (window, reply))?;
            Ok(false)
        }
    }

    pub(crate) fn relinquish(&mut self, s: SessionId) -> Result<Vec<TrackedItem>, OomError> {
        if self.disconnected.contains(&s) {
            return Ok(Vec::new());
        }
        let e = self.entry_mut(s)?;
        e.grant = WindowGrant::Relinquished;
        Ok(e.tracked.iter().copied().collect())
    }

    pub(crate) fn open_recall<N: NoticeSink>(
        &mut self,
        spec: RecallSpec,
        sink: &N,
        ctx: &mut Ctx,
        weak: WeakActorHandle<CoherenceMsg>,
    ) -> Result<u64, OpenRecallError> {
        if self.disconnected.contains(&spec.session) {
            return Err(OpenRecallError::Disconnected);
        }
        let e = self
            .entry_mut(spec.session)
            .map_err(|_| OpenRecallError::Oom)?;
        e.last_recall_id = e.last_recall_id.wrapping_add(1).max(1);
        let recall_id = e.last_recall_id;
        let notice = RecallNotice {
            recall_id,
            node_id: spec.node_id,
            covers: spec.covers,
        };
        let deadline = tokio::time::Instant::from_std(e.window_passed());
        let (cancel_tx, cancel_rx) = oneshot::channel();
        let session = spec.session;
        ctx.spawn(async move {
            tokio::select! {
                _ = cancel_rx => {}
                () = tokio::time::sleep_until(deadline) => {
                    send_to(&weak, CoherenceMsg::RecallExpired(session, recall_id));
                }
            }
        });
        put_btree(
            &mut e.open,
            recall_id,
            OpenRecall {
                notice,
                target: spec.target,
                cancel: Some(cancel_tx),
            },
        );
        if e.connected {
            notice.emit(sink, spec.session);
        }
        Ok(recall_id)
    }

    pub(crate) fn cancel_recall(&mut self, s: SessionId, rid: u64) -> bool {
        self.sessions.get_mut(&s).is_some_and(|e| {
            del_btree(&mut e.open, &rid);
            e.drain_renew_waiters()
        })
    }

    pub(crate) fn acknowledge(&mut self, s: SessionId, rid: u64) -> (Option<RecallTarget>, bool) {
        let Some(e) = self.sessions.get_mut(&s) else {
            return (None, false);
        };
        e.lapsed = false;
        let target = e.open.remove(&rid).map(|o| o.target);
        (target, e.drain_renew_waiters())
    }

    pub(crate) fn expired(
        &mut self,
        s: SessionId,
        rid: u64,
    ) -> Option<(RecallTarget, Vec<TrackedItem>)> {
        let e = self.sessions.get_mut(&s)?;
        let settled = e.open.remove(&rid)?.target;
        let tracked = if std::mem::replace(&mut e.lapsed, true) {
            Vec::new()
        } else {
            e.tracked.iter().copied().collect()
        };
        ignore_bool(e.drain_renew_waiters());
        Some((settled, tracked))
    }

    pub(crate) fn disconnect(
        &mut self,
        s: SessionId,
    ) -> (BTreeMap<u64, OpenRecall>, Option<Instant>) {
        if self.disconnected.try_reserve(1).is_ok() {
            put_set(&mut self.disconnected, s);
        }
        let Some(mut e) = self.sessions.remove(&s) else {
            return (BTreeMap::new(), None);
        };
        let linger_until = e.linger_until();
        for (_, reply) in e.renew_waiters {
            reply.send(Ok(None));
        }
        for o in e.open.values_mut() {
            drop(o.cancel.take());
        }
        (e.open, linger_until)
    }

    pub(crate) fn fail_all_on_stop(&mut self) {
        for e in self.sessions.values_mut() {
            for (_, reply) in e.renew_waiters.drain(..) {
                reply.send(Err(CoherenceError::Stopping));
            }
        }
    }

    pub(crate) fn cancel_all_timers(&mut self) {
        for e in self.sessions.values_mut() {
            for o in e.open.values_mut() {
                drop(o.cancel.take());
            }
        }
    }

    pub(crate) fn shrink_if_sparse(&mut self) {
        shrink_map_if_sparse(&mut self.sessions);
    }
}
