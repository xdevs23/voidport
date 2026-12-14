// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashSet;
use std::num::NonZeroUsize;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;
use std::time::Duration;

use rustix::fs::OFlags;
use rustix::io::Errno;
use tempfile::TempDir;
use tokio::sync::{mpsc, oneshot, watch};
use voidport_actor::{
    Actor, ActorHandle, ActorRunner, Control, IoPool, PressureLevel, spawn_actor,
};
use voidport_host::{
    Breaks, Closed, Closes, LeaseError, LeaseKind, WatchId, open_without_waiting, reopen,
};
use voidport_session::Window;

use crate::actor::{BridgePhase, CoherenceActor, ReleaseNotify, ShardWiring};
use crate::dax::host_page_size;
use crate::lease::{LeaseState, OpeningPrev};
use crate::msg::{BridgeReadyInfo, CoherenceMsg, Ctx, Key, OpenFdDone};
use crate::shard::{CoherenceCoordActor, WatchCmd};
use crate::tests::{
    NoticeEvent, TestDaxBackend, TestSink, create_ext4_file, must, must_some, open_req,
};
use crate::{CoherenceError, Coverage, DirectMode, LeaseSnapshot, Pages, SessionId};

type TestActor = CoherenceActor<Arc<TestSink>, TestDaxBackend>;
type ProbeFn = Box<dyn FnOnce(&mut TestActor, &mut Ctx, &ActorCounters) + Send>;

#[derive(Clone, Copy, Default)]
struct ActorCounters {
    close_retry_due: usize,
    lease_take_finished: usize,
}

enum ProbeCmd {
    Run(ProbeFn),
    OnNextCloseRetryDue(ProbeFn),
}

struct ObservedActor {
    inner: TestActor,
    probe_rx: mpsc::UnboundedReceiver<ProbeCmd>,
    on_next_close_retry_due: Option<ProbeFn>,
    counters: ActorCounters,
}

impl ObservedActor {
    fn drain_probes(&mut self, ctx: &mut Ctx) {
        while let Ok(cmd) = self.probe_rx.try_recv() {
            match cmd {
                ProbeCmd::Run(f) => f(&mut self.inner, ctx, &self.counters),
                ProbeCmd::OnNextCloseRetryDue(f) => self.on_next_close_retry_due = Some(f),
            }
        }
    }
}

impl Actor for ObservedActor {
    type Message = CoherenceMsg;

    async fn handle(&mut self, msg: CoherenceMsg, ctx: &mut Ctx) -> Control<CoherenceMsg> {
        let is_close_retry_due = matches!(msg, CoherenceMsg::CloseRetryDue(_, _));
        match &msg {
            CoherenceMsg::CloseRetryDue(_, _) => self.counters.close_retry_due += 1,
            CoherenceMsg::LeaseTakeFinished(_, _, _, _) => self.counters.lease_take_finished += 1,
            _ => {}
        }
        let ctrl = self.inner.handle(msg, ctx).await;
        if is_close_retry_due && let Some(hook) = self.on_next_close_retry_due.take() {
            hook(&mut self.inner, ctx, &self.counters);
        }
        self.drain_probes(ctx);
        ctrl
    }

    async fn on_reclaim(&mut self, level: PressureLevel, ctx: &mut Ctx) -> bool {
        self.inner.on_reclaim(level, ctx).await
    }

    async fn on_stop(&mut self, ctx: &mut Ctx) {
        self.inner.on_stop(ctx).await;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CloseRetryView {
    armed: bool,
    pending_op: Option<u64>,
    retry_waiting: bool,
}

struct RetryHarness {
    dir: TempDir,
    breaks: Breaks,
    closes: Closes,
    io_pool: IoPool,
    handle: ActorHandle<CoherenceMsg>,
    probe_tx: mpsc::UnboundedSender<ProbeCmd>,
    runner: ActorRunner,
    coord_runner: ActorRunner,
    notices: mpsc::UnboundedReceiver<NoticeEvent>,
    watch_rx: mpsc::UnboundedReceiver<WatchCmd>,
}

impl RetryHarness {
    fn start(subscribed: &[SessionId]) -> Self {
        let dir = must(TempDir::new(), "tempdir on ext4");
        let breaks = must(Breaks::install(), "install breaks");
        let closes = must(Closes::new(), "create closes");
        let io_pool = must(IoPool::new(), "io pool");
        let (sink, notices) = TestSink::new();
        let (dax, dax_events) = TestDaxBackend::new();
        drop(dax_events);
        let (mapped_tx, mapped_rx) = watch::channel(Arc::new(HashSet::new()));
        drop(mapped_rx);
        let (coord, coord_runner) = spawn_actor(CoherenceCoordActor::new(mapped_tx));
        let (fd_reg_tx, fd_reg_rx) = mpsc::unbounded_channel();
        drop(fd_reg_rx);
        let (watch_tx, watch_rx) = mpsc::unbounded_channel();
        let mut actor = CoherenceActor::new(
            ShardWiring {
                shard_id: 0,
                shard_count: NonZeroUsize::MIN,
                coord,
                fd_reg_tx,
                page_size: must(host_page_size(), "page size"),
                fd_released: None,
            },
            sink,
            dax,
            io_pool.clone(),
        );
        actor.bridge = BridgePhase::Ready(BridgeReadyInfo {
            signal_tid: rustix::thread::gettid(),
            watch_tx,
            mounts_watched: false,
            host_supports_deleg: false,
        });
        for &sess in subscribed {
            must(
                actor.recalls.subscribe(sess, None, &actor.sink),
                "subscribe",
            );
        }
        let (probe_tx, probe_rx) = mpsc::unbounded_channel();
        let (handle, runner) = spawn_actor(ObservedActor {
            inner: actor,
            probe_rx,
            on_next_close_retry_due: None,
            counters: ActorCounters::default(),
        });
        Self {
            dir,
            breaks,
            closes,
            io_pool,
            handle,
            probe_tx,
            runner,
            coord_runner,
            notices,
            watch_rx,
        }
    }

    async fn inspect<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut TestActor, &mut Ctx, &ActorCounters) -> R + Send + 'static,
    ) -> R {
        let (tx, rx) = oneshot::channel();
        must(
            self.probe_tx.send(ProbeCmd::Run(Box::new(move |a, ctx, c| {
                if tx.send(f(a, ctx, c)).is_err() {
                    tracing::trace!("test probe receiver dropped");
                }
            }))),
            "send probe",
        );
        assert!(self.handle.ask(CoherenceMsg::Stats).await.is_ok());
        must(rx.await, "probe reply")
    }

    async fn on_next_close_retry_due(
        &self,
        f: impl FnOnce(&mut TestActor, &mut Ctx, &ActorCounters) + Send + 'static,
    ) {
        must(
            self.probe_tx
                .send(ProbeCmd::OnNextCloseRetryDue(Box::new(f))),
            "send close retry hook",
        );
        assert!(self.handle.ask(CoherenceMsg::Stats).await.is_ok());
    }

    async fn settle_round(&self) {
        assert!(self.handle.ask(CoherenceMsg::Stats).await.is_ok());
        tokio::task::yield_now().await;
        self.io_pool.wait_epoch_drained().await;
        tokio::task::yield_now().await;
        assert!(self.handle.ask(CoherenceMsg::Stats).await.is_ok());
        tokio::task::yield_now().await;
    }

    async fn wait_until(
        &self,
        pred: impl Fn(&TestActor, &ActorCounters) -> bool + Send + Sync + 'static,
    ) {
        let pred = Arc::new(pred);
        for _ in 0..16 {
            let check = Arc::clone(&pred);
            if self.inspect(move |a, _, c| check(a, c)).await {
                tokio::task::yield_now().await;
                return;
            }
            self.settle_round().await;
        }
        let check = Arc::clone(&pred);
        assert!(
            self.inspect(move |a, _, c| check(a, c)).await,
            "actor condition not satisfied after settling"
        );
    }

    async fn grant_window(&self, session: SessionId) {
        let window = must_some(
            Window::new(Duration::from_secs(600), Duration::from_secs(300)),
            "valid window",
        );
        assert!(
            must(
                must(
                    self.handle
                        .ask(|reply| CoherenceMsg::GrantWindow(session, Some(window), reply))
                        .await,
                    "grant window",
                ),
                "grant window ok",
            )
            .0
            .is_some()
        );
    }

    async fn install_waiting_watch(
        &mut self,
        file_name: &str,
        session: SessionId,
        node_id: u64,
    ) -> (Arc<OwnedFd>, Key, WatchId) {
        let (pinned, identity) = create_ext4_file(self.dir.path(), file_name, 4096);
        let key = (session, identity);
        let opened = must(
            must(
                self.handle
                    .ask(|reply| {
                        CoherenceMsg::OpenFile(
                            open_req(
                                session,
                                identity,
                                node_id,
                                Coverage::HostLease,
                                &pinned,
                                OFlags::RDONLY,
                            ),
                            reply,
                        )
                    })
                    .await,
                "open file ask",
            ),
            "open file ok",
        );
        assert_eq!(opened.pages, Pages::Taken);
        assert_eq!(
            open_without_waiting(pinned.as_fd(), OFlags::RDWR).err(),
            Some(Errno::WOULDBLOCK)
        );
        must(
            self.handle.send(CoherenceMsg::HostBreakUnknown),
            "trigger break check",
        );
        self.settle_round().await;
        let recall_id = match must(self.notices.try_recv(), "expected break recall notice") {
            NoticeEvent::Recall {
                session: s,
                recall_id,
                ..
            } => {
                assert_eq!(s, session);
                recall_id
            }
            other @ NoticeEvent::WindowRecall { .. } => panic!("expected Recall, got {other:?}"),
        };
        let h_ack = self.handle.clone();
        let ack_task = tokio::spawn(async move {
            h_ack
                .ask(|reply| CoherenceMsg::AcknowledgeRecall(session, recall_id, reply))
                .await
        });
        self.settle_round().await;
        let (watch_pin, watch_kind, watch_reply) =
            match must(self.watch_rx.try_recv(), "expected WatchCmd::Add") {
                WatchCmd::Add {
                    pin, kind, reply, ..
                } => (pin, kind, reply),
                WatchCmd::Remove { .. } => panic!("expected WatchCmd::Add"),
            };
        let watch_id = must(
            self.closes.watch(watch_pin.as_fd(), watch_kind),
            "install kernel inotify watch",
        );
        must(watch_reply.send(Ok(watch_id)), "complete WatchCmd::Add");
        must(must(ack_task.await, "join ack"), "ack ask");
        assert_eq!(self.snapshot(key).await, LeaseSnapshot::Waiting);
        (pinned, key, watch_id)
    }

    async fn snapshot(&self, key: Key) -> LeaseSnapshot {
        must(
            self.handle
                .ask(|reply| CoherenceMsg::LeaseSnapshot(key, reply))
                .await,
            "lease snapshot",
        )
    }

    async fn retry_view(&self, key: Key) -> CloseRetryView {
        must_some(
            self.inspect(move |actor, _, _| {
                let e = actor.lease(key)?;
                Some(CloseRetryView {
                    armed: e.close_retry.is_some(),
                    pending_op: e
                        .close_retry
                        .as_ref()
                        .and_then(|r| r.pending.as_ref())
                        .map(|p| p.op),
                    retry_waiting: e.retry_waiting,
                })
            })
            .await,
            "lease entry missing",
        )
    }

    async fn wait_until_waiting(&self, key: Key) -> CloseRetryView {
        self.wait_until(move |actor, _| {
            actor
                .lease(key)
                .is_some_and(|e| matches!(e.state, LeaseState::Waiting { .. }))
        })
        .await;
        self.retry_view(key).await
    }

    async fn wait_until_waiting_with_pending(&self, key: Key) {
        self.wait_until(move |actor, _| {
            actor.lease(key).is_some_and(|e| {
                matches!(e.state, LeaseState::Waiting { failed: None, .. })
                    && e.close_retry.as_ref().is_some_and(|r| r.pending.is_some())
            })
        })
        .await;
    }

    async fn wait_until_waiting_with_pending_op(&self, key: Key) -> u64 {
        self.wait_until_waiting_with_pending(key).await;
        must_some(self.retry_view(key).await.pending_op, "pending op")
    }

    async fn ack_recovered_stale_pages(&mut self, key: Key, expected_kind: LeaseKind) {
        self.settle_round().await;
        let stale_recall_id = match must(self.notices.try_recv(), "expected StalePages recall") {
            NoticeEvent::Recall {
                session, recall_id, ..
            } => {
                assert_eq!(session, key.0);
                recall_id
            }
            other @ NoticeEvent::WindowRecall { .. } => panic!("expected Recall, got {other:?}"),
        };
        must(
            self.handle
                .ask(|reply| CoherenceMsg::AcknowledgeRecall(key.0, stale_recall_id, reply))
                .await,
            "ack StalePages recall",
        );
        assert_eq!(
            self.snapshot(key).await,
            LeaseSnapshot::Held {
                kind: expected_kind,
                covered: true,
            }
        );
    }

    async fn stop(self, sessions: &[SessionId]) {
        for &session in sessions {
            must(
                must(
                    self.handle
                        .ask(|reply| CoherenceMsg::RelinquishSession(session, reply))
                        .await,
                    "relinquish",
                ),
                "relinquish ok",
            );
        }
        must(
            self.handle.ask(CoherenceMsg::RecallAllForStop).await,
            "stop drain",
        );
        must(self.runner.stop().await, "stop actor");
        must(self.coord_runner.stop().await, "stop coord");
        drop((self.closes, self.breaks, self.dir));
    }

    async fn stop_immediately(self) {
        must(
            self.handle.ask(CoherenceMsg::RecallAllForStop).await,
            "stop drain",
        );
        must(self.runner.stop().await, "stop actor");
        must(self.coord_runner.stop().await, "stop coord");
        drop((self.closes, self.breaks, self.dir));
    }
}

async fn setup_single_waiting_watch(
    file_name: &str,
    session: SessionId,
    node_id: u64,
) -> (RetryHarness, Arc<OwnedFd>, Key, WatchId) {
    let mut h = RetryHarness::start(&[session]);
    h.grant_window(session).await;
    let (pinned, key, watch_id) = h.install_waiting_watch(file_name, session, node_id).await;
    (h, pinned, key, watch_id)
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn close_event_blocked_by_fput_race_recovers_via_close_retry_without_second_event() {
    let (mut h, pinned, key, watch_id) =
        setup_single_waiting_watch("fput_race_close_retry.bin", SessionId(374), 3741).await;
    let host_writer = must(reopen(pinned.as_fd(), OFlags::RDWR), "external writer");

    must(
        h.handle.send(CoherenceMsg::InotifyEvents(Closed {
            changed: Vec::new(),
            closed: vec![watch_id],
            lost: Vec::new(),
            overflowed: false,
        })),
        "send close event while external writer holds write access",
    );
    h.wait_until_waiting_with_pending(key).await;

    let before = tokio::time::Instant::now();
    drop(host_writer);
    tokio::time::advance(Duration::from_millis(1)).await;
    h.ack_recovered_stale_pages(key, LeaseKind::Read).await;
    assert_eq!(
        tokio::time::Instant::now().duration_since(before),
        Duration::from_millis(1)
    );
    assert!(!h.retry_view(key).await.armed);

    must(
        h.handle
            .ask(|reply| CoherenceMsg::CloseHandle(key, true, reply))
            .await,
        "close handle",
    );
    h.stop(&[key.0]).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn non_close_modify_event_does_not_arm_close_retry() {
    let (mut h, pinned, key, watch_id) =
        setup_single_waiting_watch("modify_no_close_retry.bin", SessionId(375), 3751).await;
    let host_writer = must(reopen(pinned.as_fd(), OFlags::RDWR), "external writer");

    must(
        h.handle.send(CoherenceMsg::InotifyEvents(Closed {
            changed: vec![watch_id],
            closed: Vec::new(),
            lost: Vec::new(),
            overflowed: false,
        })),
        "send non-close modify event while external writer holds write access",
    );
    h.wait_until(|_, c| c.lease_take_finished == 1).await;
    let view = h.wait_until_waiting(key).await;
    assert!(!view.armed);
    assert_eq!(view.pending_op, None);

    drop(host_writer);
    tokio::time::advance(Duration::from_secs(10)).await;
    h.settle_round().await;
    let after = h.retry_view(key).await;
    assert!(!after.armed);
    assert_eq!(h.snapshot(key).await, LeaseSnapshot::Waiting);
    assert!(h.notices.try_recv().is_err());

    must(
        h.handle
            .ask(|reply| CoherenceMsg::CloseHandle(key, true, reply))
            .await,
        "close handle",
    );
    h.stop(&[key.0]).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn close_retry_stops_at_plateau_and_rearms_on_subsequent_close() {
    let (mut h, pinned, key, watch_id) =
        setup_single_waiting_watch("close_retry_plateau.bin", SessionId(376), 3761).await;
    let host_writer = must(reopen(pinned.as_fd(), OFlags::RDWR), "external writer");

    must(
        h.handle.send(CoherenceMsg::InotifyEvents(Closed {
            changed: Vec::new(),
            closed: vec![watch_id],
            lost: Vec::new(),
            overflowed: false,
        })),
        "send close event while external writer remains open",
    );
    h.wait_until_waiting_with_pending(key).await;

    let mut stopped_at = None;
    for step in 1..=(u16::BITS + 2) {
        if !h.retry_view(key).await.armed {
            stopped_at = Some(step);
            break;
        }
        let max_pause_ms = (1u64 << step.min(u16::BITS)) - 1;
        tokio::time::advance(Duration::from_millis(max_pause_ms)).await;
        h.settle_round().await;
    }
    let stopped_step = must_some(stopped_at, "close retry did not stop at plateau");
    assert!(stopped_step <= u16::BITS + 1);

    let expected_retries = must(usize::try_from(u16::BITS), "u16::BITS fits usize");
    let due_count = h.inspect(|_, _, c| c.close_retry_due).await;
    assert_eq!(due_count, expected_retries);

    drop(host_writer);
    tokio::time::advance(Duration::from_secs(120)).await;
    h.settle_round().await;
    assert_eq!(
        h.inspect(|_, _, c| c.close_retry_due).await,
        expected_retries
    );
    assert_eq!(h.snapshot(key).await, LeaseSnapshot::Waiting);
    assert!(!h.retry_view(key).await.armed);
    assert!(h.notices.try_recv().is_err());

    let second_writer = must(reopen(pinned.as_fd(), OFlags::RDWR), "second writer");
    must(
        h.handle.send(CoherenceMsg::InotifyEvents(Closed {
            changed: Vec::new(),
            closed: vec![watch_id],
            lost: Vec::new(),
            overflowed: false,
        })),
        "re-arm close retry on subsequent close",
    );
    h.wait_until_waiting_with_pending(key).await;

    let before = tokio::time::Instant::now();
    drop(second_writer);
    tokio::time::advance(Duration::from_millis(1)).await;
    h.ack_recovered_stale_pages(key, LeaseKind::Read).await;
    assert_eq!(
        tokio::time::Instant::now().duration_since(before),
        Duration::from_millis(1)
    );

    must(
        h.handle
            .ask(|reply| CoherenceMsg::CloseHandle(key, true, reply))
            .await,
        "close handle",
    );
    h.stop(&[key.0]).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn close_event_during_acquiring_retries_immediately_and_arms_close_retry() {
    let (mut h, pinned, key, watch_id) =
        setup_single_waiting_watch("close_during_acquiring.bin", SessionId(377), 3771).await;
    let host_writer = must(reopen(pinned.as_fd(), OFlags::RDWR), "external writer");

    let synthetic_op = 9001u64;
    h.inspect(move |actor, _, _| {
        let e = must_some(actor.lease_mut(key), "entry exists");
        let LeaseState::Waiting {
            fd: Some(fd),
            access,
            ..
        } = std::mem::replace(&mut e.state, LeaseState::Closed)
        else {
            panic!("expected Waiting with fd");
        };
        e.state = LeaseState::Acquiring {
            op: synthetic_op,
            fd,
            registered_fd: None,
            access,
            kind: LeaseKind::Read,
            broken: false,
            needs_break_check: false,
            pending_open: None,
        };
    })
    .await;

    must(
        h.handle.send(CoherenceMsg::InotifyEvents(Closed {
            changed: Vec::new(),
            closed: vec![watch_id],
            lost: Vec::new(),
            overflowed: false,
        })),
        "send close event during Acquiring",
    );
    let mid = h.retry_view(key).await;
    assert!(mid.armed);
    assert_eq!(mid.pending_op, None);
    assert!(mid.retry_waiting);

    must(
        h.handle.send(CoherenceMsg::LeaseTakeFinished(
            key,
            synthetic_op,
            LeaseKind::Read,
            Ok(Err(LeaseError::Blocked)),
        )),
        "finish synthetic acquiring as Blocked",
    );
    h.wait_until(|_, c| c.lease_take_finished == 2).await;
    h.wait_until_waiting_with_pending(key).await;
    assert!(!h.retry_view(key).await.retry_waiting);

    drop(host_writer);
    tokio::time::advance(Duration::from_millis(1)).await;
    h.ack_recovered_stale_pages(key, LeaseKind::Read).await;

    must(
        h.handle
            .ask(|reply| CoherenceMsg::CloseHandle(key, true, reply))
            .await,
        "close handle",
    );
    h.stop(&[key.0]).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn close_event_during_opening_from_waiting_arms_close_retry_for_rollback() {
    let (mut h, pinned, key, watch_id) =
        setup_single_waiting_watch("close_during_opening.bin", SessionId(378), 3781).await;
    let host_writer = must(reopen(pinned.as_fd(), OFlags::RDWR), "external writer");

    let synthetic_op = 8001u64;
    h.inspect(move |actor, _, _| {
        let e = must_some(actor.lease_mut(key), "entry exists");
        let LeaseState::Waiting {
            fd, access, failed, ..
        } = std::mem::replace(&mut e.state, LeaseState::Closed)
        else {
            panic!("expected Waiting");
        };
        let prev = OpeningPrev::Waiting {
            fd,
            access,
            failed,
            host_blocked: true,
        };
        e.state = LeaseState::Opening {
            op: synthetic_op,
            prev,
        };
    })
    .await;

    must(
        h.handle.send(CoherenceMsg::InotifyEvents(Closed {
            changed: Vec::new(),
            closed: vec![watch_id],
            lost: Vec::new(),
            overflowed: false,
        })),
        "send close event during Opening from Waiting",
    );
    let (armed, pending_none, prev_unblocked) = h
        .inspect(move |actor, _, _| {
            let e = must_some(actor.lease(key), "entry exists");
            let unblocked = matches!(
                e.state,
                LeaseState::Opening {
                    prev: OpeningPrev::Waiting {
                        host_blocked: false,
                        ..
                    },
                    ..
                }
            );
            (
                e.close_retry.is_some(),
                e.close_retry.as_ref().is_some_and(|r| r.pending.is_none()),
                unblocked,
            )
        })
        .await;
    assert!(armed);
    assert!(pending_none);
    assert!(prev_unblocked);

    let open_res = must(
        h.handle
            .ask(|reply| {
                CoherenceMsg::OpenFdFinished(OpenFdDone {
                    key,
                    op: synthetic_op,
                    req: open_req(
                        key.0,
                        key.1,
                        3781,
                        Coverage::HostLease,
                        &pinned,
                        OFlags::RDWR,
                    ),
                    reply,
                    result: Ok(Err(Errno::ACCESS)),
                })
            })
            .await,
        "ask open fd rollback",
    );
    assert_eq!(open_res.err(), Some(CoherenceError::Errno(Errno::ACCESS)));

    h.wait_until_waiting_with_pending(key).await;
    drop(host_writer);
    tokio::time::advance(Duration::from_millis(1)).await;
    h.ack_recovered_stale_pages(key, LeaseKind::Read).await;

    must(
        h.handle
            .ask(|reply| CoherenceMsg::CloseHandle(key, true, reply))
            .await,
        "close handle",
    );
    h.stop(&[key.0]).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn close_event_during_pending_give_up_defers_then_recovers_via_close_retry() {
    let (mut h, pinned, key, watch_id) =
        setup_single_waiting_watch("close_during_give_up.bin", SessionId(379), 3791).await;
    let host_writer = must(reopen(pinned.as_fd(), OFlags::RDWR), "external writer");

    h.inspect(move |actor, _, _| {
        actor.host_releases_in_flight += 1;
        must_some(actor.lease_mut(key), "entry exists").give_ups_in_flight += 1;
    })
    .await;

    must(
        h.handle.send(CoherenceMsg::InotifyEvents(Closed {
            changed: Vec::new(),
            closed: vec![watch_id],
            lost: Vec::new(),
            overflowed: false,
        })),
        "send close event while give-up is in flight",
    );
    let mid = h.retry_view(key).await;
    assert!(mid.armed);
    assert_eq!(mid.pending_op, None);
    assert!(mid.retry_waiting);
    assert_eq!(h.snapshot(key).await, LeaseSnapshot::Waiting);

    must(
        h.handle.send(CoherenceMsg::HostReleaseDone(
            Some(ReleaseNotify::LeaseGiveUp(key)),
            false,
            None,
        )),
        "complete in-flight give-up",
    );
    h.wait_until_waiting_with_pending(key).await;
    assert!(!h.retry_view(key).await.retry_waiting);

    drop(host_writer);
    tokio::time::advance(Duration::from_millis(1)).await;
    h.ack_recovered_stale_pages(key, LeaseKind::Read).await;

    must(
        h.handle
            .ask(|reply| CoherenceMsg::CloseHandle(key, true, reply))
            .await,
        "close handle",
    );
    h.stop(&[key.0]).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn schedule_close_retry_during_sibling_give_up_sets_retry_waiting_and_recovers() {
    let (sess_a, sess_b) = (SessionId(389), SessionId(390));
    let mut h = RetryHarness::start(&[sess_a, sess_b]);
    h.grant_window(sess_a).await;
    h.grant_window(sess_b).await;
    let (pinned, key_a, watch_id) = h
        .install_waiting_watch("schedule_retry_sibling_give_up.bin", sess_a, 3891)
        .await;
    let key_b = (sess_b, key_a.1);
    let host_writer = must(reopen(pinned.as_fd(), OFlags::RDWR), "external writer");

    must(
        h.handle.send(CoherenceMsg::InotifyEvents(Closed {
            changed: Vec::new(),
            closed: vec![watch_id],
            lost: Vec::new(),
            overflowed: false,
        })),
        "arm close retry",
    );
    h.wait_until_waiting_with_pending(key_a).await;

    h.on_next_close_retry_due(move |actor, _, _| {
        assert_eq!(
            actor.lease(key_a).map(crate::lease::FileEntry::snapshot),
            Some(LeaseSnapshot::Acquiring)
        );
        let sib = must(
            actor.leases.get_or_insert(key_b, 3901, Coverage::HostLease),
            "insert sibling entry",
        );
        sib.give_ups_in_flight += 1;
        actor.host_releases_in_flight += 1;
    })
    .await;

    tokio::time::advance(Duration::from_millis(1)).await;
    h.settle_round().await;

    let mid = h.retry_view(key_a).await;
    assert!(mid.armed);
    assert_eq!(mid.pending_op, None);
    assert!(mid.retry_waiting);
    assert_eq!(h.snapshot(key_a).await, LeaseSnapshot::Waiting);

    drop(host_writer);
    must(
        h.handle.send(CoherenceMsg::HostReleaseDone(
            Some(ReleaseNotify::LeaseGiveUp(key_b)),
            false,
            None,
        )),
        "complete sibling give-up",
    );
    h.ack_recovered_stale_pages(key_a, LeaseKind::Read).await;
    let final_view = h.retry_view(key_a).await;
    assert!(!final_view.armed);
    assert!(!final_view.retry_waiting);

    must(
        h.handle
            .ask(|reply| CoherenceMsg::CloseHandle(key_a, true, reply))
            .await,
        "close handle",
    );
    h.stop(&[sess_a, sess_b]).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn on_fresh_watch_blocked_recovers_via_close_retry_without_inotify_event() {
    let session = SessionId(391);
    let mut h = RetryHarness::start(&[session]);
    h.grant_window(session).await;
    let (pinned, identity) = create_ext4_file(h.dir.path(), "on_fresh_watch_retry.bin", 4096);
    let key = (session, identity);
    let host_writer = must(reopen(pinned.as_fd(), OFlags::RDWR), "external writer");

    let opened = must(
        must(
            h.handle
                .ask(|reply| {
                    CoherenceMsg::OpenFile(
                        open_req(
                            session,
                            identity,
                            3911,
                            Coverage::HostLease,
                            &pinned,
                            OFlags::RDONLY,
                        ),
                        reply,
                    )
                })
                .await,
            "open file ask",
        ),
        "open file ok",
    );
    assert_eq!(opened.pages, Pages::Uncached);
    assert_eq!(h.snapshot(key).await, LeaseSnapshot::Open);

    let mut fill_fut = Box::pin(
        h.handle
            .ask(|reply| CoherenceMsg::AcquireIo(key, false, true, DirectMode::Buffered, reply)),
    );
    tokio::select! {
        biased;
        res = &mut fill_fut => panic!("page fill completed while host writer held: {res:?}"),
        () = tokio::task::yield_now() => {}
    }
    h.settle_round().await;
    let (watch_pin, watch_kind, watch_reply) =
        match must(h.watch_rx.try_recv(), "expected WatchCmd::Add") {
            WatchCmd::Add {
                pin, kind, reply, ..
            } => (pin, kind, reply),
            WatchCmd::Remove { .. } => panic!("expected WatchCmd::Add"),
        };
    let watch_id = must(
        h.closes.watch(watch_pin.as_fd(), watch_kind),
        "install fresh watch",
    );
    must(watch_reply.send(Ok(watch_id)), "complete WatchCmd::Add");

    h.wait_until_waiting_with_pending(key).await;

    let before = tokio::time::Instant::now();
    drop(host_writer);
    tokio::time::advance(Duration::from_millis(1)).await;
    h.settle_round().await;
    assert_eq!(
        tokio::time::Instant::now().duration_since(before),
        Duration::from_millis(1)
    );
    let fill_guard = tokio::select! {
        biased;
        res = &mut fill_fut => must(must(res, "page fill ask"), "page fill ok"),
        () = std::future::ready(()) => panic!("page fill did not recover via CloseRetryDue"),
    };
    drop(fill_fut);
    assert_eq!(
        h.snapshot(key).await,
        LeaseSnapshot::Held {
            kind: LeaseKind::Read,
            covered: false,
        }
    );
    assert!(!h.retry_view(key).await.armed);
    drop(fill_guard);

    must(
        h.handle
            .ask(|reply| CoherenceMsg::CloseHandle(key, false, reply))
            .await,
        "close handle",
    );
    h.stop(&[session]).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn inotify_overflow_arms_every_waiting_watcher() {
    let session = SessionId(380);
    let mut h = RetryHarness::start(&[session]);
    h.grant_window(session).await;
    let (pin_a, key_a, _) = h
        .install_waiting_watch("overflow_a.bin", session, 3801)
        .await;
    let (pin_b, key_b, _) = h
        .install_waiting_watch("overflow_b.bin", session, 3802)
        .await;
    let writer_a = must(reopen(pin_a.as_fd(), OFlags::RDWR), "writer a");
    let writer_b = must(reopen(pin_b.as_fd(), OFlags::RDWR), "writer b");

    must(
        h.handle.send(CoherenceMsg::InotifyEvents(Closed {
            changed: Vec::new(),
            closed: Vec::new(),
            lost: Vec::new(),
            overflowed: true,
        })),
        "send overflow event",
    );
    h.wait_until_waiting_with_pending(key_a).await;
    h.wait_until_waiting_with_pending(key_b).await;

    drop((writer_a, writer_b));
    tokio::time::advance(Duration::from_millis(1)).await;
    h.settle_round().await;
    let mut recovered_nodes = HashSet::new();
    for _ in 0..2 {
        match must(h.notices.try_recv(), "expected overflow recovery notice") {
            NoticeEvent::Recall {
                session: s,
                recall_id,
                node_id,
                ..
            } => {
                assert_eq!(s, session);
                assert!(recovered_nodes.insert(node_id));
                must(
                    h.handle
                        .ask(|reply| CoherenceMsg::AcknowledgeRecall(s, recall_id, reply))
                        .await,
                    "ack overflow recovery recall",
                );
            }
            other @ NoticeEvent::WindowRecall { .. } => panic!("expected Recall, got {other:?}"),
        }
    }
    assert_eq!(recovered_nodes, HashSet::from([3801u64, 3802u64]));
    for key in [key_a, key_b] {
        assert_eq!(
            h.snapshot(key).await,
            LeaseSnapshot::Held {
                kind: LeaseKind::Read,
                covered: true,
            }
        );
        assert!(!h.retry_view(key).await.armed);
        must(
            h.handle
                .ask(|reply| CoherenceMsg::CloseHandle(key, true, reply))
                .await,
            "close handle",
        );
    }
    h.stop(&[session]).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn stale_and_non_waiting_close_retry_due_are_ignored() {
    let (h, pinned, key, watch_id) =
        setup_single_waiting_watch("stale_close_retry_due.bin", SessionId(381), 3811).await;
    let host_writer = must(reopen(pinned.as_fd(), OFlags::RDWR), "external writer");

    must(
        h.handle.send(CoherenceMsg::InotifyEvents(Closed {
            changed: Vec::new(),
            closed: vec![watch_id],
            lost: Vec::new(),
            overflowed: false,
        })),
        "arm close retry",
    );
    let op = h.wait_until_waiting_with_pending_op(key).await;
    let takes_before = h.inspect(|_, _, c| c.lease_take_finished).await;

    must(
        h.handle
            .send(CoherenceMsg::CloseRetryDue(key, op.wrapping_add(1))),
        "send stale CloseRetryDue op",
    );
    must(
        h.handle
            .send(CoherenceMsg::CloseRetryDue((SessionId(9999), key.1), op)),
        "send unknown-key CloseRetryDue",
    );
    assert_eq!(h.retry_view(key).await.pending_op, Some(op));
    assert_eq!(
        h.inspect(|_, _, c| c.lease_take_finished).await,
        takes_before
    );

    h.inspect(move |actor, _, _| {
        let e = must_some(actor.lease_mut(key), "entry exists");
        if let LeaseState::Waiting { failed, .. } = &mut e.state {
            *failed = Some(Errno::IO);
        }
    })
    .await;
    must(
        h.handle.send(CoherenceMsg::CloseRetryDue(key, op)),
        "send CloseRetryDue for failed Waiting state",
    );
    assert_eq!(h.retry_view(key).await.pending_op, None);
    assert_eq!(
        h.inspect(|_, _, c| c.lease_take_finished).await,
        takes_before
    );

    drop(host_writer);
    h.stop_immediately().await;
}

async fn setup_armed_waiting_retry(
    file_name: &str,
    session: SessionId,
    node_id: u64,
) -> (RetryHarness, Arc<OwnedFd>, OwnedFd, Key, WatchId) {
    let (h, pinned, key, watch_id) = setup_single_waiting_watch(file_name, session, node_id).await;
    let host_writer = must(reopen(pinned.as_fd(), OFlags::RDWR), "writer");
    must(
        h.handle.send(CoherenceMsg::InotifyEvents(Closed {
            changed: Vec::new(),
            closed: vec![watch_id],
            lost: Vec::new(),
            overflowed: false,
        })),
        "arm retry",
    );
    h.wait_until_waiting_with_pending(key).await;
    (h, pinned, host_writer, key, watch_id)
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn close_retry_cancels_promptly_on_stop_and_disconnect() {
    {
        let (h, _, host_writer, _, _) =
            setup_armed_waiting_retry("cancel_stop.bin", SessionId(382), 3821).await;
        let before = tokio::time::Instant::now();
        h.stop_immediately().await;
        assert_eq!(tokio::time::Instant::now(), before);
        drop(host_writer);
    }

    {
        let (mut h, _, host_writer, key, _) =
            setup_armed_waiting_retry("cancel_disconnect.bin", SessionId(383), 3831).await;
        let before = tokio::time::Instant::now();
        must(
            h.handle
                .ask(|reply| CoherenceMsg::SessionDisconnected(key.0, reply))
                .await,
            "disconnect",
        );
        assert_eq!(tokio::time::Instant::now(), before);
        assert_eq!(h.snapshot(key).await, LeaseSnapshot::Closed);
        assert!(h.inspect(move |a, _, _| a.lease(key).is_none()).await);
        drop(host_writer);
        tokio::time::advance(Duration::from_secs(1)).await;
        h.settle_round().await;
        assert!(h.notices.try_recv().is_err());

        let before_stop = tokio::time::Instant::now();
        h.stop_immediately().await;
        assert_eq!(tokio::time::Instant::now(), before_stop);
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn close_retry_cancels_on_inotify_lost_breaks_lost_and_relinquish() {
    {
        let (mut h, _, host_writer, key, _) =
            setup_armed_waiting_retry("cancel_inotify_lost.bin", SessionId(384), 3841).await;
        must(h.handle.send(CoherenceMsg::InotifyLost), "InotifyLost");
        assert!(!h.retry_view(key).await.armed);
        assert!(
            h.inspect(move |a, _, _| {
                matches!(
                    a.lease(key).map(|e| &e.state),
                    Some(LeaseState::Waiting {
                        failed: Some(Errno::IO),
                        ..
                    })
                )
            })
            .await
        );
        drop(host_writer);
        tokio::time::advance(Duration::from_secs(1)).await;
        h.settle_round().await;
        assert!(h.notices.try_recv().is_err());
        let before_stop = tokio::time::Instant::now();
        h.stop_immediately().await;
        assert_eq!(tokio::time::Instant::now(), before_stop);
    }

    {
        let (mut h, _, host_writer, key, _) =
            setup_armed_waiting_retry("cancel_breaks_lost.bin", SessionId(385), 3851).await;
        must(h.handle.send(CoherenceMsg::BreaksLost), "BreaksLost");
        assert!(!h.retry_view(key).await.armed);
        drop(host_writer);
        tokio::time::advance(Duration::from_secs(1)).await;
        h.settle_round().await;
        assert!(h.notices.try_recv().is_err());
        let before_stop = tokio::time::Instant::now();
        h.stop_immediately().await;
        assert_eq!(tokio::time::Instant::now(), before_stop);
    }

    {
        let (mut h, _, host_writer, key, _) =
            setup_armed_waiting_retry("cancel_relinquish.bin", SessionId(386), 3861).await;
        must(
            must(
                h.handle
                    .ask(|reply| CoherenceMsg::RelinquishSession(key.0, reply))
                    .await,
                "relinquish",
            ),
            "relinquish ok",
        );
        assert!(!h.retry_view(key).await.armed);
        drop(host_writer);
        tokio::time::advance(Duration::from_secs(1)).await;
        h.settle_round().await;
        assert!(h.notices.try_recv().is_err());
        let before_stop = tokio::time::Instant::now();
        h.stop_immediately().await;
        assert_eq!(tokio::time::Instant::now(), before_stop);
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn close_handle_cancels_pending_close_retry_and_removes_watch() {
    let (mut h, _, host_writer, key, watch_id) =
        setup_armed_waiting_retry("close_handle_cancel_retry.bin", SessionId(387), 3871).await;

    must(
        h.handle
            .ask(|reply| CoherenceMsg::CloseHandle(key, true, reply))
            .await,
        "close last cached handle",
    );
    h.settle_round().await;

    let (has_waiter, has_watch_of, has_by_watch, pruned) = h
        .inspect(move |actor, _, _| {
            (
                actor.leases.watch_waiters.contains_key(&key.1),
                actor.leases.watch_of.contains_key(&key.1),
                actor.leases.by_watch.contains_key(&watch_id),
                actor.lease(key).is_none(),
            )
        })
        .await;
    assert!(!has_waiter);
    assert!(!has_watch_of);
    assert!(!has_by_watch);
    assert!(pruned);
    match must(h.watch_rx.try_recv(), "unwatch command sent") {
        WatchCmd::Remove { watch, .. } => assert_eq!(watch, watch_id),
        WatchCmd::Add { .. } => panic!("expected WatchCmd::Remove"),
    }

    drop(host_writer);
    tokio::time::advance(Duration::from_secs(1)).await;
    h.settle_round().await;
    assert!(h.notices.try_recv().is_err());

    let before_stop = tokio::time::Instant::now();
    h.stop_immediately().await;
    assert_eq!(tokio::time::Instant::now(), before_stop);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn sibling_blocking_open_cancels_close_retry_in_try_recover_waiting() {
    let (mut h, pinned, host_writer, key_a, _) =
        setup_armed_waiting_retry("sibling_block_cancel_retry.bin", SessionId(388), 3881).await;
    let sess_b = SessionId(392);
    let key_b = (sess_b, key_a.1);

    let opened_b = must(
        must(
            h.handle
                .ask(|reply| {
                    CoherenceMsg::OpenFile(
                        open_req(
                            sess_b,
                            key_a.1,
                            3921,
                            Coverage::HostLease,
                            &pinned,
                            OFlags::RDWR,
                        ),
                        reply,
                    )
                })
                .await,
            "sibling rw open ask",
        ),
        "sibling rw open ok",
    );
    assert_eq!(opened_b.pages, Pages::Uncached);
    assert_eq!(h.snapshot(key_b).await, LeaseSnapshot::Open);
    assert!(!h.retry_view(key_a).await.armed);
    assert_eq!(h.snapshot(key_a).await, LeaseSnapshot::Waiting);

    drop(host_writer);
    tokio::time::advance(Duration::from_secs(1)).await;
    h.settle_round().await;
    assert!(!h.retry_view(key_a).await.armed);
    assert_eq!(h.snapshot(key_a).await, LeaseSnapshot::Waiting);
    assert!(h.notices.try_recv().is_err());

    must(
        h.handle
            .ask(|reply| CoherenceMsg::CloseHandle(key_b, false, reply))
            .await,
        "close sibling handle",
    );
    must(
        h.handle
            .ask(|reply| CoherenceMsg::CloseHandle(key_a, true, reply))
            .await,
        "close waiting handle",
    );
    h.stop(&[key_a.0]).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn watch_install_error_after_watch_lost_cancels_close_retry() {
    let (mut h, _, host_writer, key, watch_id) =
        setup_armed_waiting_retry("watch_install_err_cancel_retry.bin", SessionId(393), 3931).await;

    must(
        h.handle.send(CoherenceMsg::WatchLost(watch_id)),
        "WatchLost",
    );
    h.settle_round().await;

    let watch_reply = match must(
        h.watch_rx.try_recv(),
        "expected WatchCmd::Add after WatchLost",
    ) {
        WatchCmd::Add { reply, .. } => reply,
        WatchCmd::Remove { .. } => panic!("expected WatchCmd::Add"),
    };
    assert!(h.retry_view(key).await.armed);

    must(
        watch_reply.send(Err(Errno::NOSPC)),
        "fail watch reinstall with ENOSPC",
    );
    h.settle_round().await;

    assert!(!h.retry_view(key).await.armed);
    let (failed_err, has_waiter) = h
        .inspect(move |actor, _, _| {
            let err = match actor.lease(key).map(|e| &e.state) {
                Some(LeaseState::Waiting { failed, .. }) => *failed,
                _ => None,
            };
            (err, actor.leases.watch_waiters.contains_key(&key.1))
        })
        .await;
    assert_eq!(failed_err, Some(Errno::NOSPC));
    assert!(!has_waiter);

    drop(host_writer);
    tokio::time::advance(Duration::from_secs(1)).await;
    h.settle_round().await;
    assert!(h.notices.try_recv().is_err());

    let before_stop = tokio::time::Instant::now();
    h.stop_immediately().await;
    assert_eq!(tokio::time::Instant::now(), before_stop);
}
