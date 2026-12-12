// SPDX-License-Identifier: GPL-2.0

pub(crate) mod kept;

use core::ptr::NonNull;

use kernel::bindings;
use kernel::prelude::*;
use kernel::rbtree::{RBTree, RBTreeNode};
use kernel::sync::atomic::{Acquire, Atomic, Full, Relaxed, Release};
use kernel::sync::barrier::smp_mb;
use kernel::sync::{new_mutex, Arc, Mutex};
use kernel::workqueue::{impl_has_work, new_work, Queue, Work, WorkItem};
use voidport_proto::ops::recall::Grants;
use voidport_session::backoff::Pauses;
use voidport_session::time::{deadline_verdict, DeadlineVerdict, Instant};
use voidport_session::window::{Granted, Validity};
use voidport_transport::clock::{boottime_now, timeout_of};

use crate::dax::DaxMount;
use crate::diag::warn_limited;
use crate::inodes::{Inodes, Scope};
use crate::killable_condvar::{IdleWait, KillableCondVar};
use crate::node::{drop_contents, Change};
use crate::session::lease::{LeaseHolder, Recall, WindowRecall};
use crate::session::Session;
use kept::Kept;

struct GateState {
    validity: Validity,
    recalling: RBTree<u64, u64>,
    closed: bool,
    sessions_ended: u64,
}

impl GateState {
    fn delays(&self, node_id: u64, now: Instant) -> bool {
        self.validity.delays_fills(now) || self.recalling.get(&node_id).is_some()
    }

    fn delays_every_fill(&self, now: Instant) -> bool {
        self.validity.delays_fills(now)
    }
}

#[pin_data]
pub(crate) struct FillGate {
    fills_until: Atomic<u64>,
    recalls: Atomic<u64>,
    epoch: Atomic<u64>,
    #[pin]
    state: Mutex<GateState>,
    #[pin]
    changed: KillableCondVar,
}

impl FillGate {
    pub(crate) fn new() -> impl PinInit<Self> {
        pin_init!(Self {
            fills_until: Atomic::new(u64::MAX),
            recalls: Atomic::new(0),
            epoch: Atomic::new(1),
            state <- new_mutex!(GateState {
                validity: Validity::default(),
                recalling: RBTree::new(),
                closed: false,
                sessions_ended: 0,
            }, "voidport::fill_gate"),
            changed <- KillableCondVar::new(
                kernel::optional_name!("voidport::fill_gate_changed"),
                kernel::static_lock_class!(),
            ),
        })
    }

    fn window_holds(&self) -> bool {
        before(self.fills_until.load(Acquire), boottime_now())
    }

    pub(crate) fn may_fill(&self, node_id: u64) -> bool {
        smp_mb(Full);
        let now = boottime_now();
        if self.recalls.load(Relaxed) == 0 && before(self.fills_until.load(Relaxed), now) {
            return true;
        }
        !self.state.lock().delays(node_id, now)
    }

    pub(crate) fn window_lets_fill(&self) -> bool {
        smp_mb(Full);
        let now = boottime_now();
        before(self.fills_until.load(Relaxed), now) || !self.state.lock().delays_every_fill(now)
    }

    pub(crate) fn wait_to_fill(&self, session: &Session, node_id: u64) -> Result {
        self.wait_while(session, |state, now| state.delays(node_id, now))
    }

    pub(crate) fn wait_for_window(&self, session: &Session) -> Result {
        self.wait_while(session, GateState::delays_every_fill)
    }

    fn wait_while(
        &self,
        session: &Session,
        delays: impl Fn(&GateState, Instant) -> bool,
    ) -> Result {
        let since = session.refusals();
        let mut state = self.state.lock();
        let mut served_since = None;
        loop {
            let now = boottime_now();
            if !delays(&state, now) {
                return Ok(());
            }
            if state.closed {
                return Err(EIO);
            }
            let ended = state.sessions_ended;
            if served_since != Some(ended) {
                drop(state);
                drop(session.connected_killable(since)?);
                served_since = Some(ended);
                state = self.state.lock();
                continue;
            }
            if state.validity.deadline().is_some() && state.validity.delays_fills(now) {
                self.changed.notify_all();
            }
            state = self.changed.wait_killable(state)?;
        }
    }

    pub(crate) fn wait_for_recall(&self, node_id: u64, epoch: u64) -> Result {
        let mut state = self.state.lock();
        loop {
            if self.epoch.load(Acquire) != epoch || state.delays(node_id, boottime_now()) {
                return Ok(());
            }
            if state.closed {
                return Err(EIO);
            }
            state = self.changed.wait_killable(state)?;
        }
    }

    pub(crate) fn epoch(&self) -> u64 {
        self.epoch.load(Acquire)
    }

    pub(crate) fn may_fill_since(&self, node_id: u64, epoch: u64) -> bool {
        if !self.may_fill(node_id) {
            return false;
        }
        smp_mb(Full);
        self.epoch.load(Relaxed) == epoch
    }

    fn recall_arrived(&self, node_id: u64) -> Result {
        let entry = RBTreeNode::new(node_id, 1, GFP_KERNEL)?;
        let mut state = self.state.lock();
        match state.recalling.get_mut(&node_id) {
            Some(count) => *count += 1,
            None => drop(state.recalling.insert(entry)),
        }
        self.recalls.fetch_add(1, Full);
        self.epoch.fetch_add(1, Full);
        drop(state);
        self.changed.notify_all();
        Ok(())
    }

    fn recall_ended(&self, node_id: u64) {
        self.epoch.fetch_add(1, Full);
        let mut state = self.state.lock();
        if let Some(count) = state.recalling.get_mut(&node_id) {
            *count -= 1;
            if *count == 0 {
                state.recalling.remove(&node_id);
            }
        }
        self.recalls.fetch_sub(1, Relaxed);
        drop(state);
        self.changed.notify_all();
    }

    fn granted(&self, granted: Granted, sent: Instant) {
        let mut state = self.state.lock();
        state.validity.granted(granted, sent, boottime_now());
        self.publish(&state);
        drop(state);
        self.changed.notify_all();
    }

    fn session_ended(&self, generation: u64) {
        let mut state = self.state.lock();
        state.validity.session_ended(generation);
        state.sessions_ended = state.sessions_ended.wrapping_add(1);
        self.epoch.fetch_add(1, Full);
        self.publish(&state);
        drop(state);
        self.changed.notify_all();
    }

    fn wait_for_lapse(&self) -> bool {
        let mut state = self.state.lock();
        while !state.closed {
            let now = boottime_now();
            if state.validity.drop_due(now) {
                self.publish(&state);
                self.epoch.fetch_add(1, Full);
                return true;
            }
            state = match state.validity.deadline() {
                Some(ends) => match deadline_verdict(ends, now) {
                    DeadlineVerdict::Proceed => state,
                    DeadlineVerdict::Wait(remaining) => match self
                        .changed
                        .wait_idle_timeout(state, timeout_of(remaining))
                    {
                        IdleWait::Woken(state) | IdleWait::TimedOut(state) => state,
                    },
                },
                None => self.changed.wait_idle(state),
            };
        }
        false
    }

    fn lapse_dropped(&self) {
        let mut state = self.state.lock();
        state.validity.dropped(boottime_now());
        self.publish(&state);
        drop(state);
        self.changed.notify_all();
    }

    fn publish(&self, state: &GateState) {
        let until = state
            .validity
            .fills_until()
            .map_or(u64::MAX, Instant::as_nanos);
        self.fills_until.store(until, Release);
    }

    fn close(&self) {
        self.state.lock().closed = true;
        self.changed.notify_all();
    }
}

fn before(fills_until: u64, now: Instant) -> bool {
    fills_until == u64::MAX
        || deadline_verdict(Instant::from_nanos(fills_until), now) != DeadlineVerdict::Proceed
}

const DEFAULT_MAX_ACTIVE: c_int = 0;

struct RecallWorkqueue(NonNull<bindings::workqueue_struct>);

// SAFETY: kernel workqueues are thread-safe to enqueue onto, drain, and destroy
// once drained and no work items remain.
unsafe impl Send for RecallWorkqueue {}
// SAFETY: as above.
unsafe impl Sync for RecallWorkqueue {}

impl RecallWorkqueue {
    fn new() -> Result<Self> {
        // SAFETY: allocates an unbound memory-reclaim workqueue, or returns null.
        let workqueue = unsafe {
            bindings::alloc_workqueue_noprof(
                c"voidport-recall".as_ptr().cast(),
                bindings::wq_flags_WQ_UNBOUND | bindings::wq_flags_WQ_MEM_RECLAIM,
                DEFAULT_MAX_ACTIVE,
            )
        };
        NonNull::new(workqueue).map(Self).ok_or(ENOMEM)
    }

    fn queue(&self) -> &Queue {
        // SAFETY: `self.0` is a live workqueue owned by `RecallWorkqueue` for
        // at least as long as `&self`.
        unsafe { Queue::from_raw(self.0.as_ptr()) }
    }

    fn drain(&self) {
        // SAFETY: `self.0` is a live workqueue owned by `RecallWorkqueue`.
        unsafe { bindings::drain_workqueue(self.0.as_ptr()) };
    }
}

impl Drop for RecallWorkqueue {
    fn drop(&mut self) {
        // SAFETY: `self.0` was returned by `alloc_workqueue_noprof`, and
        // `RecallWorkqueue` drops only after `drain` completed or before any
        // work was ever enqueued.
        unsafe { bindings::destroy_workqueue(self.0.as_ptr()) };
    }
}

enum PendingRecall {
    Grant { recall: Recall, pages: bool },
    Window(WindowRecall),
}

impl PendingRecall {
    fn node_id(&self) -> u64 {
        match *self {
            Self::Grant { recall, .. } => recall.node_id,
            Self::Window(recall) => recall.node_id,
        }
    }
}

struct QueuedRecall {
    session: Arc<Session>,
    recall: PendingRecall,
}

struct NodeQueue {
    pending: KVec<QueuedRecall>,
}

impl NodeQueue {
    fn new() -> Self {
        Self {
            pending: KVec::new(),
        }
    }

    fn push(&mut self, item: QueuedRecall) -> Result {
        self.pending.push(item, GFP_KERNEL)?;
        Ok(())
    }

    fn pop(&mut self) -> Option<QueuedRecall> {
        self.pending.remove(0).ok()
    }
}

struct RecallNodes {
    active: RBTree<u64, NodeQueue>,
    closed: bool,
}

#[pin_data]
struct RecallDispatcher {
    gate: Arc<FillGate>,
    inodes: Arc<Inodes>,
    kept: Arc<Kept>,
    dax: Option<Arc<DaxMount>>,
    workqueue: RecallWorkqueue,
    #[pin]
    nodes: Mutex<RecallNodes>,
}

#[pin_data]
struct NodeRecallWork {
    node_id: u64,
    dispatcher: Arc<RecallDispatcher>,
    #[pin]
    work: Work<NodeRecallWork>,
}

impl_has_work! {
    impl HasWork<Self> for NodeRecallWork { self.work }
}

impl RecallDispatcher {
    fn new(
        gate: Arc<FillGate>,
        inodes: Arc<Inodes>,
        kept: Arc<Kept>,
        dax: Option<Arc<DaxMount>>,
    ) -> Result<Arc<Self>> {
        let workqueue = RecallWorkqueue::new()?;
        Arc::pin_init(
            pin_init!(Self {
                gate,
                inodes,
                kept,
                dax,
                workqueue,
                nodes <- new_mutex!(RecallNodes {
                    active: RBTree::new(),
                    closed: false,
                }, "voidport::recall_nodes"),
            }),
            GFP_KERNEL,
        )
    }

    fn enqueue(self: &Arc<Self>, session: Arc<Session>, recall: PendingRecall) -> Result {
        let node_id = recall.node_id();
        let mut nodes = self.nodes.lock();
        if nodes.closed {
            return Err(EIO);
        }
        if let Some(queue) = nodes.active.get_mut(&node_id) {
            return queue.push(QueuedRecall { session, recall });
        }
        let work = Arc::pin_init(
            pin_init!(NodeRecallWork {
                node_id,
                dispatcher: self.clone(),
                work <- new_work!("voidport::node_recall"),
            }),
            GFP_KERNEL,
        )?;
        let mut queue = NodeQueue::new();
        queue.push(QueuedRecall { session, recall })?;
        let node = RBTreeNode::new(node_id, queue, GFP_KERNEL)?;
        drop(nodes.active.insert(node));
        if self.workqueue.queue().enqueue(work).is_err() {
            drop(nodes.active.remove(&node_id));
            return Err(EIO);
        }
        Ok(())
    }

    fn close(&self) {
        self.nodes.lock().closed = true;
    }

    fn drain(&self) {
        self.workqueue.drain();
    }
}

impl WorkItem for NodeRecallWork {
    type Pointer = Arc<NodeRecallWork>;

    fn run(work: Arc<NodeRecallWork>) {
        let _scope = voidport_transport::task::NoFsScope::enter();
        let dispatcher = &work.dispatcher;
        loop {
            let next = {
                let mut nodes = dispatcher.nodes.lock();
                let closed = nodes.closed;
                let Some(queue) = nodes.active.get_mut(&work.node_id) else {
                    return;
                };
                match queue.pop() {
                    Some(item) => (item, closed),
                    None => {
                        drop(nodes.active.remove(&work.node_id));
                        return;
                    }
                }
            };
            let (QueuedRecall { session, recall }, closed) = next;
            match recall {
                PendingRecall::Grant { recall, pages } => {
                    if closed {
                        if pages {
                            dispatcher.gate.recall_ended(recall.node_id);
                        }
                    } else {
                        drop_for_recall(&session, dispatcher, recall, pages);
                    }
                }
                PendingRecall::Window(recall) => {
                    if !closed {
                        take_back_for_window_recall(&session, dispatcher, recall);
                    }
                }
            }
        }
    }
}

pub(crate) struct MountCache {
    dispatcher: Arc<RecallDispatcher>,
}

impl MountCache {
    pub(crate) fn new(
        gate: Arc<FillGate>,
        inodes: Arc<Inodes>,
        dax: Option<Arc<DaxMount>>,
        keeps_by_node_name: bool,
    ) -> Result<Arc<Self>> {
        let kept = Arc::new(Kept::new(gate.clone(), keeps_by_node_name), GFP_KERNEL)?;
        let dispatcher = RecallDispatcher::new(gate, inodes, kept, dax)?;
        Ok(Arc::new(Self { dispatcher }, GFP_KERNEL)?)
    }

    pub(crate) fn gate(&self) -> &FillGate {
        &self.dispatcher.gate
    }

    pub(crate) fn kept(&self) -> &Kept {
        &self.dispatcher.kept
    }

    pub(crate) fn start(self: &Arc<Self>, session: &Session) -> Result {
        if !session.start_lease(self.clone())? {
            return Ok(());
        }
        let dispatcher = self.dispatcher.clone();
        let gate_for_cancel = self.dispatcher.gate.clone();
        session.spawn(
            c"voidport-lapse",
            move |session| lapse(&session, &dispatcher),
            move || gate_for_cancel.close(),
        )
    }
}

impl LeaseHolder for MountCache {
    fn granted(&self, granted: Granted, sent: Instant) {
        self.dispatcher.gate.granted(granted, sent);
    }

    fn session_ended(&self, generation: u64) {
        self.dispatcher.kept.session_ended();
        self.dispatcher.gate.session_ended(generation);
        if let Some(dax) = &self.dispatcher.dax {
            dax.session_ended();
        }
    }

    fn recalled(&self, session: Arc<Session>, recall: Recall) -> Result {
        let pages = recall.covers.contains(Grants::PAGES);
        if pages {
            self.dispatcher.gate.recall_arrived(recall.node_id)?;
        }
        let queued = self
            .dispatcher
            .enqueue(session, PendingRecall::Grant { recall, pages });
        if queued.is_err() && pages {
            self.dispatcher.gate.recall_ended(recall.node_id);
        }
        queued
    }

    fn window_recalled(&self, session: Arc<Session>, recall: WindowRecall) -> Result {
        self.dispatcher
            .enqueue(session, PendingRecall::Window(recall))
    }

    fn close(&self) {
        self.dispatcher.close();
    }

    fn drain(&self) {
        self.dispatcher.drain();
    }
}

fn take_back_for_window_recall(
    session: &Session,
    dispatcher: &RecallDispatcher,
    recall: WindowRecall,
) {
    let _scope = voidport_transport::task::NoFsScope::enter();
    dispatcher.inodes.each(Scope::Node(recall.node_id), |inode| {
        inode.apply_change(Change::Size);
        inode.bump_dax_truncations();
    });
    if let Some(dax) = &dispatcher.dax {
        dax.invalidate_for_window_recall(recall.node_id, recall.from);
    }
    if let Err(error) = session.recalled(recall.reply) {
        warn_limited!(
            Cache,
            "the server did not receive the reply to a recall: {error:?}"
        );
    }
}

fn drop_for_recall(
    session: &Session,
    dispatcher: &RecallDispatcher,
    recall: Recall,
    pages: bool,
) {
    let _scope = voidport_transport::task::NoFsScope::enter();
    let RecallDispatcher {
        gate,
        inodes,
        kept,
        dax,
        ..
    } = dispatcher;
    let scope = Scope::Node(recall.node_id);
    if recall.covers.contains(Grants::ATTRIBUTES) {
        kept.drop_attributes(inodes, scope);
    }
    if recall.covers.contains(Grants::NAMES)
        || (kept.keeps_by_node_name() && recall.covers.contains(Grants::ATTRIBUTES))
    {
        kept.expire_names();
    }
    if pages {
        drop_contents(inodes, scope, Change::Contents, || {
            drop_pages(session, inodes, scope)
        });
        if let Some(dax) = dax {
            dax.invalidate_for_recall(recall.node_id);
        }
    }
    if let Err(error) = session.recalled(recall.reply) {
        warn_limited!(
            Cache,
            "the server did not receive the reply to a recall: {error:?}"
        );
    }
    if pages {
        gate.recall_ended(recall.node_id);
    }
}

fn lapse(session: &Session, dispatcher: &RecallDispatcher) {
    let _scope = voidport_transport::task::NoFsScope::enter();
    let RecallDispatcher {
        gate,
        inodes,
        kept,
        dax,
        ..
    } = dispatcher;
    while gate.wait_for_lapse() {
        if let Some(dax) = dax {
            dax.invalidate_all();
        }
        kept.drop_attributes(inodes, Scope::Every);
        kept.expire_names();
        drop_contents(inodes, Scope::Every, Change::Lapse, || {
            drop_pages(session, inodes, Scope::Every)
        });
        gate.lapse_dropped();
    }
}

fn drop_pages(session: &Session, inodes: &Inodes, scope: Scope) {
    let mut pauses = Pauses::seeded(crate::random::seed());
    let mut from = scope.first();
    while let Some(file) = inodes.grab_from(scope, from) {
        match file.drop_pages() {
            Ok(()) => {
                pauses.restart();
                match file.key().successor() {
                    Some(next) => from = next,
                    None => break,
                }
            }
            Err(error) => {
                from = file.key();
                drop(file);
                warn_limited!(Cache, "the pages of a file were not dropped: {error:?}");
                if !session.pause(pauses.draw().pause.duration()) {
                    break;
                }
            }
        }
    }
}
