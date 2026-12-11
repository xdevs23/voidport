// SPDX-License-Identifier: GPL-2.0

pub(crate) mod kept;

use kernel::prelude::*;
use kernel::rbtree::{RBTree, RBTreeNode};
use kernel::sync::atomic::{Acquire, Atomic, Full, Relaxed, Release};
use kernel::sync::barrier::smp_mb;
use kernel::sync::{new_condvar, new_mutex, Arc, CondVar, Mutex};
use voidport_proto::ops::recall::Grants;
use voidport_session::backoff::Pauses;
use voidport_session::time::{deadline_verdict, DeadlineVerdict, Instant};
use voidport_session::window::{Granted, Validity};

use crate::clock::{boottime_now, wait_until};
use crate::dax::DaxMount;
use crate::diag::warn_limited;
use crate::inodes::{Inodes, Scope};
use crate::node::{doubt_size, drop_contents};
use crate::session::lease::{LeaseHolder, Recall, WindowRecall};
use crate::session::Session;
use crate::task::FatalSignalsOnly;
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
    changed: CondVar,
}

impl FillGate {
    pub(crate) fn new() -> impl PinInit<Self> {
        pin_init!(Self {
            fills_until: Atomic::new(u64::MAX),
            recalls: Atomic::new(0),
            epoch: Atomic::new(0),
            state <- new_mutex!(GateState {
                validity: Validity::default(),
                recalling: RBTree::new(),
                closed: false,
                sessions_ended: 0,
            }, "voidport::fill_gate"),
            changed <- new_condvar!("voidport::fill_gate_changed"),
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
        let _signals = FatalSignalsOnly::enter();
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
                drop(session.connected(since)?);
                served_since = Some(ended);
                state = self.state.lock();
                continue;
            }
            if state.validity.deadline().is_some() && state.validity.delays_fills(now) {
                self.changed.notify_all();
            }
            if self.changed.wait_interruptible(&mut state) {
                return Err(ERESTARTSYS);
            }
        }
    }

    pub(crate) fn wait_for_recall(&self, node_id: u64, epoch: u64) -> Result {
        let _signals = FatalSignalsOnly::enter();
        let mut state = self.state.lock();
        loop {
            if self.epoch.load(Acquire) != epoch || state.delays(node_id, boottime_now()) {
                return Ok(());
            }
            if state.closed {
                return Err(EIO);
            }
            if self.changed.wait_interruptible(&mut state) {
                return Err(ERESTARTSYS);
            }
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
            match state.validity.deadline() {
                Some(ends) => {
                    let _verdict = wait_until(&self.changed, &mut state, ends, now);
                }
                None => {
                    let _signalled = self.changed.wait_interruptible(&mut state);
                }
            }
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

#[derive(Clone)]
pub(crate) struct MountCache {
    gate: Arc<FillGate>,
    inodes: Arc<Inodes>,
    kept: Arc<Kept>,
    dax: Option<Arc<DaxMount>>,
}

impl MountCache {
    pub(crate) fn new(
        gate: Arc<FillGate>,
        inodes: Arc<Inodes>,
        dax: Option<Arc<DaxMount>>,
        keeps_by_node_name: bool,
    ) -> Result<Arc<Self>> {
        let kept = Arc::new(Kept::new(gate.clone(), keeps_by_node_name), GFP_KERNEL)?;
        Ok(Arc::new(
            Self {
                gate,
                inodes,
                kept,
                dax,
            },
            GFP_KERNEL,
        )?)
    }

    pub(crate) fn gate(&self) -> &FillGate {
        &self.gate
    }

    pub(crate) fn kept(&self) -> &Kept {
        &self.kept
    }

    pub(crate) fn start(self: &Arc<Self>, session: &Session) -> Result {
        if !session.start_lease(self.clone())? {
            return Ok(());
        }
        let cache = MountCache::clone(self);
        let gate_for_cancel = self.gate.clone();
        session.spawn(
            c"voidport-lapse",
            move |session| lapse(&session, &cache),
            move || gate_for_cancel.close(),
        )
    }
}

impl LeaseHolder for MountCache {
    fn granted(&self, granted: Granted, sent: Instant) {
        self.gate.granted(granted, sent);
    }

    fn session_ended(&self, generation: u64) {
        self.kept.session_ended();
        self.gate.session_ended(generation);
        if let Some(dax) = &self.dax {
            dax.session_ended();
        }
    }

    fn recalled(&self, session: &Session, recall: Recall) -> Result {
        let pages = recall.covers.contains(Grants::PAGES);
        if pages {
            self.gate.recall_arrived(recall.node_id)?;
        }
        let cache = MountCache::clone(self);
        let started = session.spawn(
            c"voidport-recall",
            move |session| drop_for_recall(&session, &cache, recall, pages),
            || {},
        );
        if started.is_err() && pages {
            self.gate.recall_ended(recall.node_id);
        }
        started
    }

    fn window_recalled(&self, session: &Session, recall: WindowRecall) -> Result {
        let cache = MountCache::clone(self);
        session.spawn(
            c"voidport-recall",
            move |session| take_back_for_window_recall(&session, &cache, recall),
            || {},
        )
    }
}

fn take_back_for_window_recall(session: &Session, cache: &MountCache, recall: WindowRecall) {
    let _scope = crate::task::NoFsScope::enter();
    cache.inodes.each(Scope::Node(recall.node_id), |inode| {
        // SAFETY: `each` passes live inodes of the registry.
        unsafe { doubt_size(inode) }
    });
    if let Some(dax) = &cache.dax {
        dax.invalidate_for_window_recall(recall.node_id, recall.from);
    }
    if let Err(error) = session.recalled(recall.reply) {
        warn_limited!(
            Cache,
            "the server did not receive the reply to a recall: {error:?}"
        );
    }
}

fn drop_for_recall(session: &Session, cache: &MountCache, recall: Recall, pages: bool) {
    let _scope = crate::task::NoFsScope::enter();
    let MountCache {
        gate,
        inodes,
        kept,
        dax,
    } = cache;
    let scope = Scope::Node(recall.node_id);
    if recall.covers.contains(Grants::ATTRIBUTES) {
        kept.drop_attributes(inodes, scope);
    }
    if recall.covers.contains(Grants::NAMES) || kept.keeps_by_node_name() {
        kept.expire_names();
    }
    if pages {
        drop_contents(inodes, scope, || drop_pages(session, inodes, scope));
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

fn lapse(session: &Session, cache: &MountCache) {
    let _scope = crate::task::NoFsScope::enter();
    let MountCache {
        gate,
        inodes,
        kept,
        dax,
    } = cache;
    while gate.wait_for_lapse() {
        if let Some(dax) = dax {
            dax.invalidate_all();
        }
        kept.drop_attributes(inodes, Scope::Every);
        kept.expire_names();
        drop_contents(inodes, Scope::Every, || {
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
