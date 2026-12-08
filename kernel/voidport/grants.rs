// SPDX-License-Identifier: GPL-2.0

//! The pages of a file are true only under a grant from the server: a lease
//! that the server recalls before another writer goes ahead, within a window
//! that the mount renews ([`voidport_session::window`]). A fill of a page
//! waits from the arrival of a recall of its file until the server answered
//! the reply, and while the pages cached before a lapse of the window are
//! dropped. A fill checks while the folio is locked in the mapping, so a
//! removal of pages that starts after the check waits for the fill and removes
//! the page it filled.

pub(crate) mod kept;

use kernel::prelude::*;
use kernel::rbtree::{RBTree, RBTreeNode};
use kernel::sync::atomic::{Acquire, Atomic, Full, Relaxed, Release};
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
    /// How many recalls of each node are in progress.
    recalling: RBTree<u64, u64>,
    /// Set by [`FillGate::close`], which ends the thread that drops the pages
    /// once the window lapses.
    closed: bool,
    /// How many sessions ended, so that a fill learns of an end that came
    /// while it asked the session whether one serves the mount.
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

/// Whether the fills of a file wait. A fill reads the atomics, and takes the
/// lock only while a recall is in progress or once the window has ended.
#[pin_data]
pub(crate) struct FillGate {
    /// The boot-time nanoseconds from which a fill takes the lock to find out
    /// whether it waits, [`u64::MAX`] while fills do not wait for a window.
    fills_until: Atomic<u64>,
    /// How many recalls are in progress.
    recalls: Atomic<u64>,
    /// Raised when a recall arrives or ends, and when a lapse begins.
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

    /// Whether a fill of the file of `node_id` goes ahead. The caller holds
    /// the folio of the fill locked in the mapping.
    pub(crate) fn may_fill(&self, node_id: u64) -> bool {
        // Orders the insertion of the folio before the reads below, as a
        // recall and a lapse order their marks before they look for folios.
        crate::compat::smp_full_barrier();
        let now = boottime_now();
        if self.recalls.load(Relaxed) == 0 && before(self.fills_until.load(Relaxed), now) {
            return true;
        }
        !self.state.lock().delays(node_id, now)
    }

    /// Whether the window of the grants lets fills go ahead, whatever recalls
    /// of files are in progress. The caller added what a lapse takes back
    /// before the call.
    pub(crate) fn window_lets_fill(&self) -> bool {
        // Orders what the caller added before the reads below, as a lapse
        // orders the marks before looking for what to take back.
        crate::compat::smp_full_barrier();
        let now = boottime_now();
        before(self.fills_until.load(Relaxed), now) || !self.state.lock().delays_every_fill(now)
    }

    /// Waits until the fills of the file of `node_id` go ahead, as a request
    /// of `session` waits for the server: it fails once no session can serve
    /// the mount ([`Session::connected`]), and once [`Self::close`] ran. Only a
    /// fatal signal ends the wait, since another one would fail the page
    /// fault that waits.
    pub(crate) fn wait_to_fill(&self, session: &Session, node_id: u64) -> Result {
        self.wait_while(session, |state, now| state.delays(node_id, now))
    }

    /// Waits until the window of the grants lets fills go ahead, whatever
    /// recalls of files are in progress, as [`Self::wait_to_fill`] waits.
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
                // The end of a session takes the lock of the gate under the
                // lock of the session.
                drop(state);
                drop(session.connected(since)?);
                served_since = Some(ended);
                state = self.state.lock();
                continue;
            }
            // A window that ended starts the lapse, which the thread that drops
            // the pages starts at once, before its timer runs out.
            if state.validity.deadline().is_some() && state.validity.delays_fills(now) {
                self.changed.notify_all();
            }
            if self.changed.wait_interruptible(&mut state) {
                return Err(ERESTARTSYS);
            }
        }
    }

    /// Waits until a recall arrives or ends, or a lapse begins, after
    /// [`Self::epoch`] returned `epoch`, or the fills of the file of
    /// `node_id` wait, as they do once the session ends. A server that
    /// refuses a request on the file with `EAGAIN` while it recalls it sent
    /// the recall before the refusal. Fails once the gate closed. Only a
    /// fatal signal ends the wait, as in [`Self::wait_to_fill`].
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

    /// The count that [`Self::may_fill_since`] compares with, read before a
    /// write is sent.
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch.load(Acquire)
    }

    /// Whether a write sent at `epoch` caches the bytes it wrote in the file
    /// of `node_id`: the fills of the file go ahead, and since `epoch` no
    /// recall arrived or ended and no lapse began. The caller holds the folio
    /// it fills locked in the mapping.
    pub(crate) fn may_fill_since(&self, node_id: u64, epoch: u64) -> bool {
        if !self.may_fill(node_id) {
            return false;
        }
        // A recall raises the epoch before the fills of its file go on, so
        // the epoch is read after the fills were found to go ahead.
        crate::compat::smp_full_barrier();
        self.epoch.load(Relaxed) == epoch
    }

    /// Stops the fills of the file of `node_id` until [`Self::recall_ended`].
    fn recall_arrived(&self, node_id: u64) -> Result {
        let entry = RBTreeNode::new(node_id, 1, GFP_KERNEL)?;
        let mut state = self.state.lock();
        match state.recalling.get_mut(&node_id) {
            Some(count) => *count += 1,
            None => drop(state.recalling.insert(entry)),
        }
        // Both are raised before the recall looks for folios.
        self.recalls.fetch_add(1, Full);
        self.epoch.fetch_add(1, Full);
        drop(state);
        self.changed.notify_all();
        Ok(())
    }

    fn recall_ended(&self, node_id: u64) {
        // A write sent during the recall finds the epoch changed, since the
        // server may have let the writer go ahead after it wrote the bytes.
        self.epoch.fetch_add(1, Full);
        let mut state = self.state.lock();
        if let Some(count) = state.recalling.get_mut(&node_id) {
            *count -= 1;
            if *count == 0 {
                state.recalling.remove(&node_id);
            }
        }
        crate::compat::decrement(&self.recalls);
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

    /// Waits until every page cached before a lapse is to be dropped. `false`
    /// once [`Self::close`] ran.
    fn wait_for_lapse(&self) -> bool {
        let mut state = self.state.lock();
        while !state.closed {
            let now = boottime_now();
            if state.validity.drop_due(now) {
                self.publish(&state);
                // Raised before the lapse looks for folios.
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

    /// Ends the waits of [`Self::wait_for_lapse`]. The teardown of the session
    /// waits until the thread exits before it stops the thread.
    fn close(&self) {
        self.state.lock().closed = true;
        self.changed.notify_all();
    }
}

/// Whether `now` is before `fills_until`, as [`FillGate::fills_until`] holds
/// it.
fn before(fills_until: u64, now: Instant) -> bool {
    fills_until == u64::MAX
        || deadline_verdict(Instant::from_nanos(fills_until), now) != DeadlineVerdict::Proceed
}

/// What the mount caches under the grants of its session: the page cache as
/// the leases cover it, and the attributes and names as the delegations of
/// the server cover them.
#[derive(Clone)]
pub(crate) struct MountCache {
    gate: Arc<FillGate>,
    inodes: Arc<Inodes>,
    kept: Arc<Kept>,
    /// The DAX window of the mount, whose extents of a file a recall takes
    /// back, since the writer it lets go ahead may truncate the file.
    dax: Option<Arc<DaxMount>>,
}

impl MountCache {
    /// `keeps_by_node_name` is whether the mount keeps what it read of a node
    /// under the grant of the name of the node ([`Kept::names_node_at`]).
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

    /// Starts the lease client of `session` for these grants, and the thread
    /// that drops every cached page once the window lapses.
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

    /// The extents of the DAX window that the connections of the session
    /// mapped belong to the server again, so their guest mappings go, and
    /// nothing the session granted is kept.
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

    /// A mount without a DAX window maps no extent, and replies at once.
    fn window_recalled(&self, session: &Session, recall: WindowRecall) -> Result {
        let cache = MountCache::clone(self);
        session.spawn(
            c"voidport-recall",
            move |session| take_back_for_window_recall(&session, &cache, recall),
            || {},
        )
    }
}

/// Takes back the extents in `recall`, and then replies to it. The server
/// cuts the file once the reply arrives, so the size shown by each inode of
/// the file is doubted first: a fault on the file afterwards asks the server
/// for the size.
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

/// Drops what `recall` covers of its node, and then replies to it. `pages`
/// is whether it covers the pages, whose fills wait until the reply.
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
        // A page filled before the reply is answered can show the file from
        // before the writer that the reply releases.
        gate.recall_ended(recall.node_id);
    }
}

/// Drops every cached page, and the attributes and names kept, once the
/// window lapses, and takes back every DAX extent with its guest mappings.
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

/// Drops the pages of every inode of `scope`. A removal of pages that fails
/// is tried again after a pause, with no reference to the inode meanwhile,
/// until it succeeds or the mount closes. A page pinned by another part of
/// the kernel fails the removal, and no event announces its unpin.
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
