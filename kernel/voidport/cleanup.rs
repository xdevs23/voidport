// SPDX-License-Identifier: GPL-2.0

use kernel::prelude::*;
use kernel::rbtree::{RBTree, RBTreeNodeReservation};
use kernel::sync::{new_mutex, Arc, Mutex};
use voidport_proto::error::FramingError;
use voidport_proto::frame::Frame;
use voidport_proto::message::{ResponseBody, ResponseOutcome};
use voidport_proto::ops::file::{
    release_flags, FlushRequest, FlushResponse, ReleaseRequest, ReleaseResponse, SetlkRequest,
    SetlkResponse,
};
use voidport_session::cleanup::{
    forget_discharge, AfterPass, Backlog, Charge, Discharge, Disposition, Forgot, List, Listing,
    PassList, ReferenceCount, Retirement, SessionState, WorkerStep, Written,
};
use voidport_session::forgets::Count;
use voidport_session::time::Instant;
use voidport_transport::wire::{request_len, Caller};
use zerocopy::byteorder::little_endian::{U32, U64};

use crate::connection::{record_owed, Connection, Landing, Pieces, Reply};
use crate::diag::warn_limited;
use crate::handle::Handle;
use crate::ops::Through;
use crate::stats::{self, Event, Reference};

const fn max_usize(a: usize, b: usize) -> usize {
    if a > b {
        a
    } else {
        b
    }
}

pub(crate) const CALLERLESS_LEN: usize = max_usize(
    request_len::<ReleaseRequest>(0),
    max_usize(
        request_len::<SetlkRequest>(0),
        request_len::<FlushRequest>(0),
    ),
);

#[derive(Clone, Copy, Default)]
pub(crate) struct Closing {
    pub(crate) flags: u32,
    pub(crate) lock_owner: Option<u64>,
}

impl Closing {
    fn request(self, handle: u64) -> ReleaseRequest {
        ReleaseRequest {
            handle: U64::new(handle),
            lock_owner: U64::new(self.lock_owner.unwrap_or_default()),
            flags: U32::new(self.flags),
            release_flags: U32::new(if self.lock_owner.is_some() {
                release_flags::UNLOCK
            } else {
                0
            }),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Node,
    Handle,
}

pub(crate) enum Retiring {
    Nodes { id: u64, count: u64 },
    Handle { id: u64, closing: Closing },
}

impl Retiring {
    fn key_and_count(&self) -> ((Kind, u64), u64) {
        match *self {
            Self::Nodes { id, count } => ((Kind::Node, id), count),
            Self::Handle { id, .. } => ((Kind::Handle, id), 1),
        }
    }
}

type References = Option<KBox<Cleanup>>;
type BySession = RBTree<u64, Arc<Group>>;
type ByIdentity = RBTree<(Kind, u64), Arc<Group>>;

#[derive(Default)]
struct RetainedWork(References);

impl RetainedWork {
    fn push_front(&mut self, mut cleanup: KBox<Cleanup>) {
        cleanup.retained_next = self.0.take();
        self.0 = Some(cleanup);
    }

    fn pop_front(&mut self) -> Option<KBox<Cleanup>> {
        let mut cleanup = self.0.take()?;
        self.0 = cleanup.retained_next.take();
        Some(cleanup)
    }

    fn replace(&mut self, mut cleanup: KBox<Cleanup>) {
        cleanup.retained_next = None;
        self.0 = Some(cleanup);
    }

    fn head_mut(&mut self) -> Option<&mut Cleanup> {
        self.0.as_deref_mut()
    }

    fn for_each_mut(&mut self, mut visit: impl FnMut(&mut Cleanup)) {
        let mut next = self.0.as_mut();
        while let Some(work) = next {
            visit(work);
            next = work.retained_next.as_mut();
        }
    }
}

impl Drop for RetainedWork {
    fn drop(&mut self) {
        while self.pop_front().is_some() {}
    }
}

struct IndexReservation {
    identity: RBTreeNodeReservation<(Kind, u64), BySession>,
    session: RBTreeNodeReservation<u64, ByIdentity>,
    in_identity: RBTreeNodeReservation<u64, Arc<Group>>,
    in_session: RBTreeNodeReservation<(Kind, u64), Arc<Group>>,
    group: Arc<Group>,
}

impl IndexReservation {
    fn new(count: ReferenceCount) -> Result<Self> {
        Ok(Self {
            identity: RBTreeNodeReservation::new(GFP_KERNEL)?,
            session: RBTreeNodeReservation::new(GFP_KERNEL)?,
            in_identity: RBTreeNodeReservation::new(GFP_KERNEL)?,
            in_session: RBTreeNodeReservation::new(GFP_KERNEL)?,
            group: Arc::pin_init(
                pin_init!(Group {
                    state <- new_mutex!(Retained {
                        count,
                        work: RetainedWork::default(),
                        id: 0,
                    }, "voidport::retained"),
                }),
                GFP_KERNEL,
            )?,
        })
    }
}

#[pin_data]
struct Group {
    #[pin]
    state: Mutex<Retained>,
}

struct Retained {
    count: ReferenceCount,
    work: RetainedWork,
    id: u64,
}

#[derive(Default)]
struct RecordIndex {
    live: RBTree<(Kind, u64), BySession>,
    sessions: RBTree<u64, ByIdentity>,
}

impl RecordIndex {
    fn get(&self, key: (Kind, u64), generation: u64) -> Option<Arc<Group>> {
        self.live
            .get(&key)
            .and_then(|sessions| sessions.get(&generation))
            .cloned()
    }

    fn has_active(&self, generation: u64, key: (Kind, u64)) -> bool {
        self.sessions
            .get(&generation)
            .is_some_and(|identities| identities.get(&key).is_some())
    }

    fn generations_of(&self, key: (Kind, u64)) -> impl Iterator<Item = u64> + '_ {
        self.live
            .get(&key)
            .into_iter()
            .flat_map(|sessions| sessions.iter().map(|(generation, _)| *generation))
    }

    fn insert(
        &mut self,
        key: (Kind, u64),
        generation: u64,
        reservation: IndexReservation,
    ) -> Arc<Group> {
        let IndexReservation {
            identity,
            session,
            in_identity,
            in_session,
            group,
        } = reservation;
        if self.live.get(&key).is_none() {
            drop(self.live.insert(identity.into_node(key, BySession::new())));
        }
        if let Some(sessions) = self.live.get_mut(&key) {
            drop(sessions.insert(in_identity.into_node(generation, group.clone())));
        }
        if self.sessions.get(&generation).is_none() {
            drop(
                self.sessions
                    .insert(session.into_node(generation, ByIdentity::new())),
            );
        }
        if let Some(identities) = self.sessions.get_mut(&generation) {
            drop(identities.insert(in_session.into_node(key, group.clone())));
        }
        group
    }

    fn remove(&mut self, key: (Kind, u64), generation: u64) {
        let emptied = self.live.get_mut(&key).is_some_and(|sessions| {
            drop(sessions.remove(&generation));
            sessions.is_empty()
        });
        if emptied {
            drop(self.live.remove(&key));
        }
        let session_emptied = self
            .sessions
            .get_mut(&generation)
            .is_some_and(|identities| {
                drop(identities.remove(&key));
                identities.is_empty()
            });
        if session_emptied {
            drop(self.sessions.remove(&generation));
        }
    }

    fn take_session(&mut self, generation: u64) -> EndedSession {
        self.sessions
            .remove(&generation)
            .map(EndedSession)
            .unwrap_or_default()
    }

    fn drain_all(&mut self, mut visit: impl FnMut(Arc<Group>)) {
        while let Some(front) = self.live.cursor_front_mut() {
            let (_, mut sessions) = front.remove_current().1.to_key_value();
            while let Some(front) = sessions.cursor_front_mut() {
                let (_, group) = front.remove_current().1.to_key_value();
                visit(group);
            }
        }
        self.sessions = RBTree::new();
    }
}

#[derive(Default)]
pub(crate) struct EndedSession(ByIdentity);

impl EndedSession {
    pub(crate) fn complete(mut self) {
        while let Some(front) = self.0.cursor_front_mut() {
            let (_, group) = front.remove_current().1.to_key_value();
            let mut state = group.state.lock();
            let Some(count) = state.count.end() else {
                continue;
            };
            if state.count.aggregates() {
                stats::record(Event::Discharged {
                    reference: Reference::Node,
                    count,
                    by: Discharge::Teardown,
                });
                if let Some(work) = state.work.head_mut() {
                    work.detach_session();
                }
            } else {
                state.work.for_each_mut(Cleanup::session_ended);
            }
        }
    }
}

pub(crate) type DecodeId = fn(&Frame<'_>) -> core::result::Result<Option<u64>, FramingError>;
type VisitDirectory =
    fn(&Frame<'_>, &[u8], &mut dyn FnMut(u64)) -> core::result::Result<(), FramingError>;

struct Scalar {
    decode: DecodeId,
    id: Option<u64>,
    index: Option<IndexReservation>,
}

impl Scalar {
    fn new(decode: DecodeId, count: ReferenceCount) -> Result<Self> {
        Ok(Self {
            decode,
            id: None,
            index: Some(IndexReservation::new(count)?),
        })
    }
}

enum Ownership {
    Node {
        scalar: Scalar,
        group: Option<Arc<Group>>,
    },
    Handle {
        scalar: Scalar,
        reply: Option<Arc<Reply>>,
        closing: Closing,
    },
    Directory {
        visit: VisitDirectory,
        listing: Listing,
    },
    Lock {
        generation: Option<u64>,
        node_id: u64,
        unlock: SetlkRequest,
        placed: bool,
        through: Option<Arc<Handle>>,
        reply: Option<Arc<Reply>>,
    },
    Flush {
        node_id: u64,
        flush: FlushRequest,
        through: Option<Arc<Handle>>,
        reply: Option<Arc<Reply>>,
    },
}

#[derive(Clone, Copy)]
enum Admission {
    Reserved,
    Admitted(u64),
    Ended,
}

impl Admission {
    fn generation(self) -> Option<u64> {
        match self {
            Self::Admitted(generation) => Some(generation),
            Self::Reserved | Self::Ended => None,
        }
    }
}

pub(crate) struct Cleanup {
    caller: Caller,
    ownership: Ownership,
    admission: Admission,
    retained_next: References,
    queued_next: References,
    filled: Option<Landing>,
    paired: References,
}

impl Cleanup {
    pub(crate) fn node(caller: Caller, decode: DecodeId) -> Result<KBox<Self>> {
        Self::new(
            caller,
            Ownership::Node {
                scalar: Scalar::new(decode, ReferenceCount::lookups())?,
                group: None,
            },
        )
    }

    pub(crate) fn handle(caller: Caller, decode: DecodeId) -> Result<KBox<Self>> {
        Self::new(
            caller,
            Ownership::Handle {
                scalar: Scalar::new(decode, ReferenceCount::opens())?,
                reply: Some(callerless_reply::<ReleaseResponse>()?),
                closing: Closing::default(),
            },
        )
    }

    pub(crate) fn directory(caller: Caller, visit: VisitDirectory) -> Result<KBox<Self>> {
        Self::new(
            caller,
            Ownership::Directory {
                visit,
                listing: Listing::default(),
            },
        )
    }

    pub(crate) fn lock(
        caller: Caller,
        node_id: u64,
        unlock: SetlkRequest,
        generation: Option<u64>,
    ) -> Result<KBox<Self>> {
        Self::new(
            caller,
            Ownership::Lock {
                generation,
                node_id,
                unlock,
                placed: false,
                through: None,
                reply: Some(callerless_reply::<SetlkResponse>()?),
            },
        )
    }

    pub(crate) fn lock_generation(&self) -> Option<u64> {
        match self.ownership {
            Ownership::Lock { generation, .. } => generation,
            _ => None,
        }
    }

    pub(crate) fn mark_placed(&mut self) {
        if let Ownership::Lock { placed, .. } = &mut self.ownership {
            *placed = true;
        }
    }

    pub(crate) fn flush(caller: Caller, node_id: u64, lock_owner: u64) -> Result<KBox<Self>> {
        Self::new(
            caller,
            Ownership::Flush {
                node_id,
                flush: FlushRequest {
                    handle: U64::ZERO,
                    lock_owner: U64::new(lock_owner),
                },
                through: None,
                reply: Some(callerless_reply::<FlushResponse>()?),
            },
        )
    }

    pub(crate) fn unlock_request(&self) -> Option<(u64, Through, SetlkRequest)> {
        let Ownership::Lock {
            generation: Some(generation),
            node_id,
            unlock,
            placed: true,
            ..
        } = self.ownership
        else {
            return None;
        };
        let through = Through {
            caller: self.caller,
            node_id,
            handle: unlock.handle.get(),
        };
        Some((generation, through, unlock))
    }

    pub(crate) fn through(mut self: KBox<Self>, handle: Arc<Handle>) -> (KBox<Self>, u64, u64) {
        let binding = handle.live_binding();
        let (handle_id, generation) = match &mut self.ownership {
            Ownership::Flush {
                node_id,
                flush,
                through,
                ..
            } => {
                *node_id = binding.node_id;
                flush.handle = U64::new(binding.handle_id);
                *through = Some(handle);
                (binding.handle_id, binding.generation)
            }
            Ownership::Lock {
                generation,
                unlock,
                through,
                ..
            } => {
                *through = Some(handle);
                (
                    unlock.handle.get(),
                    generation.unwrap_or(binding.generation),
                )
            }
            _ => (binding.handle_id, binding.generation),
        };
        (self, handle_id, generation)
    }

    fn new(caller: Caller, ownership: Ownership) -> Result<KBox<Self>> {
        Ok(KBox::new(
            Self {
                caller,
                ownership,
                admission: Admission::Reserved,
                retained_next: None,
                queued_next: None,
                filled: None,
                paired: None,
            },
            GFP_KERNEL,
        )?)
    }

    pub(crate) fn paired_with(mut self: KBox<Self>, second: KBox<Self>) -> KBox<Self> {
        self.paired = Some(second);
        self
    }

    pub(crate) fn take_paired(&mut self) -> References {
        self.paired.take()
    }

    fn reference(&self) -> Option<Reference> {
        match self.ownership {
            Ownership::Node { .. } | Ownership::Directory { .. } => Some(Reference::Node),
            Ownership::Handle { .. } => Some(Reference::Handle),
            Ownership::Lock { .. } | Ownership::Flush { .. } => None,
        }
    }

    fn goes_ahead(&self) -> bool {
        match self.ownership {
            Ownership::Handle { .. } | Ownership::Lock { .. } | Ownership::Flush { .. } => true,
            Ownership::Node { .. } | Ownership::Directory { .. } => false,
        }
    }

    fn key(&self) -> Option<(Kind, u64)> {
        match &self.ownership {
            Ownership::Node { scalar, .. } => Some((Kind::Node, scalar.id?)),
            Ownership::Handle { scalar, .. } => Some((Kind::Handle, scalar.id?)),
            _ => None,
        }
    }

    pub(crate) fn owes(&self, disposition: Disposition) -> bool {
        match self.ownership {
            Ownership::Lock { placed, .. } => placed && disposition == Disposition::GiveBack,
            _ => true,
        }
    }

    fn scalar(&self) -> Option<&Scalar> {
        match &self.ownership {
            Ownership::Node { scalar, .. } | Ownership::Handle { scalar, .. } => Some(scalar),
            _ => None,
        }
    }

    fn scalar_mut(&mut self) -> Option<&mut Scalar> {
        match &mut self.ownership {
            Ownership::Node { scalar, .. } | Ownership::Handle { scalar, .. } => Some(scalar),
            _ => None,
        }
    }

    fn single(&self) -> Option<u64> {
        self.scalar().and_then(|scalar| scalar.id)
    }

    fn owe_for(&mut self, group: Arc<Group>) {
        if let Ownership::Node { group: owed, .. } = &mut self.ownership {
            *owed = Some(group);
        }
    }

    fn take_owed_for(&mut self) -> Option<Arc<Group>> {
        match &mut self.ownership {
            Ownership::Node { group, .. } => group.take(),
            _ => None,
        }
    }

    pub(crate) fn carry(&mut self, landing: Landing) {
        self.filled = Some(landing);
    }

    fn prepare(&mut self) -> core::result::Result<(), FramingError> {
        let (Some(landing), Admission::Admitted(_)) = (&self.filled, self.admission) else {
            return Ok(());
        };
        let frame = Frame::parse(landing.bytes(), &voidport_transport::wire::LIMITS)?;
        match &mut self.ownership {
            Ownership::Node { scalar, .. } | Ownership::Handle { scalar, .. } => {
                scalar.id = (scalar.decode)(&frame)?
            }
            Ownership::Directory { visit, .. } => {
                return visit(&frame, landing.pieces.entries(), &mut |_| {})
            }
            Ownership::Lock { placed, .. } => {
                *placed = matches!(
                    frame.response::<SetlkResponse>()?,
                    ResponseOutcome::Success(_)
                );
            }
            Ownership::Flush { .. } => {}
        }
        let landing = self.filled.take();
        if let Some(paired) = &mut self.paired {
            paired.filled = landing;
        }
        Ok(())
    }

    pub(crate) fn visit(
        &self,
        mut reference: impl FnMut(u64),
    ) -> core::result::Result<(), FramingError> {
        if self.admission.generation().is_none() {
            return Ok(());
        }
        if let Some(id) = self.single() {
            reference(id);
        } else if let Ownership::Directory { visit, .. } = self.ownership {
            if let Some(landing) = &self.filled {
                let frame = Frame::parse(landing.bytes(), &voidport_transport::wire::LIMITS)?;
                visit(&frame, landing.pieces.entries(), &mut reference)?;
            }
        }
        Ok(())
    }

    fn visit_unforgotten(
        &self,
        mut reference: impl FnMut(u64),
    ) -> core::result::Result<(), FramingError> {
        let listing = match self.ownership {
            Ownership::Directory { listing, .. } => listing,
            _ => Listing::default(),
        };
        let mut index = 0;
        self.visit(|id| {
            if listing.owes(index) {
                reference(id);
            }
            index += 1;
        })
    }

    pub(crate) fn admit(&mut self, generation: u64) -> core::result::Result<(), FramingError> {
        self.admission = Admission::Admitted(generation);
        self.prepare()?;
        self.visit(|_| {
            if let Some(reference) = self.reference() {
                stats::record(Event::Admitted {
                    reference,
                    count: 1,
                })
            }
        })
    }

    fn session_ended(&mut self) {
        if let Err(error) = self.visit_unforgotten(|_| {
            if let Some(reference) = self.reference() {
                stats::record(Event::Discharged {
                    reference,
                    count: 1,
                    by: Discharge::Teardown,
                })
            }
        }) {
            warn_limited!(
                Cleanup,
                "cleanup could not count unforgotten references at session end: {error:?}"
            );
        }
        self.detach_session();
    }

    fn detach_session(&mut self) {
        self.admission = Admission::Ended;
        self.filled = None;
        if let Ownership::Handle { reply, .. } = &mut self.ownership {
            *reply = None;
        }
    }

    fn keep_reply(&mut self, kept: Arc<Reply>) {
        if let Ownership::Handle { reply, .. }
        | Ownership::Lock { reply, .. }
        | Ownership::Flush { reply, .. } = &mut self.ownership
        {
            *reply = Some(kept);
        }
    }

    fn end_unsent(&mut self) {
        match self.take_owed_for() {
            Some(group) => stats::record(Event::Discharged {
                reference: Reference::Node,
                count: group.state.lock().count.take_owed(),
                by: Discharge::Teardown,
            }),
            None => self.session_ended(),
        }
    }
}

fn callerless_reply<R: ResponseBody>() -> Result<Arc<Reply>> {
    Reply::new(
        voidport_transport::wire::reply_capacity::<R>(0),
        Pieces::None,
        None,
    )
}

#[derive(Clone, Copy)]
pub(crate) struct Notice {
    caller: Caller,
    node_id: u64,
    body: NoticeBody,
}

#[derive(Clone, Copy)]
enum NoticeBody {
    Release(ReleaseRequest),
    Unlock(SetlkRequest),
    Flush(FlushRequest),
}

impl Notice {
    pub(crate) fn send(&self, connection: &Connection, reply: Arc<Reply>) -> Result {
        let (caller, node_id) = (self.caller, self.node_id);
        match &self.body {
            NoticeBody::Release(body) => connection.send_callerless(caller, node_id, body, reply),
            NoticeBody::Unlock(body) => connection.send_callerless(caller, node_id, body, reply),
            NoticeBody::Flush(body) => connection.send_callerless(caller, node_id, body, reply),
        }
    }
}

pub(crate) struct Callerless {
    notice: Notice,
    through: Option<Arc<Handle>>,
}

impl Callerless {
    pub(crate) fn notice(&self) -> Notice {
        self.notice
    }

    pub(crate) fn validate(&self, bytes: &[u8]) -> core::result::Result<(), FramingError> {
        let frame = Frame::parse(bytes, &voidport_transport::wire::LIMITS)?;
        match self.notice.body {
            NoticeBody::Release(_) => frame.response::<ReleaseResponse>().map(|_| ()),
            NoticeBody::Unlock(_) => frame.response::<SetlkResponse>().map(|_| ()),
            NoticeBody::Flush(_) => frame.response::<FlushResponse>().map(|_| ()),
        }
    }

    pub(crate) fn finish(self, answered: bool) {
        if let NoticeBody::Release(_) = self.notice.body {
            stats::record(Event::Discharged {
                reference: Reference::Handle,
                count: 1,
                by: if answered {
                    Discharge::Sent
                } else {
                    Discharge::Teardown
                },
            });
        }
        drop(self.through);
    }
}

pub(crate) struct Records {
    index: RecordIndex,
    backlog: Backlog<Batch>,
}

impl Default for Records {
    fn default() -> Self {
        Self {
            index: RecordIndex::default(),
            backlog: Backlog::seeded(crate::random::seed()),
        }
    }
}

impl Records {
    pub(crate) fn step(&mut self, now: Instant) -> WorkerStep<Batch> {
        self.backlog.step(now)
    }

    pub(crate) fn take_ahead(&mut self) -> ArrivedAhead {
        self.backlog.take_ahead()
    }

    pub(crate) fn retry_refused_now(&mut self) {
        self.backlog.retry_refused_now();
    }

    pub(crate) fn finish_cleanup(&mut self, mut cleanup: KBox<Cleanup>) {
        let Some(group) = cleanup.take_owed_for() else {
            self.refuse(cleanup);
            return;
        };
        let mut state = group.state.lock();
        match state.count.after_pass() {
            AfterPass::Settled => {
                if state.count.session() == SessionState::Ended {
                    cleanup.detach_session();
                }
                state.work.replace(cleanup);
            }
            AfterPass::Again => {
                cleanup.owe_for(group.clone());
                self.backlog.arrive(cleanup);
            }
            AfterPass::Refused => {
                drop(state);
                cleanup.owe_for(group);
                self.refuse(cleanup);
            }
        }
    }

    fn refuse(&mut self, cleanup: KBox<Cleanup>) {
        if let Some(mut cleanup) = self.backlog.refuse(cleanup) {
            cleanup.end_unsent();
        }
    }

    pub(crate) fn insert(&mut self, mut cleanup: KBox<Cleanup>, disposition: Disposition) -> bool {
        let retained = cleanup.key().filter(|_| self.backlog.retains(disposition));
        let (Some(key), Some(generation)) = (retained, cleanup.admission.generation()) else {
            self.backlog.arrive(cleanup);
            return true;
        };
        let id = key.1;
        let (group, first) = match self.index.get(key, generation) {
            Some(group) => (group, false),
            None => {
                let Some(reservation) = cleanup.scalar_mut().and_then(|scalar| scalar.index.take())
                else {
                    self.backlog.arrive(cleanup);
                    return true;
                };
                (self.index.insert(key, generation, reservation), true)
            }
        };
        let mut state = group.state.lock();
        if first {
            state.id = id;
        }
        match state.count.admit() {
            SessionState::Ended => cleanup.session_ended(),
            SessionState::Lasting => {
                if first || !state.count.aggregates() {
                    state.work.push_front(cleanup);
                }
            }
        }
        false
    }

    pub(crate) fn release(&mut self, retiring: Retiring, caller: Caller) -> bool {
        self.release_where(None, retiring, caller)
    }

    pub(crate) fn release_in(
        &mut self,
        generation: u64,
        retiring: Retiring,
        caller: Caller,
    ) -> bool {
        self.release_where(Some(generation), retiring, caller)
    }

    fn release_where(&mut self, target: Option<u64>, retiring: Retiring, caller: Caller) -> bool {
        let (key, count) = retiring.key_and_count();
        let mut retirement = Retirement::new(count);
        loop {
            let charge = match target {
                Some(generation) => retirement.next_charge(
                    self.index
                        .get(key, generation)
                        .is_some()
                        .then_some(generation),
                ),
                None => retirement.next_charge(self.index.generations_of(key)),
            };
            let generation = match charge {
                Charge::Session(generation) => generation,
                Charge::Done => return true,
                Charge::Unmatched => return false,
            };
            let Some(group) = self.index.get(key, generation) else {
                return false;
            };
            let mut state = group.state.lock();
            let retired = retirement.charge(&mut state.count);
            if retired.emptied {
                self.index.remove(key, generation);
            }
            if retired.session == SessionState::Lasting {
                if let Some(mut work) = state.work.pop_front() {
                    if state.count.aggregates() {
                        work.owe_for(group.clone());
                    } else {
                        work.caller = caller;
                    }
                    if let (
                        Retiring::Handle { closing, .. },
                        Ownership::Handle { closing: sent, .. },
                    ) = (&retiring, &mut work.ownership)
                    {
                        *sent = *closing;
                    }
                    self.backlog.arrive(work);
                }
            }
        }
    }

    pub(crate) fn after_close(
        &mut self,
        mut record: KBox<Cleanup>,
        handle: u64,
        generation: u64,
    ) -> Option<KBox<Cleanup>> {
        if !self.index.has_active(generation, (Kind::Handle, handle)) {
            return Some(record);
        }
        record.admission = Admission::Admitted(generation);
        self.backlog.arrive(record);
        None
    }

    pub(crate) fn session_ended(&mut self, generation: u64) -> EndedSession {
        self.index.take_session(generation)
    }

    pub(crate) fn close(&mut self) {
        self.backlog.close();
        self.index.drain_all(|group| {
            let mut state = group.state.lock();
            if state.count.mount_closed() == SessionState::Lasting {
                while let Some(mut work) = state.work.pop_front() {
                    if state.count.aggregates() {
                        work.owe_for(group.clone());
                    }
                    self.backlog.arrive(work);
                }
            }
        });
    }
}

#[derive(Default)]
struct RecordChain(References);

impl RecordChain {
    fn push_front(&mut self, mut cleanup: KBox<Cleanup>) {
        cleanup.queued_next = self.0.take();
        self.0 = Some(cleanup);
    }

    fn pop_front(&mut self) -> Option<KBox<Cleanup>> {
        let mut cleanup = self.0.take()?;
        self.0 = cleanup.queued_next.take();
        Some(cleanup)
    }

    fn is_empty(&self) -> bool {
        self.0.is_none()
    }

    fn oldest_first(older: Self, newer: Self) -> Self {
        let mut ordered = Self::default();
        for mut chain in [newer, older] {
            while let Some(cleanup) = chain.pop_front() {
                ordered.push_front(cleanup);
            }
        }
        ordered
    }
}

impl Drop for RecordChain {
    fn drop(&mut self) {
        while self.pop_front().is_some() {}
    }
}

#[derive(Default)]
pub(crate) struct Batch {
    ahead: RecordChain,
    forgets: RecordChain,
}

impl Batch {
    pub(crate) fn into_pass(refused: Self, arrived: Self) -> PassBatch {
        PassBatch {
            ahead: RecordChain::oldest_first(refused.ahead, arrived.ahead),
            forgets: RecordChain::oldest_first(refused.forgets, arrived.forgets),
        }
    }

    fn chain_for(&mut self, cleanup: &Cleanup) -> &mut RecordChain {
        if cleanup.goes_ahead() {
            &mut self.ahead
        } else {
            &mut self.forgets
        }
    }
}

impl List for Batch {
    type Record = KBox<Cleanup>;
    type Ahead = ArrivedAhead;

    fn push(&mut self, cleanup: KBox<Cleanup>) {
        self.chain_for(&cleanup).push_front(cleanup);
    }

    fn is_empty(&self) -> bool {
        self.ahead.is_empty() && self.forgets.is_empty()
    }

    fn take_ahead(&mut self) -> ArrivedAhead {
        ArrivedAhead(core::mem::take(&mut self.ahead))
    }
}

pub(crate) struct ArrivedAhead(RecordChain);

impl ArrivedAhead {
    pub(crate) fn into_oldest_first(self) -> AheadBatch {
        AheadBatch(RecordChain::oldest_first(RecordChain::default(), self.0))
    }
}

pub(crate) struct PassBatch {
    ahead: RecordChain,
    forgets: RecordChain,
}

impl PassList for PassBatch {
    type Record = KBox<Cleanup>;
    type Ahead = AheadBatch;

    fn next_ahead(&mut self) -> Option<KBox<Cleanup>> {
        self.ahead.pop_front()
    }

    fn next_forget(&mut self) -> Option<KBox<Cleanup>> {
        self.forgets.pop_front()
    }
}

#[derive(Default)]
pub(crate) struct AheadBatch(RecordChain);

impl Iterator for AheadBatch {
    type Item = KBox<Cleanup>;

    fn next(&mut self) -> Option<KBox<Cleanup>> {
        self.0.pop_front()
    }
}

pub(crate) trait Connections {
    fn lasts(&self, generation: u64) -> bool;

    fn write_cleanup(
        &self,
        generation: u64,
        write: &mut dyn FnMut(&Arc<Connection>) -> Result<bool>,
    ) -> Written;

    fn write_forget(
        &self,
        generation: u64,
        caller: Caller,
        node_id: u64,
        nlookup: u64,
        count: Count,
    ) -> Written {
        let mut forgot = Forgot::Settling;
        let written = self.write_cleanup(generation, &mut |connection| {
            forgot = connection.forget(caller, node_id, nlookup, count)?;
            Ok(false)
        });
        if let Some(by) = forget_discharge(written, forgot) {
            record_owed(count, nlookup, by);
        }
        written
    }
}

pub(crate) fn discharge(
    cleanup: KBox<Cleanup>,
    connections: &impl Connections,
) -> Option<KBox<Cleanup>> {
    let generation = cleanup.admission.generation()?;
    match cleanup.ownership {
        Ownership::Node { group: Some(_), .. } => {
            Some(discharge_count(cleanup, generation, connections))
        }
        Ownership::Handle { .. } => discharge_handle(cleanup, generation, connections),
        Ownership::Node { .. } | Ownership::Directory { .. } => {
            discharge_nodes(cleanup, generation, connections)
        }
        Ownership::Lock { .. } | Ownership::Flush { .. } => {
            discharge_notice(cleanup, generation, connections)
        }
    }
}

fn discharge_count(
    cleanup: KBox<Cleanup>,
    generation: u64,
    connections: &impl Connections,
) -> KBox<Cleanup> {
    let Ownership::Node {
        group: Some(group), ..
    } = &cleanup.ownership
    else {
        return cleanup;
    };
    let group = group.clone();
    let (count, id) = {
        let mut state = group.state.lock();
        (state.count.take_owed(), state.id)
    };
    if connections.write_forget(generation, cleanup.caller, id, count, Count::Owed)
        == Written::Later
    {
        group.state.lock().count.refused(count);
    }
    cleanup
}

fn discharge_handle(
    mut cleanup: KBox<Cleanup>,
    generation: u64,
    connections: &impl Connections,
) -> Option<KBox<Cleanup>> {
    let id = cleanup.single()?;
    let caller = cleanup.caller;
    let Ownership::Handle { reply, closing, .. } = &mut cleanup.ownership else {
        return None;
    };
    let Some(reply) = reply.take() else {
        warn_limited!(Cleanup, "handle cleanup is missing its reserved reply");
        return if connections.lasts(generation) {
            Some(cleanup)
        } else {
            cleanup.session_ended();
            None
        };
    };
    let notice = Notice {
        caller,
        node_id: 0,
        body: NoticeBody::Release(closing.request(id)),
    };
    let completion = Callerless {
        notice,
        through: None,
    };
    match write_callerless(&reply, completion, generation, connections) {
        Written::Sent => None,
        Written::Ended => {
            cleanup.session_ended();
            None
        }
        Written::Later => {
            cleanup.keep_reply(reply);
            Some(cleanup)
        }
    }
}

fn discharge_notice(
    mut cleanup: KBox<Cleanup>,
    generation: u64,
    connections: &impl Connections,
) -> Option<KBox<Cleanup>> {
    let caller = cleanup.caller;
    let (node_id, body, through, reply) = match &mut cleanup.ownership {
        Ownership::Lock {
            generation: _,
            node_id,
            unlock,
            placed: true,
            through,
            reply,
        } => (
            *node_id,
            NoticeBody::Unlock(*unlock),
            through.clone(),
            reply,
        ),
        Ownership::Flush {
            node_id,
            flush,
            through,
            reply,
        } => (*node_id, NoticeBody::Flush(*flush), through.clone(), reply),
        _ => return None,
    };
    let reply = reply.take()?;
    let completion = Callerless {
        notice: Notice {
            caller,
            node_id,
            body,
        },
        through,
    };
    match write_callerless(&reply, completion, generation, connections) {
        Written::Sent | Written::Ended => None,
        Written::Later => {
            cleanup.keep_reply(reply);
            Some(cleanup)
        }
    }
}

fn write_callerless(
    reply: &Arc<Reply>,
    completion: Callerless,
    generation: u64,
    connections: &impl Connections,
) -> Written {
    let notice = completion.notice();
    if reply.complete_cleanup(completion).is_err() {
        return Written::Ended;
    }
    let written = connections.write_cleanup(generation, &mut |connection| {
        notice.send(connection, reply.clone()).map(|()| true)
    });
    if written != Written::Sent {
        drop(reply.withdraw_callerless());
    }
    written
}

fn discharge_nodes(
    mut cleanup: KBox<Cleanup>,
    generation: u64,
    connections: &impl Connections,
) -> Option<KBox<Cleanup>> {
    if !connections.lasts(generation) {
        cleanup.session_ended();
        return None;
    }
    let mut identities = KVec::new();
    let mut collected = Ok(());
    let parsed = cleanup.visit_unforgotten(|id| {
        if collected.is_ok() {
            collected = identities.push(id, GFP_KERNEL);
        }
    });
    if parsed.is_err() {
        cleanup.session_ended();
        return None;
    }
    if collected.is_err() {
        return Some(cleanup);
    }
    let mut ended = false;
    for &id in identities.iter() {
        if ended {
            stats::record(Event::Discharged {
                reference: Reference::Node,
                count: 1,
                by: Discharge::Teardown,
            });
        } else {
            match connections.write_forget(generation, cleanup.caller, id, 1, Count::Owed) {
                Written::Sent => {}
                Written::Ended => ended = true,
                Written::Later => return Some(cleanup),
            }
        }
        if let Ownership::Directory { listing, .. } = &mut cleanup.ownership {
            listing.sent_one();
        }
    }
    None
}
