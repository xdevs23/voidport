// SPDX-License-Identifier: GPL-2.0

use core::cell::Cell;
use core::mem::ManuallyDrop;
use core::ptr::NonNull;

use kernel::bindings;
use kernel::page::{Page, PAGE_SIZE};
use kernel::prelude::*;
use kernel::static_assert;
use kernel::sync::atomic::{Acquire, Atomic, Release};
use kernel::sync::{new_condvar, new_mutex, Arc, CondVar, Mutex, MutexGuard};
use voidport_proto::chain::{ChainHead, ChainId, ChainKind, ChannelNumber, CHAIN_HEAD_LEN};

use super::shm::{ChannelWindow, ShmWindow, WindowExtent};
use super::Wait;
use crate::pages::PageRef;
use crate::part::Part;
use crate::wire::Source;

#[derive(Clone, Copy)]
enum Side {
    Readable,
    Writable,
}

struct Named {
    page: *mut bindings::page,
    offset: usize,
    len: usize,
}

pub(super) struct Flight {
    pub(super) mailbox: Option<Arc<Mailbox>>,
    id: ChainId,
    kind: ChainKind,
    owned: KVec<Page>,
    sent: usize,
    reply_len: usize,
    held: KVec<PageRef>,
    readable: KVec<Named>,
    writable: KVec<Named>,
    sg: KVec<bindings::scatterlist>,
    pub(super) request_slots: usize,
    pub(super) written: u32,
    pub(super) next: Option<KBox<Flight>>,
}

// SAFETY: the pages a flight lists are owned by it or referenced by it, and
// are not tied to the task that built it. Its scatterlist is used only by the
// task that makes it available, under the lock of the queue.
unsafe impl Send for Flight {}

impl Flight {
    fn closes(&self) -> bool {
        self.kind == ChainKind::Close
    }

    fn resets(&self) -> bool {
        self.kind == ChainKind::Reset
    }

    fn fixed_pages(&self) -> usize {
        self.sent + self.reply_len.div_ceil(PAGE_SIZE)
    }

    fn name(&mut self, side: Side, page: *mut bindings::page, offset: usize, len: usize) -> Result {
        self.sg.push(pin_init::zeroed(), GFP_KERNEL)?;
        let parts = match side {
            Side::Readable => &mut self.readable,
            Side::Writable => &mut self.writable,
        };
        parts.push(Named { page, offset, len }, GFP_KERNEL)?;
        Ok(())
    }

    fn copy_in(&self, mut at: usize, mut bytes: &[u8]) -> Result {
        while !bytes.is_empty() {
            let offset = at % PAGE_SIZE;
            let len = (PAGE_SIZE - offset).min(bytes.len());
            // SAFETY: `bytes` has at least `len` bytes, which fit the page
            // from `offset` on.
            unsafe { self.owned[at / PAGE_SIZE].write_raw(bytes.as_ptr(), offset, len) }?;
            bytes = &bytes[len..];
            at += len;
        }
        Ok(())
    }

    fn copy_out(&self, mut at: usize, into: &mut [u8]) -> Result {
        let mut done = 0;
        while done < into.len() {
            let offset = at % PAGE_SIZE;
            let len = (PAGE_SIZE - offset).min(into.len() - done);
            let page = &self.owned[self.sent + at / PAGE_SIZE];
            // SAFETY: `into` has room for `len` bytes from `done` on, and the
            // reply area has them in this page from `offset` on.
            unsafe { page.read_raw(into.as_mut_ptr().add(done), offset, len) }?;
            done += len;
            at += len;
        }
        Ok(())
    }

    pub(super) fn scatter(&mut self) -> ([*mut bindings::scatterlist; 2], c_uint) {
        let readable = self.sg.as_mut_ptr();
        // SAFETY: the scatterlist has an entry for every part, the readable
        // ones first.
        let writable = unsafe { readable.add(self.readable.len()) };
        // SAFETY: as above, and each part lies inside its page.
        unsafe {
            set_up(readable, &self.readable);
            set_up(writable, &self.writable);
        }
        (
            [readable, writable],
            c_uint::from(!self.writable.is_empty()),
        )
    }
}

/// # Safety
///
/// `sg` has room for an entry for every part, and every part lies inside a
/// page in memory.
unsafe fn set_up(sg: *mut bindings::scatterlist, parts: &[Named]) {
    if parts.is_empty() {
        return;
    }
    // SAFETY: `sg` has room for an entry for every part, as the caller
    // promises.
    unsafe { bindings::sg_init_table(sg, parts.len() as c_uint) };
    for (index, part) in parts.iter().enumerate() {
        // SAFETY: as above, and the table no one else uses yet has the entry.
        let entry = unsafe { &mut *sg.add(index) };
        set_page(entry, part);
    }
}

const SG_MARKS: usize = (bindings::SG_CHAIN | bindings::SG_END) as usize;

static_assert!(align_of::<bindings::page>() > SG_MARKS);

fn set_page(entry: &mut bindings::scatterlist, part: &Named) {
    entry.page_link = (entry.page_link & SG_MARKS) | part.page.expose_provenance();
    entry.offset = part.offset as c_uint;
    entry.length = part.len as c_uint;
}

pub struct Chain(pub(super) KBox<Flight>);

impl Chain {
    pub(super) fn new(
        id: ChainId,
        channel: ChannelNumber,
        kind: ChainKind,
        frame: &[u8],
        reply_len: usize,
        spare: Option<KBox<Flight>>,
    ) -> Result<Self> {
        let room = u32::try_from(reply_len).map_err(|_| EOVERFLOW)?;
        let head = ChainHead::new(channel, kind, room);
        let sent_len = CHAIN_HEAD_LEN + frame.len();
        let sent = sent_pages(frame.len());
        let pages = Self::fixed_descriptors(frame.len(), reply_len);
        let mut flight = match spare {
            Some(flight) => flight,
            None => KBox::new(
                Flight {
                    mailbox: None,
                    id,
                    kind,
                    owned: KVec::with_capacity(pages, GFP_KERNEL)?,
                    sent,
                    reply_len,
                    held: KVec::new(),
                    readable: KVec::new(),
                    writable: KVec::new(),
                    sg: KVec::new(),
                    request_slots: 0,
                    written: 0,
                    next: None,
                },
                GFP_KERNEL,
            )?,
        };
        flight.mailbox = None;
        flight.id = id;
        flight.kind = kind;
        flight.sent = sent;
        flight.reply_len = reply_len;
        flight.request_slots = 0;
        flight.written = 0;
        flight.next = None;
        flight.held.clear();
        flight.readable.clear();
        flight.writable.clear();
        flight.sg.clear();
        flight.owned.truncate(pages);
        while flight.owned.len() < pages {
            flight
                .owned
                .push(Page::alloc_page(GFP_KERNEL)?, GFP_KERNEL)?;
        }
        flight.copy_in(0, &head.encode())?;
        flight.copy_in(CHAIN_HEAD_LEN, frame)?;
        for (index, len) in in_pages(sent_len).enumerate() {
            let page = flight.owned[index].as_ptr();
            flight.name(Side::Readable, page, 0, len)?;
        }
        for (index, len) in in_pages(reply_len).enumerate() {
            let page = flight.owned[sent + index].as_ptr();
            flight.name(Side::Writable, page, 0, len)?;
        }
        Ok(Self(flight))
    }

    pub(super) fn fixed_descriptors(frame_len: usize, reply_len: usize) -> usize {
        sent_pages(frame_len) + reply_len.div_ceil(PAGE_SIZE)
    }

    pub fn id(&self) -> ChainId {
        self.0.id
    }

    pub(super) fn kind(&self) -> ChainKind {
        self.0.kind
    }

    pub fn descriptors(&self) -> usize {
        self.0.readable.len() + self.0.writable.len()
    }

    pub fn data(&mut self, part: &Part) -> Result {
        if part.is_empty() {
            return Ok(());
        }
        if part.counted() {
            return self.hold(Side::Readable, part);
        }
        let page = Page::alloc_page(GFP_KERNEL)?;
        part.map(|bytes| {
            // SAFETY: `map` maps the bytes of the part for the call, and they
            // fit a page.
            unsafe { page.write_raw(bytes, 0, part.len()) }
        })?;
        let named = page.as_ptr();
        self.0.owned.push(page, GFP_KERNEL)?;
        self.0.name(Side::Readable, named, 0, part.len())
    }

    pub fn read_into(&mut self, part: &Part) -> Result {
        if !part.counted() {
            return Err(EINVAL);
        }
        if part.is_empty() {
            return Ok(());
        }
        self.hold(Side::Writable, part)
    }

    fn hold(&mut self, side: Side, part: &Part) -> Result {
        let (page, offset) = part.page_of();
        self.0.held.reserve(1, GFP_KERNEL)?;
        self.0.name(side, page, offset, part.len())?;
        // SAFETY: the part is counted.
        let held = unsafe { part.reference() };
        self.0.held.push_within_capacity(held).map_err(|_| ENOMEM)
    }
}

fn sent_pages(frame_len: usize) -> usize {
    (CHAIN_HEAD_LEN + frame_len).div_ceil(PAGE_SIZE)
}

fn in_pages(len: usize) -> impl Iterator<Item = usize> {
    (0..len.div_ceil(PAGE_SIZE)).map(move |index| (len - index * PAGE_SIZE).min(PAGE_SIZE))
}

pub enum DirectOutcome {
    Handled,
    Defer(Returned),
}

pub trait DirectReturn: Send + Sync {
    fn try_complete(&self, returned: Returned) -> DirectOutcome;

    fn on_deferred(&self) {}
}

pub(super) struct Uncounted {
    pub(super) close: Option<Chain>,
    pub(super) wake: Option<Arc<dyn DirectReturn>>,
}

pub enum Next {
    Returned(Returned),
    Closed,
}

pub struct Returned {
    flight: ManuallyDrop<KBox<Flight>>,
    mailbox: ManuallyDrop<Arc<Mailbox>>,
}

impl Returned {
    fn new(flight: KBox<Flight>, mailbox: Arc<Mailbox>) -> Self {
        Self {
            flight: ManuallyDrop::new(flight),
            mailbox: ManuallyDrop::new(mailbox),
        }
    }

    fn into_flight(mut self) -> KBox<Flight> {
        // SAFETY: `self` is forgotten immediately after taking both fields once.
        let (flight, mailbox) = unsafe {
            (
                ManuallyDrop::take(&mut self.flight),
                ManuallyDrop::take(&mut self.mailbox),
            )
        };
        core::mem::forget(self);
        drop(mailbox);
        flight
    }

    pub fn id(&self) -> ChainId {
        self.flight.id
    }

    pub fn listens(&self) -> bool {
        self.flight.kind == ChainKind::Listen
    }

    pub fn written(&self) -> usize {
        self.flight.written as usize
    }

    pub fn data_area_len(&self) -> usize {
        let writable: usize = self.flight.writable.iter().map(|named| named.len).sum();
        writable - self.flight.reply_len
    }

    pub fn reply(&self) -> Reply<'_> {
        Reply {
            flight: &self.flight,
            at: Cell::new(0),
            end: self.written().min(self.flight.reply_len),
        }
    }
}

impl Drop for Returned {
    fn drop(&mut self) {
        // SAFETY: `Drop` runs at most once, and `into_flight` forgets `self`.
        let (mut flight, mailbox) = unsafe {
            (
                ManuallyDrop::take(&mut self.flight),
                ManuallyDrop::take(&mut self.mailbox),
            )
        };
        if flight.kind == ChainKind::Frame {
            let keep = flight.fixed_pages();
            flight.held.clear();
            flight.owned.truncate(keep);
            mailbox.recycle(flight);
        }
    }
}

pub struct Reply<'a> {
    flight: &'a Flight,
    at: Cell<usize>,
    end: usize,
}

impl Reply<'_> {
    pub fn consumed(&self) -> usize {
        self.at.get()
    }

    pub fn is_empty(&self) -> bool {
        self.at.get() == self.end
    }

    fn advance(&self, len: usize) -> Result<usize> {
        self.at
            .get()
            .checked_add(len)
            .filter(|&end| end <= self.end)
            .ok_or(EPIPE)
    }
}

impl Source for Reply<'_> {
    fn receive_exact(&self, buf: &mut [u8]) -> Result {
        let end = self.advance(buf.len())?;
        self.flight.copy_out(self.at.get(), buf)?;
        self.at.set(end);
        Ok(())
    }

    fn discard(&self, len: usize) -> Result {
        let end = self.advance(len)?;
        self.at.set(end);
        Ok(())
    }
}

#[pin_data]
pub(super) struct Mailbox {
    number: ChannelNumber,
    window: Option<Arc<ShmWindow>>,
    in_flight_slots: Atomic<usize>,
    shut: Atomic<bool>,
    #[pin]
    post: Mutex<Post>,
    #[pin]
    changed: CondVar,
    #[pin]
    room_turn: CondVar,
}

struct ReturnedQueue {
    head: Option<KBox<Flight>>,
    tail: Option<NonNull<Flight>>,
}

// SAFETY: `ReturnedQueue` exclusively owns every `Flight` in the list,
// `Flight` is `Send`, and `tail` only points to the last node owned by `head`.
unsafe impl Send for ReturnedQueue {}

impl ReturnedQueue {
    fn new() -> Self {
        Self {
            head: None,
            tail: None,
        }
    }

    fn push(&mut self, mut flight: KBox<Flight>) {
        flight.next = None;
        let next: &mut Flight = match self.tail {
            Some(mut tail) => {
                // SAFETY: `tail` points to the last `Flight` owned by
                // `self.head`, and `&mut self` grants exclusive access.
                unsafe { tail.as_mut() }.next.insert(flight)
            }
            None => self.head.insert(flight),
        };
        self.tail = Some(NonNull::from(next));
    }

    fn is_empty(&self) -> bool {
        self.head.is_none()
    }

    fn pop(&mut self) -> Option<KBox<Flight>> {
        let mut flight = self.head.take()?;
        self.head = flight.next.take();
        match self.head.as_deref_mut() {
            None => self.tail = None,
            Some(head) if head.next.is_none() => {
                self.tail = Some(NonNull::from(head));
            }
            Some(_) => {}
        }
        Some(flight)
    }
}

impl Drop for ReturnedQueue {
    fn drop(&mut self) {
        self.tail = None;
        let mut next = self.head.take();
        while let Some(mut flight) = next {
            next = flight.next.take();
        }
    }
}

struct Post {
    returned: ReturnedQueue,
    spare: Option<KBox<Flight>>,
    direct: Option<Arc<dyn DirectReturn>>,
    in_flight: usize,
    opened: bool,
    built: u64,
    shut: bool,
    close: Option<Chain>,
    closed: bool,
}

impl Post {
    fn admit(&self, kind: ChainKind) -> Result {
        if self.shut && kind != ChainKind::Close {
            return Err(crate::errno::enotconn());
        }
        Ok(())
    }

    fn due(&mut self) -> Option<Chain> {
        if self.shut && (self.opened || self.in_flight == 0) {
            self.close.take()
        } else {
            None
        }
    }

    fn is_done(&self) -> bool {
        self.shut && self.in_flight == 0
    }

    fn take_direct_if_done(&mut self) -> Option<Arc<dyn DirectReturn>> {
        self.is_done().then(|| self.direct.take()).flatten()
    }

    fn has_ready(&self) -> bool {
        !self.returned.is_empty() || self.is_done()
    }
}

impl Mailbox {
    pub(super) fn new(number: ChannelNumber, window: Option<Arc<ShmWindow>>) -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                number,
                window,
                in_flight_slots: Atomic::new(0),
                shut: Atomic::new(false),
                post <- new_mutex!(Post {
                    returned: ReturnedQueue::new(),
                    spare: None,
                    direct: None,
                    in_flight: 0,
                    opened: false,
                    built: 0,
                    shut: false,
                    close: None,
                    closed: false,
                }, "voidport::mailbox"),
                changed <- new_condvar!("voidport::returned"),
                room_turn <- new_condvar!("voidport::room_turn"),
            }),
            GFP_KERNEL,
        )
    }

    pub(super) fn acquire_request_slots(&self, slots: usize) {
        self.in_flight_slots.fetch_add(slots, Release);
    }

    pub(super) fn release_request_slots(&self, slots: usize) {
        self.in_flight_slots.fetch_sub(slots, Release);
    }

    pub(super) fn in_flight_slots(&self) -> usize {
        self.in_flight_slots.load(Acquire)
    }

    pub(super) fn is_shut(&self) -> bool {
        self.shut.load(Acquire)
    }

    pub(super) fn wait_room_turn<T>(&self, guard: &mut MutexGuard<'_, T>, wait: Wait) -> bool {
        match wait {
            Wait::Interruptible => self.room_turn.wait_interruptible(guard),
            Wait::Always => {
                self.room_turn.wait(guard);
                false
            }
        }
    }

    pub(super) fn wake_one_room_waiter(&self) {
        self.room_turn.notify_one();
    }

    pub(super) fn wake_all_room_waiters(&self) {
        self.room_turn.notify_all();
    }

    fn pop_ready(self: &Arc<Self>, post: &mut Post) -> Option<Next> {
        if let Some(flight) = post.returned.pop() {
            return Some(Next::Returned(Returned::new(flight, self.clone())));
        }
        post.is_done().then_some(Next::Closed)
    }

    pub(super) fn next_chain(&self, kind: ChainKind) -> (ChainId, Option<KBox<Flight>>) {
        let mut post = self.post.lock();
        post.built += 1;
        let spare = (kind == ChainKind::Frame)
            .then(|| post.spare.take())
            .flatten();
        (ChainId(post.built), spare)
    }

    fn recycle(&self, flight: KBox<Flight>) {
        let dropped = {
            let mut post = self.post.lock();
            if post.shut || post.spare.is_some() {
                Some(flight)
            } else {
                post.spare = Some(flight);
                None
            }
        };
        drop(dropped);
    }

    pub(super) fn set_direct(&self, direct: Arc<dyn DirectReturn>) {
        let mut post = self.post.lock();
        let replaced = if post.is_done() {
            Some(direct)
        } else {
            post.direct.replace(direct)
        };
        drop(post);
        drop(replaced);
    }

    pub(super) fn keep_close(&self, close: Chain) {
        self.post.lock().close = Some(close);
    }

    pub(super) fn admit(&self, kind: ChainKind) -> Result {
        self.post.lock().admit(kind)
    }

    pub(super) fn count(&self, chain: &Chain) -> Result {
        if chain.0.closes() {
            return Ok(());
        }
        let mut post = self.post.lock();
        post.admit(chain.0.kind)?;
        post.in_flight += 1;
        Ok(())
    }

    pub(super) fn uncount(&self, flight: &Flight) -> Uncounted {
        if flight.closes() {
            return Uncounted {
                close: None,
                wake: None,
            };
        }
        let mut post = self.post.lock();
        post.in_flight -= 1;
        let wake = post.take_direct_if_done();
        let close = post.due();
        drop(post);
        self.changed.notify_all();
        Uncounted { close, wake }
    }

    pub(super) fn deliver(self: &Arc<Self>, flight: KBox<Flight>) -> Option<Chain> {
        if flight.closes() {
            let mut post = self.post.lock();
            post.closed = true;
            if let Some(window) = &self.window {
                window.release_parked(self.number);
            }
            drop(post);
            return None;
        }
        let direct = {
            let mut post = self.post.lock();
            post.opened = true;
            match (flight.kind, post.shut, post.direct.as_ref()) {
                (ChainKind::Frame, false, Some(direct)) => direct.clone(),
                _ => {
                    post.in_flight -= 1;
                    let unread = if flight.resets() {
                        Some(flight)
                    } else {
                        post.returned.push(flight);
                        None
                    };
                    let wake = post
                        .take_direct_if_done()
                        .or_else(|| unread.is_none().then(|| post.direct.clone()).flatten());
                    let due = post.due();
                    drop(post);
                    drop(unread);
                    self.changed.notify_all();
                    if let Some(wake) = wake {
                        wake.on_deferred();
                    }
                    return due;
                }
            }
        };
        let outcome = direct.try_complete(Returned::new(flight, self.clone()));
        let mut post = self.post.lock();
        post.in_flight -= 1;
        let deferred = match outcome {
            DirectOutcome::Handled => false,
            DirectOutcome::Defer(returned) => {
                post.returned.push(returned.into_flight());
                true
            }
        };
        let notify = deferred || post.is_done();
        let wake = post
            .take_direct_if_done()
            .or_else(|| deferred.then(|| post.direct.clone()).flatten());
        let due = post.due();
        drop(post);
        drop(direct);
        if notify {
            self.changed.notify_all();
        }
        if let Some(wake) = wake {
            wake.on_deferred();
        }
        due
    }

    pub(super) fn window(self: &Arc<Self>) -> Option<ChannelWindow> {
        self.window
            .as_ref()
            .map(|_| ChannelWindow::new(self.clone()))
    }

    pub(super) fn window_has(&self, extent: &WindowExtent) -> bool {
        self.window.as_ref().is_some_and(|window| extent.of(window))
    }

    pub(super) fn park(&self, extent: WindowExtent) {
        let post = self.post.lock();
        extent.park(self.number, post.closed);
        drop(post);
    }

    pub(super) fn shut(&self) -> Option<Chain> {
        let mut post = self.post.lock();
        post.shut = true;
        self.shut.store(true, Release);
        let direct = post.take_direct_if_done();
        let spare = post.spare.take();
        let due = post.due();
        drop(post);
        drop(spare);
        self.changed.notify_all();
        if let Some(direct) = direct {
            direct.on_deferred();
        }
        due
    }

    pub(super) fn has_pending_or_closed(&self) -> bool {
        self.post.lock().has_ready()
    }

    pub(super) fn try_next(self: &Arc<Self>) -> Option<Next> {
        let mut post = self.post.lock();
        self.pop_ready(&mut post)
    }

    pub(super) fn wait_idle(&self) -> Result {
        let mut post = self.post.lock();
        while post.in_flight != 0 {
            if self.changed.wait_interruptible(&mut post) {
                return Err(ERESTARTSYS);
            }
        }
        Ok(())
    }

    pub(super) fn next(self: &Arc<Self>, wait: Wait) -> Result<Next> {
        let mut post = self.post.lock();
        let mut signalled = false;
        loop {
            if let Some(next) = self.pop_ready(&mut post) {
                return Ok(next);
            }
            match wait {
                Wait::Interruptible => {
                    if self.changed.wait_interruptible(&mut post) {
                        return Err(ERESTARTSYS);
                    }
                }
                Wait::Always if !signalled => {
                    signalled = self.changed.wait_interruptible(&mut post);
                }
                Wait::Always => self.changed.wait(&mut post),
            }
        }
    }
}
