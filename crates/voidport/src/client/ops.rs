use rustix::fs::OFlags;
use rustix::io::Errno;
use voidport_memory::{Attempt, Buffer, Reserved};
use voidport_proto::attr::{Attr, Timespec};
use voidport_proto::error::FramingError;
use voidport_proto::length::wire_len;
use voidport_proto::ops::dir::{
    DirCursor, LinkRequest, LinkResponse, MkdirRequest, MkdirResponse, MknodRequest, MknodResponse,
    ReaddirplusRequest, ReaddirplusResponse, RenameRequest, RenameResponse, RmdirRequest,
    RmdirResponse, SymlinkRequest, SymlinkResponse, UnlinkRequest, UnlinkResponse,
    listing_reply_bound,
};
use voidport_proto::ops::file::{
    CreateRequest, CreateResponse, FileLock, FlushRequest, FlushResponse, FsyncRequest,
    FsyncResponse, GetlkRequest, GetlkResponse, LockDomain, OpenRequest, OpenResponse, ReadInto,
    ReadRequest, ReadResponse, ReleaseRequest, ReleaseResponse, SetlkRequest, SetlkResponse,
    WriteRequest, WriteResponse, fsync_flags, lock_type, release_flags, setlk_flags, write_flags,
};
use voidport_proto::ops::node::{
    GetattrRequest, GetattrResponse, LookedUp, LookupRequest, LookupResponse, ReadlinkRequest,
    ReadlinkResponse, SetattrRequest, SetattrResponse, StatfsRequest, StatfsResponse,
    getattr_flags, setattr_valid,
};
use voidport_proto::ops::recall::{
    self, Grants, RecalledRequest, RecalledResponse, RelinquishRequest, RelinquishResponse,
    RenewRequest, RenewResponse,
};
use voidport_proto::ops::subscribe::{
    SubscribeRequest, SubscribeResponse, UnsubscribeRequest, UnsubscribeResponse,
};
use voidport_proto::ops::xattr::{
    GetxattrRequest, GetxattrResponse, ListxattrRequest, ListxattrResponse, RemovexattrRequest,
    RemovexattrResponse, SetxattrRequest, SetxattrResponse, XattrNameIter,
};
use zerocopy::byteorder::little_endian::{U32, U64};

use voidport_proto::message::ResponseBody;
use voidport_proto::opcode::Opcode;
use voidport_proto::piece::Closing;
use voidport_session::Window;
use voidport_session::ahead::Read;
use voidport_session::interrupt;
use voidport_session::replay::OpenFlags;
use voidport_session::window::Granted;

use super::connection::parked::ParkedReply;
use super::connection::{
    Answer, Connection, Entries, Forget, Nothing, Overflow, Payload, Tail, Unread,
};
use super::counts;
use super::exchange::Reply;
use super::pool::{Acknowledged, Counted};
use super::{
    Caller, Client, Data, Entry, EntrySink, Interrupted, Origin, Outgoing, Pages, errno_of,
    interpret,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Streamed {
    pub exhausted: bool,
    pub failed: Option<Errno>,
}

impl Streamed {
    pub(super) const MORE: Self = Self {
        exhausted: false,
        failed: None,
    };

    pub(super) fn of(closing: Closing) -> Self {
        Self {
            exhausted: closing.exhausted,
            failed: (closing.status != 0).then(|| errno_of(closing.status)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ReadMode {
    Plain,
    Ahead,
}

impl ReadMode {
    fn request(self, at: Placement, size: u32, into: ReadInto) -> ReadRequest {
        let request = ReadRequest::new(at.handle, at.offset, size, into);
        match self {
            Self::Plain => request,
            Self::Ahead => request.with_read_ahead(),
        }
    }

    fn overflow(self) -> Overflow {
        match self {
            Self::Plain => Overflow::Fault,
            Self::Ahead => Overflow::Park,
        }
    }
}

pub(super) enum ReadReply {
    Closed(Streamed),
    Parked(ParkedReply),
}

impl ReadReply {
    fn streamed(self) -> Streamed {
        match self {
            Self::Closed(streamed) => streamed,
            Self::Parked(_) => Streamed::MORE,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NewFile<'a> {
    pub parent: u64,
    pub name: &'a [u8],
    pub flags: u32,
    pub mode: u32,
    pub umask: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placement {
    pub node_id: u64,
    pub handle: u64,
    pub offset: u64,
}

pub struct Listing {
    pub sink: Box<dyn EntrySink>,
    pub accepted: Reserved<u64>,
    pub generation: Option<u64>,
    pub outcome: Result<bool, Errno>,
}

impl std::fmt::Debug for Listing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Listing")
            .field("accepted", &self.accepted)
            .field("generation", &self.generation)
            .field("outcome", &self.outcome)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub(crate) struct Settled {
    lookups: Reserved<u64>,
    accepted: usize,
    pub outcome: Result<bool, Errno>,
}

impl Settled {
    fn failed(outcome: Result<bool, Errno>) -> Self {
        Self {
            lookups: Reserved::default(),
            accepted: 0,
            outcome,
        }
    }

    pub(crate) fn give_back(&self) -> &[u64] {
        &self.lookups[self.accepted..]
    }

    pub(crate) fn into_accepted(mut self) -> Reserved<u64> {
        self.lookups.truncate(self.accepted);
        self.lookups
    }
}

pub(crate) fn settle(
    sink: &mut dyn EntrySink,
    entries: &Entries,
    lookups: Reserved<u64>,
    streamed: Result<Streamed, Errno>,
) -> Settled {
    match streamed {
        Ok(Streamed {
            exhausted,
            failed: None,
        }) => {
            let accepted = entries
                .listed()
                .iter()
                .take_while(|listed| !sink.offer(listed))
                .count();
            Settled {
                lookups,
                accepted,
                outcome: Ok(exhausted),
            }
        }
        Ok(Streamed {
            failed: Some(errno),
            ..
        })
        | Err(errno) => Settled {
            lookups,
            accepted: 0,
            outcome: Err(errno),
        },
    }
}

fn streamed<R: ResponseBody>(connection: &Connection, answer: &Answer) -> Result<Streamed, Errno> {
    interpret::<R, ()>(connection, &answer.frame, |_, _| Ok(()))?;
    answer.closing().map(Streamed::of).ok_or(Errno::IO)
}

pub(super) fn read_outcome(answered: Result<Reply, Errno>) -> Result<ReadReply, Errno> {
    let Reply::Answered(connection, answer) = answered? else {
        return Err(Errno::IO);
    };
    interpret::<ReadResponse, ()>(&connection, &answer.frame, |_, _| Ok(()))?;
    match answer.tail {
        Tail::Closed(closing) => Ok(ReadReply::Closed(Streamed::of(closing))),
        Tail::Parked(stream) => Ok(ReadReply::Parked(stream)),
        Tail::Nothing => Err(Errno::IO),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TimeChange {
    Now,
    At(Timespec),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct AttrChange {
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub size: Option<u64>,
    pub atime: Option<TimeChange>,
    pub mtime: Option<TimeChange>,
    pub ctime: Option<Timespec>,
    pub handle: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockKind {
    Read,
    Write,
    Unlock,
}

impl LockKind {
    #[must_use]
    pub(crate) fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            lock_type::READ => Some(Self::Read),
            lock_type::WRITE => Some(Self::Write),
            lock_type::UNLOCK => Some(Self::Unlock),
            _ => None,
        }
    }

    #[must_use]
    pub(crate) fn as_raw(self) -> u32 {
        match self {
            Self::Read => lock_type::READ,
            Self::Write => lock_type::WRITE,
            Self::Unlock => lock_type::UNLOCK,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lock {
    pub start: u64,
    pub end: u64,
    pub owner: u64,
    pub pid: u32,
    pub kind: LockKind,
}

impl Lock {
    fn wire(self) -> FileLock {
        FileLock {
            start: U64::new(self.start),
            end: U64::new(self.end),
            owner: U64::new(self.owner),
            pid: U32::new(self.pid),
            lock_type: U32::new(self.kind.as_raw()),
        }
    }

    fn of(lock: &FileLock) -> Option<Self> {
        Some(Self {
            start: lock.start.get(),
            end: lock.end.get(),
            owner: lock.owner.get(),
            pid: lock.pid.get(),
            kind: LockKind::from_raw(lock.lock_type.get())?,
        })
    }
}

#[derive(Debug)]
pub(crate) struct XattrValue {
    pub size: u32,
    pub value: Buffer,
}

#[derive(Debug)]
pub(crate) struct XattrNames {
    pub size: u32,
    pub list: Reserved<u8>,
}

impl XattrNames {
    fn of(size: u32, payload: &[u8], attempt: &Attempt<'_>) -> Result<Self, Unread> {
        let names = || XattrNameIter::new(payload).map(|item| item.map(|item| item.tail));
        let len = names().try_fold(0, |len, name| Ok::<_, FramingError>(len + name?.len() + 1))?;
        let mut list = attempt.reserved(len)?;
        for name in names() {
            list.extend_from_slice(name?);
            list.push(0);
        }
        Ok(Self { size, list })
    }
}

fn open_flags(flags: u32) -> OpenFlags {
    let flags = OFlags::from_bits_retain(flags);
    [
        (OFlags::CREATE, OpenFlags::CREATE),
        (OFlags::EXCL, OpenFlags::EXCLUSIVE),
        (OFlags::TRUNC, OpenFlags::TRUNCATE),
        (OFlags::APPEND, OpenFlags::APPEND),
    ]
    .into_iter()
    .filter(|(guest, _)| flags.contains(*guest))
    .fold(OpenFlags::NONE, |named, (_, flag)| named.union(flag))
}

impl Client {
    pub async fn lookup(
        &self,
        origin: Origin<'_>,
        parent: u64,
        name: &[u8],
    ) -> Result<recall::Granted<Entry>, Errno> {
        let body = LookupRequest {
            name_len: U32::new(length(name)?),
        };
        self.call::<_, LookupResponse, _, counts::Lookup>(
            origin,
            parent,
            &body,
            name,
            |body, _, _| match body.looked_up() {
                LookedUp::Entry(entry) => Ok(recall::Granted {
                    value: Entry::of(entry),
                    grants: Grants::from_wire(body.grants),
                }),
                LookedUp::Absent => Err(Unread::Framing(FramingError::InvalidEntryNodeId)),
            },
        )
        .await
    }

    pub async fn forget(&self, caller: Caller, node_id: u64, nlookup: u64) {
        self.forget_now(Forget {
            caller,
            node_id,
            nlookup,
        })
        .await;
    }

    pub async fn forget_on(&self, caller: Caller, generation: u64, node_id: u64, nlookup: u64) {
        let forget = Forget {
            caller,
            node_id,
            nlookup,
        };
        self.forget_within(generation, &[forget]).await;
    }

    pub(crate) async fn forget_each_on(&self, caller: Caller, generation: u64, nodes: &[u64]) {
        if let Some(pool) = self.serving(generation) {
            pool.forget_each(caller, nodes).await;
        }
    }

    pub async fn getattr(
        &self,
        origin: Origin<'_>,
        node_id: u64,
        handle: Option<u64>,
    ) -> Result<recall::Granted<Attr>, Errno> {
        let body = GetattrRequest {
            handle: U64::new(handle.unwrap_or_default()),
            flags: U32::new(if handle.is_some() {
                getattr_flags::HANDLE
            } else {
                0
            }),
            reserved: U32::ZERO,
        };
        self.call::<_, GetattrResponse, _, counts::Nothing>(
            origin,
            node_id,
            &body,
            &[],
            |body, _, _| {
                Ok(recall::Granted {
                    value: body.attr,
                    grants: Grants::from_wire(body.grants),
                })
            },
        )
        .await
    }

    pub(crate) async fn setattr(
        &self,
        origin: Origin<'_>,
        node_id: u64,
        change: AttrChange,
    ) -> Result<Attr, Errno> {
        let mut valid = 0;
        let mut set = |bit: u32| valid |= bit;
        if change.mode.is_some() {
            set(setattr_valid::MODE);
        }
        if change.uid.is_some() {
            set(setattr_valid::UID);
        }
        if change.gid.is_some() {
            set(setattr_valid::GID);
        }
        if change.size.is_some() {
            set(setattr_valid::SIZE);
        }
        if change.ctime.is_some() {
            set(setattr_valid::CTIME);
        }
        if change.handle.is_some() {
            set(setattr_valid::HANDLE);
        }
        match change.atime {
            Some(TimeChange::Now) => set(setattr_valid::ATIME_NOW),
            Some(TimeChange::At(_)) => set(setattr_valid::ATIME),
            None => {}
        }
        match change.mtime {
            Some(TimeChange::Now) => set(setattr_valid::MTIME_NOW),
            Some(TimeChange::At(_)) => set(setattr_valid::MTIME),
            None => {}
        }

        let body = SetattrRequest {
            valid: U32::new(valid),
            reserved: U32::ZERO,
            handle: U64::new(change.handle.unwrap_or_default()),
            size: U64::new(change.size.unwrap_or_default()),
            mode: U32::new(change.mode.unwrap_or_default()),
            uid: U32::new(change.uid.unwrap_or_default()),
            gid: U32::new(change.gid.unwrap_or_default()),
            reserved2: U32::ZERO,
            atime: instant(change.atime),
            mtime: instant(change.mtime),
            ctime: change.ctime.unwrap_or_else(|| Timespec::new(0, 0)),
        };
        let request = Outgoing {
            node_id,
            open: OpenFlags::NONE,
            body: &body,
            payload: &[],
            data: Payload::Empty,
            overflow: Overflow::Fault,
        };
        self.call_on::<_, SetattrResponse, _, counts::Nothing>(origin, &request, |body, _, _| {
            Ok(body.attr)
        })
        .await
        .map(|(attr, _)| attr)
    }

    pub(crate) async fn readlink(&self, origin: Origin<'_>, node_id: u64) -> Result<Buffer, Errno> {
        self.call::<_, ReadlinkResponse, _, counts::Nothing>(
            origin,
            node_id,
            &ReadlinkRequest {},
            &[],
            |_, payload, attempt| Ok(attempt.copied(payload)?),
        )
        .await
    }

    pub(crate) async fn symlink(
        &self,
        origin: Origin<'_>,
        parent: u64,
        name: &[u8],
        target: &[u8],
    ) -> Result<Entry, Errno> {
        let body = SymlinkRequest {
            name_len: U32::new(length(name)?),
            target_len: U32::new(length(target)?),
        };
        let payload = self.memory.concatenated(&[name, target]).await;
        self.call::<_, SymlinkResponse, _, counts::Lookup>(
            origin,
            parent,
            &body,
            &payload,
            |body, _, _| Ok(Entry::of(&body.entry)),
        )
        .await
    }

    pub async fn mkdir(
        &self,
        origin: Origin<'_>,
        parent: u64,
        name: &[u8],
        mode: u32,
        umask: u32,
    ) -> Result<Entry, Errno> {
        let body = MkdirRequest {
            mode: U32::new(mode),
            umask: U32::new(umask),
            name_len: U32::new(length(name)?),
            reserved: U32::ZERO,
        };
        self.call::<_, MkdirResponse, _, counts::Lookup>(
            origin,
            parent,
            &body,
            name,
            |body, _, _| Ok(Entry::of(&body.entry)),
        )
        .await
    }

    pub(crate) async fn mknod(
        &self,
        origin: Origin<'_>,
        parent: u64,
        name: &[u8],
        mode: u32,
        umask: u32,
        rdev: u32,
    ) -> Result<Entry, Errno> {
        let body = MknodRequest {
            mode: U32::new(mode),
            umask: U32::new(umask),
            rdev: U32::new(rdev),
            name_len: U32::new(length(name)?),
        };
        self.call::<_, MknodResponse, _, counts::Lookup>(
            origin,
            parent,
            &body,
            name,
            |body, _, _| Ok(Entry::of(&body.entry)),
        )
        .await
    }

    pub(crate) async fn unlink(
        &self,
        origin: Origin<'_>,
        parent: u64,
        name: &[u8],
    ) -> Result<(), Errno> {
        let body = UnlinkRequest {
            name_len: U32::new(length(name)?),
        };
        self.call::<_, UnlinkResponse, _, counts::Nothing>(
            origin,
            parent,
            &body,
            name,
            |_, _, _| Ok(()),
        )
        .await
    }

    pub(crate) async fn rmdir(
        &self,
        origin: Origin<'_>,
        parent: u64,
        name: &[u8],
    ) -> Result<(), Errno> {
        let body = RmdirRequest {
            name_len: U32::new(length(name)?),
        };
        self.call::<_, RmdirResponse, _, counts::Nothing>(origin, parent, &body, name, |_, _, _| {
            Ok(())
        })
        .await
    }

    pub(crate) async fn rename(
        &self,
        origin: Origin<'_>,
        parent: u64,
        name: &[u8],
        new_parent: u64,
        new_name: &[u8],
        flags: u32,
    ) -> Result<(), Errno> {
        let body = RenameRequest {
            new_parent_node_id: U64::new(new_parent),
            flags: U32::new(flags),
            old_name_len: U32::new(length(name)?),
            new_name_len: U32::new(length(new_name)?),
            reserved: U32::ZERO,
        };
        let payload = self.memory.concatenated(&[name, new_name]).await;
        self.call::<_, RenameResponse, _, counts::Nothing>(
            origin,
            parent,
            &body,
            &payload,
            |_, _, _| Ok(()),
        )
        .await
    }

    pub(crate) async fn link(
        &self,
        origin: Origin<'_>,
        target: u64,
        parent: u64,
        name: &[u8],
    ) -> Result<Entry, Errno> {
        let body = LinkRequest {
            target_node_id: U64::new(target),
            name_len: U32::new(length(name)?),
            reserved: U32::ZERO,
        };
        self.call::<_, LinkResponse, _, counts::Lookup>(
            origin,
            parent,
            &body,
            name,
            |body, _, _| Ok(Entry::of(&body.entry)),
        )
        .await
    }

    pub async fn open(&self, origin: Origin<'_>, node_id: u64, flags: u32) -> Result<u64, Errno> {
        self.open_request(origin, node_id, flags)
            .await
            .map(|(handle, _)| handle)
    }

    pub async fn open_file(
        &self,
        origin: Origin<'_>,
        node_id: u64,
        flags: u32,
    ) -> Result<(u64, Pages), Errno> {
        self.open_request(origin, node_id, flags).await
    }

    async fn open_request(
        &self,
        origin: Origin<'_>,
        node_id: u64,
        flags: u32,
    ) -> Result<(u64, Pages), Errno> {
        let body = OpenRequest {
            flags: U32::new(flags),
            reserved: U32::ZERO,
        };
        let request = Outgoing {
            node_id,
            open: open_flags(flags),
            body: &body,
            payload: &[],
            data: Payload::Empty,
            overflow: Overflow::Fault,
        };
        self.call_on::<_, OpenResponse, _, counts::Handle>(origin, &request, |body, _, _| {
            Ok((body.handle.get(), Pages::of(body.flags.get())))
        })
        .await
        .map(|(opened, _)| opened)
    }

    pub(crate) async fn create(
        &self,
        origin: Origin<'_>,
        file: NewFile<'_>,
    ) -> Result<(Entry, u64, Pages), Errno> {
        let body = CreateRequest {
            flags: U32::new(file.flags),
            mode: U32::new(file.mode),
            umask: U32::new(file.umask),
            name_len: U32::new(length(file.name)?),
        };
        let request = Outgoing {
            node_id: file.parent,
            open: OpenFlags::NONE,
            body: &body,
            payload: file.name,
            data: Payload::Empty,
            overflow: Overflow::Fault,
        };
        self.call_on::<_, CreateResponse, _, counts::LookupAndHandle>(
            origin,
            &request,
            |body, _, _| {
                Ok((
                    Entry::of(&body.entry),
                    body.handle.get(),
                    Pages::of(body.flags.get()),
                ))
            },
        )
        .await
        .map(|(created, _)| created)
    }

    pub async fn read(
        &self,
        origin: Origin<'_>,
        node_id: u64,
        handle: u64,
        offset: u64,
        mut data: Data,
        into: ReadInto,
    ) -> Result<(Data, Result<Streamed, Errno>), Interrupted> {
        data.begin();
        let at = Placement {
            node_id,
            handle,
            offset,
        };
        let len = data.remaining() as u64;
        match self.streams.read(at, len) {
            Read::Plain { ended } => {
                drop(ended);
                self.read_plain(origin, at, into, data).await
            }
            Read::Start if self.memory.parked() > 0 => {
                self.streams.give_back(at, None);
                self.read_plain(origin, at, into, data).await
            }
            Read::Start => {
                self.start_stream(origin, self.streams.returning(at), into, data)
                    .await
            }
            Read::Take(stream) => {
                self.take(origin, self.streams.returning(at), stream, into, data)
                    .await
            }
        }
    }

    pub(super) async fn read_plain(
        &self,
        origin: Origin<'_>,
        at: Placement,
        into: ReadInto,
        data: Data,
    ) -> Result<(Data, Result<Streamed, Errno>), Interrupted> {
        let (data, answered) = self
            .read_request(origin, at, ReadMode::Plain, into, data)
            .await?;
        Ok((data, read_outcome(answered).map(ReadReply::streamed)))
    }

    pub(super) async fn read_request(
        &self,
        origin: Origin<'_>,
        at: Placement,
        mode: ReadMode,
        into: ReadInto,
        data: Data,
    ) -> Result<(Data, Result<Reply, Errno>), Interrupted> {
        let size = u32::try_from(data.remaining()).unwrap_or(u32::MAX);
        let body = mode.request(at, size, into);
        let request = Outgoing {
            node_id: at.node_id,
            open: OpenFlags::NONE,
            body: &body,
            payload: &[],
            data: Payload::Empty,
            overflow: mode.overflow(),
        };
        self.exchange(origin, Opcode::Read, &request, data, 0)
            .await
            .or_hand_over(|_, _, _| Ok(Counted::default()))
    }

    pub async fn write(
        &self,
        origin: Origin<'_>,
        at: Placement,
        data: &[u8],
        strip_privileged: bool,
    ) -> Result<u32, Errno> {
        let data = if data.is_empty() {
            Payload::Empty
        } else {
            Payload::from(self.memory.copied(data).await)
        };
        self.write_payload(origin, at, data, strip_privileged).await
    }

    pub(crate) async fn write_payload(
        &self,
        origin: Origin<'_>,
        at: Placement,
        data: Payload,
        strip_privileged: bool,
    ) -> Result<u32, Errno> {
        let body = WriteRequest {
            handle: U64::new(at.handle),
            offset: U64::new(at.offset),
            data_len: U32::new(length(&data)?),
            flags: U32::ZERO,
            write_flags: U32::new(if strip_privileged {
                write_flags::PRIVILEGED_STRIP
            } else {
                0
            }),
            reserved: U32::ZERO,
        };
        let request = Outgoing {
            node_id: at.node_id,
            open: OpenFlags::NONE,
            body: &body,
            payload: &[],
            data,
            overflow: Overflow::Fault,
        };
        let (Nothing, answered) = self
            .exchange(
                origin,
                Opcode::Write,
                &request,
                Nothing,
                super::kept_bound::<WriteResponse>(),
            )
            .await
            .or_hand_over(|_, _, _| Ok(Counted::default()))
            .map_err(|Interrupted| Errno::INTR)?;
        let Reply::Answered(connection, answer) = answered? else {
            return Err(Errno::IO);
        };
        interpret::<WriteResponse, u32>(&connection, &answer.frame, |body, _| {
            Ok(body.written.get())
        })
    }

    pub async fn release(
        &self,
        caller: Caller,
        node_id: u64,
        handle: u64,
        flags: u32,
        lock_owner: Option<u64>,
        flush: bool,
    ) -> Result<(), Errno> {
        let body = release_request(handle, flags, lock_owner, flush);
        self.call_moot::<_, ReleaseResponse>(caller, node_id, &body, &[])
            .await
    }

    pub async fn recalled(&self, caller: Caller, node_id: u64, recall: u64) -> Result<(), Errno> {
        let body = RecalledRequest {
            recall: U64::new(recall),
        };
        self.call_moot::<_, RecalledResponse>(caller, node_id, &body, &[])
            .await
    }

    pub(crate) async fn relinquish(&self, caller: Caller) -> Result<(), Errno> {
        let body = RelinquishRequest {
            reserved: U32::ZERO,
        };
        self.call_moot::<_, RelinquishResponse>(caller, 0, &body, &[])
            .await
    }

    pub async fn renew(&self, caller: Caller) -> Result<Granted, Errno> {
        let body = RenewRequest {
            reserved: U32::ZERO,
        };
        let window = |body: &RenewResponse, _: &[u8], _: &Attempt<'_>| {
            Ok(Window::from_nanos(
                body.window_ns.get(),
                body.period_ns.get(),
            ))
        };
        let request = Outgoing {
            node_id: 0,
            open: OpenFlags::NONE,
            body: &body,
            payload: &[],
            data: Payload::Empty,
            overflow: Overflow::Fault,
        };
        let (window, generation) = self
            .call_on::<_, RenewResponse, _, counts::Nothing>(
                Origin::detached(caller),
                &request,
                window,
            )
            .await?;
        let granted = Granted { window, generation };
        if let Some(pool) = self.serving(generation) {
            pool.renewed(granted.renewal());
        }
        Ok(granted)
    }

    pub async fn flush(
        &self,
        caller: Caller,
        node_id: u64,
        handle: u64,
        lock_owner: u64,
    ) -> Result<(), Errno> {
        let body = FlushRequest {
            handle: U64::new(handle),
            lock_owner: U64::new(lock_owner),
        };
        self.call_moot::<_, FlushResponse>(caller, node_id, &body, &[])
            .await
    }

    pub(crate) async fn fsync(
        &self,
        origin: Origin<'_>,
        node_id: u64,
        handle: u64,
        datasync: bool,
    ) -> Result<(), Errno> {
        let body = FsyncRequest {
            handle: U64::new(handle),
            flags: U32::new(if datasync { fsync_flags::DATASYNC } else { 0 }),
            reserved: U32::ZERO,
        };
        self.call::<_, FsyncResponse, _, counts::Nothing>(origin, node_id, &body, &[], |_, _, _| {
            Ok(())
        })
        .await
    }

    pub async fn statfs(&self, origin: Origin<'_>, node_id: u64) -> Result<StatfsResponse, Errno> {
        self.call::<_, StatfsResponse, _, counts::Nothing>(
            origin,
            node_id,
            &StatfsRequest {},
            &[],
            |body, _, _| Ok(*body),
        )
        .await
    }

    pub async fn readdirplus(
        &self,
        origin: Origin<'_>,
        node_id: u64,
        handle: u64,
        cookie: DirCursor,
        size: u32,
        mut sink: Box<dyn EntrySink>,
    ) -> Listing {
        let body = ReaddirplusRequest {
            handle: U64::new(handle),
            cookie,
            size: U32::new(size),
            reserved: U32::ZERO,
        };
        let piece = self.buffer(Entries::piece_len()).await;
        let request = Outgoing {
            node_id,
            open: OpenFlags::NONE,
            body: &body,
            payload: &[],
            data: Payload::Empty,
            overflow: Overflow::Fault,
        };
        let exchanged = self
            .exchange(
                origin,
                Opcode::Readdirplus,
                &request,
                Entries::new(piece),
                listing_reply_bound(size),
            )
            .await
            .or_hand_over(|entries, _, attempt| {
                Ok(Counted {
                    lookups: entries.lookups(attempt)?,
                    handle: None,
                })
            });
        let Ok((entries, answered)) = exchanged else {
            return Listing {
                sink,
                accepted: Reserved::default(),
                generation: None,
                outcome: Err(Errno::INTR),
            };
        };
        let (generation, settled) = match answered {
            Ok(Reply::Answered(connection, answer)) => {
                let lookups = self.memory.obtain(|attempt| entries.lookups(attempt)).await;
                let streamed = streamed::<ReaddirplusResponse>(&connection, &answer);
                let settled = settle(sink.as_mut(), &entries, lookups, streamed);
                (Some(connection.generation()), settled)
            }
            Ok(Reply::Moot) => (None, Settled::failed(Err(Errno::IO))),
            Err(errno) => (None, Settled::failed(Err(errno))),
        };
        if let Some(generation) = generation {
            self.forget_each_on(origin.caller, generation, settled.give_back())
                .await;
        }
        Listing {
            sink,
            generation,
            outcome: settled.outcome,
            accepted: settled.into_accepted(),
        }
    }

    pub(crate) async fn getxattr(
        &self,
        origin: Origin<'_>,
        node_id: u64,
        name: &[u8],
        size: u32,
    ) -> Result<XattrValue, Errno> {
        let body = GetxattrRequest {
            size: U32::new(size),
            name_len: U32::new(length(name)?),
        };
        self.call::<_, GetxattrResponse, _, counts::Nothing>(
            origin,
            node_id,
            &body,
            name,
            |body, payload, attempt| {
                Ok(XattrValue {
                    size: body.size.get(),
                    value: attempt.copied(payload)?,
                })
            },
        )
        .await
    }

    pub(crate) async fn setxattr(
        &self,
        origin: Origin<'_>,
        node_id: u64,
        name: &[u8],
        value: &[u8],
        flags: u32,
    ) -> Result<(), Errno> {
        let body = SetxattrRequest {
            flags: U32::new(flags),
            name_len: U32::new(length(name)?),
            value_len: U32::new(length(value)?),
            reserved: U32::ZERO,
        };
        let payload = self.memory.concatenated(&[name, value]).await;
        self.call::<_, SetxattrResponse, _, counts::Nothing>(
            origin,
            node_id,
            &body,
            &payload,
            |_, _, _| Ok(()),
        )
        .await
    }

    pub(crate) async fn listxattr(
        &self,
        origin: Origin<'_>,
        node_id: u64,
        size: u32,
    ) -> Result<XattrNames, Errno> {
        let body = ListxattrRequest {
            size: U32::new(size),
            reserved: U32::ZERO,
        };
        self.call::<_, ListxattrResponse, _, counts::Nothing>(
            origin,
            node_id,
            &body,
            &[],
            |body, payload, attempt| XattrNames::of(body.size.get(), payload, attempt),
        )
        .await
    }

    pub(crate) async fn removexattr(
        &self,
        origin: Origin<'_>,
        node_id: u64,
        name: &[u8],
    ) -> Result<(), Errno> {
        let body = RemovexattrRequest {
            name_len: U32::new(length(name)?),
        };
        self.call::<_, RemovexattrResponse, _, counts::Nothing>(
            origin,
            node_id,
            &body,
            name,
            |_, _, _| Ok(()),
        )
        .await
    }

    pub async fn getlk(
        &self,
        origin: Origin<'_>,
        node_id: u64,
        handle: u64,
        lock: Lock,
    ) -> Result<Lock, Errno> {
        let body = GetlkRequest {
            handle: U64::new(handle),
            lock: lock.wire(),
        };
        self.call::<_, GetlkResponse, _, counts::Nothing>(
            origin,
            node_id,
            &body,
            &[],
            |body, _, _| Ok(Lock::of(&body.lock)),
        )
        .await?
        .ok_or(Errno::IO)
    }

    pub async fn place_lock(
        &self,
        origin: Origin<'_>,
        node_id: u64,
        handle: u64,
        lock: Lock,
        wait: bool,
        domain: LockDomain,
    ) -> Result<(), Errno> {
        let waits = if wait { setlk_flags::WAIT } else { 0 };
        let body = SetlkRequest {
            handle: U64::new(handle),
            lock: lock.wire(),
            flags: U32::new(waits | domain.flags()),
            reserved: U32::ZERO,
        };
        let origin = if interrupt::setlk_cut_short(lock.kind.as_raw()) {
            origin
        } else {
            Origin::detached(origin.caller)
        };
        self.call::<_, SetlkResponse, _, counts::Nothing>(origin, node_id, &body, &[], |_, _, _| {
            Ok(())
        })
        .await
    }

    pub async fn subscribe(&self, caller: Caller) -> Result<(), Errno> {
        self.subscribe_on(caller).await.map(|_| ())
    }

    pub(crate) async fn subscribe_on(&self, caller: Caller) -> Result<(u64, u64), Errno> {
        let body = SubscribeRequest {
            reserved: U32::ZERO,
        };
        let since = self.refusals();
        loop {
            let pool = self.connected(since).await?;
            let Ok(connection) = pool.subscription().await else {
                self.moved_on_from(&pool).await;
                continue;
            };
            if let Some(sink) = self.notification_route() {
                connection.route_notifications(sink);
            }
            match pool
                .acknowledged::<SubscribeRequest, SubscribeResponse>(
                    &connection,
                    Opcode::Subscribe,
                    caller,
                    &body,
                )
                .await
            {
                Acknowledged::Replied(answered) => {
                    if answered.is_err() {
                        pool.unsubscribed(&connection);
                    }
                    answered?;
                    return Ok((pool.generation(), connection.id()));
                }
                Acknowledged::Unsent(_request_was_not_written) => {
                    return Err(Errno::IO);
                }
                Acknowledged::Lost => {}
            }
        }
    }

    pub async fn unsubscribe(&self, caller: Caller) -> Result<(), Errno> {
        let body = UnsubscribeRequest {
            reserved: U32::ZERO,
        };
        let Some(pool) = self.current() else {
            return Ok(());
        };
        let Some(connection) = pool.subscribed() else {
            return Ok(());
        };
        let answered = match pool
            .acknowledged::<UnsubscribeRequest, UnsubscribeResponse>(
                &connection,
                Opcode::Unsubscribe,
                caller,
                &body,
            )
            .await
        {
            Acknowledged::Replied(answered) => answered,
            Acknowledged::Unsent(_request_was_not_written) => {
                return Err(Errno::IO);
            }
            Acknowledged::Lost => Ok(()),
        };
        pool.unsubscribed(&connection);
        answered
    }
}

pub(crate) fn release_request(
    handle: u64,
    flags: u32,
    lock_owner: Option<u64>,
    flush: bool,
) -> ReleaseRequest {
    let mut release = 0;
    if flush {
        release |= release_flags::FLUSH;
    }
    if lock_owner.is_some() {
        release |= release_flags::UNLOCK;
    }
    ReleaseRequest {
        handle: U64::new(handle),
        lock_owner: U64::new(lock_owner.unwrap_or_default()),
        flags: U32::new(flags),
        release_flags: U32::new(release),
    }
}

fn length(region: &[u8]) -> Result<u32, Errno> {
    wire_len(region.len()).map_err(|_| Errno::OVERFLOW)
}

fn instant(change: Option<TimeChange>) -> Timespec {
    match change {
        Some(TimeChange::At(time)) => time,
        Some(TimeChange::Now) | None => Timespec::new(0, 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use voidport_proto::opcode::Opcode;
    use voidport_session::replay::{self, Replay};

    #[test]
    fn only_an_open_that_creates_or_truncates_is_a_mutation() {
        let class = |flags: u32| replay::of(Opcode::Open, open_flags(flags));
        assert_eq!(class(0), Replay::Idempotent);
        assert_eq!(
            class(OFlags::RDWR.bits() | OFlags::APPEND.bits()),
            Replay::Idempotent,
            "appending is a property of the handle, not a change to the file"
        );
        for mutating in [OFlags::CREATE, OFlags::EXCL, OFlags::TRUNC] {
            assert_eq!(
                class(OFlags::RDWR.bits() | mutating.bits()),
                Replay::Once,
                "{mutating:?} makes an open a mutation"
            );
        }
    }

    #[test]
    fn a_release_that_names_a_lock_owner_unlocks_the_locks_of_that_owner() {
        let unlocking = release_request(7, 0, Some(9), false);
        assert_eq!(unlocking.release_flags.get(), release_flags::UNLOCK);
        assert_eq!(unlocking.lock_owner.get(), 9);

        let plain = release_request(7, 0, None, true);
        assert_eq!(
            plain.release_flags.get(),
            release_flags::FLUSH,
            "a release without a lock owner unlocks nothing"
        );
    }
}
