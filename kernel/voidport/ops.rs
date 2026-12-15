// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::page::PAGE_SIZE;
use kernel::prelude::*;
use kernel::sync::Arc;
use voidport_proto::attr::{Attr, EntryOut};
use voidport_proto::message::{RequestBody, ResponseBody, ResponseOutcome};
use voidport_proto::ops::connection::{PingRequest, PingResponse};
use voidport_proto::ops::dir::{
    DirCursor, DirEntryIter, EntryType, ReaddirplusRequest, ReaddirplusResponse,
};
use voidport_proto::ops::file::{OpenRequest, OpenResponse, ReadInto, ReadRequest, ReadResponse};
use voidport_proto::ops::node::{
    GetattrRequest, GetattrResponse, LookedUp, LookupRequest, LookupResponse, ReadlinkRequest,
    ReadlinkResponse, SetattrRequest, SetattrResponse, StatfsRequest, StatfsResponse,
};
use voidport_proto::ops::recall::{Granted, Grants};
use voidport_session::cache::Pages;
use voidport_session::interrupt::{self, InterruptClass};
use voidport_session::owed::{self, Lookups};
use voidport_session::replay::OpenFlags;
use voidport_transport::task::NoFsScope;
use voidport_transport::wire::{reply_capacity, Caller, LIMITS};
use zerocopy::byteorder::little_endian::{U32, U64};

use crate::aops::Read;
use crate::attr::{validate_listed_attr, ValidatedAttr};
use crate::cleanup::{Cleanup, Closing, DecodeId, Retiring};
use crate::connection::ahead::{AheadStream, StreamHandoff};
use crate::connection::{
    Connection, Data, Fault, PageData, ReadEnd, ReadPages, ReadRange, ReplyTail,
};
use crate::session::{peer_error, ExchangeError, ExtractError, Session};

pub(crate) mod dax;
pub(crate) mod file;
pub(crate) mod lease;
pub(crate) mod namespace;
pub(crate) mod xattr;

pub(crate) use file::{LockWait, Privileged, SyncScope, Through};

pub(crate) trait Operation: RequestBody + Copy {
    type Response: ResponseBody;
    type Output;

    const NODE: Option<DecodeId> = None;
    const HANDLE: Option<DecodeId> = None;

    fn cleanup(&self, caller: Caller, _node_id: u64) -> Result<Option<KBox<Cleanup>>> {
        const {
            let owed = owed::of(Self::OPCODE);
            let forgets = match owed.forget {
                Lookups::None => false,
                Lookups::One => true,
                Lookups::EveryEntry => panic!("a listing reserves the records of its entries"),
            };
            assert!(forgets == Self::NODE.is_some() && owed.release == Self::HANDLE.is_some());
        }
        let node = Self::NODE
            .map(|decode| Cleanup::node(caller, decode))
            .transpose()?;
        let handle = Self::HANDLE
            .map(|decode| Cleanup::handle(caller, decode))
            .transpose()?;
        Ok(match (node, handle) {
            (Some(node), Some(handle)) => Some(node.paired_with(handle)),
            (node, handle) => node.or(handle),
        })
    }

    fn open_flags(&self) -> OpenFlags {
        OpenFlags::NONE
    }

    fn interrupt_class(&self) -> InterruptClass {
        interrupt::of(Self::OPCODE, self.open_flags())
    }

    fn prepare(self, _budget: u32) -> Self {
        self
    }

    fn reply_capacity(&self) -> usize {
        reply_capacity::<Self::Response>(0)
    }

    fn extract(
        &self,
        response: &Self::Response,
        payload: &[u8],
        tail: ReplyTail<'_>,
    ) -> core::result::Result<Self::Output, ExtractError>;

    fn refused(&self, status: i32) -> core::result::Result<Self::Output, ExtractError> {
        Err(ExtractError::Local(peer_error(status)))
    }
}

pub(crate) trait Paged: Operation {
    fn cut(self, len: usize) -> Self;
}

#[derive(Clone)]
pub(crate) enum Expect {
    Nothing,
    Read(ReadRange),
    Entries(usize),
    Bytes(usize),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unserved {
    Waits,
    Fails,
}

pub(crate) struct Request<'a, Q> {
    pub(crate) caller: Caller,
    pub(crate) node_id: u64,
    pub(crate) body: Q,
    pub(crate) payload: &'a [u8],
    pub(crate) data: Option<&'a dyn Data>,
    pub(crate) expect: Expect,
    pub(crate) cut: Option<fn(Q, usize) -> Q>,
    pub(crate) unserved: Unserved,
    pub(crate) fatal_only: bool,
}

impl<'a, Q> Request<'a, Q> {
    pub(crate) fn new(caller: Caller, node_id: u64, body: Q) -> Self {
        Self {
            caller,
            node_id,
            body,
            payload: &[],
            data: None,
            expect: Expect::Nothing,
            cut: None,
            unserved: Unserved::Waits,
            fatal_only: false,
        }
    }

    pub(crate) fn fatal_interrupt(self) -> Self {
        Self {
            fatal_only: true,
            ..self
        }
    }

    pub(crate) fn unserved(self, unserved: Unserved) -> Self {
        Self { unserved, ..self }
    }

    pub(crate) fn payload(self, payload: &'a [u8]) -> Self {
        Self { payload, ..self }
    }

    pub(crate) fn expecting(self, expect: Expect) -> Self {
        Self { expect, ..self }
    }

    pub(crate) fn page_data(&self) -> PageData<'_> {
        match (self.data, &self.expect) {
            (Some(data), _) => PageData::Write(data),
            (None, Expect::Read(range)) => PageData::Read(range),
            _ => PageData::None,
        }
    }
}

impl<'a, Q: Paged> Request<'a, Q> {
    pub(crate) fn data(self, data: &'a dyn Data) -> Self {
        Self {
            data: Some(data),
            cut: Some(Q::cut),
            ..self
        }
    }

    pub(crate) fn reading(self, range: ReadRange) -> Self {
        Self {
            expect: Expect::Read(range),
            cut: Some(Q::cut),
            ..self
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct EntryNodeId(u64);

impl EntryNodeId {
    fn new(id: u64) -> core::result::Result<Self, ExtractError> {
        if id == 0 || id == voidport_session::handshake::ROOT_NODE_ID {
            return Err(voidport_proto::error::FramingError::InvalidEntryNodeId.into());
        }
        Ok(Self(id))
    }

    pub(crate) fn get(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy)]
pub(crate) struct EntryReply {
    pub(crate) node_id: EntryNodeId,
    pub(crate) generation: u64,
    pub(crate) attr: ValidatedAttr,
}

impl EntryReply {
    pub(crate) fn of(entry: &EntryOut) -> core::result::Result<Self, ExtractError> {
        let node_id = EntryNodeId::new(entry.node_id.get())?;
        let attr = ValidatedAttr::parse(&entry.attr)?;
        Ok(Self {
            node_id,
            generation: entry.generation.get(),
            attr,
        })
    }

    pub(crate) fn in_generation(self, session_generation: u64) -> Entry {
        Entry {
            node_id: self.node_id,
            generation: self.generation,
            session_generation,
            attr: self.attr,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Entry {
    pub(crate) node_id: EntryNodeId,
    pub(crate) generation: u64,
    pub(crate) session_generation: u64,
    pub(crate) attr: ValidatedAttr,
}

pub(crate) struct DirItem {
    pub(crate) name: KVec<u8>,
    pub(crate) ino: u64,
    pub(crate) next_cookie: DirCursor,
    pub(crate) entry_type: EntryType,
}

pub(crate) struct DirBatch {
    pub(crate) items: KVVec<DirItem>,
    pub(crate) exhausted: bool,
    pub(crate) bytes: usize,
    pub(crate) limit_pages: usize,
}

pub(crate) fn open_flags(flags: u32) -> OpenFlags {
    let mut named = OpenFlags::NONE;
    for (bit, flag) in [
        (bindings::O_CREAT, OpenFlags::CREATE),
        (bindings::O_EXCL, OpenFlags::EXCLUSIVE),
        (bindings::O_TRUNC, OpenFlags::TRUNCATE),
        (bindings::O_APPEND, OpenFlags::APPEND),
    ] {
        if flags & bit != 0 {
            named = named.union(flag);
        }
    }
    named
}

macro_rules! decode_on_success {
    ($response:ty, $($field:ident).+) => {
        Some(|frame| match frame.response::<$response>()? {
            voidport_proto::message::ResponseOutcome::Success(reply) => {
                Ok(Some(reply.body().$($field).+.get()))
            }
            voidport_proto::message::ResponseOutcome::Error(_) => Ok(None),
        })
    };
}

pub(crate) use decode_on_success;

macro_rules! entry_operations {
    ($($request:ty => $response:ty),+ $(,)?) => {$(
        impl Operation for $request {
            type Response = $response;
            type Output = $crate::ops::EntryReply;
            const NODE: Option<DecodeId> =
                $crate::ops::decode_on_success!($response, entry.node_id);

            fn extract(
                &self,
                response: &$response,
                _: &[u8],
                _: ReplyTail<'_>,
            ) -> core::result::Result<$crate::ops::EntryReply, ExtractError> {
                $crate::ops::EntryReply::of(&response.entry)
            }
        }
    )+};
}

pub(crate) use entry_operations;

impl Operation for LookupRequest {
    type Response = LookupResponse;
    type Output = Granted<Option<EntryReply>>;
    const NODE: Option<DecodeId> = Some(|frame| match frame.response::<LookupResponse>()? {
        ResponseOutcome::Success(reply) => Ok(match reply.body().looked_up() {
            LookedUp::Entry(entry) => Some(entry.node_id.get()),
            LookedUp::Absent => None,
        }),
        ResponseOutcome::Error(_) => Ok(None),
    });

    fn extract(
        &self,
        response: &LookupResponse,
        _: &[u8],
        _: ReplyTail<'_>,
    ) -> core::result::Result<Granted<Option<EntryReply>>, ExtractError> {
        let value = match response.looked_up() {
            LookedUp::Entry(entry) => Some(EntryReply::of(entry)?),
            LookedUp::Absent => None,
        };
        Ok(Granted {
            value,
            grants: Grants::from_wire(response.grants),
        })
    }
}

macro_rules! acknowledged_operations {
    ($($request:ty => $response:ty),+ $(,)?) => {$(
        impl Operation for $request {
            type Response = $response;
            type Output = ();

            fn extract(
                &self,
                _: &$response,
                _: &[u8],
                _: ReplyTail<'_>,
            ) -> core::result::Result<(), ExtractError> {
                Ok(())
            }
        }
    )+};
}

pub(crate) use acknowledged_operations;

acknowledged_operations!(PingRequest => PingResponse);

impl Operation for GetattrRequest {
    type Response = GetattrResponse;
    type Output = Granted<ValidatedAttr>;

    fn extract(
        &self,
        response: &GetattrResponse,
        _: &[u8],
        _: ReplyTail<'_>,
    ) -> core::result::Result<Granted<ValidatedAttr>, ExtractError> {
        Ok(Granted {
            value: live_attr(&response.attr)?,
            grants: Grants::from_wire(response.grants),
        })
    }
}

impl Operation for SetattrRequest {
    type Response = SetattrResponse;
    type Output = ValidatedAttr;

    fn extract(
        &self,
        response: &SetattrResponse,
        _: &[u8],
        _: ReplyTail<'_>,
    ) -> core::result::Result<ValidatedAttr, ExtractError> {
        live_attr(&response.attr)
    }
}

fn live_attr(attr: &Attr) -> core::result::Result<ValidatedAttr, ExtractError> {
    ValidatedAttr::parse(attr).map_err(|error| match ExtractError::from(error) {
        ExtractError::Local(error) if error == voidport_transport::errno::eopnotsupp() => {
            ExtractError::Local(voidport_transport::errno::estale())
        }
        error => error,
    })
}

impl Operation for ReadlinkRequest {
    type Response = ReadlinkResponse;
    type Output = KVec<u8>;

    fn reply_capacity(&self) -> usize {
        reply_capacity::<ReadlinkResponse>(bindings::PATH_MAX as usize)
    }

    fn extract(
        &self,
        _: &ReadlinkResponse,
        payload: &[u8],
        _: ReplyTail<'_>,
    ) -> core::result::Result<KVec<u8>, ExtractError> {
        if payload.contains(&0) {
            return Err(voidport_proto::error::FramingError::InvalidLinkTarget.into());
        }
        copy(payload)
    }
}

impl Operation for StatfsRequest {
    type Response = StatfsResponse;
    type Output = StatfsResponse;

    fn extract(
        &self,
        response: &StatfsResponse,
        _: &[u8],
        _: ReplyTail<'_>,
    ) -> core::result::Result<StatfsResponse, ExtractError> {
        if statfs_is_consistent(response) {
            Ok(*response)
        } else {
            Err(voidport_proto::error::FramingError::InvalidStatfs.into())
        }
    }
}

pub(crate) fn statfs_is_consistent(stat: &StatfsResponse) -> bool {
    let zero = [
        u64::from(stat.bsize.get()),
        u64::from(stat.frsize.get()),
        u64::from(stat.namelen.get()),
        u64::from(stat.reserved.get()),
        stat.blocks.get(),
        stat.bfree.get(),
        stat.bavail.get(),
        stat.files.get(),
        stat.ffree.get(),
    ]
    .iter()
    .all(|value| *value == 0);
    if zero {
        return true;
    }
    let bsize = stat.bsize.get();
    let frsize = stat.frsize.get();
    let namelen = stat.namelen.get();
    stat.reserved.get() == 0
        && bsize.is_power_of_two()
        && frsize.is_power_of_two()
        && frsize <= bsize
        && namelen != 0
        && namelen <= LIMITS.name_max
        && stat.bfree.get() <= stat.blocks.get()
        && stat.bavail.get() <= stat.bfree.get()
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct OpenReply {
    handle: u64,
    pages: Pages,
}

impl OpenReply {
    pub(crate) fn of(handle: u64, flags: u32) -> Self {
        Self {
            handle,
            pages: Pages::of(flags),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Opened {
    pub(crate) handle: u64,
    pub(crate) pages: Pages,
    pub(crate) generation: u64,
}

impl Session {
    pub(crate) fn opened(&self, reply: OpenReply, source: &Connection) -> Opened {
        Opened {
            handle: reply.handle,
            pages: self.lease.pages(reply.pages),
            generation: source.generation(),
        }
    }
}

impl Operation for OpenRequest {
    type Response = OpenResponse;
    type Output = OpenReply;
    const HANDLE: Option<DecodeId> = decode_on_success!(OpenResponse, handle);

    fn open_flags(&self) -> OpenFlags {
        open_flags(self.flags.get())
    }

    fn extract(
        &self,
        response: &OpenResponse,
        _: &[u8],
        _: ReplyTail<'_>,
    ) -> core::result::Result<OpenReply, ExtractError> {
        Ok(OpenReply::of(response.handle.get(), response.flags.get()))
    }
}

impl Paged for ReadRequest {
    fn cut(mut self, len: usize) -> Self {
        let len = u32::try_from(len).unwrap_or(u32::MAX);
        self.size = U32::new(self.size.get().min(len));
        self
    }
}

impl Operation for ReadRequest {
    type Response = ReadResponse;
    type Output = Read;

    fn extract(
        &self,
        _: &ReadResponse,
        _: &[u8],
        tail: ReplyTail<'_>,
    ) -> core::result::Result<Self::Output, ExtractError> {
        let ReplyTail::Read { filled, end } = tail else {
            return Err(ExtractError::Local(EIO));
        };
        let exhausted = match end {
            ReadEnd::EndOfFile => true,
            ReadEnd::Full | ReadEnd::Stopped => false,
            ReadEnd::Refused(status) => {
                return Err(ExtractError::Local(crate::session::peer_error(status)))
            }
            ReadEnd::Lost => return Err(ExtractError::Protocol(Fault::MissingTail)),
        };
        Ok(Read { filled, exhausted })
    }
}

impl Operation for ReaddirplusRequest {
    type Response = ReaddirplusResponse;
    type Output = DirBatch;
    fn cleanup(&self, caller: Caller, _node_id: u64) -> Result<Option<KBox<Cleanup>>> {
        Cleanup::directory(caller, |frame, entries, reference| {
            if let ResponseOutcome::Success(_) = frame.response::<ReaddirplusResponse>()? {
                for entry in DirEntryIter::new(entries) {
                    reference(entry?.header.entry.node_id.get());
                }
            }
            Ok(())
        })
        .map(Some)
    }

    fn prepare(mut self, budget: u32) -> Self {
        self.size = U32::new(budget);
        self
    }

    fn extract(
        &self,
        _: &ReaddirplusResponse,
        _: &[u8],
        tail: ReplyTail<'_>,
    ) -> core::result::Result<Self::Output, ExtractError> {
        let ReplyTail::Entries {
            closing,
            entries,
            kept_bound,
        } = tail
        else {
            return Err(ExtractError::Protocol(Fault::MissingTail));
        };
        if closing.status != 0 {
            return Err(ExtractError::Local(crate::session::peer_error(
                closing.status,
            )));
        }
        let mut items = KVVec::new();
        for item in DirEntryIter::new(entries) {
            let item = item?;
            EntryNodeId::new(item.header.entry.node_id.get())?;
            validate_listed_attr(&item.header.entry.attr)?;
            let mode = item.header.entry.attr.mode.get();
            let entry_type = item.header.entry_type()?;
            let from_mode = EntryType::of_mode(mode);
            if entry_type != EntryType::Unknown && from_mode != Some(entry_type) {
                return Err(voidport_proto::error::FramingError::InvalidEntryType.into());
            }
            if item.tail.is_empty()
                || item.tail == b"."
                || item.tail == b".."
                || item.tail.len() > LIMITS.name_max as usize
                || item.tail.iter().any(|byte| *byte == 0 || *byte == b'/')
            {
                return Err(voidport_proto::error::FramingError::InvalidEntryName.into());
            }
            let name = copy(item.tail)?;
            items
                .push(
                    DirItem {
                        name,
                        ino: item.header.entry.attr.ino.get(),
                        next_cookie: item.header.next_cookie,
                        entry_type: if entry_type == EntryType::Unknown {
                            from_mode.unwrap_or(EntryType::Unknown)
                        } else {
                            entry_type
                        },
                    },
                    GFP_KERNEL,
                )
                .map_err(|_| ExtractError::Local(ENOMEM))?;
        }
        Ok(DirBatch {
            items,
            exhausted: closing.exhausted,
            bytes: entries.len(),
            limit_pages: kept_bound.div_ceil(PAGE_SIZE).max(1),
        })
    }
}

impl Session {
    pub(crate) fn lookup(
        &self,
        caller: Caller,
        parent: u64,
        name: &[u8],
    ) -> Result<Granted<Option<Entry>>> {
        let body = LookupRequest {
            name_len: U32::new(len_of(name)?),
        };
        let (granted, source) = self.call_from(Request::new(caller, parent, body).payload(name))?;
        let session_generation = source.generation();
        Ok(Granted {
            value: granted
                .value
                .map(|entry| entry.in_generation(session_generation)),
            grants: granted.grants,
        })
    }

    pub(crate) fn lookup_in(
        &self,
        generation: u64,
        caller: Caller,
        parent: u64,
        name: &[u8],
        fatal_only: bool,
    ) -> Result<Option<Granted<Option<Entry>>>> {
        let body = LookupRequest {
            name_len: U32::new(len_of(name)?),
        };
        let mut request = Request::new(caller, parent, body).payload(name);
        if fatal_only {
            request = request.fatal_interrupt();
        }
        Ok(self
            .call_in(generation, request)
            .map_err(Error::from)?
            .map(|granted| Granted {
                value: granted.value.map(|entry| entry.in_generation(generation)),
                grants: granted.grants,
            }))
    }

    pub(crate) fn getattr(
        &self,
        caller: Caller,
        node_id: u64,
        handle: Option<u64>,
    ) -> Result<Granted<ValidatedAttr>> {
        self.getattr_with(caller, node_id, handle, false)
    }

    pub(crate) fn getattr_killable(
        &self,
        caller: Caller,
        node_id: u64,
        handle: Option<u64>,
    ) -> Result<Granted<ValidatedAttr>> {
        self.getattr_with(caller, node_id, handle, true)
    }

    fn getattr_with(
        &self,
        caller: Caller,
        node_id: u64,
        handle: Option<u64>,
        fatal_only: bool,
    ) -> Result<Granted<ValidatedAttr>> {
        use voidport_proto::ops::node::getattr_flags;
        let body = GetattrRequest {
            handle: U64::new(handle.unwrap_or_default()),
            flags: U32::new(if handle.is_some() {
                getattr_flags::HANDLE
            } else {
                0
            }),
            reserved: U32::ZERO,
        };
        let mut request = Request::new(caller, node_id, body);
        if fatal_only {
            request = request.fatal_interrupt();
        }
        self.call(request)
    }

    pub(crate) fn setattr(
        &self,
        caller: Caller,
        node_id: u64,
        change: SetattrRequest,
    ) -> Result<ValidatedAttr> {
        self.call(Request::new(caller, node_id, change))
    }

    pub(crate) fn readlink(&self, caller: Caller, node_id: u64) -> Result<KVec<u8>> {
        self.call(Request::new(caller, node_id, ReadlinkRequest {}))
    }

    pub(crate) fn statfs(&self, caller: Caller, node_id: u64) -> Result<StatfsResponse> {
        self.call(Request::new(caller, node_id, StatfsRequest {}))
    }

    pub(crate) fn open_handle(&self, caller: Caller, node_id: u64, flags: u32) -> Result<Opened> {
        let body = OpenRequest {
            flags: U32::new(flags),
            reserved: U32::ZERO,
        };
        let (reply, source) = self.call_from(Request::new(caller, node_id, body))?;
        Ok(self.opened(reply, &source))
    }

    pub(crate) fn open_handle_in(
        &self,
        generation: u64,
        caller: Caller,
        node_id: u64,
        flags: u32,
        fatal_only: bool,
    ) -> Result<Option<Opened>> {
        let body = OpenRequest {
            flags: U32::new(flags),
            reserved: U32::ZERO,
        };
        let mut request = Request::new(caller, node_id, body);
        if fatal_only {
            request = request.fatal_interrupt();
        }
        Ok(self
            .call_in(generation, request)
            .map_err(Error::from)?
            .map(|reply| Opened {
                handle: reply.handle,
                pages: self.lease.pages(reply.pages),
                generation,
            }))
    }

    pub(crate) fn read_into(
        &self,
        through: Through,
        offset: u64,
        range: ReadRange,
        fatal_only: bool,
    ) -> core::result::Result<Read, ExchangeError> {
        let body = read_request(through.handle, offset, &range)?;
        let mut request = Request::new(through.caller, through.node_id, body).reading(range);
        if fatal_only {
            request = request.fatal_interrupt();
        }
        self.call_read(request)
    }

    pub(crate) fn read_ahead(
        &self,
        through: Through,
        offset: u64,
        range: ReadRange,
        handoff: Arc<StreamHandoff>,
        fatal_only: bool,
    ) -> core::result::Result<(Read, Option<AheadStream>), ExchangeError> {
        let range = range.reading_ahead(handoff);
        let body = read_request(through.handle, offset, &range)?;
        let mut request = Request::new(through.caller, through.node_id, body).reading(range);
        if fatal_only {
            request = request.fatal_interrupt();
        }
        self.call_ahead(request)
    }

    pub(crate) fn readdirplus(
        &self,
        caller: Caller,
        node_id: u64,
        handle: u64,
        cookie: DirCursor,
        max_reply: usize,
    ) -> Result<DirBatch> {
        let body = ReaddirplusRequest {
            handle: U64::new(handle),
            cookie,
            size: U32::ZERO,
            reserved: U32::ZERO,
        };
        self.call(Request::new(caller, node_id, body).expecting(Expect::Entries(max_reply)))
    }

    pub(crate) fn release(&self, caller: Caller, handle: u64, closing: Closing) {
        self.retire(
            Retiring::Handle {
                id: handle,
                closing,
            },
            caller,
        );
    }

    pub(crate) fn release_in(
        &self,
        generation: u64,
        caller: Caller,
        handle: u64,
        closing: Closing,
    ) {
        self.retire_in(
            generation,
            Retiring::Handle {
                id: handle,
                closing,
            },
            caller,
        );
    }

    pub(crate) fn forget(&self, caller: Caller, node_id: u64, nlookup: u64) {
        self.retire(
            Retiring::Nodes {
                id: node_id,
                count: nlookup,
            },
            caller,
        );
    }

    pub(crate) fn forget_in(&self, generation: u64, caller: Caller, node_id: u64, nlookup: u64) {
        self.retire_in(
            generation,
            Retiring::Nodes {
                id: node_id,
                count: nlookup,
            },
            caller,
        );
    }
}

fn read_request(handle: u64, offset: u64, range: &ReadRange) -> Result<ReadRequest> {
    let size = u32::try_from(range.remaining()).unwrap_or(u32::MAX);
    if size == 0 {
        return Err(EIO);
    }
    let into = match range.pages() {
        ReadPages::Folio(_) => ReadInto::PageCache,
        ReadPages::Buffer(_) => ReadInto::Caller,
    };
    let request = ReadRequest::new(handle, offset, size, into);
    Ok(if range.reads_ahead() {
        request.with_read_ahead()
    } else {
        request
    })
}

fn copy<A: kernel::alloc::Allocator>(
    payload: &[u8],
) -> core::result::Result<kernel::alloc::Vec<u8, A>, ExtractError> {
    let mut owned = kernel::alloc::Vec::new();
    owned
        .extend_from_slice(payload, GFP_KERNEL)
        .map_err(|_| ExtractError::Local(ENOMEM))?;
    Ok(owned)
}

fn joined(first: &[u8], second: &[u8]) -> Result<KVVec<u8>> {
    let _scope = NoFsScope::enter();
    let mut payload = KVVec::with_capacity(first.len() + second.len(), GFP_KERNEL)?;
    payload.extend_from_slice(first, GFP_KERNEL)?;
    payload.extend_from_slice(second, GFP_KERNEL)?;
    Ok(payload)
}

fn len_of(region: &[u8]) -> Result<u32> {
    u32::try_from(region.len()).map_err(|_| EOVERFLOW)
}
