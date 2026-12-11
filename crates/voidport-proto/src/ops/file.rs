use zerocopy::byteorder::little_endian::{U32, U64};

use crate::attr::EntryOut;
use crate::macros::{wire_body, wire_struct};
use crate::message::Request;
use crate::opcode::Opcode;

wire_struct! {
    pub struct OpenRequest {
        pub flags: U32,
        pub reserved: U32,
    }
}

wire_body!(request OpenRequest => Opcode::Open);

pub mod open_flags {
    pub const KEEP_CACHE: u32 = 1 << 0;
    pub const UNCACHED: u32 = 1 << 1;
}

wire_struct! {
    pub struct OpenResponse {
        pub handle: U64,
        pub flags: U32,
        pub reserved: U32,
    }
}

wire_body!(response OpenResponse => Opcode::Open);

wire_struct! {
    pub struct CreateRequest {
        pub flags: U32,
        pub mode: U32,
        pub umask: U32,
        pub name_len: U32,
    }
}

wire_body!(request CreateRequest => Opcode::Create, regions = [name_len: Name]);

impl<'a> Request<'a, CreateRequest> {
    #[must_use]
    pub fn name(&self) -> &'a [u8] {
        self.payload()
    }
}

wire_struct! {
    pub struct CreateResponse {
        pub entry: EntryOut,
        pub handle: U64,
        pub flags: U32,
        pub reserved: U32,
    }
}

wire_body!(response CreateResponse => Opcode::Create);

pub mod release_flags {
    pub const FLUSH: u32 = 1 << 0;
    pub const UNLOCK: u32 = 1 << 1;
}

wire_struct! {
    pub struct ReleaseRequest {
        pub handle: U64,
        pub lock_owner: U64,
        pub flags: U32,
        pub release_flags: U32,
    }
}

wire_body!(request ReleaseRequest => Opcode::Release);

wire_struct! {
    pub struct ReleaseResponse;
}

wire_body!(response ReleaseResponse => Opcode::Release);

pub mod read_flags {
    pub const AHEAD: u32 = 1 << 0;
    pub(crate) const FILL: u32 = 1 << 1;
}

wire_struct! {
    pub struct ReadRequest {
        pub handle: U64,
        pub offset: U64,
        pub size: U32,
        pub flags: U32,
    }
}

wire_body!(request ReadRequest => Opcode::Read);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadInto {
    Caller,
    PageCache,
}

impl ReadRequest {
    #[must_use]
    pub fn new(handle: u64, offset: u64, size: u32, into: ReadInto) -> Self {
        let flags = match into {
            ReadInto::Caller => 0,
            ReadInto::PageCache => read_flags::FILL,
        };
        Self {
            handle: U64::new(handle),
            offset: U64::new(offset),
            size: U32::new(size),
            flags: U32::new(flags),
        }
    }

    #[must_use]
    pub fn with_read_ahead(mut self) -> Self {
        self.flags = U32::new(self.flags.get() | read_flags::AHEAD);
        self
    }

    #[must_use]
    pub fn read_into(&self) -> ReadInto {
        if self.flags.get() & read_flags::FILL == 0 {
            ReadInto::Caller
        } else {
            ReadInto::PageCache
        }
    }
}

wire_struct! {
    pub struct ReadResponse;
}

wire_body!(response ReadResponse => Opcode::Read, pieces = Data);

pub mod write_flags {
    pub const PRIVILEGED_STRIP: u32 = 1 << 0;
}

wire_struct! {
    pub struct WriteRequest {
        pub handle: U64,
        pub offset: U64,
        pub data_len: U32,
        pub flags: U32,
        pub write_flags: U32,
        pub reserved: U32,
    }
}

wire_body!(request WriteRequest => Opcode::Write, data = data_len);

wire_struct! {
    pub struct WriteResponse {
        pub written: U32,
    }
}

wire_body!(response WriteResponse => Opcode::Write);

wire_struct! {
    pub struct FlushRequest {
        pub handle: U64,
        pub lock_owner: U64,
    }
}

wire_body!(request FlushRequest => Opcode::Flush);

wire_struct! {
    pub struct FlushResponse;
}

wire_body!(response FlushResponse => Opcode::Flush);

pub mod fsync_flags {
    pub const DATASYNC: u32 = 1 << 0;
}

wire_struct! {
    pub struct FsyncRequest {
        pub handle: U64,
        pub flags: U32,
        pub reserved: U32,
    }
}

wire_body!(request FsyncRequest => Opcode::Fsync);

wire_struct! {
    pub struct FsyncResponse;
}

wire_body!(response FsyncResponse => Opcode::Fsync);

pub mod lock_type {
    pub const READ: u32 = 0;
    pub const WRITE: u32 = 1;
    pub const UNLOCK: u32 = 2;
}

wire_struct! {
    pub struct FileLock {
        pub start: U64,
        pub end: U64,
        pub owner: U64,
        pub pid: U32,
        pub lock_type: U32,
    }
}

wire_struct! {
    pub struct GetlkRequest {
        pub handle: U64,
        pub lock: FileLock,
    }
}

wire_body!(request GetlkRequest => Opcode::Getlk);

wire_struct! {
    pub struct GetlkResponse {
        pub lock: FileLock,
    }
}

wire_body!(response GetlkResponse => Opcode::Getlk);

pub mod setlk_flags {
    pub const WAIT: u32 = 1 << 0;
    pub const FLOCK: u32 = 1 << 1;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LockDomain {
    Record,
    Flock,
}

impl LockDomain {
    #[must_use]
    pub fn flags(self) -> u32 {
        match self {
            Self::Record => 0,
            Self::Flock => setlk_flags::FLOCK,
        }
    }
}

wire_struct! {
    pub struct SetlkRequest {
        pub handle: U64,
        pub lock: FileLock,
        pub flags: U32,
        pub reserved: U32,
    }
}

wire_body!(request SetlkRequest => Opcode::Setlk);

impl SetlkRequest {
    #[must_use]
    pub fn domain(&self) -> LockDomain {
        if self.flags.get() & setlk_flags::FLOCK == 0 {
            LockDomain::Record
        } else {
            LockDomain::Flock
        }
    }
}

wire_struct! {
    pub struct SetlkResponse;
}

wire_body!(response SetlkResponse => Opcode::Setlk);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_read_into_the_page_cache_is_marked_and_unknown_bits_are_ignored() {
        for into in [ReadInto::Caller, ReadInto::PageCache] {
            let request = ReadRequest::new(3, 0, 4096, into);
            assert_eq!(request.read_into(), into);
            let ahead = request.with_read_ahead();
            assert_eq!(ahead.read_into(), into, "the read-ahead bit is apart");
            assert_ne!(ahead.flags.get() & read_flags::AHEAD, 0);
        }
        let mut unknown = ReadRequest::new(3, 0, 4096, ReadInto::Caller);
        unknown.flags = U32::new(!read_flags::FILL);
        assert_eq!(unknown.read_into(), ReadInto::Caller);
    }

    #[test]
    fn a_setlk_names_its_lock_domain_apart_from_its_wait() {
        let lock = FileLock {
            start: U64::ZERO,
            end: U64::new(u64::MAX),
            owner: U64::new(7),
            pid: U32::new(11),
            lock_type: U32::new(lock_type::WRITE),
        };
        for domain in [LockDomain::Record, LockDomain::Flock] {
            for wait in [0, setlk_flags::WAIT] {
                let request = SetlkRequest {
                    handle: U64::new(3),
                    lock,
                    flags: U32::new(domain.flags() | wait),
                    reserved: U32::ZERO,
                };
                assert_eq!(request.domain(), domain, "waiting: {wait}");
            }
        }
    }
}
