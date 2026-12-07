//! A dropped connection tears down the handle table of its session, so a
//! handle never outlives its session.

use zerocopy::byteorder::little_endian::{U32, U64};

use crate::attr::EntryOut;
use crate::macros::{wire_body, wire_struct};
use crate::message::Request;
use crate::opcode::Opcode;

wire_struct! {
    /// Permission is checked once, here: a graft downgraded to read-only after
    /// this point does not disturb the handle.
    pub struct OpenRequest {
        pub flags: U32,
        pub reserved: U32,
    }
}

wire_body!(request OpenRequest => Opcode::Open);

/// A reply with neither bit leaves the pages to the lifetime of the handle:
/// the guest drops the pages it cached of the file before the open, and caches
/// the pages it reads until the handle closes.
pub mod open_flags {
    /// The guest may cache the pages after the handle closes and read later
    /// opens from them. The server has a lease that shows no other writer
    /// exists, and it recalls the pages before one goes ahead.
    pub const KEEP_CACHE: u32 = 1 << 0;
    /// The guest must not cache the pages: nothing shows that no other writer
    /// exists, so every read has to reach the server. A read into the page
    /// cache ([`ReadInto::PageCache`](super::ReadInto::PageCache)) waits for a
    /// lease first.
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
        /// Reply flags. None are defined.
        pub flags: U32,
        pub reserved: U32,
    }
}

wire_body!(response CreateResponse => Opcode::Create);

pub mod release_flags {
    pub const FLUSH: u32 = 1 << 0;
    /// The record locks that `lock_owner`, the open file description the
    /// handle closes for, holds on the file end. Its `flock(2)` lock belongs
    /// to the handle and ends with every release. A `Flush` ends only the
    /// record locks of a process.
    pub const UNLOCK: u32 = 1 << 1;
}

wire_struct! {
    /// The last release of a handle closes the underlying host file.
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

/// A bit is zero on send unless its meaning applies, and a receiver ignores
/// the bits it does not define.
pub mod read_flags {
    /// The server may continue past `size` with the bytes that follow, until
    /// the end of the file, a `Cancel` of the request, or a reason of its own
    /// to stop. A reply longer than `size` is therefore valid.
    pub const AHEAD: u32 = 1 << 0;
    /// The bytes go into the page cache of the guest ([`ReadInto::PageCache`]).
    ///
    /// [`ReadInto::PageCache`]: super::ReadInto::PageCache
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

/// Where the guest puts the bytes of a read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadInto {
    /// Only into the buffer of the caller.
    Caller,
    /// Into the page cache of the guest as well, as a fault on a mapping does.
    /// Through a handle opened [`UNCACHED`](open_flags::UNCACHED), the server
    /// first leases the file, so that a recall drops the page.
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

    /// Asks the server to go on past `size` ([`read_flags::AHEAD`]).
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
    /// The server reads a piece, sends it with its length in front, and
    /// closes with a closing piece whose exhausted bit shows that the file
    /// ended before the request was filled. After a reply that closes without
    /// that bit and short of the request, the reader reads again from where it
    /// stopped.
    pub struct ReadResponse;
}

wire_body!(response ReadResponse => Opcode::Read, pieces = Data);

/// A bit is zero on send unless its meaning applies, and a receiver ignores
/// the bits it does not define. The `reserved` field is enforced.
pub mod write_flags {
    /// The guest kernel asks for this file's privileged mode bits to be
    /// stripped, because the writer does not hold the file-mode privilege.
    ///
    /// It is set on every request of a write split by the guest kernel, since
    /// stripping is idempotent.
    pub const PRIVILEGED_STRIP: u32 = 1 << 0;
}

wire_struct! {
    /// Exactly `data_len` bytes of data follow the message on the connection,
    /// outside the framed message.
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
    /// Sent once per guest descriptor closed, so more than once per handle.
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

/// Lock types, matching the Linux `F_RDLCK`/`F_WRLCK`/`F_UNLCK` values.
pub mod lock_type {
    pub const READ: u32 = 0;
    pub const WRITE: u32 = 1;
    pub const UNLOCK: u32 = 2;
}

wire_struct! {
    pub struct FileLock {
        pub start: U64,
        /// Last byte of the locked range; `u64::MAX` locks to end of file.
        pub end: U64,
        pub owner: U64,
        /// Guest pid holding the lock; informational.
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
    /// The conflicting lock, or one of type [`lock_type::UNLOCK`] when the range
    /// is free.
    pub struct GetlkResponse {
        pub lock: FileLock,
    }
}

wire_body!(response GetlkResponse => Opcode::Getlk);

pub mod setlk_flags {
    /// Block until the lock can be taken; the `F_SETLKW` of this protocol.
    pub const WAIT: u32 = 1 << 0;
    /// The lock is a `flock(2)` lock ([`LockDomain::Flock`](super::LockDomain::Flock)).
    pub const FLOCK: u32 = 1 << 1;
}

/// Linux keeps the two apart: a `flock(2)` lock never conflicts with a record
/// lock, not even one of another process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LockDomain {
    /// `fcntl(2)` locks over a byte range, held by a process or by an open
    /// file description.
    Record,
    /// `flock(2)` locks over the whole file, regular or directory, held by an
    /// open file description, which the handle of the request names. The
    /// server ignores the range and the owner, and no `Getlk` asks about them.
    Flock,
}

impl LockDomain {
    /// The bits of [`SetlkRequest::flags`] that name the domain.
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
