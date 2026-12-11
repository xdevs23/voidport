use zerocopy::FromZeros as _;
use zerocopy::byteorder::little_endian::{U32, U64};

use crate::attr::{Attr, EntryOut, Timespec};
use crate::macros::{wire_body, wire_struct};
use crate::message::Request;
use crate::opcode::Opcode;
use crate::ops::recall::Grants;

wire_struct! {
    pub struct LookupRequest {
        pub name_len: U32,
    }
}

wire_body!(request LookupRequest => Opcode::Lookup, regions = [name_len: Name]);

impl<'a> Request<'a, LookupRequest> {
    #[must_use]
    pub fn name(&self) -> &'a [u8] {
        self.payload()
    }
}

wire_struct! {
    pub struct LookupResponse {
        pub entry: EntryOut,
        pub grants: U32,
        pub flags: U32,
    }
}

wire_body!(response LookupResponse => Opcode::Lookup);

pub mod lookup_flags {
    pub(crate) const ABSENT: u32 = 1 << 0;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookedUp<'a> {
    Entry(&'a EntryOut),
    Absent,
}

impl LookupResponse {
    #[must_use]
    pub fn entry(entry: EntryOut, grants: Grants) -> Self {
        Self {
            entry,
            grants: grants.to_wire(),
            flags: U32::ZERO,
        }
    }

    #[must_use]
    pub fn absent(grants: Grants) -> Self {
        Self {
            entry: EntryOut::new_zeroed(),
            grants: grants.to_wire(),
            flags: U32::new(lookup_flags::ABSENT),
        }
    }

    #[must_use]
    pub fn looked_up(&self) -> LookedUp<'_> {
        if self.flags.get() & lookup_flags::ABSENT == 0 {
            LookedUp::Entry(&self.entry)
        } else {
            LookedUp::Absent
        }
    }
}

wire_struct! {
    pub struct ForgetRequest {
        pub nlookup: U64,
    }
}

wire_body!(request ForgetRequest => Opcode::Forget);

pub mod getattr_flags {
    pub const HANDLE: u32 = 1 << 0;
}

wire_struct! {
    pub struct GetattrRequest {
        pub handle: U64,
        pub flags: U32,
        pub reserved: U32,
    }
}

wire_body!(request GetattrRequest => Opcode::Getattr);

wire_struct! {
    pub struct GetattrResponse {
        pub attr: Attr,
        pub grants: U32,
        pub reserved: U32,
    }
}

wire_body!(response GetattrResponse => Opcode::Getattr);

pub mod setattr_valid {
    pub const MODE: u32 = 1 << 0;
    pub const UID: u32 = 1 << 1;
    pub const GID: u32 = 1 << 2;
    pub const SIZE: u32 = 1 << 3;
    pub const ATIME: u32 = 1 << 4;
    pub const MTIME: u32 = 1 << 5;
    pub const CTIME: u32 = 1 << 6;
    pub const ATIME_NOW: u32 = 1 << 7;
    pub const MTIME_NOW: u32 = 1 << 8;
    pub const HANDLE: u32 = 1 << 9;
}

wire_struct! {
    pub struct SetattrRequest {
        pub valid: U32,
        pub reserved: U32,
        pub handle: U64,
        pub size: U64,
        pub mode: U32,
        pub uid: U32,
        pub gid: U32,
        pub reserved2: U32,
        pub atime: Timespec,
        pub mtime: Timespec,
        pub ctime: Timespec,
    }
}

wire_body!(request SetattrRequest => Opcode::Setattr);

wire_struct! {
    pub struct SetattrResponse {
        pub attr: Attr,
    }
}

wire_body!(response SetattrResponse => Opcode::Setattr);

wire_struct! {
    pub struct ReadlinkRequest;
}

wire_body!(request ReadlinkRequest => Opcode::Readlink);

wire_struct! {
    pub struct ReadlinkResponse {
        pub target_len: U32,
    }
}

wire_body!(response ReadlinkResponse => Opcode::Readlink, regions = [target_len: Path]);

wire_struct! {
    pub struct StatfsRequest;
}

wire_body!(request StatfsRequest => Opcode::Statfs);

wire_struct! {
    pub struct StatfsResponse {
        pub blocks: U64,
        pub bfree: U64,
        pub bavail: U64,
        pub files: U64,
        pub ffree: U64,
        pub bsize: U32,
        pub namelen: U32,
        pub frsize: U32,
        pub reserved: U32,
    }
}

wire_body!(response StatfsResponse => Opcode::Statfs);
