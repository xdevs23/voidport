//! `getxattr` and `listxattr` follow the Linux size-probe protocol: a request
//! with `size == 0` returns the size that the answer needs and no payload.
//!
//! For `listxattr` that size is the length of the NUL-separated name list of
//! the kernel, against which `ERANGE` is checked. The wire name stream has a
//! 4-byte [`XattrNameHeader`] in place of a terminating NUL for every name, so
//! every name costs its length plus one byte of that size.

use zerocopy::byteorder::little_endian::U32;

use crate::macros::{wire_body, wire_struct};
use crate::message::{Request, split_region};
use crate::opcode::Opcode;
use crate::stream::{StreamEntry, StreamIter, StreamWriter};

pub mod setxattr_flags {
    pub const CREATE: u32 = 1;
    pub const REPLACE: u32 = 2;
}

wire_struct! {
    pub struct SetxattrRequest {
        pub flags: U32,
        pub name_len: U32,
        pub value_len: U32,
        pub reserved: U32,
    }
}

wire_body!(
    request SetxattrRequest => Opcode::Setxattr,
    regions = [name_len: XattrName, value_len: XattrValue]
);

impl<'a> Request<'a, SetxattrRequest> {
    #[must_use]
    pub fn name(&self) -> &'a [u8] {
        split_region(self.payload(), self.body().name_len.get()).0
    }

    #[must_use]
    pub fn value(&self) -> &'a [u8] {
        let rest = split_region(self.payload(), self.body().name_len.get()).1;
        split_region(rest, self.body().value_len.get()).0
    }
}

wire_struct! {
    pub struct SetxattrResponse;
}

wire_body!(response SetxattrResponse => Opcode::Setxattr);

wire_struct! {
    pub struct GetxattrRequest {
        /// Maximum number of value bytes to return; 0 probes for the size.
        pub size: U32,
        pub name_len: U32,
    }
}

wire_body!(request GetxattrRequest => Opcode::Getxattr, regions = [name_len: XattrName]);

impl<'a> Request<'a, GetxattrRequest> {
    #[must_use]
    pub fn name(&self) -> &'a [u8] {
        self.payload()
    }
}

wire_struct! {
    pub struct GetxattrResponse {
        /// Full size of the attribute value, whether or not it was returned.
        pub size: U32,
        /// Length of the value in the payload; 0 in the reply to a size probe.
        pub value_len: U32,
    }
}

wire_body!(
    response GetxattrResponse => Opcode::Getxattr,
    regions = [value_len: XattrValue]
);

wire_struct! {
    pub struct ListxattrRequest {
        /// Capacity of the buffer for the rebuilt NUL-separated name list, in
        /// guest bytes (see the module documentation); 0 probes for the size.
        /// A list that does not fit is answered with `ERANGE`, so this is
        /// compared against the guest size and never against the wire payload
        /// length.
        pub size: U32,
        pub reserved: U32,
    }
}

wire_body!(request ListxattrRequest => Opcode::Listxattr);

wire_struct! {
    /// The payload is an [`XattrNameHeader`] stream, and a client rebuilds the
    /// NUL-separated list from the walked names. The two length fields measure
    /// different things and routinely disagree.
    pub struct ListxattrResponse {
        /// Full size of the rebuilt NUL-separated name list in guest bytes
        /// (see the module documentation), whether or not the names were
        /// returned.
        pub size: U32,
        pub list_len: U32,
    }
}

wire_body!(
    response ListxattrResponse => Opcode::Listxattr,
    regions = [list_len: XattrList]
);

wire_struct! {
    pub struct XattrNameHeader {
        pub name_len: U32,
    }
}

impl XattrNameHeader {
    #[must_use]
    pub fn new(name_len: u32) -> Self {
        Self {
            name_len: U32::new(name_len),
        }
    }
}

impl StreamEntry for XattrNameHeader {
    fn tail_len(&self) -> u32 {
        self.name_len.get()
    }
}

pub type XattrNameIter<'a> = StreamIter<'a, XattrNameHeader>;

pub type XattrNameWriter<'a> = StreamWriter<'a, XattrNameHeader>;

wire_struct! {
    pub struct RemovexattrRequest {
        pub name_len: U32,
    }
}

wire_body!(
    request RemovexattrRequest => Opcode::Removexattr,
    regions = [name_len: XattrName]
);

impl<'a> Request<'a, RemovexattrRequest> {
    #[must_use]
    pub fn name(&self) -> &'a [u8] {
        self.payload()
    }
}

wire_struct! {
    pub struct RemovexattrResponse;
}

wire_body!(response RemovexattrResponse => Opcode::Removexattr);
