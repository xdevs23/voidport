use core::ops::{BitOr, BitOrAssign};

use zerocopy::byteorder::little_endian::{U32, U64};

use crate::macros::{wire_body, wire_struct};
use crate::message::Notification;
use crate::opcode::{NotificationOpcode, Opcode};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Grants(u32);

impl Grants {
    pub const NONE: Self = Self(0);
    pub const PAGES: Self = Self(1 << 0);
    pub const ATTRIBUTES: Self = Self(1 << 1);
    pub const NAMES: Self = Self(1 << 2);
    const KNOWN: u32 = Self::PAGES.0 | Self::ATTRIBUTES.0 | Self::NAMES.0;

    #[must_use]
    pub const fn from_wire(bits: U32) -> Self {
        Self(bits.get() & Self::KNOWN)
    }

    #[must_use]
    pub const fn to_wire(self) -> U32 {
        U32::new(self.0)
    }

    #[must_use]
    pub const fn contains(self, grants: Self) -> bool {
        self.0 & grants.0 == grants.0
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl BitOr for Grants {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl BitOrAssign for Grants {
    fn bitor_assign(&mut self, other: Self) {
        self.0 |= other.0;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Granted<T> {
    pub value: T,
    pub grants: Grants,
}

wire_struct! {
    pub struct Recall {
        pub node_id: U64,
        pub recall: U64,
        pub covers: U32,
        pub reserved: U32,
    }
}

wire_body!(notification Recall => NotificationOpcode::Recall);

wire_struct! {
    pub struct WindowRecall {
        pub node_id: U64,
        pub recall: U64,
        pub from: U64,
    }
}

wire_body!(notification WindowRecall => NotificationOpcode::WindowRecall);

wire_struct! {
    pub struct NameRemoved {
        pub parent_node_id: U64,
        pub name_len: U32,
    }
}

wire_body!(
    notification NameRemoved => NotificationOpcode::NameRemoved,
    regions = [name_len: Name]
);

impl<'a> Notification<'a, NameRemoved> {
    #[must_use]
    pub fn name(&self) -> &'a [u8] {
        self.payload()
    }
}

wire_struct! {
    pub struct RecalledRequest {
        pub recall: U64,
    }
}

wire_body!(request RecalledRequest => Opcode::Recalled);

wire_struct! {
    pub struct RecalledResponse {
        pub reserved: U32,
    }
}

wire_body!(response RecalledResponse => Opcode::Recalled);

wire_struct! {
    pub struct RenewRequest {
        pub reserved: U32,
    }
}

wire_body!(request RenewRequest => Opcode::Renew);

wire_struct! {
    pub struct RenewResponse {
        pub window_ns: U64,
        pub period_ns: U64,
    }
}

wire_body!(response RenewResponse => Opcode::Renew);

wire_struct! {
    pub struct RelinquishRequest {
        pub reserved: U32,
    }
}

wire_body!(request RelinquishRequest => Opcode::Relinquish);

wire_struct! {
    pub struct RelinquishResponse {
        pub reserved: U32,
    }
}

wire_body!(response RelinquishResponse => Opcode::Relinquish);
