//! The server sends `Recall` before another writer goes ahead of a file whose
//! pages a guest may cache after its handles close, and before the host
//! changes the attributes or the names it granted a guest. The guest drops
//! what the recall covers and replies with `Recalled`. A recall without a
//! reply is sent again on the connection of a later subscription, and a second
//! `Recalled` of one recall gets the same reply.
//!
//! The server sends `WindowRecall` before a change of the server cuts a file
//! that a guest maps into the window of its device without a lease: the guest
//! takes back every range of the file it maps from the offset in the recall on,
//! and replies with `Recalled`, as to a `Recall`. A range the guest still maps
//! once it replied, or once the window granted to it has surely passed, the
//! server takes back itself.
//!
//! A guest that asked for it in its `Hello` is sent `NameRemoved` for a name it
//! was given that is gone. The guest drops the name from its cache and sends no
//! reply.
//!
//! The pages that a guest caches are valid only within the window granted by
//! `Renew`. `Relinquish` gives every lease of the session up at once, without a
//! recall.

use core::ops::{BitOr, BitOrAssign};

use zerocopy::byteorder::little_endian::{U32, U64};

use crate::macros::{wire_body, wire_struct};
use crate::message::Notification;
use crate::opcode::{NotificationOpcode, Opcode};

/// What a guest may cache until the server recalls it: a reply grants the
/// kinds it lists, and a [`Recall`] covers what the guest drops before it
/// replies.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Grants(u32);

impl Grants {
    pub const NONE: Self = Self(0);
    /// The pages of a file, across opens.
    pub const PAGES: Self = Self(1 << 0);
    /// The attributes of a node, from a getattr reply.
    pub const ATTRIBUTES: Self = Self(1 << 1);
    /// The name of an entry in its directory, from a lookup reply.
    pub const NAMES: Self = Self(1 << 2);
    const KNOWN: u32 = Self::PAGES.0 | Self::ATTRIBUTES.0 | Self::NAMES.0;

    /// A bit this protocol version does not define grants nothing.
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

/// A value from a reply, with what the reply lets the guest cache of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Granted<T> {
    pub value: T,
    pub grants: Grants,
}

wire_struct! {
    pub struct Recall {
        pub node_id: U64,
        pub recall: U64,
        /// [`Grants`] the guest drops.
        pub covers: U32,
        pub reserved: U32,
    }
}

wire_body!(notification Recall => NotificationOpcode::Recall);

wire_struct! {
    pub struct WindowRecall {
        pub node_id: U64,
        pub recall: U64,
        /// The guest takes back every range of the file that maps a byte at or
        /// past this offset.
        pub from: U64,
    }
}

wire_body!(notification WindowRecall => NotificationOpcode::WindowRecall);

wire_struct! {
    /// The name in the payload, in the directory `parent_node_id`.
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
    /// Response: the window, counted from the moment the guest sent the
    /// request, and the period after that moment at which it renews again. A
    /// zero window grants none, and the guest caches no page under a lease.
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
