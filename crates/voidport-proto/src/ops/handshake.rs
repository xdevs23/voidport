//! `Hello` must be the first frame on a connection, and a connection accepts
//! exactly one of them. A second `Hello`, or any other frame before the
//! handshake completes, is a framing error.
//!
//! The first `Hello` of a session opens it, and its reply contains the session
//! token that every connection of the session shares. A `Hello` with the
//! [`hello_flags::JOIN`] flag joins the session given by its token instead.
//! Every reply has the id of the connection it belongs to, an id the session
//! never gives to another connection.
//!
//! A `Hello` that opens a session with [`hello_flags::REMOVED_NAMES`] asks the
//! server to send [`NameRemoved`](crate::ops::recall::NameRemoved) for every
//! name the session was given once that name is gone. The reply of a server
//! that sends them has the same flag, so a client can tell it from a server of
//! an earlier version, which ignores the flag.
//!
//! A `Hello` that opens a session with [`hello_flags::IMMUTABLE`] asks the
//! server to confirm that nothing beneath the mounted path changes during the
//! session. A server that confirms it sets the same flag in the reply. One
//! that cannot refuses the `Hello`, and one of an earlier version ignores the
//! flag, so a client that asked fails the mount on a reply without it.
//!
//! A `Hello` with [`hello_flags::PING`] sets the flag. The reply of a server
//! that handles [`PingRequest`](crate::ops::connection::PingRequest) sets the
//! same flag. A server that runs an earlier version ignores the flag. A client
//! that runs an earlier version never sets it.
//!
//! The server checks the variable parts of a `Hello` by their declared lengths
//! before it reads them, so the parser puts no bound on the namespace name, the
//! authentication blob and the token
//! ([`Part::Handshake`](crate::limits::Part::Handshake)).
//!
//! A session token is at most [`TOKEN_LEN_MAX`] bytes long, so a client can
//! size the room for the reply to a `Hello` before it sends it, and the parser
//! refuses a reply that declares a longer one
//! ([`Part::Token`](crate::limits::Part::Token)).

use zerocopy::byteorder::little_endian::{U32, U64};

use crate::macros::{wire_body, wire_struct};
use crate::message::{Request, Response, WireValidate, split_region};
use crate::opcode::Opcode;

/// The most bytes a session token has: a JSON Web Token in compact form signed
/// with Ed25519 ([RFC 7515 §7.1], [RFC 8037 §3.1]), whose claims are the session
/// id in decimal (`sub`) and the UUID of the server process (`iss`), for the
/// largest session id. A server whose tokens could be longer does not start.
///
/// [RFC 7515 §7.1]: https://www.rfc-editor.org/rfc/rfc7515#section-7.1
/// [RFC 8037 §3.1]: https://www.rfc-editor.org/rfc/rfc8037#section-3.1
pub const TOKEN_LEN_MAX: usize = base64url_len(TOKEN_HEADER.len())
    + TOKEN_SEPARATOR.len()
    + base64url_len(TOKEN_CLAIMS_FRAME.len() + SESSION_ID_DIGITS_MAX + UUID_TEXT_LEN)
    + TOKEN_SEPARATOR.len()
    + base64url_len(ED25519_SIGNATURE_LEN);

const TOKEN_HEADER: &str = r#"{"typ":"JWT","alg":"EdDSA"}"#;

/// The claims without their two values.
const TOKEN_CLAIMS_FRAME: &str = r#"{"sub":"","iss":""}"#;

const TOKEN_SEPARATOR: &str = ".";

const SESSION_ID_DIGITS_MAX: usize = u64::MAX.ilog10() as usize + 1;

/// Hyphenated hex digits of 16 bytes, as
/// [RFC 9562 §4](https://www.rfc-editor.org/rfc/rfc9562#section-4) writes them.
const UUID_TEXT_LEN: usize = 2 * 16 + 4;

/// [RFC 8032 §5.1.6](https://www.rfc-editor.org/rfc/rfc8032#section-5.1.6).
const ED25519_SIGNATURE_LEN: usize = 64;

/// Base64url without padding, as
/// [RFC 7515 §2](https://www.rfc-editor.org/rfc/rfc7515#section-2) encodes
/// every part of a token: four characters for every three bytes, begun or
/// whole.
const fn base64url_len(bytes: usize) -> usize {
    (bytes * 4).div_ceil(3)
}

pub mod hello_flags {
    pub const JOIN: u32 = 1 << 0;
    pub const REMOVED_NAMES: u32 = 1 << 1;
    pub const PING: u32 = 1 << 2;
    pub(crate) const IMMUTABLE: u32 = 1 << 3;
    pub const ASSIGNED: u32 = JOIN | REMOVED_NAMES | PING | IMMUTABLE;
    pub const REPLY_ASSIGNED: u32 = REMOVED_NAMES | PING | IMMUTABLE;
}

wire_struct! {
    /// The token is not the auth blob: it identifies the session that a joining
    /// connection belongs to.
    #[doc(alias = "Hello")]
    pub struct HelloRequest {
        pub protocol_version: U32,
        /// A bit that this version does not assign must be zero on send, and
        /// is ignored on receive.
        pub flags: U32,
        pub namespace_len: U32,
        pub subpath_len: U32,
        pub auth_len: U32,
        /// Length of the session token in the payload: zero for a hello that
        /// opens a session, the whole token for one that joins.
        pub token_len: U32,
    }
}

impl HelloRequest {
    /// Builds the handshake that opens a session. Together with [`Self::join`],
    /// the one place a client states which protocol it speaks.
    #[must_use]
    pub fn new(
        namespace_len: u32,
        subpath_len: u32,
        removed_names: RemovedNames,
        mutability: Mutability,
    ) -> Self {
        Self {
            protocol_version: U32::new(crate::PROTOCOL_VERSION),
            flags: U32::new(removed_names.flags() | mutability.flags() | hello_flags::PING),
            namespace_len: U32::new(namespace_len),
            subpath_len: U32::new(subpath_len),
            auth_len: U32::ZERO,
            token_len: U32::ZERO,
        }
    }

    #[must_use]
    pub fn join(token_len: u32) -> Self {
        Self {
            flags: U32::new(hello_flags::JOIN | hello_flags::PING),
            token_len: U32::new(token_len),
            ..Self::new(0, 0, RemovedNames::Ignored, Mutability::Mutable)
        }
    }

    #[must_use]
    pub fn joins(&self) -> bool {
        self.flags.get() & hello_flags::JOIN != 0
    }

    #[must_use]
    pub fn removed_names(&self) -> RemovedNames {
        RemovedNames::of(self.flags.get())
    }

    /// Whether the client sets the ping flag in the hello.
    #[must_use]
    pub fn pings(&self) -> Pings {
        Pings::of(self.flags.get())
    }

    /// Whether the client asks for a session beneath which nothing changes.
    #[must_use]
    pub fn mutability(&self) -> Mutability {
        Mutability::of(self.flags.get())
    }
}

/// Whether the session a `Hello` opens is sent
/// [`NameRemoved`](crate::ops::recall::NameRemoved).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemovedNames {
    Ignored,
    Asked,
}

impl RemovedNames {
    #[must_use]
    pub const fn flags(self) -> u32 {
        match self {
            Self::Ignored => 0,
            Self::Asked => hello_flags::REMOVED_NAMES,
        }
    }

    const fn of(flags: u32) -> Self {
        if flags & hello_flags::REMOVED_NAMES == 0 {
            Self::Ignored
        } else {
            Self::Asked
        }
    }
}

/// Whether nothing beneath the mounted path of a session changes while the
/// session lasts: every rule that the path reaches is immutable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mutability {
    Mutable,
    Immutable,
}

impl Mutability {
    #[must_use]
    pub const fn flags(self) -> u32 {
        match self {
            Self::Mutable => 0,
            Self::Immutable => hello_flags::IMMUTABLE,
        }
    }

    const fn of(flags: u32) -> Self {
        if flags & hello_flags::IMMUTABLE == 0 {
            Self::Mutable
        } else {
            Self::Immutable
        }
    }
}

/// Whether the server handles [`PingRequest`](crate::ops::connection::PingRequest).
/// Every `Hello` sets the flag. The reply to that `Hello` sets it when the
/// server handles the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pings {
    Unanswered,
    Answered,
}

impl Pings {
    #[must_use]
    pub const fn flags(self) -> u32 {
        match self {
            Self::Unanswered => 0,
            Self::Answered => hello_flags::PING,
        }
    }

    const fn of(flags: u32) -> Self {
        if flags & hello_flags::PING == 0 {
            Self::Unanswered
        } else {
            Self::Answered
        }
    }
}

wire_body!(
    request HelloRequest => Opcode::Hello,
    encode_validate = |message: &HelloRequest| {
        if message.flags.get() & !hello_flags::ASSIGNED != 0 {
            return Err(crate::error::FramingError::NegotiationFlagsNonZero {
                flags: message.flags.get(),
            });
        }
        Ok(())
    },
    regions = [
        namespace_len: Handshake,
        subpath_len: Path,
        auth_len: Handshake,
        token_len: Handshake,
    ]
);

impl<'a> Request<'a, HelloRequest> {
    #[must_use]
    pub fn namespace(&self) -> &'a [u8] {
        self.hello_fields().0
    }

    #[must_use]
    pub fn subpath(&self) -> &'a [u8] {
        self.hello_fields().1
    }

    #[must_use]
    pub fn auth(&self) -> &'a [u8] {
        self.hello_fields().2
    }

    #[must_use]
    pub fn token(&self) -> &'a [u8] {
        self.hello_fields().3
    }

    fn hello_fields(&self) -> (&'a [u8], &'a [u8], &'a [u8], &'a [u8]) {
        let body = self.body();
        let (namespace, rest) = split_region(self.payload(), body.namespace_len.get());
        let (subpath, rest) = split_region(rest, body.subpath_len.get());
        let (auth, rest) = split_region(rest, body.auth_len.get());
        let (token, _) = split_region(rest, body.token_len.get());
        (namespace, subpath, auth, token)
    }
}

wire_struct! {
    pub struct HelloReply {
        /// Every session has a root node id of its own, so one server can
        /// present many roots.
        pub root_node_id: U64,
        pub protocol_version: U32,
        /// A bit that this version does not assign must be zero on send, and
        /// is ignored on receive.
        pub flags: U32,
        pub connection_id: U64,
        pub token_len: U32,
        pub reserved: U32,
    }
}

wire_body!(
    response HelloReply => Opcode::Hello,
    encode_validate = |message: &HelloReply| {
        message.validate()?;
        if message.flags.get() & !hello_flags::REPLY_ASSIGNED != 0 {
            return Err(crate::error::FramingError::NegotiationFlagsNonZero {
                flags: message.flags.get(),
            });
        }
        Ok(())
    },
    regions = [token_len: Token]
);

impl HelloReply {
    /// Whether the server sends the session removed names.
    #[must_use]
    pub fn removed_names(&self) -> RemovedNames {
        RemovedNames::of(self.flags.get())
    }

    /// Whether the server returns a reply to a ping.
    #[must_use]
    pub fn pings(&self) -> Pings {
        Pings::of(self.flags.get())
    }

    /// Whether the server confirms that nothing beneath the mounted path
    /// changes during the session.
    #[must_use]
    pub fn mutability(&self) -> Mutability {
        Mutability::of(self.flags.get())
    }
}

impl<'a> Response<'a, HelloReply> {
    #[must_use]
    pub fn token(&self) -> &'a [u8] {
        split_region(self.payload(), self.body().token_len.get()).0
    }
}
