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
    #[doc(alias = "Hello")]
    pub struct HelloRequest {
        pub protocol_version: U32,
        pub flags: U32,
        pub namespace_len: U32,
        pub subpath_len: U32,
        pub auth_len: U32,
        pub token_len: U32,
    }
}

impl HelloRequest {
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

    #[must_use]
    pub fn pings(&self) -> Pings {
        Pings::of(self.flags.get())
    }

    #[must_use]
    pub fn mutability(&self) -> Mutability {
        Mutability::of(self.flags.get())
    }
}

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
        pub root_node_id: U64,
        pub protocol_version: U32,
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
    #[must_use]
    pub fn removed_names(&self) -> RemovedNames {
        RemovedNames::of(self.flags.get())
    }

    #[must_use]
    pub fn pings(&self) -> Pings {
        Pings::of(self.flags.get())
    }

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
