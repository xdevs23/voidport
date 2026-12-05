//! A listing cursor is read only by this server: the client hands each one
//! back as it came. It names the part of the listing and the position in that
//! part, so a reply resumes a listing with nothing kept between requests.

use voidport_proto::ops::dir::DirCursor;
use voidport_rules::RuleChildId;
use zerocopy::byteorder::little_endian::U64;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

/// Where a listing resumes. The host entries come first, in the order the
/// host directory gives them, then the rule children in the order of their
/// ids.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ListingPosition {
    /// The first entry of the directory.
    Start,
    /// After the host entry whose `d_off` this is, the offset `getdents`
    /// resumes the host directory at. The host file system picks it, so it
    /// may be any value and need not grow from one entry to the next.
    Host(u64),
    /// After the rule child of this id, once the host directory is read to
    /// its end. No other rule child ever takes the id, so a rule child added
    /// or removed meanwhile moves no other one past or before it.
    RuleChildren(RuleChildId),
}

/// The bytes of a cursor. Sixteen zero bytes are [`DirCursor::START`].
#[derive(FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
#[repr(C)]
struct CursorBytes {
    part: u8,
    reserved: [u8; 7],
    position: U64,
}

/// The value of [`CursorBytes::part`] for each part of a listing.
const START: u8 = 0;
const HOST: u8 = 1;
const RULE_CHILDREN: u8 = 2;

impl ListingPosition {
    /// `None` for a cursor this server never hands out.
    #[must_use]
    pub fn decode(cursor: DirCursor) -> Option<Self> {
        let bytes: CursorBytes = zerocopy::transmute!(cursor.to_bytes());
        if bytes.reserved != [0; 7] {
            return None;
        }
        let position = bytes.position.get();
        match bytes.part {
            START if position == 0 => Some(Self::Start),
            HOST => Some(Self::Host(position)),
            RULE_CHILDREN => Some(Self::RuleChildren(RuleChildId::new(position))),
            _ => None,
        }
    }

    #[must_use]
    pub fn encode(self) -> DirCursor {
        let (part, position) = match self {
            Self::Start => (START, 0),
            Self::Host(offset) => (HOST, offset),
            Self::RuleChildren(last) => (RULE_CHILDREN, last.get()),
        };
        let bytes = CursorBytes {
            part,
            reserved: [0; 7],
            position: U64::new(position),
        };
        DirCursor::from_bytes(zerocopy::transmute!(bytes))
    }

    /// The offset the host directory is read from, `None` once the host
    /// entries are all listed.
    #[must_use]
    pub fn host_offset(self) -> Option<u64> {
        match self {
            Self::Start => Some(0),
            Self::Host(offset) => Some(offset),
            Self::RuleChildren(_) => None,
        }
    }

    /// The id of the last rule child listed, `None` before the first.
    #[must_use]
    pub fn last_rule_child(self) -> Option<RuleChildId> {
        match self {
            Self::Start | Self::Host(_) => None,
            Self::RuleChildren(last) => Some(last),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_position_comes_back_from_its_cursor() {
        for position in [
            ListingPosition::Start,
            ListingPosition::Host(0),
            ListingPosition::Host(1 << 63),
            ListingPosition::Host(u64::MAX),
            ListingPosition::RuleChildren(RuleChildId::new(0)),
            ListingPosition::RuleChildren(RuleChildId::new(7)),
            ListingPosition::RuleChildren(RuleChildId::new(u64::MAX)),
        ] {
            assert_eq!(
                ListingPosition::decode(position.encode()),
                Some(position),
                "{position:?}"
            );
        }
        assert_eq!(ListingPosition::Start.encode(), DirCursor::START);
        assert_ne!(
            ListingPosition::Host(0).encode(),
            DirCursor::START,
            "a host offset of zero is not the start"
        );
    }

    #[test]
    fn a_cursor_this_server_never_hands_out_names_no_position() {
        let with = |part: u8, reserved: u8, position: u64| {
            let mut bytes = [0; 16];
            bytes[0] = part;
            bytes[3] = reserved;
            bytes[8..].copy_from_slice(&position.to_le_bytes());
            ListingPosition::decode(DirCursor::from_bytes(bytes))
        };
        assert_eq!(with(START, 0, 1), None, "a start with a position");
        assert_eq!(with(HOST, 1, 5), None, "a reserved byte set");
        assert_eq!(with(3, 0, 0), None, "an unknown part");
        assert_eq!(with(u8::MAX, 0, 0), None, "an unknown part");
        assert_eq!(with(HOST, 0, 5), Some(ListingPosition::Host(5)));
    }

    #[test]
    fn the_host_part_reads_from_its_offset_and_the_rule_part_reads_no_host_entry() {
        let last = RuleChildId::new(3);
        assert_eq!(ListingPosition::Start.host_offset(), Some(0));
        assert_eq!(ListingPosition::Host(42).host_offset(), Some(42));
        assert_eq!(ListingPosition::RuleChildren(last).host_offset(), None);
        assert_eq!(ListingPosition::Start.last_rule_child(), None);
        assert_eq!(ListingPosition::Host(42).last_rule_child(), None);
        assert_eq!(
            ListingPosition::RuleChildren(last).last_rule_child(),
            Some(last)
        );
    }
}
