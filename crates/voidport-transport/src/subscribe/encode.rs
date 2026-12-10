// SPDX-License-Identifier: AGPL-3.0-only

use voidport_linux_limits::LIMITS;
use voidport_proto::error::FramingError;
use voidport_proto::fixed::FixedFrame;
use voidport_proto::frame::FrameWriter;
use voidport_proto::length::wire_len;
use voidport_proto::message::NotificationBody;
use voidport_proto::ops::recall::{NameRemoved, Recall, WindowRecall};
use voidport_proto::ops::share::{
    SHARE_END_NAMESPACE_REMOVED, SHARE_KIND_DIRECTORY, SHARE_KIND_FILE, SHARE_KIND_UNKNOWN,
    SHARE_MODE_RO, SHARE_MODE_RW, ShareAdded, ShareChanged, ShareEnded, ShareEntryHeader,
    ShareRemoved, ShareSnapshotBegin, ShareSnapshotEnd,
};
use zerocopy::IntoBytes as _;
use zerocopy::byteorder::little_endian::{U16, U32, U64};

use super::{RecallCovers, RecallNotice, ShareEntry, ShareKind, ShareMode};

impl ShareMode {
    #[must_use]
    pub const fn wire(self) -> u16 {
        match self {
            Self::Ro => SHARE_MODE_RO,
            Self::Rw => SHARE_MODE_RW,
        }
    }
}

impl ShareKind {
    #[must_use]
    pub const fn wire(self) -> u16 {
        match self {
            Self::Unknown => SHARE_KIND_UNKNOWN,
            Self::Directory => SHARE_KIND_DIRECTORY,
            Self::File => SHARE_KIND_FILE,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareChange<'a> {
    Removed(&'a str),
    Changed(&'a str, ShareEntry),
    Added(&'a str, ShareEntry),
}

const fn max_usize(a: usize, b: usize) -> usize {
    if a > b { a } else { b }
}

pub const SHARE_CHANGE_LONGEST: usize = max_usize(
    max_usize(
        FrameWriter::notification_len::<ShareAdded>(LIMITS.path_max as usize),
        FrameWriter::notification_len::<ShareChanged>(LIMITS.path_max as usize),
    ),
    FrameWriter::notification_len::<ShareRemoved>(LIMITS.path_max as usize),
);

pub const NAME_REMOVED_LONGEST: usize =
    FrameWriter::notification_len::<NameRemoved>(LIMITS.name_max as usize);

impl ShareChange<'_> {
    /// # Errors
    /// Returns [`FramingError`] if the frame does not fit or exceeds limits.
    pub fn encode(&self, into: &mut [u8]) -> Result<usize, FramingError> {
        match *self {
            Self::Removed(path) => encode_payload(
                into,
                wire_len(path.len()).map(|path_len| ShareRemoved { path_len }),
                path.as_bytes(),
            ),
            Self::Changed(path, entry) => encode_payload(
                into,
                wire_len(path.len()).map(|path_len| ShareChanged {
                    mode: U16::new(entry.mode.wire()),
                    kind: U16::new(entry.kind.wire()),
                    path_len,
                }),
                path.as_bytes(),
            ),
            Self::Added(path, entry) => encode_payload(
                into,
                wire_len(path.len()).map(|path_len| ShareAdded {
                    mode: U16::new(entry.mode.wire()),
                    kind: U16::new(entry.kind.wire()),
                    path_len,
                }),
                path.as_bytes(),
            ),
        }
    }
}

/// # Errors
/// Returns [`FramingError`] if the path exceeds wire limits or `into` is too small.
pub fn encode_entry(
    path: &str,
    entry: &ShareEntry,
    into: &mut [u8],
) -> Result<usize, FramingError> {
    let header = ShareEntryHeader::new(entry.mode.wire(), entry.kind.wire(), wire_len(path.len())?);
    let header_bytes = header.as_bytes();
    let len = header_bytes
        .len()
        .checked_add(path.len())
        .ok_or(FramingError::LengthOverflow)?;
    let found = into.len();
    let slot = into
        .get_mut(..len)
        .ok_or(FramingError::BufferTooSmall { needed: len, found })?;
    slot[..header_bytes.len()].copy_from_slice(header_bytes);
    slot[header_bytes.len()..].copy_from_slice(path.as_bytes());
    Ok(len)
}

/// # Errors
/// Returns [`FramingError`] if the name exceeds protocol limits or `into` is too small.
pub fn name_removed_frame(
    parent: u64,
    name: &[u8],
    into: &mut [u8],
) -> Result<usize, FramingError> {
    encode_payload(
        into,
        wire_len(name.len()).map(|name_len| NameRemoved {
            parent_node_id: U64::new(parent),
            name_len,
        }),
        name,
    )
}

/// # Errors
/// Returns [`FramingError`] if encoding fails.
pub fn recall_frame(notice: &RecallNotice) -> Result<FixedFrame, FramingError> {
    let (node_id, recall) = (U64::new(notice.node_id), U64::new(notice.recall));
    match notice.covers {
        RecallCovers::Grants(grants) => FixedFrame::notification(&Recall {
            node_id,
            recall,
            covers: grants.to_wire(),
            reserved: U32::ZERO,
        }),
        RecallCovers::WindowFrom(from) => FixedFrame::notification(&WindowRecall {
            node_id,
            recall,
            from: U64::new(from),
        }),
    }
}

/// # Errors
/// Returns [`FramingError`] if encoding fails.
pub fn ended_frame(reason: u32) -> Result<FixedFrame, FramingError> {
    FixedFrame::notification(&ShareEnded {
        reason: U32::new(reason),
    })
}

/// # Errors
/// Returns [`FramingError`] if encoding fails.
pub fn namespace_removed_frame() -> Result<FixedFrame, FramingError> {
    ended_frame(SHARE_END_NAMESPACE_REMOVED)
}

pub(super) fn snapshot_begin(count: usize) -> Result<FixedFrame, FramingError> {
    let entries = wire_len(count)?;
    FixedFrame::notification(&ShareSnapshotBegin {
        entries,
        reserved: U32::ZERO,
    })
}

pub(super) fn snapshot_end() -> Result<FixedFrame, FramingError> {
    FixedFrame::notification(&ShareSnapshotEnd {
        reserved: U32::ZERO,
    })
}

fn encode_payload<M: NotificationBody>(
    into: &mut [u8],
    body: Result<M, FramingError>,
    payload: &[u8],
) -> Result<usize, FramingError> {
    let mut writer = FrameWriter::notification(into, &LIMITS, &body?)?;
    writer.payload(payload)?;
    Ok(writer.finish()?.len())
}
