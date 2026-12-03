//! The shared memory window of a virtio device: a guest maps a range of an
//! open file into it at an offset the guest chooses, and reads and writes the
//! file through its own memory from then on. A mapping belongs to the channel
//! that made it and ends with that channel.

use zerocopy::byteorder::little_endian::{U32, U64};

use crate::error::FramingError;
use crate::macros::{wire_body, wire_struct};
use crate::opcode::Opcode;

pub mod map_window_flags {
    /// The guest may store into the mapped range. Without it, the range is
    /// mapped for reading only.
    pub const WRITE: u32 = 1 << 0;
}

/// What the guest may do with the bytes of a mapped range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WindowAccess {
    Read,
    ReadWrite,
}

wire_struct! {
    pub struct MapWindowRequest {
        pub handle: U64,
        pub file_offset: U64,
        pub window_offset: U64,
        pub len: U64,
        pub flags: U32,
        pub reserved: U32,
    }
    check = MapWindowRequest::check_ranges;
}

wire_body!(request MapWindowRequest => Opcode::MapWindow);

impl MapWindowRequest {
    #[must_use]
    pub fn new(
        handle: u64,
        file_offset: u64,
        window_offset: u64,
        len: u64,
        access: WindowAccess,
    ) -> Self {
        let flags = match access {
            WindowAccess::Read => 0,
            WindowAccess::ReadWrite => map_window_flags::WRITE,
        };
        Self {
            handle: U64::new(handle),
            file_offset: U64::new(file_offset),
            window_offset: U64::new(window_offset),
            len: U64::new(len),
            flags: U32::new(flags),
            reserved: U32::ZERO,
        }
    }

    #[must_use]
    pub fn access(&self) -> WindowAccess {
        if self.flags.get() & map_window_flags::WRITE == 0 {
            WindowAccess::Read
        } else {
            WindowAccess::ReadWrite
        }
    }

    fn check_ranges(&self) -> Result<(), FramingError> {
        let flags = self.flags.get();
        if flags & !map_window_flags::WRITE != 0 {
            return Err(FramingError::UnknownWindowFlags { flags });
        }
        check_range(self.window_offset.get(), self.len.get())?;
        check_range(self.file_offset.get(), self.len.get())
    }
}

wire_struct! {
    pub struct MapWindowResponse;
}

wire_body!(response MapWindowResponse => Opcode::MapWindow);

wire_struct! {
    /// A range that the channel has not mapped is unmapped already, so taking
    /// it back succeeds.
    pub struct UnmapWindowRequest {
        pub window_offset: U64,
        pub len: U64,
    }
    check = UnmapWindowRequest::check_ranges;
}

wire_body!(request UnmapWindowRequest => Opcode::UnmapWindow);

impl UnmapWindowRequest {
    #[must_use]
    pub fn new(window_offset: u64, len: u64) -> Self {
        Self {
            window_offset: U64::new(window_offset),
            len: U64::new(len),
        }
    }

    fn check_ranges(&self) -> Result<(), FramingError> {
        check_range(self.window_offset.get(), self.len.get())
    }
}

wire_struct! {
    pub struct UnmapWindowResponse;
}

wire_body!(response UnmapWindowResponse => Opcode::UnmapWindow);

fn check_range(offset: u64, len: u64) -> Result<(), FramingError> {
    if len == 0 {
        return Err(FramingError::EmptyWindowRange);
    }
    offset
        .checked_add(len)
        .map(|_end| ())
        .ok_or(FramingError::WindowRangeOverflow)
}

#[cfg(test)]
mod tests {
    use core::mem::{offset_of, size_of};
    use std::vec::Vec;

    use super::*;
    use crate::fixed::FixedFrame;
    use crate::frame::{FRAME_HEADER_LEN, Frame};
    use crate::limits::LIMITS;
    use crate::message::{REQUEST_HEAD_LEN, RequestHead, ResponseOutcome};

    const BODY: usize = FRAME_HEADER_LEN + REQUEST_HEAD_LEN;

    fn head() -> RequestHead {
        RequestHead::new(0, 0, 0, 0)
    }

    /// A frame of `body` encoded whole, and then its body overwritten with
    /// `written`, which the encoder would refuse.
    fn frame_carrying<M: crate::message::RequestBody>(body: &M, written: &M) -> Vec<u8> {
        let frame = FixedFrame::request(1, &head(), body).expect("a valid body encodes");
        let mut bytes = frame.to_vec();
        bytes[BODY..].copy_from_slice(written.as_bytes());
        bytes
    }

    #[test]
    fn the_layouts_are_pinned() {
        assert_eq!(size_of::<MapWindowRequest>(), 40);
        assert_eq!(offset_of!(MapWindowRequest, handle), 0);
        assert_eq!(offset_of!(MapWindowRequest, file_offset), 8);
        assert_eq!(offset_of!(MapWindowRequest, window_offset), 16);
        assert_eq!(offset_of!(MapWindowRequest, len), 24);
        assert_eq!(offset_of!(MapWindowRequest, flags), 32);
        assert_eq!(offset_of!(MapWindowRequest, reserved), 36);
        assert_eq!(size_of::<MapWindowResponse>(), 0);
        assert_eq!(size_of::<UnmapWindowRequest>(), 16);
        assert_eq!(offset_of!(UnmapWindowRequest, window_offset), 0);
        assert_eq!(offset_of!(UnmapWindowRequest, len), 8);
        assert_eq!(size_of::<UnmapWindowResponse>(), 0);
    }

    #[test]
    fn a_map_request_round_trips_with_its_access() {
        for access in [WindowAccess::Read, WindowAccess::ReadWrite] {
            let sent = MapWindowRequest::new(7, 1 << 20, 3 << 21, 1 << 21, access);
            let frame = FixedFrame::request(9, &head(), &sent).expect("encodes");
            let parsed = Frame::parse(&frame, &LIMITS).expect("parses");
            assert_eq!(parsed.opcode(), Ok(Opcode::MapWindow));
            let request = parsed.request::<MapWindowRequest>().expect("a map request");
            assert_eq!(*request.body(), sent);
            assert_eq!(request.body().access(), access);
            assert!(request.payload().is_empty());
        }
    }

    #[test]
    fn an_unmap_request_and_both_replies_round_trip() {
        let sent = UnmapWindowRequest::new(1 << 21, 1 << 21);
        let frame = FixedFrame::request(4, &head(), &sent).expect("encodes");
        let parsed = Frame::parse(&frame, &LIMITS).expect("parses");
        let request = parsed.request::<UnmapWindowRequest>().expect("an unmap");
        assert_eq!(*request.body(), sent);

        let mapped = FixedFrame::response(9, &MapWindowResponse).expect("encodes");
        let parsed = Frame::parse(&mapped, &LIMITS).expect("parses");
        assert!(matches!(
            parsed.response::<MapWindowResponse>(),
            Ok(ResponseOutcome::Success(_))
        ));
        let unmapped = FixedFrame::response(4, &UnmapWindowResponse).expect("encodes");
        let parsed = Frame::parse(&unmapped, &LIMITS).expect("parses");
        assert!(matches!(
            parsed.response::<UnmapWindowResponse>(),
            Ok(ResponseOutcome::Success(_))
        ));
    }

    #[test]
    fn a_map_request_the_wire_does_not_allow_is_refused_on_both_sides() {
        let valid = MapWindowRequest::new(7, 0, 0, 4096, WindowAccess::Read);
        let unknown_flag = MapWindowRequest {
            flags: U32::new(map_window_flags::WRITE | (1 << 5)),
            ..valid
        };
        let reserved = MapWindowRequest {
            reserved: U32::new(1),
            ..valid
        };
        let empty = MapWindowRequest {
            len: U64::ZERO,
            ..valid
        };
        let past_the_file = MapWindowRequest {
            file_offset: U64::new(u64::MAX - 4095),
            len: U64::new(4096),
            ..valid
        };
        let past_the_window = MapWindowRequest {
            window_offset: U64::new(u64::MAX),
            len: U64::new(1),
            ..valid
        };
        for (invalid, error) in [
            (
                unknown_flag,
                FramingError::UnknownWindowFlags {
                    flags: map_window_flags::WRITE | (1 << 5),
                },
            ),
            (reserved, FramingError::ReservedFieldNonZero),
            (empty, FramingError::EmptyWindowRange),
            (past_the_file, FramingError::WindowRangeOverflow),
            (past_the_window, FramingError::WindowRangeOverflow),
        ] {
            assert_eq!(
                FixedFrame::request(1, &head(), &invalid).map(|_| ()),
                Err(error),
                "the sender refuses {invalid:?}"
            );
            let bytes = frame_carrying(&valid, &invalid);
            assert_eq!(
                Frame::parse(&bytes, &LIMITS).map(|_| ()),
                Err(error),
                "the receiver refuses {invalid:?}"
            );
        }
    }

    #[test]
    fn a_range_that_ends_at_the_last_offset_is_allowed() {
        let last = MapWindowRequest::new(
            7,
            u64::MAX - 4096,
            u64::MAX - 4096,
            4096,
            WindowAccess::Read,
        );
        assert!(FixedFrame::request(1, &head(), &last).is_ok());
        let last = UnmapWindowRequest::new(u64::MAX - 1, 1);
        assert!(FixedFrame::request(1, &head(), &last).is_ok());
    }

    #[test]
    fn an_unmap_request_the_wire_does_not_allow_is_refused_on_both_sides() {
        let valid = UnmapWindowRequest::new(0, 4096);
        for (invalid, error) in [
            (
                UnmapWindowRequest::new(4096, 0),
                FramingError::EmptyWindowRange,
            ),
            (
                UnmapWindowRequest::new(u64::MAX - 4095, 4097),
                FramingError::WindowRangeOverflow,
            ),
        ] {
            assert_eq!(
                FixedFrame::request(1, &head(), &invalid).map(|_| ()),
                Err(error),
                "the sender refuses {invalid:?}"
            );
            let bytes = frame_carrying(&valid, &invalid);
            assert_eq!(
                Frame::parse(&bytes, &LIMITS).map(|_| ()),
                Err(error),
                "the receiver refuses {invalid:?}"
            );
        }
    }
}
