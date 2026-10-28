use core::fmt;
use core::ops::Deref;

use crate::error::FramingError;
use crate::frame::{FRAME_HEADER_LEN, FrameWriter};
use crate::limits::LIMITS;
use crate::message::{
    NotificationBody, REQUEST_HEAD_LEN, RESPONSE_HEAD_LEN, RequestBody, RequestHead, ResponseBody,
};
use crate::opcode::{NotificationOpcode, Opcode};
use crate::table;

/// A frame without a payload. Every such frame fits in place, so building one
/// does not allocate.
pub struct FixedFrame {
    bytes: [u8; LONGEST],
    len: usize,
}

const LONGEST: usize = longest();

const fn longest() -> usize {
    let mut longest = FRAME_HEADER_LEN + RESPONSE_HEAD_LEN;
    let mut index = 0;
    while index < Opcode::ALL.len() {
        if let Some(layout) = table::response(Opcode::ALL[index]) {
            longest = max(longest, FRAME_HEADER_LEN + RESPONSE_HEAD_LEN + layout.fixed);
        }
        let layout = table::request(Opcode::ALL[index]);
        longest = max(longest, FRAME_HEADER_LEN + REQUEST_HEAD_LEN + layout.fixed);
        index += 1;
    }
    let mut index = 0;
    while index < NotificationOpcode::ALL.len() {
        let layout = table::notification(NotificationOpcode::ALL[index]);
        longest = max(longest, FRAME_HEADER_LEN + layout.fixed);
        index += 1;
    }
    longest
}

const fn max(one: usize, other: usize) -> usize {
    if one > other { one } else { other }
}

impl FixedFrame {
    /// # Errors
    ///
    /// The errors of [`FrameWriter::request`], and of [`FrameWriter::finish`]
    /// for a body that declares a payload.
    pub fn request<M: RequestBody>(
        request_id: u64,
        head: &RequestHead,
        body: &M,
    ) -> Result<Self, FramingError> {
        Self::written(|into| {
            FrameWriter::request(into, &LIMITS, request_id, head, body)?
                .finish()
                .map(<[u8]>::len)
        })
    }

    /// # Errors
    ///
    /// The errors of [`FrameWriter::response`], and of
    /// [`FrameWriter::finish`] for a body that declares a payload.
    pub fn response<M: ResponseBody>(request_id: u64, body: &M) -> Result<Self, FramingError> {
        Self::written(|into| {
            FrameWriter::response(into, &LIMITS, request_id, body)?
                .finish()
                .map(<[u8]>::len)
        })
    }

    /// # Errors
    ///
    /// The errors of [`FrameWriter::notification`], and of
    /// [`FrameWriter::finish`] for a body that declares a payload.
    pub fn notification<M: NotificationBody>(body: &M) -> Result<Self, FramingError> {
        Self::written(|into| {
            FrameWriter::notification(into, &LIMITS, body)?
                .finish()
                .map(<[u8]>::len)
        })
    }

    /// # Errors
    ///
    /// The errors of [`FrameWriter::error_response`].
    pub fn error_response(
        request_id: u64,
        opcode: Opcode,
        status: i32,
    ) -> Result<Self, FramingError> {
        Self::written(|into| {
            FrameWriter::error_response(into, request_id, opcode, status).map(<[u8]>::len)
        })
    }

    fn written(
        write: impl FnOnce(&mut [u8]) -> Result<usize, FramingError>,
    ) -> Result<Self, FramingError> {
        let mut bytes = [0u8; LONGEST];
        let len = write(&mut bytes)?;
        Ok(Self { bytes, len })
    }
}

impl Deref for FixedFrame {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl fmt::Debug for FixedFrame {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FixedFrame")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::Frame;
    use crate::ops::connection::CancelRequest;
    use crate::ops::node::LookupResponse;
    use crate::ops::share::ShareEnded;

    #[test]
    fn the_longest_fixed_frames_fit() {
        let reply = FixedFrame::response(7, &LookupResponse::default()).expect("fits");
        assert_eq!(reply.len(), FrameWriter::response_len::<LookupResponse>(0));
        assert_eq!(
            Frame::parse(&reply, &LIMITS).expect("framed").request_id(),
            7
        );
        let ended = FixedFrame::notification(&ShareEnded::default()).expect("fits");
        assert_eq!(ended.len(), FrameWriter::notification_len::<ShareEnded>(0));
        let refused = FixedFrame::error_response(7, Opcode::Lookup, -2).expect("fits");
        assert_eq!(refused.len(), FrameWriter::ERROR_RESPONSE_LEN);
        let head = RequestHead::new(0, 0, 0, 0);
        let cancel = FixedFrame::request(8, &head, &CancelRequest::default()).expect("fits");
        assert_eq!(cancel.len(), FrameWriter::request_len::<CancelRequest>(0));
    }
}
