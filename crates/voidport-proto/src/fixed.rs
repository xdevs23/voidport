use core::fmt;
use core::ops::Deref;

use crate::error::FramingError;
use crate::frame::{FRAME_HEADER_LEN, FrameWriter, NOTIFICATION_FIXED_LEN_MAX};
use crate::limits::Limits;
use crate::message::{
    NotificationBody, REQUEST_HEAD_LEN, RESPONSE_HEAD_LEN, RequestBody, RequestHead, ResponseBody,
    WirePayload,
};
use crate::opcode::Opcode;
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
    max(longest, NOTIFICATION_FIXED_LEN_MAX)
}

const fn max(one: usize, other: usize) -> usize {
    if one > other { one } else { other }
}

const NO_REGION_BYTES: Limits = Limits {
    name_max: 0,
    path_max: 0,
    xattr_name_max: 0,
    xattr_size_max: 0,
    xattr_list_max: 0,
};

fn reject_payload(body: &impl WirePayload) -> Result<(), FramingError> {
    match body.payload_len()? {
        0 => Ok(()),
        missing => Err(FramingError::IncompletePayload { missing }),
    }
}

impl FixedFrame {
    /// # Errors
    ///
    /// [`FramingError::IncompletePayload`] for a body that declares a payload,
    /// and the errors of [`FrameWriter::request`].
    pub fn request<M: RequestBody>(
        request_id: u64,
        head: &RequestHead,
        body: &M,
    ) -> Result<Self, FramingError> {
        reject_payload(body)?;
        Self::written(|into| {
            FrameWriter::request(into, &NO_REGION_BYTES, request_id, head, body)?
                .finish()
                .map(<[u8]>::len)
        })
    }

    /// # Errors
    ///
    /// [`FramingError::IncompletePayload`] for a body that declares a payload,
    /// and the errors of [`FrameWriter::response`].
    pub fn response<M: ResponseBody>(request_id: u64, body: &M) -> Result<Self, FramingError> {
        reject_payload(body)?;
        Self::written(|into| {
            FrameWriter::response(into, &NO_REGION_BYTES, request_id, body)?
                .finish()
                .map(<[u8]>::len)
        })
    }

    /// # Errors
    ///
    /// [`FramingError::IncompletePayload`] for a body that declares a payload,
    /// and the errors of [`FrameWriter::notification`].
    pub fn notification<M: NotificationBody>(body: &M) -> Result<Self, FramingError> {
        reject_payload(body)?;
        Self::written(|into| {
            FrameWriter::notification(into, &NO_REGION_BYTES, body)?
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
    use zerocopy::byteorder::little_endian::U32;

    use crate::frame::Frame;
    use crate::limits::tests::UAPI;
    use crate::ops::connection::CancelRequest;
    use crate::ops::node::{LookupRequest, LookupResponse};
    use crate::ops::share::ShareEnded;

    #[test]
    fn the_longest_fixed_frames_fit() {
        let reply = FixedFrame::response(7, &LookupResponse::default()).expect("fits");
        assert_eq!(reply.len(), FrameWriter::response_len::<LookupResponse>(0));
        assert_eq!(Frame::parse(&reply, &UAPI).expect("framed").request_id(), 7);
        let ended = FixedFrame::notification(&ShareEnded::default()).expect("fits");
        assert_eq!(ended.len(), FrameWriter::notification_len::<ShareEnded>(0));
        let refused = FixedFrame::error_response(7, Opcode::Lookup, -2).expect("fits");
        assert_eq!(refused.len(), FrameWriter::ERROR_RESPONSE_LEN);
        let head = RequestHead::new(0, 0, 0, 0);
        let cancel = FixedFrame::request(8, &head, &CancelRequest::default()).expect("fits");
        assert_eq!(cancel.len(), FrameWriter::request_len::<CancelRequest>(0));
    }

    #[test]
    fn a_body_that_declares_a_payload_is_refused() {
        let head = RequestHead::new(1, 0, 0, 0);
        let lookup = LookupRequest {
            name_len: U32::new(3),
        };
        assert_eq!(
            FixedFrame::request(8, &head, &lookup).map(|_| ()),
            Err(FramingError::IncompletePayload { missing: 3 })
        );
    }
}
