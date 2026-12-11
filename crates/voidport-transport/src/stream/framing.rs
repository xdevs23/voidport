// SPDX-License-Identifier: AGPL-3.0-only

use std::io;

use rustix::io::Errno;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use voidport_actor::{OomError, try_reserve_vec, try_vec_with_capacity};
use voidport_linux_limits::LIMITS;
use voidport_proto::PROTOCOL_VERSION;
use voidport_proto::error::FramingError;
use voidport_proto::fixed::FixedFrame;
use voidport_proto::frame::{FRAME_HEADER_LEN, Frame, FrameHeader, FrameKind, FrameWriter, Parsed};
use voidport_proto::message::{REQUEST_HEAD_LEN, RequestHead};
use voidport_proto::opcode::{Opcode, values};
use voidport_proto::ops::handshake::HelloRequest;
use zerocopy::FromBytes as _;

use crate::callback::HelloLimits;

pub fn validate_hello_header(body: &HelloRequest, limits: HelloLimits) -> Result<(), Errno> {
    if body.protocol_version.get() != PROTOCOL_VERSION {
        return Err(Errno::PROTO);
    }
    if body.joins() {
        if body.namespace_len.get() != 0 || body.subpath_len.get() != 0 {
            return Err(Errno::INVAL);
        }
        if body.token_len.get() as usize > limits.max_token_len {
            return Err(Errno::NOENT);
        }
    } else {
        if body.token_len.get() != 0 {
            return Err(Errno::INVAL);
        }
        if body.subpath_len.get() > LIMITS.path_max.saturating_sub(1) {
            return Err(Errno::NAMETOOLONG);
        }
        if body.namespace_len.get() as usize > limits.max_namespace_len {
            return Err(Errno::NOENT);
        }
    }
    if body.auth_len.get() != 0 {
        return Err(Errno::INVAL);
    }
    Ok(())
}

pub(crate) enum ReadHello {
    Ready { request_id: u64, bytes: Vec<u8> },
    Refused { request_id: u64, errno: Errno },
    Closed,
}

pub(crate) async fn read_hello_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    limits: HelloLimits,
    require_eof: bool,
) -> io::Result<ReadHello> {
    const FIXED: usize = FRAME_HEADER_LEN + REQUEST_HEAD_LEN + size_of::<HelloRequest>();
    let mut fixed = [0u8; FIXED];
    if !read_whole(reader, &mut fixed).await? {
        return Ok(ReadHello::Closed);
    }
    let Ok(header) = FrameHeader::parse(&fixed) else {
        return Ok(ReadHello::Closed);
    };
    if header.kind() != FrameKind::Request || header.opcode.get() != values::HELLO {
        return Ok(ReadHello::Closed);
    }
    let request_id = header.request_id.get();
    let Ok((head, rest)) = RequestHead::ref_from_prefix(&fixed[FRAME_HEADER_LEN..]) else {
        return Ok(ReadHello::Closed);
    };
    if head.reserved.get() != 0 {
        return Ok(ReadHello::Closed);
    }
    let Ok(body) = HelloRequest::read_from_bytes(rest) else {
        return Ok(ReadHello::Closed);
    };
    if let Err(errno) = validate_hello_header(&body, limits) {
        return Ok(ReadHello::Refused { request_id, errno });
    }
    let Some(regions) = (body.namespace_len.get() as usize)
        .checked_add(body.subpath_len.get() as usize)
        .and_then(|v| v.checked_add(body.token_len.get() as usize))
    else {
        return Ok(ReadHello::Closed);
    };
    let Some(total) = FIXED.checked_add(regions) else {
        return Ok(ReadHello::Closed);
    };
    let Ok(mut bytes) = try_vec_with_capacity::<u8>(total) else {
        return Ok(ReadHello::Refused {
            request_id,
            errno: Errno::NOMEM,
        });
    };
    bytes.extend_from_slice(&fixed);
    bytes.resize(total, 0);

    if !read_whole(reader, &mut bytes[FIXED..]).await? {
        return Ok(ReadHello::Closed);
    }
    if require_eof {
        let mut trailing = [0u8; 1];
        if reader.read(&mut trailing).await? != 0 {
            return Ok(ReadHello::Closed);
        }
    }
    if Frame::parse(&bytes, &LIMITS)
        .and_then(|frame| frame.request::<HelloRequest>())
        .is_err()
    {
        return Ok(ReadHello::Closed);
    }
    Ok(ReadHello::Ready { request_id, bytes })
}

pub(super) async fn send_error_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    request_id: u64,
    opcode: Opcode,
    errno: Errno,
) -> io::Result<()> {
    let mut buf = [0u8; FrameWriter::ERROR_RESPONSE_LEN];
    if let Ok(reply) =
        FrameWriter::error_response(&mut buf, request_id, opcode, -errno.raw_os_error())
    {
        writer.write_all(reply).await?;
        writer.flush().await?;
    }
    Ok(())
}

#[must_use]
pub const fn releases_leases(opcode: Opcode) -> bool {
    matches!(opcode, Opcode::Recalled | Opcode::Relinquish)
}

pub(crate) struct RequestHeader {
    pub(crate) bytes: [u8; FRAME_HEADER_LEN],
    pub(crate) opcode: Option<Opcode>,
}

pub(crate) async fn read_request_header<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<Option<RequestHeader>> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    if !read_whole(reader, &mut header).await? {
        return Ok(None);
    }
    let parsed = FrameHeader::parse(&header).map_err(framing_io)?;
    if parsed.kind() != FrameKind::Request {
        return Err(framing_io(FramingError::UnexpectedFrameKind {
            expected: FrameKind::Request,
            found: parsed.kind(),
        }));
    }
    if parsed.opcode.get() == values::HELLO {
        return Err(framing_io(FramingError::RepeatedHandshake));
    }
    let opcode = Opcode::try_from(parsed.opcode.get()).ok();
    Ok(Some(RequestHeader {
        bytes: header,
        opcode,
    }))
}

pub(crate) async fn read_request_body<R: AsyncRead + Unpin>(
    reader: &mut R,
    header: &RequestHeader,
) -> io::Result<Vec<u8>> {
    let needed = match Frame::parse_prefix(&header.bytes, &LIMITS).map_err(framing_io)? {
        Parsed::Frame(_) => FRAME_HEADER_LEN,
        Parsed::Need(needed) => needed,
    };
    let mut fixed = [0u8; size_of::<FixedFrame>()];
    let mut bytes = if needed <= fixed.len() {
        fixed[..FRAME_HEADER_LEN].copy_from_slice(&header.bytes);
        let tail = &mut fixed[FRAME_HEADER_LEN..needed];
        if reader.read_exact(tail).await? != tail.len() {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        let total = match Frame::parse_prefix(&fixed[..needed], &LIMITS).map_err(framing_io)? {
            Parsed::Frame(_) => needed,
            Parsed::Need(total) => total,
        };
        let mut bytes = try_vec_with_capacity::<u8>(total).map_err(oom_io)?;
        bytes.extend_from_slice(&fixed[..needed]);
        bytes
    } else {
        let mut bytes = try_vec_with_capacity::<u8>(needed).map_err(oom_io)?;
        bytes.extend_from_slice(&header.bytes);
        bytes
    };
    loop {
        match Frame::parse_prefix(&bytes, &LIMITS).map_err(framing_io)? {
            Parsed::Frame(_) => return Ok(bytes),
            Parsed::Need(next_needed) => {
                let len = bytes.len();
                try_reserve_vec(&mut bytes, next_needed.saturating_sub(len)).map_err(oom_io)?;
                bytes.resize(next_needed, 0);
                let rest = &mut bytes[len..];
                if reader.read_exact(rest).await? != rest.len() {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                }
            }
        }
    }
}

pub(crate) async fn read_whole<R: AsyncRead + Unpin>(
    reader: &mut R,
    buffer: &mut [u8],
) -> io::Result<bool> {
    match reader.read_exact(buffer).await {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error),
    }
}

pub(crate) fn framing_io(error: FramingError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

pub(crate) fn oom_io(error: OomError) -> io::Error {
    io::Error::new(io::ErrorKind::OutOfMemory, error.to_string())
}
