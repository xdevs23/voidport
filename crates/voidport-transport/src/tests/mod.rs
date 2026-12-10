// SPDX-License-Identifier: AGPL-3.0-only

mod holder;
mod listeners;
mod stream;
mod subscribe;
mod virtio;

use std::error::Error;
use std::io;

use tokio::io::{AsyncRead, AsyncReadExt as _};
use voidport_linux_limits::LIMITS;
use voidport_proto::PROTOCOL_VERSION;
use voidport_proto::frame::{FRAME_HEADER_LEN, Frame, FrameWriter, Parsed};
use voidport_proto::message::{RequestBody, RequestHead, ResponseBody};
use voidport_proto::ops::connection::PingRequest;
use voidport_proto::ops::file::{ReadRequest, WriteRequest};
use voidport_proto::ops::handshake::{
    HelloReply, HelloRequest, Mutability, Pings, RemovedNames, hello_flags,
};
use voidport_proto::ops::recall::RecalledRequest;
use zerocopy::byteorder::little_endian::{U32, U64};

pub(super) type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

fn build_request<M: RequestBody>(
    request_id: u64,
    node_id: u64,
    body: &M,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; 256 + payload.len()];
    let mut writer = FrameWriter::request(
        &mut buf,
        &LIMITS,
        request_id,
        &RequestHead::new(node_id, 0, 0, 0),
        body,
    )
    .map_err(|err| io::Error::other(err.to_string()))?;
    if !payload.is_empty() {
        let slot = writer
            .payload_buf(payload.len())
            .map_err(|err| io::Error::other(err.to_string()))?;
        slot.copy_from_slice(payload);
    }
    let len = writer
        .finish()
        .map_err(|err| io::Error::other(err.to_string()))?
        .len();
    buf.truncate(len);
    Ok(buf)
}

fn build_response<M: ResponseBody>(
    request_id: u64,
    body: &M,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; 256 + payload.len()];
    let mut writer = FrameWriter::response(&mut buf, &LIMITS, request_id, body)
        .map_err(|err| io::Error::other(err.to_string()))?;
    if !payload.is_empty() {
        let slot = writer
            .payload_buf(payload.len())
            .map_err(|err| io::Error::other(err.to_string()))?;
        slot.copy_from_slice(payload);
    }
    let len = writer
        .finish()
        .map_err(|err| io::Error::other(err.to_string()))?
        .len();
    buf.truncate(len);
    Ok(buf)
}

pub(super) fn encode_hello_request(request_id: u64, namespace: &[u8]) -> io::Result<Vec<u8>> {
    let body = HelloRequest::new(
        u32::try_from(namespace.len()).map_err(io::Error::other)?,
        0,
        RemovedNames::Ignored,
        Mutability::Mutable,
    );
    build_request(request_id, 0, &body, namespace)
}

pub(super) fn encode_hello_reply(request_id: u64, connection_id: u64) -> io::Result<Vec<u8>> {
    let token = b"test-session-token";
    let body = HelloReply {
        root_node_id: U64::new(1),
        protocol_version: U32::new(PROTOCOL_VERSION),
        flags: U32::new(Pings::Answered.flags() | hello_flags::PING),
        connection_id: U64::new(connection_id),
        token_len: U32::new(u32::try_from(token.len()).map_err(io::Error::other)?),
        reserved: U32::ZERO,
    };
    build_response(request_id, &body, token)
}

pub(super) fn encode_ping_request(request_id: u64) -> io::Result<Vec<u8>> {
    build_request(request_id, 0, &PingRequest::new(), &[])
}

pub(super) fn encode_recalled_request(request_id: u64, recall: u64) -> io::Result<Vec<u8>> {
    build_request(
        request_id,
        0,
        &RecalledRequest {
            recall: U64::new(recall),
        },
        &[],
    )
}

pub(super) fn encode_read_request(
    request_id: u64,
    offset: u64,
    size: u32,
    flags: u32,
) -> io::Result<Vec<u8>> {
    let body = ReadRequest {
        handle: U64::new(1),
        offset: U64::new(offset),
        size: U32::new(size),
        flags: U32::new(flags),
    };
    build_request(request_id, 1, &body, &[])
}

pub(super) fn encode_write_request(
    request_id: u64,
    node_id: u64,
    offset: u64,
    data_len: u32,
) -> io::Result<Vec<u8>> {
    let body = WriteRequest {
        handle: U64::new(1),
        offset: U64::new(offset),
        data_len: U32::new(data_len),
        flags: U32::ZERO,
        write_flags: U32::ZERO,
        reserved: U32::ZERO,
    };
    build_request(request_id, node_id, &body, &[])
}

pub(super) async fn read_next_frame<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    let _read = reader.read_exact(&mut header).await?;
    let needed = match Frame::parse_prefix(&header, &LIMITS)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?
    {
        Parsed::Frame(_) => FRAME_HEADER_LEN,
        Parsed::Need(n) => n,
    };
    let mut bytes = vec![0u8; needed];
    bytes[..FRAME_HEADER_LEN].copy_from_slice(&header);
    if needed > FRAME_HEADER_LEN {
        let _read = reader.read_exact(&mut bytes[FRAME_HEADER_LEN..]).await?;
    }
    loop {
        match Frame::parse_prefix(&bytes, &LIMITS)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?
        {
            Parsed::Frame(_) => return Ok(bytes),
            Parsed::Need(next) => {
                let have = bytes.len();
                bytes.resize(next, 0);
                let _read = reader.read_exact(&mut bytes[have..]).await?;
            }
        }
    }
}
