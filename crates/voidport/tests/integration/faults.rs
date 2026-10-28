//! The frames are hand-assembled because they must be malformed: the protocol
//! encoder refuses to produce a frame its own parser would reject.

use std::io::{Read as _, Write as _};
use std::net::{Shutdown, SocketAddr, TcpListener};
use std::pin::pin;
use std::thread::JoinHandle;

use rustix::io::Errno;
use voidport::client::{Client, ConnectError, Memory, Origin};
use voidport::url::Endpoint;
use voidport_proto::PROTOCOL_VERSION;
use voidport_proto::frame::{
    FLAG_RESPONSE, FRAME_HEADER_LEN, Frame, FrameHeader, FrameWriter, Parsed,
};
use voidport_proto::length::wire_len;
use voidport_proto::limits::LIMITS;
use voidport_proto::message::ResponseHead;
use voidport_proto::ops::handshake::HelloReply;
use zerocopy::byteorder::little_endian::{U32, U64};
use zerocopy::{FromBytes as _, IntoBytes as _};

use crate::resilience::poll_once;

#[derive(Clone, Copy, Debug)]
enum Fault {
    WrongOpcode,
    InvalidStatus,
}

impl Fault {
    fn frame(self, opcode: u16, request_id: u64) -> Vec<u8> {
        let mut bytes = Vec::new();
        match self {
            Self::WrongOpcode => {
                // Any opcode but the one asked for, with an error status so
                // nothing follows it.
                let header = FrameHeader::new(opcode.wrapping_add(1), FLAG_RESPONSE, request_id);
                bytes.extend_from_slice(header.as_bytes());
                bytes.extend_from_slice(ResponseHead::new(-2).as_bytes());
            }
            Self::InvalidStatus => {
                let header = FrameHeader::new(opcode, FLAG_RESPONSE, request_id);
                bytes.extend_from_slice(header.as_bytes());
                // Positive: no conforming peer can produce it, and it is not an
                // errno the caller could be handed.
                bytes.extend_from_slice(ResponseHead::new(7).as_bytes());
            }
        }
        bytes
    }
}

/// It waits for the request before answering, so the fault arrives while it is
/// outstanding. The joined peer reports every byte up to stream closure after
/// the fault, which must be none.
fn fault_server(fault: Fault) -> (SocketAddr, JoinHandle<usize>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a free port");
    let address = listener.local_addr().expect("a bound address");
    let peer = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("the client connects");
        greet(&mut stream);
        let first = read_frame(&mut stream).expect("a request");
        let (header, _) = FrameHeader::ref_from_prefix(&first).expect("a header");
        let bytes = fault.frame(header.opcode.get(), header.request_id.get());
        stream.write_all(&bytes).expect("the client is listening");

        // EOF fences the complete send stream. Silence for any duration
        // cannot establish that the connection has stopped transmitting.
        stream
            .read_to_end(&mut Vec::new())
            .expect("the poisoned connection closes")
    });

    (address, peer)
}

/// Its first connection ends half way through the frame that answers the
/// first request, and the next session gets that request again and answers it
/// with `ENOENT`. The joined peer reports every byte the client sent on the
/// first connection after the cut, which must be none.
fn cutting_server() -> (SocketAddr, JoinHandle<usize>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a free port");
    let address = listener.local_addr().expect("a bound address");
    let peer = std::thread::spawn(move || {
        let (mut cut, _) = listener.accept().expect("the client connects");
        greet(&mut cut);
        let first = read_frame(&mut cut).expect("a request");
        let (header, _) = FrameHeader::ref_from_prefix(&first).expect("a header");
        let header = FrameHeader::new(header.opcode.get(), FLAG_RESPONSE, header.request_id.get());
        cut.write_all(header.as_bytes())
            .and_then(|()| cut.write_all(ResponseHead::new(0).as_bytes()))
            .and_then(|()| cut.write_all(&[0u8; 4]))
            .expect("the client is listening");
        cut.shutdown(Shutdown::Write)
            .expect("the write half closes");
        let after = cut
            .read_to_end(&mut Vec::new())
            .expect("the cut connection closes");

        let (mut next, _) = listener.accept().expect("the client connects again");
        greet(&mut next);
        let again = read_frame(&mut next).expect("the request sent again");
        let again = Frame::parse(&again, &LIMITS).expect("a well-framed request");
        let opcode = again.opcode().expect("a known opcode");
        let mut buffer = [0u8; FrameWriter::ERROR_RESPONSE_LEN];
        let answer =
            FrameWriter::error_response(&mut buffer, again.request_id(), opcode, -libc::ENOENT)
                .expect("encodable");
        next.write_all(answer).expect("the client is listening");
        let _until_the_close = next
            .read_to_end(&mut Vec::new())
            .expect("the client closes the connection");
        after
    });
    (address, peer)
}

/// Answers the hello on `stream`, which the client opened.
fn greet(stream: &mut std::net::TcpStream) {
    let hello = read_frame(stream).expect("a hello");
    let request_id = Frame::parse(&hello, &LIMITS)
        .expect("a well-framed hello")
        .request_id();
    let token = b"token";
    let mut buffer = [0u8; 64];
    let reply = hello_reply(1);
    let mut writer = FrameWriter::response(
        &mut buffer,
        &LIMITS,
        request_id,
        &HelloReply {
            token_len: wire_len(token.len()).expect("a token the frame carries"),
            ..reply
        },
    )
    .expect("encodable");
    writer.payload(token).expect("fits");
    let reply = writer.finish().expect("whole").to_vec();
    stream.write_all(&reply).expect("the client is listening");
}

fn read_frame(stream: &mut std::net::TcpStream) -> Option<Vec<u8>> {
    let mut bytes = vec![0u8; FRAME_HEADER_LEN];
    stream.read_exact(&mut bytes).ok()?;
    loop {
        match Frame::parse_prefix(&bytes, &LIMITS).expect("a well-framed message") {
            Parsed::Frame(_) => return Some(bytes),
            Parsed::Need(needed) => {
                let have = bytes.len();
                bytes.resize(needed, 0);
                stream.read_exact(&mut bytes[have..]).ok()?;
            }
        }
    }
}

fn assert_poisons(fault: Fault) {
    let (address, observed) = fault_server(fault);
    let endpoint = Endpoint::Tcp {
        host: address.ip().to_string(),
        port: address.port(),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");

    runtime.block_on(async move {
        let client = Client::mount(&endpoint, "namespace", b"", Memory::host())
            .await
            .expect("the handshake succeeds");

        // The request outstanding when the fault arrives. The connection was
        // the session's only one, so its loss is the session's.
        let lookup = client
            .lookup(Origin::default(), client.root_node_id(), b"anything")
            .await;
        assert_eq!(
            lookup.err(),
            Some(Errno::IO),
            "{fault:?}: outstanding lookup"
        );
        assert!(client.death().is_some(), "{fault:?}: the session ended");

        let mut later = pin!(client.getattr(Origin::default(), client.root_node_id(), None));
        assert!(
            poll_once(later.as_mut()).await.is_pending(),
            "{fault:?}: a request after the fault waits for the next session"
        );
        client.close();
    });

    drop(runtime);
    let after = observed.join().expect("the fault server completed");
    assert_eq!(
        after, 0,
        "{fault:?}: the client sent {after} bytes on a dead connection"
    );
}

#[test]
fn a_response_with_the_wrong_opcode_poisons_the_connection() {
    assert_poisons(Fault::WrongOpcode);
}

#[test]
fn a_response_with_an_impossible_status_poisons_the_connection() {
    assert_poisons(Fault::InvalidStatus);
}

/// A connection that ends inside a frame ended as a stopped server ends it,
/// so the request is sent again in the next session.
#[test]
fn a_reply_cut_off_half_way_is_answered_by_the_next_session() {
    let (address, observed) = cutting_server();
    let endpoint = Endpoint::Tcp {
        host: address.ip().to_string(),
        port: address.port(),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    runtime.block_on(async move {
        let client = Client::mount(&endpoint, "namespace", b"", Memory::host())
            .await
            .expect("the handshake succeeds");
        let lookup = client
            .lookup(Origin::default(), client.root_node_id(), b"anything")
            .await;
        assert_eq!(
            lookup.err(),
            Some(Errno::NOENT),
            "the answer of the next session"
        );
        client.close();
    });
    drop(runtime);
    let after = observed.join().expect("the cutting server completed");
    assert_eq!(
        after, 0,
        "the client sent {after} bytes on a dead connection"
    );
}

fn hello_reply(root_node_id: u64) -> HelloReply {
    HelloReply {
        root_node_id: U64::new(root_node_id),
        protocol_version: U32::new(PROTOCOL_VERSION),
        flags: U32::ZERO,
        connection_id: U64::new(1),
        token_len: U32::ZERO,
        reserved: U32::ZERO,
    }
}

/// `answered_id` is the request id it echoes, which a conforming server takes
/// from the `Hello` it just read.
fn announcing_server(reply: HelloReply, answered_id: Option<u64>) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a free port");
    let address = listener.local_addr().expect("a bound address");
    let peer = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("the client connects");
        let hello = read_frame(&mut stream).expect("a hello");
        let request_id = Frame::parse(&hello, &LIMITS)
            .expect("a well-framed hello")
            .request_id();
        let mut buffer = [0u8; 64];
        let bytes = FrameWriter::response(
            &mut buffer,
            &LIMITS,
            answered_id.unwrap_or(request_id),
            &reply,
        )
        .and_then(FrameWriter::finish)
        .expect("encodable")
        .to_vec();
        stream.write_all(&bytes).expect("the hello reply is sent");
        // Keep the peer alive until the client closes after its own refusal.
        let after = stream
            .read_to_end(&mut Vec::new())
            .expect("the refused connection closes");
        assert_eq!(after, 0, "a refused mount sends no operations");
    });
    (address, peer)
}

fn refusal(reply: HelloReply, answered_id: Option<u64>) -> ConnectError {
    let (address, peer) = announcing_server(reply, answered_id);
    let endpoint = Endpoint::Tcp {
        host: address.ip().to_string(),
        port: address.port(),
    };
    let error = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(async move {
            Client::mount(&endpoint, "namespace", b"", Memory::host())
                .await
                .expect_err("the mount is refused")
        });
    peer.join().expect("the announcing server completed");
    error
}

#[test]
fn a_root_node_id_the_kernel_cannot_name_refuses_the_mount() {
    let error = refusal(hello_reply(7), None);
    assert!(
        matches!(error, ConnectError::RootNodeId { announced: 7, .. }),
        "{error:?}"
    );
}

#[test]
fn a_handshake_reply_answering_another_request_refuses_the_mount() {
    let error = refusal(hello_reply(1), Some(99));
    assert!(matches!(error, ConnectError::Protocol { .. }), "{error:?}");
}
