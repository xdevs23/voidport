//! A POSIX record lock is owned by the process (`fl_owner` is the
//! `files_struct` of the caller), so the guest kernel gives every thread of
//! one process the same lock owner and their locks coalesce instead of
//! conflicting. One process cannot stack two waiters through a mount, so the
//! lock storm uses the wire protocol directly, where one connection can use
//! any number of lock owners.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::unix::net::UnixStream;
use std::sync::Arc;

use voidport::url::{Endpoint, MountUrl};
use voidport_linux_limits::LIMITS;
use voidport_proto::frame::{FRAME_HEADER_LEN, Frame, FrameWriter, Parsed};
use voidport_proto::length::wire_len;
use voidport_proto::message::{Follows, RequestBody, RequestHead, ResponseBody, ResponseOutcome};
use voidport_proto::ops::file::{
    FileLock, OpenRequest, OpenResponse, SetlkRequest, SetlkResponse, lock_type, setlk_flags,
};
use voidport_proto::ops::handshake::{HelloReply, HelloRequest, Mutability, RemovedNames};
use voidport_proto::ops::node::{LookedUp, LookupRequest, LookupResponse};
use zerocopy::byteorder::little_endian::{U32, U64};

use crate::connections::{Connection, Connections, Registration};

const ROOT: u64 = 1;

const O_RDWR: u32 = 2;

#[derive(Debug)]
enum Transport {
    Tcp(TcpStream),
    Unix(UnixStream),
    Vsock(vsock::VsockStream),
}

impl Read for Transport {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.read(buffer),
            Self::Unix(stream) => stream.read(buffer),
            Self::Vsock(stream) => stream.read(buffer),
        }
    }
}

impl Write for Transport {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.write(buffer),
            Self::Unix(stream) => stream.write(buffer),
            Self::Vsock(stream) => stream.write(buffer),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.flush(),
            Self::Unix(stream) => stream.flush(),
            Self::Vsock(stream) => stream.flush(),
        }
    }
}

impl Transport {
    fn dial(endpoint: &Endpoint) -> anyhow::Result<Self> {
        Ok(match endpoint {
            Endpoint::Tcp { host, port } => {
                let stream = TcpStream::connect((host.as_str(), *port))?;
                stream.set_nodelay(true)?;
                Self::Tcp(stream)
            }
            Endpoint::Unix { path } => Self::Unix(UnixStream::connect(path)?),
            Endpoint::Vsock { cid, port } => {
                Self::Vsock(vsock::VsockStream::connect_with_cid_port(*cid, *port)?)
            }
            Endpoint::Virtio { tag } => {
                anyhow::bail!("the virtio device {tag} has no socket for the storm to connect to")
            }
        })
    }

    fn try_clone(&self) -> io::Result<Self> {
        match self {
            Self::Tcp(stream) => stream.try_clone().map(Self::Tcp),
            Self::Unix(stream) => stream.try_clone().map(Self::Unix),
            Self::Vsock(stream) => stream.try_clone().map(Self::Vsock),
        }
    }

    fn shutdown(&self) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.shutdown(Shutdown::Both),
            Self::Unix(stream) => stream.shutdown(Shutdown::Both),
            Self::Vsock(stream) => stream.shutdown(Shutdown::Both),
        }
    }
}

/// Ends a session from another thread: a read that waits for a reply on it
/// returns.
#[derive(Debug)]
pub struct Closer(Transport);

impl Closer {
    /// # Errors
    ///
    /// Returns why the connection cannot be shut down.
    pub fn close(&self) -> io::Result<()> {
        self.0.shutdown()
    }
}

#[derive(Debug)]
pub struct Session {
    stream: Transport,
    next_request_id: u64,
    _listed: Registration,
}

impl Session {
    /// Every read waits until its reply arrives or the connection ends. A
    /// server that dies ends the connection, and `connections` lists it, so the
    /// end of a run that stalled ends it too.
    ///
    /// # Errors
    ///
    /// Returns why the connection or the handshake fails.
    pub fn mount(url: &MountUrl, connections: &Arc<Connections>) -> anyhow::Result<Self> {
        let stream = Transport::dial(&url.endpoint)?;
        let listed = connections.register(Connection::Wire(Closer(stream.try_clone()?)));
        let mut session = Self {
            stream,
            next_request_id: 1,
            _listed: listed,
        };
        session.hello(url.namespace.as_str(), &url.subpath)?;
        Ok(session)
    }

    /// Completes one hello on `url` and hangs up, which is how a caller asks
    /// whether a server answers. The hello waits as a session does, so
    /// `connections` ends it too.
    ///
    /// # Errors
    ///
    /// Returns why the connection or the handshake fails.
    pub fn handshake(url: &MountUrl, connections: &Arc<Connections>) -> anyhow::Result<()> {
        Self::mount(url, connections).map(drop)
    }

    fn hello(&mut self, namespace: &str, subpath: &[u8]) -> anyhow::Result<()> {
        let namespace = namespace.as_bytes();
        let body = HelloRequest::new(
            wire_len(namespace.len())?,
            wire_len(subpath.len())?,
            RemovedNames::Ignored,
            Mutability::Mutable,
        );
        let mut payload = Vec::with_capacity(namespace.len() + subpath.len());
        payload.extend_from_slice(namespace);
        payload.extend_from_slice(subpath);
        let _reply = self.call::<_, HelloReply>(0, &body, &payload)?;
        Ok(())
    }

    /// # Errors
    ///
    /// Returns why the lookup fails.
    pub fn lookup(&mut self, name: &str) -> anyhow::Result<u64> {
        self.lookup_in(ROOT, name)
    }

    /// # Errors
    ///
    /// Returns why the lookup fails.
    pub fn lookup_in(&mut self, parent: u64, name: &str) -> anyhow::Result<u64> {
        let body = LookupRequest {
            name_len: wire_len(name.len())?,
        };
        let reply = self.call::<_, LookupResponse>(parent, &body, name.as_bytes())?;
        match reply.looked_up() {
            LookedUp::Entry(entry) => Ok(entry.node_id.get()),
            LookedUp::Absent => anyhow::bail!("{name:?} has no entry"),
        }
    }

    /// # Errors
    ///
    /// Returns why the open fails.
    pub fn open(&mut self, node_id: u64) -> anyhow::Result<u64> {
        let body = OpenRequest {
            flags: U32::new(O_RDWR),
            reserved: U32::ZERO,
        };
        let reply = self.call::<_, OpenResponse>(node_id, &body, &[])?;
        Ok(reply.handle.get())
    }

    /// A hundred of these on one connection are a hundred waiters that the
    /// server has at once.
    ///
    /// # Errors
    ///
    /// Returns why the request cannot be sent.
    pub fn send_lock(&mut self, handle: u64, owner: u64, wait: bool) -> anyhow::Result<u64> {
        self.send(
            0,
            &SetlkRequest {
                handle: U64::new(handle),
                lock: whole_file(owner, lock_type::WRITE),
                flags: U32::new(if wait { setlk_flags::WAIT } else { 0 }),
                reserved: U32::ZERO,
            },
            &[],
        )
    }

    /// # Errors
    ///
    /// Returns why the request cannot be sent.
    pub fn send_unlock(&mut self, handle: u64, owner: u64) -> anyhow::Result<u64> {
        self.send(
            0,
            &SetlkRequest {
                handle: U64::new(handle),
                lock: whole_file(owner, lock_type::UNLOCK),
                flags: U32::ZERO,
                reserved: U32::ZERO,
            },
            &[],
        )
    }

    /// # Errors
    ///
    /// Returns why no reply to a lock request is received, or the reply is not
    /// one.
    pub fn receive_lock(&mut self) -> anyhow::Result<(u64, i32)> {
        let bytes = self.receive()?;
        let frame = Frame::parse(&bytes, &LIMITS)?;
        let status = match frame.response::<SetlkResponse>()? {
            ResponseOutcome::Success(_) => 0,
            ResponseOutcome::Error(status) => status,
        };
        Ok((frame.request_id(), status))
    }

    fn call<M: RequestBody, R: ResponseBody + Copy>(
        &mut self,
        node_id: u64,
        body: &M,
        payload: &[u8],
    ) -> anyhow::Result<R> {
        let request_id = self.send(node_id, body, payload)?;
        let bytes = self.receive()?;
        let frame = Frame::parse(&bytes, &LIMITS)?;
        anyhow::ensure!(
            frame.request_id() == request_id,
            "a reply for request {} arrived for request {request_id}",
            frame.request_id()
        );
        match frame.response::<R>()? {
            ResponseOutcome::Success(response) => Ok(*response.body()),
            ResponseOutcome::Error(status) => {
                anyhow::bail!("the server answered {status}")
            }
        }
    }

    fn send<M: RequestBody>(
        &mut self,
        node_id: u64,
        body: &M,
        payload: &[u8],
    ) -> anyhow::Result<u64> {
        let request_id = self.next_request_id;
        self.next_request_id += 1;
        let head = RequestHead::new(node_id, 0, 0, std::process::id());
        let mut buffer = vec![0u8; FrameWriter::request_len::<M>(payload.len())];
        let mut writer = FrameWriter::request(&mut buffer, &LIMITS, request_id, &head, body)?;
        writer.payload(payload)?;
        let frame = writer.finish()?.to_vec();
        self.stream.write_all(&frame)?;
        self.stream.flush()?;
        Ok(request_id)
    }

    /// None of the four operations is answered with a streamed reply, so a
    /// message with pieces after it is a protocol error here.
    fn receive(&mut self) -> anyhow::Result<Vec<u8>> {
        let mut bytes = vec![0u8; FRAME_HEADER_LEN];
        self.stream.read_exact(&mut bytes)?;
        loop {
            match Frame::parse_prefix(&bytes, &LIMITS)? {
                Parsed::Frame(frame) => {
                    anyhow::ensure!(
                        frame.follows() == Follows::Nothing,
                        "a streamed message arrived for a request that streams nothing"
                    );
                    return Ok(bytes);
                }
                Parsed::Need(needed) => {
                    let have = bytes.len();
                    bytes.resize(needed, 0);
                    self.stream.read_exact(&mut bytes[have..])?;
                }
            }
        }
    }
}

fn whole_file(owner: u64, kind: u32) -> FileLock {
    FileLock {
        start: U64::ZERO,
        end: U64::new(u64::MAX),
        owner: U64::new(owner),
        pid: U32::new(std::process::id()),
        lock_type: U32::new(kind),
    }
}
