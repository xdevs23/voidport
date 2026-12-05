//! The listener is bound before the runtime exists, because
//! `tokio_vsock::VsockListener::bind` registers the descriptor with the reactor
//! and panics without a runtime. The synchronous `vsock` crate binds instead,
//! and [`Acceptor`] hands the descriptor to the reactor later.

use std::io;
use std::os::fd::{AsFd, BorrowedFd};

use tokio::io::unix::AsyncFd;
use tokio_vsock::VsockAddr;
use voidport_control::{ANY_PORT, VsockPort};
use voidport_vsock::{ReadHalf, WriteHalf};

use super::conn::DataStream;

#[derive(Debug)]
pub struct Acceptor {
    inner: AsyncFd<vsock::VsockListener>,
}

impl AsFd for Acceptor {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.inner.as_fd()
    }
}

impl Acceptor {
    /// The listener is expected to be non-blocking already ([`bind`] makes it
    /// so), because a blocking descriptor in the reactor would stall the whole
    /// runtime on one `accept(2)`.
    pub fn new(listener: vsock::VsockListener) -> io::Result<Self> {
        Ok(Self {
            inner: AsyncFd::new(listener)?,
        })
    }

    pub async fn accept(&self) -> io::Result<(Connection, VsockAddr)> {
        loop {
            let mut ready = self.inner.readable().await?;
            match ready.try_io(|listener| listener.get_ref().accept()) {
                Ok(Ok((socket, address))) => return Ok((Connection::new(&socket)?, address)),
                Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {}
                Ok(Err(error)) => return Err(error),
                // The readiness was stale: `try_io` has cleared it, so the next
                // wait is a real one, not a spin.
                Err(_would_block) => {}
            }
        }
    }
}

/// [`VsockPort::Any`] lets the kernel choose a free port.
pub fn bind(cid: u32, port: VsockPort) -> io::Result<vsock::VsockListener> {
    let port = match port {
        VsockPort::Any => ANY_PORT,
        VsockPort::Number(port) => port.get(),
    };
    let listener = vsock::VsockListener::bind_with_cid_port(cid, port)?;
    listener.set_nonblocking(true)?;
    crate::socket::listen_at_system_maximum(&listener)?;
    Ok(listener)
}

/// Split at accept time, not in [`DataStream::split`], because duplicating a
/// descriptor can fail and the split of the trait cannot: the accept loop
/// declines a connection that cannot be split.
#[derive(Debug)]
pub struct Connection {
    reader: ReadHalf,
    writer: WriteHalf,
}

impl Connection {
    pub fn new(socket: &vsock::VsockStream) -> io::Result<Self> {
        let (reader, writer) = voidport_vsock::split(socket.as_fd())?;
        Ok(Self { reader, writer })
    }
}

impl DataStream for Connection {
    type Reader = ReadHalf;
    type Writer = WriteHalf;

    fn split(self) -> (Self::Reader, Self::Writer) {
        (self.reader, self.writer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio_vsock::VsockStream;

    fn port_of(listener: &vsock::VsockListener) -> u32 {
        listener.local_addr().expect("a bound address").port()
    }

    #[test]
    fn a_bind_on_any_port_claims_distinct_ports_chosen_by_the_kernel() {
        if !voidport_test_host::vsock::preflight() {
            return;
        }
        let listeners: Vec<_> = (0..4)
            .map(|_| bind(vsock::VMADDR_CID_ANY, VsockPort::Any).expect("a free port binds"))
            .collect();
        let mut ports: Vec<u32> = listeners.iter().map(port_of).collect();
        for port in &ports {
            assert_ne!(*port, 0);
            assert_ne!(*port, ANY_PORT, "a bound port is never the wildcard");
        }
        ports.sort_unstable();
        ports.dedup();
        assert_eq!(ports.len(), listeners.len(), "{ports:?}");
    }

    #[test]
    fn a_numbered_port_in_use_is_refused() {
        if !voidport_test_host::vsock::preflight() {
            return;
        }
        let held = bind(vsock::VMADDR_CID_ANY, VsockPort::Any).expect("a free port binds");
        let taken = VsockPort::from(port_of(&held));
        let error = bind(vsock::VMADDR_CID_ANY, taken).expect_err("the port is in use");
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
    }

    #[tokio::test]
    async fn a_connection_splits_into_two_descriptors_for_one_socket() {
        if !voidport_test_host::vsock::preflight() {
            return;
        }
        let listener = bind(vsock::VMADDR_CID_ANY, VsockPort::Any).expect("a free port binds");
        let port = port_of(&listener);
        let acceptor = Acceptor::new(listener).expect("the reactor takes it");

        let dialling = tokio::spawn(async move {
            VsockStream::connect(VsockAddr::new(vsock::VMADDR_CID_LOCAL, port))
                .await
                .expect("the loopback cid accepts")
        });
        let (connection, _) = acceptor.accept().await.expect("the connection arrives");
        let mut client = dialling.await.expect("the dial finishes");

        let (mut reader, mut writer) = connection.split();
        client.write_all(b"ping").await.expect("the client writes");
        let mut received = [0u8; 4];
        let _read = reader.read_exact(&mut received).await.expect("it arrives");
        assert_eq!(&received, b"ping");

        writer.write_all(b"pong").await.expect("the server writes");
        let mut answered = [0u8; 4];
        let _read = client.read_exact(&mut answered).await.expect("it arrives");
        assert_eq!(&answered, b"pong");
    }
}
