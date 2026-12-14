// SPDX-License-Identifier: AGPL-3.0-only

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsFd as _, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use rustix::io::Errno;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::{mpsc, oneshot, watch};
use voidport_actor::IoPool;
use voidport_control::Listener;
use voidport_host::HostIo;
use voidport_linux_limits::LIMITS;
use voidport_proto::frame::Frame;
use voidport_proto::message::ResponseOutcome;
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::connection::PingResponse;
use voidport_proto::ops::file::{ReadRequest, WriteRequest};
use voidport_proto::ops::handshake::HelloReply;

use super::{
    TestResult, encode_hello_reply, encode_hello_request, encode_ping_request, read_next_frame,
};
use crate::callback::{
    FrameOutcome, HelloAccepted, HelloOutcome, Peer, ReadPlan, RequestHandler, WritePlan,
};
use crate::endpoint::{
    BoundListener, BoundSocket, HeldId, HeldListener, ListenerSockets, SocketsError, Transport,
    reconcile,
};
use crate::listener::{DataListeners, ListenerServices};
use crate::scale::{AcceptGate, NoopEviction};
use crate::virtio::dax::DaxShmemBackend;

#[derive(Debug)]
struct MockSockets {
    next_id: AtomicU64,
    closed_tx: mpsc::UnboundedSender<HeldId>,
    keep_alive_tx: mpsc::UnboundedSender<BoundSocket>,
}

impl ListenerSockets for MockSockets {
    fn bind(&self, listener: &Listener) -> Result<HeldListener, SocketsError> {
        let bound = BoundSocket::bind(listener).map_err(SocketsError::Bind)?;
        let id = HeldId::new(self.next_id.fetch_add(1, Ordering::Relaxed));
        let dup = bound
            .as_fd()
            .try_clone_to_owned()
            .map_err(|_| SocketsError::Stopping)?;
        assert!(self.keep_alive_tx.send(bound).is_ok());
        let adopted = BoundListener::adopt(listener, dup).map_err(SocketsError::Bind)?;
        Ok(HeldListener {
            id,
            config: listener.clone(),
            bound: adopted,
        })
    }

    fn close(&self, id: HeldId) -> Result<(), SocketsError> {
        assert!(self.closed_tx.send(id).is_ok());
        Ok(())
    }
}

fn loopback_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

#[tokio::test]
async fn bind_all_and_reconcile_with_rollback() -> TestResult {
    let dir = tempfile::tempdir()?;
    let unix_path = dir.path().join("data.sock");
    let vhost_path = dir.path().join("vhost.sock");
    let bad_path = dir.path().join("no-such-dir").join("fail.sock");

    let tcp = Listener::Tcp {
        addr: loopback_ephemeral(),
    };
    let unix = Listener::Unix {
        path: unix_path.clone(),
    };
    let vhost = Listener::VhostUser { path: vhost_path };
    let bad = Listener::Unix { path: bad_path };

    assert!(BoundSocket::bind_all(&[unix.clone(), bad.clone()]).is_err());
    assert!(!unix_path.exists());

    let sockets = BoundSocket::bind_all(&[tcp, unix.clone(), vhost])?;
    assert_eq!(sockets.len(), 3);
    assert_eq!(sockets[0].endpoint().transport(), Transport::Tcp);
    assert_eq!(sockets[1].endpoint().transport(), Transport::Unix);
    assert_eq!(sockets[2].endpoint().transport(), Transport::VhostUser);

    let tcp_addr: SocketAddr = sockets[0].endpoint().render().parse()?;
    drop(sockets);

    let (closed_tx, mut closed_rx) = mpsc::unbounded_channel();
    let (keep_alive_tx, keep_alive_rx) = mpsc::unbounded_channel();
    let mock = MockSockets {
        next_id: AtomicU64::new(100),
        closed_tx,
        keep_alive_tx,
    };

    let initial_tcp = mock.bind(&Listener::Tcp { addr: tcp_addr })?;
    let initial_unix = mock.bind(&unix)?;
    let tcp_id = initial_tcp.id;
    let unix_id = initial_unix.id;

    let unix2 = Listener::Unix {
        path: dir.path().join("data2.sock"),
    };
    let reconciled = reconcile(
        &mock,
        vec![initial_tcp, initial_unix],
        &[unix2.clone(), Listener::Tcp { addr: tcp_addr }],
    )?;
    assert_eq!(reconciled.len(), 2);
    assert_eq!(reconciled[0].config, unix2);
    assert_eq!(reconciled[1].id, tcp_id);
    assert_eq!(closed_rx.try_recv()?, unix_id);
    assert!(closed_rx.try_recv().is_err());

    let unix3 = Listener::Unix {
        path: dir.path().join("data3.sock"),
    };
    let failed = reconcile(&mock, Vec::new(), &[unix3, bad]);
    assert!(failed.is_err());
    let rolled_back_id = closed_rx.try_recv()?;
    assert!(rolled_back_id >= HeldId::new(100));
    drop(keep_alive_rx);
    Ok(())
}

struct PreDrainHandler {
    hello_seen_tx: mpsc::UnboundedSender<u64>,
    pre_drain_started_tx: mpsc::UnboundedSender<()>,
    pre_drain_release_rx: mpsc::UnboundedSender<oneshot::Sender<()>>,
    disconnect_seen: AtomicBool,
}

impl RequestHandler for PreDrainHandler {
    fn on_hello(
        &self,
        _peer: &Peer,
        request_id: u64,
        _frame_bytes: Vec<u8>,
        _dax: Option<DaxShmemBackend>,
    ) -> impl Future<Output = HelloOutcome> + Send {
        let outcome = match encode_hello_reply(request_id, 42) {
            Ok(reply_bytes) => {
                assert!(self.hello_seen_tx.send(42).is_ok());
                HelloOutcome::Accepted(Box::new(HelloAccepted {
                    connection_id: 42,
                    session_id: 42,
                    reply_bytes,
                    notifications: None,
                    close: None,
                }))
            }
            Err(_) => HelloOutcome::Refused(Errno::IO),
        };
        std::future::ready(outcome)
    }

    fn on_frame(
        &self,
        _connection_id: u64,
        _request_id: u64,
        _opcode: Opcode,
        _frame_bytes: Vec<u8>,
    ) -> impl Future<Output = FrameOutcome> + Send {
        std::future::ready(FrameOutcome::Error(Errno::NOSYS))
    }

    fn on_prepare_read(
        &self,
        _connection_id: u64,
        _request_id: u64,
        _request: ReadRequest,
    ) -> impl Future<Output = ReadPlan> + Send {
        std::future::ready(ReadPlan::Error(Errno::NOSYS))
    }

    fn on_prepare_write(
        &self,
        _connection_id: u64,
        _request_id: u64,
        _node_id: u64,
        _request: WriteRequest,
    ) -> impl Future<Output = WritePlan> + Send {
        std::future::ready(WritePlan::Error(Errno::NOSYS))
    }

    async fn on_pre_drain(&self) {
        let (tx, rx) = oneshot::channel();
        assert!(self.pre_drain_release_rx.send(tx).is_ok());
        assert!(self.pre_drain_started_tx.send(()).is_ok());
        drop(rx.await);
    }

    fn on_disconnect(&self, _connection_id: u64) -> impl Future<Output = ()> + Send {
        self.disconnect_seen.store(true, Ordering::SeqCst);
        std::future::ready(())
    }
}

#[tokio::test]
async fn ordered_shutdown_runs_pre_drain_while_connection_live() -> TestResult {
    let io_pool = IoPool::new()?;
    let (closed_tx, closed_rx) = mpsc::unbounded_channel();
    let (keep_alive_tx, keep_alive_rx) = mpsc::unbounded_channel();
    let sockets: Arc<dyn ListenerSockets> = Arc::new(MockSockets {
        next_id: AtomicU64::new(1),
        closed_tx,
        keep_alive_tx,
    });
    let bound = sockets.bind(&Listener::Tcp {
        addr: loopback_ephemeral(),
    })?;
    let addr: SocketAddr = bound.bound.endpoint().render().parse()?;

    let (hello_seen_tx, mut hello_seen_rx) = mpsc::unbounded_channel();
    let (pre_drain_started_tx, mut pre_drain_started_rx) = mpsc::unbounded_channel();
    let (release_tx_sender, mut release_tx_rx) = mpsc::unbounded_channel();

    let handler = Arc::new(PreDrainHandler {
        hello_seen_tx,
        pre_drain_started_tx,
        pre_drain_release_rx: release_tx_sender,
        disconnect_seen: AtomicBool::new(false),
    });

    let host_io = HostIo::new(io_pool.clone());
    let gate = AcceptGate::new(Arc::new(NoopEviction));
    let services = ListenerServices::new(Arc::clone(&handler), sockets, host_io.clone(), gate);
    let listeners = DataListeners::new(vec![bound], services);

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        listeners
            .serve(async move {
                drop(shutdown_rx.await);
            })
            .await;
    });

    let mut client = TcpStream::connect(addr).await?;
    client.write_all(&encode_hello_request(1, b"ns")?).await?;
    let reply_bytes = read_next_frame(&mut client).await?;
    let frame = Frame::parse(&reply_bytes, &LIMITS)?;
    let ResponseOutcome::Success(reply) = frame.response::<HelloReply>()? else {
        return Err("expected HelloReply success".into());
    };
    assert_eq!(reply.body().connection_id.get(), 42);
    assert_eq!(hello_seen_rx.recv().await, Some(42));

    assert!(shutdown_tx.send(()).is_ok());

    assert_eq!(pre_drain_started_rx.recv().await, Some(()));
    let release_pre_drain = release_tx_rx
        .recv()
        .await
        .ok_or("missing pre-drain release handle")?;

    assert!(!handler.disconnect_seen.load(Ordering::SeqCst));

    client.write_all(&encode_ping_request(2)?).await?;
    let pong_bytes = read_next_frame(&mut client).await?;
    let pong_frame = Frame::parse(&pong_bytes, &LIMITS)?;
    assert!(matches!(
        pong_frame.response::<PingResponse>()?,
        ResponseOutcome::Success(_)
    ));
    assert_eq!(pong_frame.request_id(), 2);

    assert!(release_pre_drain.send(()).is_ok());
    drop(client);
    server.await?;
    assert!(handler.disconnect_seen.load(Ordering::SeqCst));
    host_io.shutdown().await;
    io_pool.close().await;
    drop((closed_rx, keep_alive_rx));
    Ok(())
}

#[tokio::test]
async fn transient_accept_errors_do_not_kill_accept_loop() -> TestResult {
    let gate = AcceptGate::new(Arc::new(NoopEviction));
    let (stop_tx, stopped) = watch::channel(false);
    let step = AtomicUsize::new(0);

    let accepted = gate
        .accept_with_recovery(stopped, || {
            let n = step.fetch_add(1, Ordering::SeqCst);
            async move {
                match n {
                    0 => Err(io::Error::from_raw_os_error(libc::ECONNABORTED)),
                    1 => Err(io::Error::from_raw_os_error(libc::EPROTO)),
                    2 => Err(io::Error::from_raw_os_error(libc::ECONNRESET)),
                    _ => Ok(99usize),
                }
            }
        })
        .await?;
    assert_eq!(accepted, Some(99));
    assert_eq!(step.load(Ordering::SeqCst), 4);
    drop(stop_tx);
    Ok(())
}

struct VhostHandoffHandler {
    target: u64,
    handed_tx: mpsc::UnboundedSender<(u64, Peer, OwnedFd)>,
}

impl RequestHandler for VhostHandoffHandler {
    fn on_hello(
        &self,
        _peer: &Peer,
        _request_id: u64,
        _frame_bytes: Vec<u8>,
        _dax: Option<DaxShmemBackend>,
    ) -> impl Future<Output = HelloOutcome> + Send {
        std::future::ready(HelloOutcome::Refused(Errno::NOSYS))
    }

    fn on_frame(
        &self,
        _connection_id: u64,
        _request_id: u64,
        _opcode: Opcode,
        _frame_bytes: Vec<u8>,
    ) -> impl Future<Output = FrameOutcome> + Send {
        std::future::ready(FrameOutcome::Error(Errno::NOSYS))
    }

    fn on_prepare_read(
        &self,
        _connection_id: u64,
        _request_id: u64,
        _request: ReadRequest,
    ) -> impl Future<Output = ReadPlan> + Send {
        std::future::ready(ReadPlan::Error(Errno::NOSYS))
    }

    fn on_prepare_write(
        &self,
        _connection_id: u64,
        _request_id: u64,
        _node_id: u64,
        _request: WriteRequest,
    ) -> impl Future<Output = WritePlan> + Send {
        std::future::ready(WritePlan::Error(Errno::NOSYS))
    }

    fn route_vhost_user(&self, _peer: &Peer) -> impl Future<Output = Option<u64>> + Send {
        std::future::ready(Some(self.target))
    }

    fn handoff_vhost_user(
        &self,
        target: u64,
        peer: Peer,
        fd: OwnedFd,
    ) -> impl Future<Output = Result<(), Errno>> + Send {
        let res = self
            .handed_tx
            .send((target, peer, fd))
            .map_err(|_| Errno::IO);
        std::future::ready(res)
    }
}

#[tokio::test]
async fn vhost_user_route_hands_off_owned_fd_without_leaking() -> TestResult {
    let dir = tempfile::tempdir()?;
    let vhost_path = dir.path().join("vhost-handoff.sock");
    let io_pool = IoPool::new()?;
    let (closed_tx, closed_rx) = mpsc::unbounded_channel();
    let (keep_alive_tx, keep_alive_rx) = mpsc::unbounded_channel();
    let sockets: Arc<dyn ListenerSockets> = Arc::new(MockSockets {
        next_id: AtomicU64::new(1),
        closed_tx,
        keep_alive_tx,
    });
    let bound = sockets.bind(&Listener::VhostUser {
        path: vhost_path.clone(),
    })?;

    let (handed_tx, mut handed_rx) = mpsc::unbounded_channel();
    let handler = Arc::new(VhostHandoffHandler {
        target: 9,
        handed_tx,
    });
    let host_io = HostIo::new(io_pool.clone());
    let gate = AcceptGate::new(Arc::new(NoopEviction));
    let services = ListenerServices::new(handler, sockets, host_io.clone(), gate);
    let listeners = DataListeners::new(vec![bound], services);
    let controller = listeners.controller();

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        listeners
            .serve(async move {
                drop(shutdown_rx.await);
            })
            .await;
    });
    assert_eq!(controller.info().await?.len(), 1);

    let mut client = UnixStream::connect(&vhost_path).await?;
    client.write_all(b"hello-vhost").await?;

    let (target, peer, fd) = handed_rx
        .recv()
        .await
        .ok_or("vhost-user connection was not handed off")?;
    assert_eq!(target, 9);
    assert_eq!(peer.transport(), Transport::VhostUser);

    let std_stream = std::os::unix::net::UnixStream::from(fd);
    std_stream.set_nonblocking(true)?;
    let mut worker_sock = UnixStream::from_std(std_stream)?;

    let mut buf = [0u8; 11];
    assert_eq!(worker_sock.read_exact(&mut buf).await?, 11);
    assert_eq!(&buf, b"hello-vhost");
    worker_sock.write_all(b"ack").await?;
    drop(worker_sock);

    let mut ack = [0u8; 3];
    assert_eq!(client.read_exact(&mut ack).await?, 3);
    assert_eq!(&ack, b"ack");
    let mut eof = [0u8; 1];
    assert_eq!(
        client.read(&mut eof).await?,
        0,
        "accept side must not retain a duplicate vhost-user FD after handoff"
    );

    assert!(shutdown_tx.send(()).is_ok());
    server.await?;
    host_io.shutdown().await;
    io_pool.close().await;
    drop((closed_rx, keep_alive_rx));
    Ok(())
}

struct StalledFirstVhostHandler {
    calls: AtomicUsize,
    first_entered_tx: mpsc::UnboundedSender<()>,
    first_release: Arc<tokio::sync::Notify>,
    handed_tx: mpsc::UnboundedSender<(u64, OwnedFd)>,
}

impl RequestHandler for StalledFirstVhostHandler {
    fn on_hello(
        &self,
        _peer: &Peer,
        _request_id: u64,
        _frame_bytes: Vec<u8>,
        _dax: Option<DaxShmemBackend>,
    ) -> impl Future<Output = HelloOutcome> + Send {
        std::future::ready(HelloOutcome::Refused(Errno::NOSYS))
    }

    fn on_frame(
        &self,
        _connection_id: u64,
        _request_id: u64,
        _opcode: Opcode,
        _frame_bytes: Vec<u8>,
    ) -> impl Future<Output = FrameOutcome> + Send {
        std::future::ready(FrameOutcome::Error(Errno::NOSYS))
    }

    fn on_prepare_read(
        &self,
        _connection_id: u64,
        _request_id: u64,
        _request: ReadRequest,
    ) -> impl Future<Output = ReadPlan> + Send {
        std::future::ready(ReadPlan::Error(Errno::NOSYS))
    }

    fn on_prepare_write(
        &self,
        _connection_id: u64,
        _request_id: u64,
        _node_id: u64,
        _request: WriteRequest,
    ) -> impl Future<Output = WritePlan> + Send {
        std::future::ready(WritePlan::Error(Errno::NOSYS))
    }

    async fn route_vhost_user(&self, _peer: &Peer) -> Option<u64> {
        let index = self.calls.fetch_add(1, Ordering::AcqRel);
        if index == 0 {
            let notified = self.first_release.notified();
            tokio::pin!(notified);
            assert!(!notified.as_mut().enable());
            assert!(self.first_entered_tx.send(()).is_ok());
            notified.await;
            return Some(1);
        }
        Some(2)
    }

    fn handoff_vhost_user(
        &self,
        target: u64,
        _peer: Peer,
        fd: OwnedFd,
    ) -> impl Future<Output = Result<(), Errno>> + Send {
        let res = self.handed_tx.send((target, fd)).map_err(|_| Errno::IO);
        std::future::ready(res)
    }
}

struct NotifyOnDrop(Arc<tokio::sync::Notify>);

impl Drop for NotifyOnDrop {
    fn drop(&mut self) {
        self.0.notify_waiters();
    }
}

#[tokio::test]
async fn stalled_vhost_user_route_does_not_block_accepting_second_connection() -> TestResult {
    let dir = tempfile::tempdir()?;
    let vhost_path = dir.path().join("vhost-nonblocking.sock");
    let io_pool = IoPool::new()?;
    let (closed_tx, closed_rx) = mpsc::unbounded_channel();
    let (keep_alive_tx, keep_alive_rx) = mpsc::unbounded_channel();
    let sockets: Arc<dyn ListenerSockets> = Arc::new(MockSockets {
        next_id: AtomicU64::new(1),
        closed_tx,
        keep_alive_tx,
    });
    let bound = sockets.bind(&Listener::VhostUser {
        path: vhost_path.clone(),
    })?;

    let (first_entered_tx, mut first_entered_rx) = mpsc::unbounded_channel();
    let first_release = Arc::new(tokio::sync::Notify::new());
    let release_guard = NotifyOnDrop(Arc::clone(&first_release));
    let (handed_tx, mut handed_rx) = mpsc::unbounded_channel();
    let handler = Arc::new(StalledFirstVhostHandler {
        calls: AtomicUsize::new(0),
        first_entered_tx,
        first_release: Arc::clone(&first_release),
        handed_tx,
    });
    let host_io = HostIo::new(io_pool.clone());
    let gate = AcceptGate::new(Arc::new(NoopEviction));
    let services = ListenerServices::new(handler, sockets, host_io.clone(), gate);
    let listeners = DataListeners::new(vec![bound], services);
    let controller = listeners.controller();

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        listeners
            .serve(async move {
                drop(shutdown_rx.await);
            })
            .await;
    });
    assert_eq!(controller.info().await?.len(), 1);

    let mut client1 = UnixStream::connect(&vhost_path).await?;
    client1.write_all(b"first!").await?;
    assert_eq!(first_entered_rx.recv().await, Some(()));

    let mut client2 = UnixStream::connect(&vhost_path).await?;
    client2.write_all(b"second").await?;

    let (target2, fd2) = handed_rx
        .recv()
        .await
        .ok_or("second vhost-user connection blocked behind first")?;
    assert_eq!(target2, 2);
    let std_stream2 = std::os::unix::net::UnixStream::from(fd2);
    std_stream2.set_nonblocking(true)?;
    let mut worker2 = UnixStream::from_std(std_stream2)?;
    let mut buf2 = [0u8; 6];
    assert_eq!(worker2.read_exact(&mut buf2).await?, 6);
    assert_eq!(&buf2, b"second");

    drop(release_guard);
    let (target1, fd1) = handed_rx
        .recv()
        .await
        .ok_or("first vhost-user connection did not hand off after release")?;
    assert_eq!(target1, 1);
    let std_stream1 = std::os::unix::net::UnixStream::from(fd1);
    std_stream1.set_nonblocking(true)?;
    let mut worker1 = UnixStream::from_std(std_stream1)?;
    let mut buf1 = [0u8; 6];
    assert_eq!(worker1.read_exact(&mut buf1).await?, 6);
    assert_eq!(&buf1, b"first!");

    drop((client1, client2, worker1, worker2));
    assert!(shutdown_tx.send(()).is_ok());
    server.await?;
    host_io.shutdown().await;
    io_pool.close().await;
    drop((closed_rx, keep_alive_rx));
    Ok(())
}

struct GatedVhostHandler {
    route_result: Option<u64>,
    route_entered_tx: mpsc::UnboundedSender<()>,
    route_release: Arc<tokio::sync::Notify>,
    pre_drain_entered_tx: Option<mpsc::UnboundedSender<()>>,
    pre_drain_release: Option<Arc<tokio::sync::Notify>>,
    handed_tx: mpsc::UnboundedSender<(u64, OwnedFd)>,
    cancelled_tx: mpsc::UnboundedSender<u64>,
}

impl RequestHandler for GatedVhostHandler {
    fn on_hello(
        &self,
        _peer: &Peer,
        _request_id: u64,
        _frame_bytes: Vec<u8>,
        _dax: Option<DaxShmemBackend>,
    ) -> impl Future<Output = HelloOutcome> + Send {
        std::future::ready(HelloOutcome::Refused(Errno::NOSYS))
    }

    fn on_frame(
        &self,
        _connection_id: u64,
        _request_id: u64,
        _opcode: Opcode,
        _frame_bytes: Vec<u8>,
    ) -> impl Future<Output = FrameOutcome> + Send {
        std::future::ready(FrameOutcome::Error(Errno::NOSYS))
    }

    fn on_prepare_read(
        &self,
        _connection_id: u64,
        _request_id: u64,
        _request: ReadRequest,
    ) -> impl Future<Output = ReadPlan> + Send {
        std::future::ready(ReadPlan::Error(Errno::NOSYS))
    }

    fn on_prepare_write(
        &self,
        _connection_id: u64,
        _request_id: u64,
        _node_id: u64,
        _request: WriteRequest,
    ) -> impl Future<Output = WritePlan> + Send {
        std::future::ready(WritePlan::Error(Errno::NOSYS))
    }

    async fn route_vhost_user(&self, _peer: &Peer) -> Option<u64> {
        let notified = self.route_release.notified();
        tokio::pin!(notified);
        assert!(!notified.as_mut().enable());
        assert!(self.route_entered_tx.send(()).is_ok());
        notified.await;
        self.route_result
    }

    fn handoff_vhost_user(
        &self,
        target: u64,
        _peer: Peer,
        fd: OwnedFd,
    ) -> impl Future<Output = Result<(), Errno>> + Send {
        let res = self.handed_tx.send((target, fd)).map_err(|_| Errno::IO);
        std::future::ready(res)
    }

    fn cancel_handoff(&self, target: u64) -> impl Future<Output = ()> + Send {
        assert!(self.cancelled_tx.send(target).is_ok());
        std::future::ready(())
    }

    async fn on_pre_drain(&self) {
        if let (Some(entered_tx), Some(release)) =
            (&self.pre_drain_entered_tx, &self.pre_drain_release)
        {
            let notified = release.notified();
            tokio::pin!(notified);
            assert!(!notified.as_mut().enable());
            assert!(entered_tx.send(()).is_ok());
            notified.await;
        }
    }
}

#[tokio::test]
async fn draining_during_vhost_user_route_cancels_handoff_and_drops_stream() -> TestResult {
    let dir = tempfile::tempdir()?;
    let vhost_path = dir.path().join("vhost-drain-cancel.sock");
    let io_pool = IoPool::new()?;
    let (closed_tx, closed_rx) = mpsc::unbounded_channel();
    let (keep_alive_tx, keep_alive_rx) = mpsc::unbounded_channel();
    let sockets: Arc<dyn ListenerSockets> = Arc::new(MockSockets {
        next_id: AtomicU64::new(1),
        closed_tx,
        keep_alive_tx,
    });
    let bound_vhost = sockets.bind(&Listener::VhostUser {
        path: vhost_path.clone(),
    })?;
    let bound_tcp = sockets.bind(&Listener::Tcp {
        addr: loopback_ephemeral(),
    })?;
    let tcp_addr: SocketAddr = bound_tcp.bound.endpoint().render().parse()?;

    let (route_entered_tx, mut route_entered_rx) = mpsc::unbounded_channel();
    let route_release = Arc::new(tokio::sync::Notify::new());
    let release_guard = NotifyOnDrop(Arc::clone(&route_release));
    let (handed_tx, mut handed_rx) = mpsc::unbounded_channel();
    let (cancelled_tx, mut cancelled_rx) = mpsc::unbounded_channel();
    let handler = Arc::new(GatedVhostHandler {
        route_result: Some(77),
        route_entered_tx,
        route_release: Arc::clone(&route_release),
        pre_drain_entered_tx: None,
        pre_drain_release: None,
        handed_tx,
        cancelled_tx,
    });

    let host_io = HostIo::new(io_pool.clone());
    let gate = AcceptGate::new(Arc::new(NoopEviction));
    let released = gate.released();
    let services = ListenerServices::new(handler, sockets, host_io.clone(), gate);
    let listeners = DataListeners::new(vec![bound_vhost, bound_tcp], services);
    let controller = listeners.controller();

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        listeners
            .serve(async move {
                drop(shutdown_rx.await);
            })
            .await;
    });
    assert_eq!(controller.info().await?.len(), 2);

    let mut drain_probe = TcpStream::connect(tcp_addr).await?;
    let mut vhost_client = UnixStream::connect(&vhost_path).await?;
    assert_eq!(route_entered_rx.recv().await, Some(()));

    assert!(shutdown_tx.send(()).is_ok());
    let mut probe_buf = [0u8; 1];
    assert_eq!(drain_probe.read(&mut probe_buf).await?, 0);

    let released_waiter = released.notified();
    tokio::pin!(released_waiter);
    assert!(!released_waiter.as_mut().enable());
    drop(release_guard);

    assert_eq!(cancelled_rx.recv().await, Some(77));
    released_waiter.await;
    let mut eof = [0u8; 1];
    assert_eq!(vhost_client.read(&mut eof).await?, 0);
    assert!(handed_rx.try_recv().is_err());

    server.await?;
    host_io.shutdown().await;
    io_pool.close().await;
    drop((closed_rx, keep_alive_rx));
    Ok(())
}

#[tokio::test]
async fn closing_vhost_user_listener_preserves_already_accepted_connection() -> TestResult {
    let dir = tempfile::tempdir()?;
    let vhost_path = dir.path().join("vhost-close-preserves.sock");
    let io_pool = IoPool::new()?;
    let (closed_tx, mut closed_rx) = mpsc::unbounded_channel();
    let (keep_alive_tx, keep_alive_rx) = mpsc::unbounded_channel();
    let sockets: Arc<dyn ListenerSockets> = Arc::new(MockSockets {
        next_id: AtomicU64::new(1),
        closed_tx,
        keep_alive_tx,
    });
    let bound_vhost = sockets.bind(&Listener::VhostUser {
        path: vhost_path.clone(),
    })?;
    let endpoint = bound_vhost.bound.endpoint().render();

    let (route_entered_tx, mut route_entered_rx) = mpsc::unbounded_channel();
    let route_release = Arc::new(tokio::sync::Notify::new());
    let release_guard = NotifyOnDrop(Arc::clone(&route_release));
    let (handed_tx, mut handed_rx) = mpsc::unbounded_channel();
    let (cancelled_tx, mut cancelled_rx) = mpsc::unbounded_channel();
    let handler = Arc::new(GatedVhostHandler {
        route_result: Some(33),
        route_entered_tx,
        route_release: Arc::clone(&route_release),
        pre_drain_entered_tx: None,
        pre_drain_release: None,
        handed_tx,
        cancelled_tx,
    });

    let host_io = HostIo::new(io_pool.clone());
    let gate = AcceptGate::new(Arc::new(NoopEviction));
    let services = ListenerServices::new(handler, sockets, host_io.clone(), gate);
    let listeners = DataListeners::new(vec![bound_vhost], services);
    let controller = listeners.controller();

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        listeners
            .serve(async move {
                drop(shutdown_rx.await);
            })
            .await;
    });
    assert_eq!(controller.info().await?.len(), 1);

    let mut vhost_client = UnixStream::connect(&vhost_path).await?;
    vhost_client.write_all(b"still-live").await?;
    assert_eq!(route_entered_rx.recv().await, Some(()));

    assert!(controller.close(&endpoint).await?);
    assert_eq!(closed_rx.recv().await, Some(HeldId::new(1)));

    drop(release_guard);
    let (target, fd) = handed_rx
        .recv()
        .await
        .ok_or("closing listener dropped already-accepted vhost-user connection")?;
    assert_eq!(target, 33);
    assert!(cancelled_rx.try_recv().is_err());

    let std_stream = std::os::unix::net::UnixStream::from(fd);
    std_stream.set_nonblocking(true)?;
    let mut worker_sock = UnixStream::from_std(std_stream)?;
    let mut buf = [0u8; 10];
    assert_eq!(worker_sock.read_exact(&mut buf).await?, 10);
    assert_eq!(&buf, b"still-live");

    drop((vhost_client, worker_sock));
    assert!(shutdown_tx.send(()).is_ok());
    server.await?;
    host_io.shutdown().await;
    io_pool.close().await;
    drop((closed_rx, keep_alive_rx));
    Ok(())
}

#[tokio::test]
async fn late_vhost_user_conversation_registration_ends_and_joins_thread() -> TestResult {
    let dir = tempfile::tempdir()?;
    let vhost_path = dir.path().join("vhost-late-register.sock");
    let io_pool = IoPool::new()?;
    let (closed_tx, closed_rx) = mpsc::unbounded_channel();
    let (keep_alive_tx, keep_alive_rx) = mpsc::unbounded_channel();
    let sockets: Arc<dyn ListenerSockets> = Arc::new(MockSockets {
        next_id: AtomicU64::new(1),
        closed_tx,
        keep_alive_tx,
    });
    let bound_vhost = sockets.bind(&Listener::VhostUser {
        path: vhost_path.clone(),
    })?;

    let (route_entered_tx, mut route_entered_rx) = mpsc::unbounded_channel();
    let route_release = Arc::new(tokio::sync::Notify::new());
    let route_guard = NotifyOnDrop(Arc::clone(&route_release));
    let (pre_drain_entered_tx, mut pre_drain_entered_rx) = mpsc::unbounded_channel();
    let pre_drain_release = Arc::new(tokio::sync::Notify::new());
    let pre_drain_guard = NotifyOnDrop(Arc::clone(&pre_drain_release));
    let (handed_tx, mut handed_rx) = mpsc::unbounded_channel();
    let (cancelled_tx, mut cancelled_rx) = mpsc::unbounded_channel();
    let handler = Arc::new(GatedVhostHandler {
        route_result: None,
        route_entered_tx,
        route_release: Arc::clone(&route_release),
        pre_drain_entered_tx: Some(pre_drain_entered_tx),
        pre_drain_release: Some(Arc::clone(&pre_drain_release)),
        handed_tx,
        cancelled_tx,
    });

    let host_io = HostIo::new(io_pool.clone());
    let gate = AcceptGate::new(Arc::new(NoopEviction));
    let released = gate.released();
    let services = ListenerServices::new(handler, sockets, host_io.clone(), gate);
    let listeners = DataListeners::new(vec![bound_vhost], services);
    let controller = listeners.controller();

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        listeners
            .serve(async move {
                drop(shutdown_rx.await);
            })
            .await;
    });
    assert_eq!(controller.info().await?.len(), 1);

    let mut vhost_client = UnixStream::connect(&vhost_path).await?;
    assert_eq!(route_entered_rx.recv().await, Some(()));

    assert!(shutdown_tx.send(()).is_ok());
    assert_eq!(pre_drain_entered_rx.recv().await, Some(()));

    let released_waiter = released.notified();
    tokio::pin!(released_waiter);
    assert!(!released_waiter.as_mut().enable());
    drop(route_guard);

    released_waiter.await;
    let mut eof = [0u8; 1];
    assert_eq!(vhost_client.read(&mut eof).await?, 0);
    assert!(handed_rx.try_recv().is_err());
    assert!(cancelled_rx.try_recv().is_err());

    drop(pre_drain_guard);
    server.await?;
    host_io.shutdown().await;
    io_pool.close().await;
    drop((closed_rx, keep_alive_rx));
    Ok(())
}
