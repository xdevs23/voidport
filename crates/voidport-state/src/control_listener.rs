// SPDX-License-Identifier: AGPL-3.0-only

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;

use rustix::io::Errno;
use serde::Serialize;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::futures::Notified;
use tokio::sync::{Notify, watch};
use tokio::task::JoinSet;
use voidport_actor::{MemoryHandle, PressureLevel, try_reserve_vec};
use voidport_control::{ControlError, ErrorCode, Notice, Reply, Request, Response};
use voidport_host::out_of_descriptors;

use crate::service::StateService;
use crate::socket::HandedUnixSocket;

pub type FdEvictionFuture = Pin<Box<dyn Future<Output = usize> + Send>>;

pub trait FdEvictor: Send + Sync + 'static {
    fn evict_descriptors(&self) -> FdEvictionFuture;
}

#[derive(Clone)]
pub struct FdRecovery {
    released: Arc<Notify>,
    evictor: Option<Arc<dyn FdEvictor>>,
}

impl std::fmt::Debug for FdRecovery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FdRecovery").finish_non_exhaustive()
    }
}

impl FdRecovery {
    #[must_use]
    pub fn new(released: Arc<Notify>) -> Self {
        Self {
            released,
            evictor: None,
        }
    }

    #[must_use]
    pub fn with_evictor(released: Arc<Notify>, evictor: Arc<dyn FdEvictor>) -> Self {
        Self {
            released,
            evictor: Some(evictor),
        }
    }

    async fn evict(&self) -> usize {
        match &self.evictor {
            Some(evictor) => evictor.evict_descriptors().await,
            None => 0,
        }
    }
}

trait ControlAcceptor: Send {
    fn accept(&mut self) -> impl Future<Output = io::Result<UnixStream>> + Send;
}

impl ControlAcceptor for tokio::net::UnixListener {
    async fn accept(&mut self) -> io::Result<UnixStream> {
        Self::accept(self).await.map(|(stream, _)| stream)
    }
}

pub async fn serve(
    socket: HandedUnixSocket,
    service: StateService,
    fd_recovery: FdRecovery,
    shutdown: impl Future<Output = ()> + Send,
) -> io::Result<()> {
    let std_listener = socket.into_listener();
    std_listener.set_nonblocking(true)?;
    let listener = tokio::net::UnixListener::from_std(std_listener)?;
    serve_with_acceptor(service, fd_recovery, shutdown, listener).await
}

async fn serve_with_acceptor(
    service: StateService,
    fd_recovery: FdRecovery,
    shutdown: impl Future<Output = ()> + Send,
    mut acceptor: impl ControlAcceptor,
) -> io::Result<()> {
    let mut connections = JoinSet::new();
    let mut shutdown = std::pin::pin!(shutdown);
    let (stop, stop_signal) = watch::channel(false);

    loop {
        reap_finished(&mut connections);
        let mut released = std::pin::pin!(fd_recovery.released.notified());
        let already_released = released.as_mut().enable();
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            accepted = acceptor.accept() => match accepted {
                Ok(stream) => {
                    drop(connections.spawn(serve_connection(
                        stream,
                        service.clone(),
                        stop_signal.clone(),
                    )));
                }
                Err(error) => {
                    tracing::warn!(%error, "control connection could not be accepted");
                    if Errno::from_io_error(&error).is_some_and(out_of_descriptors)
                        && recover_fd_room(
                            &fd_recovery,
                            released,
                            already_released,
                            &mut connections,
                            &mut shutdown,
                        )
                        .await
                    {
                        break;
                    }
                }
            },
        }
    }

    drop(acceptor);
    stop.send_modify(|stopped| *stopped = true);
    while let Some(res) = connections.join_next().await {
        if let Err(error) = res {
            tracing::error!(%error, "control connection task failed during shutdown");
        }
    }
    Ok(())
}

fn reap_finished(connections: &mut JoinSet<()>) {
    while let Some(res) = connections.try_join_next() {
        if let Err(error) = res {
            tracing::error!(%error, "control connection task failed");
        }
    }
}

async fn recover_fd_room(
    fd_recovery: &FdRecovery,
    mut released: Pin<&mut Notified<'_>>,
    already_released: bool,
    connections: &mut JoinSet<()>,
    shutdown: &mut Pin<&mut (impl Future<Output = ()> + Send)>,
) -> bool {
    if already_released || released.as_mut().enable() {
        return false;
    }
    if fd_recovery.evict().await > 0 {
        return false;
    }
    if connections.is_empty() {
        tokio::select! {
            biased;
            () = shutdown.as_mut() => true,
            () = released => false,
        }
    } else {
        tokio::select! {
            biased;
            () = shutdown.as_mut() => true,
            () = released => false,
            res = connections.join_next() => {
                if let Some(Err(error)) = res {
                    tracing::error!(%error, "control connection task failed");
                }
                false
            }
        }
    }
}

async fn wait_stopped(stop: &mut watch::Receiver<bool>) {
    if *stop.borrow_and_update() {
        return;
    }
    while stop.changed().await.is_ok() {
        if *stop.borrow_and_update() {
            return;
        }
    }
}

async fn serve_connection(stream: UnixStream, service: StateService, stop: watch::Receiver<bool>) {
    if let Err(error) = converse(stream, service, stop).await {
        tracing::debug!(%error, "control connection ended");
    }
}

async fn converse(
    stream: UnixStream,
    service: StateService,
    mut stop: watch::Receiver<bool>,
) -> io::Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    loop {
        let mut line = Vec::new();
        let read = tokio::select! {
            biased;
            () = wait_stopped(&mut stop) => return Ok(()),
            read = read_line(&mut reader, &mut line, service.memory()) => read?,
        };
        if read == 0 {
            return Ok(());
        }

        let response: Response<Reply> =
            match voidport_control::parse_request(trim_line_ending(&line)) {
                Err(error) => Response::error(error),
                Ok(Request::Subscribe {}) => {
                    drop(line);
                    return publish_changes(&mut reader, &mut writer, &service, &mut stop).await;
                }
                Ok(Request::SessionListOnceDisconnected {}) => {
                    drop(line);
                    let Some(resp) =
                        session_list_once_disconnected(&service, &mut reader, &mut stop).await
                    else {
                        return Ok(());
                    };
                    resp
                }
                Ok(request) => {
                    drop(line);
                    service.request(request).await
                }
            };

        if respond(&mut writer, &response, &mut stop, service.memory()).await?
            == Delivery::Abandoned
        {
            return Ok(());
        }
    }
}

async fn publish_changes(
    reader: &mut BufReader<OwnedReadHalf>,
    writer: &mut OwnedWriteHalf,
    service: &StateService,
    stop: &mut watch::Receiver<bool>,
) -> io::Result<()> {
    let mut changes = service.changes().subscribe();
    let mut response = Response::ok(Notice::Subscribed {});
    loop {
        let delivery = respond(writer, &response, stop, service.memory()).await?;
        if delivery == Delivery::Abandoned || response.as_error().is_some() {
            return Ok(());
        }
        response = tokio::select! {
            biased;
            () = wait_stopped(stop) => return Ok(()),
            read = reader.fill_buf() => {
                if read?.is_empty() {
                    return Ok(());
                }
                Response::error(ControlError::new(
                    ErrorCode::InvalidRequest,
                    "subscribed control connections do not accept requests; open a separate connection",
                ))
            }
            signalled = changes.changed() => {
                signalled.map_err(io::Error::other)?;
                Response::ok(Notice::Changed {})
            }
        };
    }
}

async fn session_list_once_disconnected(
    service: &StateService,
    reader: &mut BufReader<OwnedReadHalf>,
    stop: &mut watch::Receiver<bool>,
) -> Option<Response> {
    tokio::select! {
        biased;
        () = wait_stopped(stop) => Some(Response::error(ControlError::new(
            ErrorCode::ShuttingDown,
            "the server shut down before every data connection ended",
        ))),
        () = wait_client_closed(reader) => None,
        response = service.request(Request::SessionListOnceDisconnected {}) => Some(response),
    }
}

async fn wait_client_closed(reader: &mut BufReader<OwnedReadHalf>) {
    loop {
        match reader.fill_buf().await {
            Ok([]) | Err(_) => return,
            Ok(buf) => {
                let len = buf.len();
                reader.consume(len);
            }
        }
    }
}

async fn read_line(
    reader: &mut BufReader<OwnedReadHalf>,
    line: &mut Vec<u8>,
    memory: Option<&MemoryHandle>,
) -> io::Result<usize> {
    let mut read = 0;
    loop {
        let available = reader.fill_buf().await?;
        let (len, ended) = match available.iter().position(|&byte| byte == b'\n') {
            Some(newline) => (newline + 1, true),
            None => (available.len(), available.is_empty()),
        };
        if len > 0 && memory.is_some_and(|mem| mem.pressure() == PressureLevel::Critical) {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "memory exhausted while reading control request",
            ));
        }
        if try_reserve_vec(line, len).is_err() {
            if let Some(mem) = memory {
                mem.report_oom();
            }
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "memory exhausted while reading control request",
            ));
        }
        line.extend_from_slice(&available[..len]);
        reader.consume(len);
        read += len;
        if ended {
            return Ok(read);
        }
    }
}

fn trim_line_ending(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Delivery {
    Sent,
    Abandoned,
}

async fn respond<T: Serialize>(
    writer: &mut OwnedWriteHalf,
    response: &Response<T>,
    stop: &mut watch::Receiver<bool>,
    memory: Option<&MemoryHandle>,
) -> io::Result<Delivery> {
    enum Step {
        Wrote(usize),
        Stopped,
    }

    let mut line = serde_json::to_vec(response).map_err(io::Error::other)?;
    if try_reserve_vec(&mut line, 1).is_err() {
        if let Some(mem) = memory {
            mem.report_oom();
        }
        return Err(io::Error::new(
            io::ErrorKind::OutOfMemory,
            "memory exhausted while sending control response",
        ));
    }
    line.push(b'\n');

    let mut rest = line.as_slice();
    while !rest.is_empty() {
        let progress = tokio::select! {
            biased;
            wrote = writer.write(rest) => Step::Wrote(wrote?),
            () = wait_stopped(stop) => Step::Stopped,
        };
        match progress {
            Step::Wrote(0) => return Err(io::ErrorKind::WriteZero.into()),
            Step::Wrote(wrote) => rest = &rest[wrote..],
            Step::Stopped => return write_without_waiting(writer, rest),
        }
    }
    Ok(Delivery::Sent)
}

fn write_without_waiting(writer: &OwnedWriteHalf, mut rest: &[u8]) -> io::Result<Delivery> {
    use rustix::net::{SendFlags, send};

    let socket: &UnixStream = writer.as_ref();
    while !rest.is_empty() {
        match send(socket, rest, SendFlags::DONTWAIT | SendFlags::NOSIGNAL) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(sent) => rest = &rest[sent..],
            Err(Errno::INTR) => {}
            Err(Errno::AGAIN) => return Ok(Delivery::Abandoned),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(Delivery::Sent)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tempfile::TempDir;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::sync::{mpsc, oneshot};
    use voidport_actor::IoPool;
    use voidport_control::Reply;

    use super::*;
    use crate::{Environment, LoadedState, NoopBridge, StateConfig};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    struct ScriptedAcceptor {
        outcomes: VecDeque<io::Result<UnixStream>>,
        notify_on_err: Option<Arc<Notify>>,
    }

    impl ScriptedAcceptor {
        fn new(outcomes: impl IntoIterator<Item = io::Result<UnixStream>>) -> Self {
            Self {
                outcomes: outcomes.into_iter().collect(),
                notify_on_err: None,
            }
        }

        fn notify_on_err(mut self, released: Arc<Notify>) -> Self {
            self.notify_on_err = Some(released);
            self
        }
    }

    impl ControlAcceptor for ScriptedAcceptor {
        async fn accept(&mut self) -> io::Result<UnixStream> {
            match self.outcomes.pop_front() {
                Some(Err(err)) => {
                    if let Some(released) = &self.notify_on_err {
                        released.notify_waiters();
                    }
                    Err(err)
                }
                Some(Ok(stream)) => Ok(stream),
                None => std::future::pending().await,
            }
        }
    }

    struct TestEvictor {
        freed: usize,
        calls: AtomicUsize,
        entered_tx: Option<mpsc::UnboundedSender<()>>,
    }

    impl FdEvictor for TestEvictor {
        fn evict_descriptors(&self) -> FdEvictionFuture {
            let prev = self.calls.fetch_add(1, Ordering::AcqRel);
            assert!(prev < usize::MAX);
            if let Some(tx) = &self.entered_tx {
                assert!(tx.send(()).is_ok());
            }
            let freed = self.freed;
            Box::pin(std::future::ready(freed))
        }
    }

    fn spawn_test_service(
        dir: &TempDir,
    ) -> Result<(StateService, voidport_actor::ActorRunner, IoPool), Box<dyn std::error::Error>>
    {
        let state_file = dir.path().join("state.toml");
        let sock_path = dir.path().join("control.sock");
        let config = StateConfig::new(
            &state_file,
            &sock_path,
            Environment::new(1000, 100, dir.path()),
            None,
            "2.0.0-test",
        );
        let io = IoPool::new()?;
        let (service, runner) = StateService::spawn(
            config,
            LoadedState::default(),
            io.clone(),
            Arc::new(NoopBridge),
        );
        Ok((service, runner, io))
    }

    async fn query_namespaces(client: &mut UnixStream) -> TestResult {
        client.write_all(b"{\"op\":\"namespace-list\"}\n").await?;
        let mut reader = BufReader::new(client);
        let mut line = String::new();
        assert!(reader.read_line(&mut line).await? > 0);
        assert_eq!(
            serde_json::from_str::<Response>(&line)?,
            Response::ok(Reply::NamespaceList {
                namespaces: Vec::new()
            })
        );
        Ok(())
    }

    #[tokio::test]
    async fn emfile_recovery_evicts_and_immediately_serves_next_control_connection() -> TestResult {
        let dir = TempDir::new()?;
        let (service, runner, io) = spawn_test_service(&dir)?;
        let (server_end, mut client_end) = UnixStream::pair()?;
        let acceptor = ScriptedAcceptor::new([
            Err(io::Error::from_raw_os_error(Errno::MFILE.raw_os_error())),
            Ok(server_end),
        ]);
        let evictor = Arc::new(TestEvictor {
            freed: 2,
            calls: AtomicUsize::new(0),
            entered_tx: None,
        });
        let recovery = FdRecovery::with_evictor(
            Arc::new(Notify::new()),
            Arc::clone(&evictor) as Arc<dyn FdEvictor>,
        );
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_task = tokio::spawn(serve_with_acceptor(
            service,
            recovery,
            async move {
                drop(shutdown_rx.await);
            },
            acceptor,
        ));

        query_namespaces(&mut client_end).await?;
        assert_eq!(evictor.calls.load(Ordering::Acquire), 1);

        drop(client_end);
        assert!(shutdown_tx.send(()).is_ok());
        server_task.await??;
        runner.stop().await?;
        io.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn emfile_recovery_waits_for_fd_release_notify_and_serves_connection() -> TestResult {
        let dir = TempDir::new()?;
        let (service, runner, io) = spawn_test_service(&dir)?;
        let (server_end, mut client_end) = UnixStream::pair()?;
        let acceptor = ScriptedAcceptor::new([
            Err(io::Error::from_raw_os_error(Errno::NFILE.raw_os_error())),
            Ok(server_end),
        ]);
        let (evict_tx, mut evict_rx) = mpsc::unbounded_channel();
        let evictor = Arc::new(TestEvictor {
            freed: 0,
            calls: AtomicUsize::new(0),
            entered_tx: Some(evict_tx),
        });
        let released = Arc::new(Notify::new());
        let recovery = FdRecovery::with_evictor(Arc::clone(&released), evictor);
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_task = tokio::spawn(serve_with_acceptor(
            service,
            recovery,
            async move {
                drop(shutdown_rx.await);
            },
            acceptor,
        ));

        assert_eq!(evict_rx.recv().await, Some(()));
        released.notify_waiters();
        query_namespaces(&mut client_end).await?;

        drop(client_end);
        assert!(shutdown_tx.send(()).is_ok());
        server_task.await??;
        runner.stop().await?;
        io.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn emfile_recovery_wakes_when_active_control_connection_closes() -> TestResult {
        let dir = TempDir::new()?;
        let (service, runner, io) = spawn_test_service(&dir)?;
        let (first_server, mut first_client) = UnixStream::pair()?;
        let (second_server, mut second_client) = UnixStream::pair()?;
        let acceptor = ScriptedAcceptor::new([
            Ok(first_server),
            Err(io::Error::from_raw_os_error(Errno::MFILE.raw_os_error())),
            Ok(second_server),
        ]);
        let (evict_tx, mut evict_rx) = mpsc::unbounded_channel();
        let evictor = Arc::new(TestEvictor {
            freed: 0,
            calls: AtomicUsize::new(0),
            entered_tx: Some(evict_tx),
        });
        let recovery = FdRecovery::with_evictor(Arc::new(Notify::new()), evictor);
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_task = tokio::spawn(serve_with_acceptor(
            service,
            recovery,
            async move {
                drop(shutdown_rx.await);
            },
            acceptor,
        ));

        query_namespaces(&mut first_client).await?;
        assert_eq!(evict_rx.recv().await, Some(()));
        drop(first_client);
        query_namespaces(&mut second_client).await?;

        drop(second_client);
        assert!(shutdown_tx.send(()).is_ok());
        server_task.await??;
        runner.stop().await?;
        io.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn emfile_recovery_does_not_miss_release_fired_during_accept() -> TestResult {
        let dir = TempDir::new()?;
        let (service, runner, io) = spawn_test_service(&dir)?;
        let (server_end, mut client_end) = UnixStream::pair()?;
        let released = Arc::new(Notify::new());
        let acceptor = ScriptedAcceptor::new([
            Err(io::Error::from_raw_os_error(Errno::MFILE.raw_os_error())),
            Ok(server_end),
        ])
        .notify_on_err(Arc::clone(&released));
        let evictor = Arc::new(TestEvictor {
            freed: 0,
            calls: AtomicUsize::new(0),
            entered_tx: None,
        });
        let recovery = FdRecovery::with_evictor(released, evictor);
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_task = tokio::spawn(serve_with_acceptor(
            service,
            recovery,
            async move {
                drop(shutdown_rx.await);
            },
            acceptor,
        ));

        query_namespaces(&mut client_end).await?;

        drop(client_end);
        assert!(shutdown_tx.send(()).is_ok());
        server_task.await??;
        runner.stop().await?;
        io.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn subscribe_streams_confirmation_changes_and_rejects_client_input() -> TestResult {
        let dir = TempDir::new()?;
        let (service, runner, io) = spawn_test_service(&dir)?;
        let (server_end, client_end) = UnixStream::pair()?;
        let (stop_tx, stop_rx) = watch::channel(false);
        let task = tokio::spawn(serve_connection(server_end, service.clone(), stop_rx));

        let (read_half, mut write_half) = client_end.into_split();
        let mut reader = BufReader::new(read_half);
        write_half.write_all(b"{\"op\":\"subscribe\"}\n").await?;

        let mut line = String::new();
        assert!(reader.read_line(&mut line).await? > 0);
        assert_eq!(
            serde_json::from_str::<Response<Notice>>(&line)?,
            Response::ok(Notice::Subscribed {})
        );

        service.changes().changed();
        line.clear();
        assert!(reader.read_line(&mut line).await? > 0);
        assert_eq!(
            serde_json::from_str::<Response<Notice>>(&line)?,
            Response::ok(Notice::Changed {})
        );

        write_half.write_all(b"{\"op\":\"server-info\"}\n").await?;
        line.clear();
        assert!(reader.read_line(&mut line).await? > 0);
        let refusal = serde_json::from_str::<Response<Notice>>(&line)?;
        assert_eq!(
            refusal.as_error().map(|error| error.code),
            Some(ErrorCode::InvalidRequest)
        );
        line.clear();
        assert_eq!(reader.read_line(&mut line).await?, 0);

        drop(stop_tx);
        task.await?;
        runner.stop().await?;
        io.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn shutdown_closes_control_listener_before_ending_active_connections() -> TestResult {
        let dir = TempDir::new()?;
        let (service, runner, io) = spawn_test_service(&dir)?;
        let sock_path = dir.path().join("control.sock");
        let std_listener = std::os::unix::net::UnixListener::bind(&sock_path)?;
        let handed = HandedUnixSocket::new(sock_path.clone(), std_listener);
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_task = tokio::spawn(serve(
            handed,
            service,
            FdRecovery::new(Arc::new(Notify::new())),
            async move {
                drop(shutdown_rx.await);
            },
        ));

        let mut client = UnixStream::connect(&sock_path).await?;
        query_namespaces(&mut client).await?;

        assert!(shutdown_tx.send(()).is_ok());

        let mut reader = BufReader::new(client);
        let mut line = String::new();
        assert_eq!(reader.read_line(&mut line).await?, 0);

        let reconnect = UnixStream::connect(&sock_path).await;
        assert_eq!(
            reconnect.err().map(|error| error.kind()),
            Some(io::ErrorKind::ConnectionRefused)
        );

        server_task.await??;
        runner.stop().await?;
        io.close().await;
        Ok(())
    }
}
