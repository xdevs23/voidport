mod feed;
mod lifeline;
mod release;

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::future::Future;
use std::io::{self, IoSlice};
use std::ops::ControlFlow;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::PathBuf;
use std::process::Child;
use std::sync::{Arc, Once};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::{Errno, retry_on_intr};
use rustix::net::{RecvFlags, SendFlags, recv, send};
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use voidport_fuse::{
    AutoUnmountCopy, ClonedConnection, Connection, Filesystem, Fusermount, Negotiated, ReadError,
    Session, Stopper, UnmountError,
};
use voidport_linux_limits::LIMITS;
use voidport_memory::{Memory, Reserved};
use voidport_proto::length::wire_len;
use voidport_proto::limits::Part;
use voidport_spawn::channel::{self, ChannelError, Datagram};
use voidport_spawn::{Program, SpawnError, Stream};
use voidport_tasks::Tasks;
use zerocopy::{Immutable, IntoBytes, KnownLayout, TryFromBytes};

pub(crate) use self::feed::Feed;
use self::feed::Round;
pub use self::lifeline::LifelineError;
use self::lifeline::{Lifeline, Waiting};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Launch {
    pub program: PathBuf,
    pub arguments: Vec<OsString>,
}

#[derive(Debug)]
pub(crate) struct Guardian {
    process: Child,
    feed: Arc<Feed>,
    watch: JoinHandle<()>,
}

#[derive(Debug)]
pub(crate) struct Unstarted {
    pub feed: Arc<Feed>,
    pub(crate) writer: Writer,
    pub(crate) theirs: OwnedFd,
}

#[derive(Debug)]
pub(crate) struct Writer {
    socket: OwnedFd,
    feed: Arc<Feed>,
    written: watch::Sender<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    Cached(u64),
    Forgot(u64),
    End,
    Ready,
}

#[derive(TryFromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
struct Wire {
    kind: Kind,
    node_id: u64,
}

#[derive(Clone, Copy, TryFromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(u64)]
enum Kind {
    Cached = 1,
    Forgot = 2,
    End = 3,
    Ready = 4,
}

impl From<Event> for Wire {
    fn from(event: Event) -> Self {
        let (kind, node_id) = match event {
            Event::Cached(node_id) => (Kind::Cached, node_id),
            Event::Forgot(node_id) => (Kind::Forgot, node_id),
            Event::End => (Kind::End, 0),
            Event::Ready => (Kind::Ready, 0),
        };
        Self { kind, node_id }
    }
}

impl From<Wire> for Event {
    fn from(wire: Wire) -> Self {
        match wire.kind {
            Kind::Cached => Self::Cached(wire.node_id),
            Kind::Forgot => Self::Forgot(wire.node_id),
            Kind::End => Self::End,
            Kind::Ready => Self::Ready,
        }
    }
}

#[derive(Debug)]
pub(crate) struct Serving {
    thread: std::thread::JoinHandle<Result<(), ReadError>>,
    stopper: Stopper,
}

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("the thread of the session could not be started")]
    Spawn(#[source] io::Error),
    #[error("cannot create stop pipe for dispatch thread")]
    Stop(#[source] io::Error),
    #[error("session exited before dispatch thread started reading")]
    Ended,
    #[error(transparent)]
    Read(#[from] ReadError),
    #[error("the thread of the session panicked")]
    Panicked,
}

#[derive(Debug, thiserror::Error)]
pub enum GuardianError {
    #[error("the socket between the mount and its guardian failed")]
    Socket(#[source] Errno),
    #[error("a descriptor of the kernel connection could not be made")]
    Connection(#[source] io::Error),
    #[error("the lifeline of the mount failed")]
    Lifeline(#[from] LifelineError),
    #[error("the guardian could not be started")]
    Spawn(#[source] SpawnError),
    #[error("the exit of the guardian cannot be followed")]
    Pidfd(#[source] Errno),
    #[error("the exit of the guardian cannot be awaited on the runtime")]
    Runtime(#[source] io::Error),
    #[error("guardian exited before reporting that it is watching the dispatch thread")]
    NotReady,
    #[error("the path of the mountpoint or of the fusermount3 helper is too long to hand over")]
    PathTooLong,
    #[error("the mountpoint used by the client that died could not be unmounted")]
    Release(#[source] UnmountError),
    #[error("the first message of the mount does not describe what it hands the guardian")]
    MalformedHandOver,
    #[error("the mount handed the guardian fewer descriptors than it describes")]
    MissingDescriptors,
    #[error("a message between a mount and its guardian is of an unknown kind")]
    UnknownMessage,
    #[error("the mount sent its guardian a message that only a guardian sends")]
    MisplacedReady,
    #[error("the mount told its guardian of node {0} again before it forgot the node")]
    CachedTwice(u64),
    #[error("the mount told its guardian to forget node {0}, which it had not told of")]
    ForgotUntold(u64),
    #[error("the mount could not send the hand-over to the guardian")]
    SendHandOver(#[source] ChannelError),
    #[error("the guardian could not receive the hand-over from the mount")]
    ReceiveHandOver(#[source] ChannelError),
    #[error("the standard input of the guardian could not be taken")]
    Stdin(#[source] io::Error),
    #[error("dispatch-thread watch panicked")]
    WatchPanicked,
    #[error("the end of the kernel connection could not be read")]
    Poll(#[source] Errno),
    #[error(
        "the pipe that ends the thread that answers the requests of the mount could not be made"
    )]
    Stop(#[source] io::Error),
    #[error("the thread that answers the requests of the mount could not be started")]
    Thread(#[source] io::Error),
    #[error("the thread that answers the requests of the mount panicked")]
    ThreadPanicked,
    #[error("the guardian could not allocate the buffer used to read the requests of the mount")]
    ReadBuffer,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum Unserved {
    #[error(transparent)]
    Session(SessionError),
    #[error(transparent)]
    Guardian(GuardianError),
}

#[derive(Debug)]
struct Held {
    lifeline: Arc<Lifeline>,
    reads: Arc<Once>,
    session: Serving,
}

#[derive(Debug)]
struct HandOver {
    negotiated: Negotiated,
    device: OwnedFd,
    lifeline: OwnedFd,
    auto_unmount: Option<AutoUnmountCopy>,
    dispatch_thread: OwnedFd,
}

#[derive(TryFromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
struct HandOverData {
    max_write: u32,
    mountpoint_length: u32,
    expires_names: bool,
    reserved: [u8; 3],
}

fn longest_path() -> u32 {
    LIMITS
        .bound(Part::Path)
        .expect("a path part always has a bound")
}

fn path_length(path: &[u8]) -> Result<u32, GuardianError> {
    wire_len(path.len())
        .ok()
        .filter(|&length| length <= longest_path())
        .ok_or(GuardianError::PathTooLong)
}

impl HandOver {
    fn send(&self, socket: &OwnedFd) -> Result<(), GuardianError> {
        let descriptors: Vec<_> = [&self.device, &self.lifeline]
            .into_iter()
            .chain(
                self.auto_unmount
                    .as_ref()
                    .map(|auto_unmount| &auto_unmount.socket),
            )
            .chain([&self.dispatch_thread])
            .map(|descriptor| descriptor.as_fd())
            .collect();
        let (mountpoint, helper) = match &self.auto_unmount {
            Some(auto_unmount) => (
                auto_unmount.mountpoint.as_os_str().as_bytes(),
                auto_unmount.helper.path().as_bytes(),
            ),
            None => (&[][..], &[][..]),
        };
        let _helper_fits = path_length(helper)?;
        let data = HandOverData {
            max_write: self.negotiated.max_write,
            mountpoint_length: path_length(mountpoint)?,
            expires_names: self.negotiated.expires_names,
            reserved: [0; 3],
        };
        let parts = [
            IoSlice::new(data.as_bytes()),
            IoSlice::new(mountpoint),
            IoSlice::new(helper),
        ];
        channel::send(socket, &parts, &descriptors).map_err(GuardianError::SendHandOver)
    }

    fn receive(socket: &OwnedFd) -> Result<Self, GuardianError> {
        let longest = usize::try_from(longest_path()).expect("a path length fits in memory");
        let Datagram { bytes, descriptors } = channel::receive(
            socket,
            size_of::<HandOverData>() + 2 * longest,
            channel::MOST_DESCRIPTORS,
        )
        .map_err(GuardianError::ReceiveHandOver)?;
        let (data, paths) = HandOverData::try_read_from_prefix(&bytes)
            .map_err(|_| GuardianError::MalformedHandOver)?;
        let paths = if paths.is_empty() {
            None
        } else {
            let (mountpoint, helper) = usize::try_from(data.mountpoint_length)
                .ok()
                .and_then(|length| paths.split_at_checked(length))
                .filter(|(mountpoint, helper)| !mountpoint.is_empty() && !helper.is_empty())
                .ok_or(GuardianError::MalformedHandOver)?;
            Some((OsStr::from_bytes(mountpoint), OsStr::from_bytes(helper)))
        };
        let mut descriptors = descriptors.into_iter();
        let (Some(device), Some(lifeline)) = (descriptors.next(), descriptors.next()) else {
            return Err(GuardianError::MissingDescriptors);
        };
        let auto_unmount = match paths {
            None => None,
            Some((mountpoint, helper)) => Some(AutoUnmountCopy {
                socket: descriptors
                    .next()
                    .ok_or(GuardianError::MissingDescriptors)?,
                mountpoint: PathBuf::from(mountpoint),
                helper: Fusermount::new(helper),
            }),
        };
        let dispatch_thread = descriptors
            .next()
            .ok_or(GuardianError::MissingDescriptors)?;
        if descriptors.next().is_some() {
            return Err(GuardianError::MalformedHandOver);
        }
        Ok(Self {
            negotiated: Negotiated {
                max_write: data.max_write,
                expires_names: data.expires_names,
            },
            device,
            lifeline,
            auto_unmount,
            dispatch_thread,
        })
    }
}

impl Guardian {
    pub(crate) fn start<FS: Filesystem + Send + Sync + 'static>(
        launch: &Launch,
        session: Session<FS>,
        unstarted: Unstarted,
        runtime: &Handle,
        tasks: &Tasks,
        lost: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(Self, Serving), Unserved> {
        let ClonedConnection {
            connection: device,
            auto_unmount,
        } = session
            .clone_connection()
            .map_err(|error| Unserved::Guardian(GuardianError::Connection(error)))?;
        let negotiated = session.negotiated();
        let (held, dispatch_thread) = Held::start(session)?;
        let launched = held
            .lifeline
            .memory()
            .map_err(GuardianError::from)
            .and_then(|lifeline| {
                Self::launch(
                    launch,
                    &HandOver {
                        negotiated,
                        device,
                        lifeline,
                        auto_unmount,
                        dispatch_thread,
                    },
                    unstarted,
                    runtime,
                    tasks,
                    lost,
                )
            });
        match launched {
            Ok(guardian) => Ok((guardian, held.serve())),
            Err(error) => {
                held.stop();
                Err(Unserved::Guardian(error))
            }
        }
    }

    fn launch(
        launch: &Launch,
        hand_over: &HandOver,
        unstarted: Unstarted,
        runtime: &Handle,
        tasks: &Tasks,
        lost: impl Future<Output = ()> + Send + 'static,
    ) -> Result<Self, GuardianError> {
        let Unstarted {
            feed,
            writer,
            theirs,
        } = unstarted;
        hand_over.send(&writer.socket)?;
        let spawned = Program::new(&launch.program)
            .args(&launch.arguments)
            .stdin(Stream::Descriptor(theirs.as_fd()))
            .stderr(Stream::Inherit)
            .in_new_process_group()
            .spawn()
            .map_err(GuardianError::Spawn);
        drop(theirs);
        let mut process = spawned?;
        let exited = match ready(&process, &writer.socket, runtime) {
            Ok(exited) => exited,
            Err(error) => {
                if let Err(error) = process.kill() {
                    tracing::warn!(%error, "the guardian that did not report could not be ended");
                }
                if let Err(error) = process.wait() {
                    tracing::warn!(%error, "the exit of the guardian that did not report could not be awaited");
                }
                return Err(error);
            }
        };
        let stopped = writer.stopped();
        writer.start(tasks, runtime);
        let watch = runtime.spawn(async move {
            tokio::select! {
                _ = exited.readable() => {}
                () = stopped => {}
            }
            tracing::error!(
                "the guardian of the mount is gone, so the mount no longer caches leased files"
            );
            lost.await;
        });
        Ok(Self {
            process,
            feed,
            watch,
        })
    }

    pub(crate) fn id(&self) -> u32 {
        self.process.id()
    }

    pub(crate) fn end(mut self) {
        self.watch.abort();
        self.feed.end();
        if let Err(error) = self.process.wait() {
            tracing::warn!(%error, "the exit of the guardian of the mount could not be awaited");
        }
    }
}

impl Drop for Guardian {
    fn drop(&mut self) {
        self.watch.abort();
        self.feed.close();
    }
}

impl Serving {
    pub(crate) fn join(self) -> Result<(), SessionError> {
        let (thread, stopper) = self.split();
        let ended = thread.join();
        drop(stopper);
        ended
    }

    pub(crate) fn split(self) -> (SessionThread, Stopper) {
        let Self { thread, stopper } = self;
        (SessionThread(thread), stopper)
    }
}

#[derive(Debug)]
pub(crate) struct SessionThread(std::thread::JoinHandle<Result<(), ReadError>>);

impl SessionThread {
    pub(crate) fn join(self) -> Result<(), SessionError> {
        join_session(self.0)
    }
}

fn join_session(
    thread: std::thread::JoinHandle<Result<(), ReadError>>,
) -> Result<(), SessionError> {
    thread.join().map_err(|_| SessionError::Panicked)??;
    Ok(())
}

impl Held {
    fn start<FS: Filesystem + Send + Sync + 'static>(
        session: Session<FS>,
    ) -> Result<(Self, OwnedFd), Unserved> {
        let lifeline = Lifeline::new().map_err(|error| Unserved::Guardian(error.into()))?;
        let lifeline = Arc::new(lifeline);
        let reads = Arc::new(Once::new());
        let (held_by, holds) = std::sync::mpsc::channel();
        let (stop, stopper) =
            voidport_fuse::stop().map_err(|error| Unserved::Session(SessionError::Stop(error)))?;
        let thread = std::thread::Builder::new()
            .name("voidport-fuse".to_owned())
            .spawn({
                let (lifeline, reads) = (Arc::clone(&lifeline), Arc::clone(&reads));
                move || {
                    let _start_waits = held_by.send(lifeline.hold());
                    reads.wait();
                    session.serve(&stop)
                }
            })
            .map_err(|error| Unserved::Session(SessionError::Spawn(error)))?;
        let held = Self {
            lifeline,
            reads,
            session: Serving { thread, stopper },
        };
        match holds.recv() {
            Ok(Ok(pidfd)) => Ok((held, pidfd)),
            Ok(Err(error)) => {
                held.stop();
                Err(Unserved::Guardian(error.into()))
            }
            Err(_) => {
                let ended = match held.session.join() {
                    Ok(()) => SessionError::Ended,
                    Err(error) => error,
                };
                Err(Unserved::Session(ended))
            }
        }
    }

    fn serve(self) -> Serving {
        self.reads.call_once(|| ());
        self.session
    }

    fn stop(self) {
        let Serving { thread, stopper } = self.session;
        drop(stopper);
        self.reads.call_once(|| ());
        if let Err(error) = join_session(thread) {
            tracing::warn!(%error, "the session of a mount whose guardian did not start ended with an error");
        }
    }
}

fn ready(
    process: &Child,
    socket: &OwnedFd,
    runtime: &Handle,
) -> Result<AsyncFd<OwnedFd>, GuardianError> {
    let exited =
        pidfd_open(Pid::from_child(process), PidfdFlags::empty()).map_err(GuardianError::Pidfd)?;
    match receive(socket)? {
        Some(Event::Ready) => {
            let _runtime = runtime.enter();
            AsyncFd::with_interest(exited, Interest::READABLE).map_err(GuardianError::Runtime)
        }
        _ => Err(GuardianError::NotReady),
    }
}

impl Unstarted {
    pub(crate) fn new(memory: &Arc<Memory>) -> Result<Self, GuardianError> {
        let (socket, theirs) = channel::pair().map_err(GuardianError::Socket)?;
        let (written, sent) = watch::channel(0);
        let feed = Arc::new(Feed::new(memory, sent));
        Ok(Self {
            writer: Writer {
                socket,
                feed: Arc::clone(&feed),
                written,
            },
            feed,
            theirs,
        })
    }
}

impl Writer {
    fn stopped(&self) -> impl Future<Output = ()> + Send + 'static {
        let mut written = self.written.subscribe();
        async move { while written.changed().await.is_ok() {} }
    }

    pub(crate) fn start(self, tasks: &Tasks, runtime: &Handle) {
        tasks.spawn_on(
            async move {
                if let Err(error) = self.write().await {
                    tracing::error!(%error, "a message could not be sent to the guardian of the mount");
                }
            },
            runtime,
        );
    }

    async fn write(self) -> io::Result<()> {
        let Self {
            socket,
            feed,
            written,
        } = self;
        let socket = AsyncFd::with_interest(socket, Interest::WRITABLE)?;
        loop {
            let Round {
                wires,
                number,
                last,
            } = feed.drain().await;
            for wire in wires.iter() {
                send_wire(&socket, wire).await?;
            }
            drop(wires);
            written.send_modify(|round| *round = number);
            if last {
                return Ok(());
            }
            feed.queued().await;
        }
    }
}

async fn send_wire(socket: &AsyncFd<OwnedFd>, wire: &Wire) -> io::Result<()> {
    loop {
        let mut writable = socket.writable().await?;
        let sent = writable.try_io(|socket| {
            retry_on_intr(|| {
                send(
                    socket.get_ref(),
                    wire.as_bytes(),
                    SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
                )
            })
            .map_err(io::Error::from)
        });
        match sent {
            Ok(Ok(sent)) if sent == wire.as_bytes().len() => return Ok(()),
            Ok(Ok(sent)) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    format!(
                        "{sent} of the {} bytes of a message were sent",
                        wire.as_bytes().len()
                    ),
                ));
            }
            Ok(Err(error)) => return Err(error),
            Err(_would_block) => {}
        }
    }
}

pub fn serve() -> Result<(), GuardianError> {
    let socket = channel::from_stdin().map_err(GuardianError::Stdin)?;
    serve_over(&socket)
}

fn serve_over(socket: &OwnedFd) -> Result<(), GuardianError> {
    let HandOver {
        negotiated,
        device,
        lifeline,
        auto_unmount,
        dispatch_thread,
    } = HandOver::receive(socket)?;
    let device = Connection::new(device, negotiated).map_err(GuardianError::Connection)?;
    let room = Memory::host()
        .optional(|attempt| device.read_room(attempt))
        .ok_or(GuardianError::ReadBuffer)?;
    let outcome = serve_connection(socket, &device, room, lifeline, dispatch_thread);
    drop(device);
    if let (Outcome::ClientDied(_), Some(auto_unmount)) = (outcome?, &auto_unmount) {
        release::release(auto_unmount)?;
    }
    Ok(())
}

fn serve_connection(
    socket: &OwnedFd,
    device: &Connection,
    room: Reserved<u8>,
    lifeline: OwnedFd,
    dispatch_thread: OwnedFd,
) -> Result<Outcome, GuardianError> {
    let Waiting { gone, watcher } = lifeline::follow(lifeline, dispatch_thread)?;
    let ready = Wire::from(Event::Ready);
    match retry_on_intr(|| send(socket, ready.as_bytes(), SendFlags::NOSIGNAL)) {
        Ok(_) | Err(Errno::PIPE | Errno::CONNRESET) => {}
        Err(errno) => return Err(GuardianError::Socket(errno)),
    }
    let notifier = device.notifier();
    let (stop, stopper) = voidport_fuse::stop().map_err(GuardianError::Stop)?;
    std::thread::scope(|scope| {
        let stopper = stopper;
        let mut answering = None;
        let take_over = || {
            watcher.join().map_err(|_| GuardianError::WatchPanicked)??;
            if ended(device)? {
                return Ok(());
            }
            if let Err(error) = notifier.resend() {
                tracing::warn!(%error, "the kernel did not send the requests the client had read again");
            }
            let refusing = std::thread::Builder::new()
                .name("voidport-guardian".to_owned())
                .spawn_scoped(scope, || device.refuse_requests(Errno::IO, &stop, room))
                .map_err(GuardianError::Thread)?;
            answering = Some(refusing);
            Ok(())
        };
        let outcome = follow(socket, &gone, take_over)?;
        if let Outcome::ClientDied(nodes) = &outcome
            && !ended(device)?
        {
            if let Err(error) = nodes
                .iter()
                .try_for_each(|&node_id| notifier.invalidate_pages(node_id, 0, None))
            {
                tracing::warn!(%error, "the kernel connection ended before the guardian dropped every page");
            }
            if notifier.expires_names()
                && let Err(error) = notifier.expire_names()
            {
                tracing::warn!(%error, "the kernel connection ended before the guardian expired the names");
            }
        }
        drop(stopper);
        if let Some(answering) = answering {
            let answered = answering
                .join()
                .map_err(|_| GuardianError::ThreadPanicked)?;
            if let Err(error) = answered {
                tracing::error!(%error, "the guardian stopped replying to the requests of the mount");
            }
        }
        Ok(outcome)
    })
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    EndedCleanly,
    ClientDied(HashSet<u64>),
}

fn follow(
    socket: &OwnedFd,
    gone: &OwnedFd,
    take_over: impl FnOnce() -> Result<(), GuardianError>,
) -> Result<Outcome, GuardianError> {
    let mut nodes = HashSet::new();
    loop {
        let mut ready = [
            PollFd::new(gone, PollFlags::IN),
            PollFd::new(socket, PollFlags::IN),
        ];
        retry_on_intr(|| poll(&mut ready, None))
            .map(drop)
            .map_err(GuardianError::Socket)?;
        if !ready[0].revents().is_empty() {
            break;
        }
        let Some(event) = receive(socket)? else {
            retry_on_intr(|| poll(&mut [PollFd::new(gone, PollFlags::IN)], None))
                .map(drop)
                .map_err(GuardianError::Socket)?;
            break;
        };
        if let ControlFlow::Break(outcome) = apply(&mut nodes, event)? {
            return Ok(outcome);
        }
    }
    take_over()?;
    while let Some(event) = receive(socket)? {
        if let ControlFlow::Break(outcome) = apply(&mut nodes, event)? {
            return Ok(outcome);
        }
    }
    Ok(Outcome::ClientDied(nodes))
}

fn ended(device: &Connection) -> Result<bool, GuardianError> {
    let mut polled = [PollFd::new(device, PollFlags::empty())];
    retry_on_intr(|| poll(&mut polled, Some(&Timespec::default())))
        .map(drop)
        .map_err(GuardianError::Poll)?;
    Ok(polled[0].revents().contains(PollFlags::ERR))
}

fn apply(nodes: &mut HashSet<u64>, event: Event) -> Result<ControlFlow<Outcome>, GuardianError> {
    match event {
        Event::Cached(node_id) => {
            if !nodes.insert(node_id) {
                return Err(GuardianError::CachedTwice(node_id));
            }
        }
        Event::Forgot(node_id) => {
            if !nodes.remove(&node_id) {
                return Err(GuardianError::ForgotUntold(node_id));
            }
        }
        Event::End => return Ok(ControlFlow::Break(Outcome::EndedCleanly)),
        Event::Ready => return Err(GuardianError::MisplacedReady),
    }
    Ok(ControlFlow::Continue(()))
}

pub(crate) fn receive(socket: &OwnedFd) -> Result<Option<Event>, GuardianError> {
    let mut buffer = [0; size_of::<Wire>()];
    let received = match retry_on_intr(|| recv(socket, &mut buffer, RecvFlags::empty())) {
        Ok((0, _)) | Err(Errno::CONNRESET) => return Ok(None),
        Ok((received, _)) => received,
        Err(errno) => return Err(GuardianError::Socket(errno)),
    };
    Wire::try_read_from_bytes(&buffer[..received])
        .map(|wire| Some(Event::from(wire)))
        .map_err(|_| GuardianError::UnknownMessage)
}

#[cfg(test)]
mod tests {
    use std::mem::{MaybeUninit, offset_of};

    use rustix::event::{EventfdFlags, eventfd};
    use rustix::fs::fstat;
    use rustix::net::{
        AddressFamily, SendAncillaryBuffer, SendAncillaryMessage, SocketFlags, SocketType, sendmsg,
        socketpair,
    };

    use super::*;

    const NEGOTIATED: Negotiated = Negotiated {
        max_write: 1 << 20,
        expires_names: false,
    };

    fn socket_pair() -> (OwnedFd, OwnedFd) {
        channel::pair().expect("a socket pair")
    }

    fn tell(socket: &OwnedFd, events: &[Event]) {
        for &event in events {
            let wire = Wire::from(event);
            let sent = send(socket, wire.as_bytes(), SendFlags::NOSIGNAL).expect("a message");
            assert_eq!(sent, size_of::<Wire>());
        }
    }

    fn client() -> OwnedFd {
        eventfd(0, EventfdFlags::CLOEXEC).expect("an eventfd")
    }

    fn die(client: &OwnedFd) {
        let written = rustix::io::write(client, &1_u64.to_ne_bytes()).expect("the client died");
        assert_eq!(written, size_of::<u64>());
    }

    #[test]
    fn the_descriptors_arrive_as_themselves() {
        let (mount, guardian) = socket_pair();
        let (device, client) = socket_pair();
        let (dispatch_thread, _) = socket_pair();
        let (helper, _) = socket_pair();
        let sent = HandOver {
            negotiated: Negotiated {
                max_write: 1 << 20,
                expires_names: true,
            },
            device,
            lifeline: client,
            auto_unmount: Some(AutoUnmountCopy {
                socket: helper,
                mountpoint: PathBuf::from("/mnt/a mountpoint"),
                helper: Fusermount::new("/bin/fusermount3"),
            }),
            dispatch_thread,
        };
        sent.send(&mount).expect("handed over");

        let received = HandOver::receive(&guardian).expect("received");
        assert_eq!(received.negotiated, sent.negotiated);
        let inode = |descriptor: &OwnedFd| {
            let stat = fstat(descriptor).expect("a stat");
            (stat.st_dev, stat.st_ino)
        };
        assert_eq!(inode(&received.device), inode(&sent.device));
        assert_eq!(inode(&received.lifeline), inode(&sent.lifeline));
        let auto_unmount = |hand_over: &HandOver| {
            hand_over.auto_unmount.as_ref().map(|auto_unmount| {
                (
                    inode(&auto_unmount.socket),
                    auto_unmount.mountpoint.clone(),
                    auto_unmount.helper.clone(),
                )
            })
        };
        assert_eq!(auto_unmount(&received), auto_unmount(&sent));
        assert_eq!(
            inode(&received.dispatch_thread),
            inode(&sent.dispatch_thread)
        );
    }

    #[test]
    fn a_path_longer_than_the_kernel_accepts_is_not_handed_over() {
        let (mount, _guardian) = socket_pair();
        let (device, lifeline) = socket_pair();
        let (socket, dispatch_thread) = socket_pair();
        let longest = usize::try_from(longest_path()).expect("a path length fits in memory");
        let hand_over = HandOver {
            negotiated: NEGOTIATED,
            device,
            lifeline,
            auto_unmount: Some(AutoUnmountCopy {
                socket,
                mountpoint: PathBuf::from(format!("/{}", "a".repeat(longest))),
                helper: Fusermount::new("/bin/fusermount3"),
            }),
            dispatch_thread,
        };
        assert!(matches!(
            hand_over.send(&mount),
            Err(GuardianError::PathTooLong)
        ));
    }

    fn receive(payload: &[u8], descriptors: &[&OwnedFd]) -> Result<HandOver, GuardianError> {
        let (mount, guardian) = socket_pair();
        let descriptors: Vec<_> = descriptors
            .iter()
            .map(|descriptor| descriptor.as_fd())
            .collect();
        let mut space =
            vec![MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(descriptors.len()))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        assert!(control.push(SendAncillaryMessage::ScmRights(&descriptors)));
        let sent = sendmsg(
            &mount,
            &[IoSlice::new(payload)],
            &mut control,
            SendFlags::NOSIGNAL,
        )
        .expect("sent");
        assert_eq!(sent, payload.len());
        HandOver::receive(&guardian)
    }

    fn payload(mountpoint_length: u32, paths: &[u8]) -> Vec<u8> {
        let header = HandOverData {
            max_write: 1 << 20,
            mountpoint_length,
            expires_names: false,
            reserved: [0; 3],
        };
        [header.as_bytes(), paths].concat()
    }

    #[test]
    fn a_first_message_that_does_not_describe_its_descriptors_is_refused() {
        let (device, lifeline) = socket_pair();
        let (socket, _) = socket_pair();
        let all = [&device, &lifeline, &socket];
        let longest = usize::try_from(longest_path()).expect("a path length fits in memory");
        let truncated = payload(1, &vec![b'a'; 2 * longest + 1]);
        let mut unknown_flag = payload(0, &[]);
        unknown_flag[offset_of!(HandOverData, expires_names)] = 2;
        let malformed: [(&str, &[u8]); 5] = [
            ("shorter than the header", &[0; 4]),
            ("an empty mountpoint", &payload(0, b"/bin/fusermount3")),
            ("an empty path of the helper", &payload(4, b"/mnt")),
            (
                "a mountpoint past the end",
                &payload(40, b"/mnt/bin/fusermount3"),
            ),
            ("a flag that is neither true nor false", &unknown_flag),
        ];
        for (case, payload) in malformed {
            assert!(
                matches!(
                    receive(payload, &all),
                    Err(GuardianError::MalformedHandOver)
                ),
                "{case}"
            );
        }
        assert!(
            matches!(
                receive(&truncated, &all),
                Err(GuardianError::ReceiveHandOver(ChannelError::Truncated))
            ),
            "longer than the guardian reads"
        );
        assert!(matches!(
            receive(&payload(4, b"/mnt/bin/fusermount3"), &[&device, &lifeline]),
            Err(GuardianError::MissingDescriptors)
        ));
        assert!(
            matches!(
                receive(&payload(4, b"/mnt/bin/fusermount3"), &all),
                Err(GuardianError::MissingDescriptors)
            ),
            "no pidfd of the dispatch thread"
        );
        assert!(matches!(
            receive(&payload(0, &[]), &[&device]),
            Err(GuardianError::MissingDescriptors)
        ));
        assert!(
            matches!(
                receive(&payload(0, &[]), &[&device, &lifeline, &socket, &device]),
                Err(GuardianError::MalformedHandOver)
            ),
            "a descriptor more than it describes"
        );
    }

    #[test]
    fn a_mount_that_ends_cleanly_leaves_its_guardian_nothing_to_drop() {
        let (mount, guardian) = socket_pair();
        let client = client();
        tell(
            &mount,
            &[
                Event::Cached(7),
                Event::Forgot(7),
                Event::Cached(8),
                Event::End,
            ],
        );

        assert_eq!(
            follow(&guardian, &client, || Ok(())).expect("followed"),
            Outcome::EndedCleanly
        );
    }

    #[test]
    fn a_mount_that_ends_cleanly_after_its_dispatch_thread_ended_leaves_its_guardian_nothing_to_drop()
     {
        let (mount, guardian) = socket_pair();
        let client = client();
        tell(&mount, &[Event::Cached(7)]);
        die(&client);

        let take_over = || {
            tell(&mount, &[Event::End]);
            Ok(())
        };
        assert_eq!(
            follow(&guardian, &client, take_over).expect("followed"),
            Outcome::EndedCleanly
        );
    }

    #[test]
    fn the_guardian_reads_what_a_dead_client_sent_and_keeps_every_node_not_forgotten() {
        let (mount, guardian) = socket_pair();
        let client = client();
        tell(
            &mount,
            &[
                Event::Cached(7),
                Event::Cached(8),
                Event::Forgot(8),
                Event::Cached(9),
            ],
        );
        drop(mount);
        die(&client);

        assert_eq!(
            follow(&guardian, &client, || Ok(())).expect("followed"),
            Outcome::ClientDied(HashSet::from([7, 9]))
        );
    }

    #[test]
    fn a_node_told_twice_or_forgotten_untold_is_an_error() {
        let mut nodes = HashSet::from([7]);
        assert!(matches!(
            apply(&mut nodes, Event::Cached(7)),
            Err(GuardianError::CachedTwice(7))
        ));
        assert!(matches!(
            apply(&mut nodes, Event::Forgot(8)),
            Err(GuardianError::ForgotUntold(8))
        ));
    }

    #[test]
    fn the_guardian_takes_over_before_it_reads_the_socket_of_a_dying_client_to_its_end() {
        let (mount, guardian) = socket_pair();
        let client = client();
        tell(&mount, &[Event::Cached(7)]);
        die(&client);

        let mut exiting = Some(mount);
        let take_over = || {
            drop(exiting.take());
            Ok(())
        };
        assert_eq!(
            follow(&guardian, &client, take_over).expect("followed"),
            Outcome::ClientDied(HashSet::from([7]))
        );
    }

    #[test]
    fn a_guardian_whose_client_exited_before_it_reported_takes_over_and_ends() {
        let (mount, guardian) = socket_pair();
        let (device, _kernel) = socketpair(
            AddressFamily::UNIX,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("a socket pair");
        let lifeline = Lifeline::new().expect("a lifeline");
        let dispatch_thread = std::thread::scope(|scope| {
            scope
                .spawn(|| lifeline.hold())
                .join()
                .expect("the dispatch thread ends")
        })
        .expect("the dispatch thread holds its futex");
        HandOver {
            negotiated: NEGOTIATED,
            device,
            lifeline: lifeline.memory().expect("the memory"),
            auto_unmount: None,
            dispatch_thread,
        }
        .send(&mount)
        .expect("handed over");
        drop(mount);

        serve_over(&guardian).expect("the guardian takes over and ends");
    }

    #[tokio::test]
    async fn a_feed_whose_guardian_is_gone_stops_its_writer() {
        let Unstarted {
            feed,
            writer,
            theirs,
        } = Unstarted::new(&Memory::host()).expect("a feed");
        let stopped = writer.stopped();
        drop(theirs);
        let writing = Tasks::new("the test");
        writer.start(&writing, &Handle::current());

        let sent = feed.cached(1, feed.place().await);
        stopped.await;
        feed.written(sent).await;
        writing.join().await;
    }
}
