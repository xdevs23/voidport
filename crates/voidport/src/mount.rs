mod connection;

use std::io;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::JoinHandle;

use rustix::event::{EventfdFlags, eventfd};
use rustix::io::Errno;
use rustix::mount::UnmountFlags;
use tokio::runtime::Handle;
use voidport_fuse::{Fusermount, Session, StartError, Stopper};
pub use voidport_proto::ops::handshake::Mutability;
use voidport_tasks::Tasks;

pub use self::connection::{AbortError, AbortHandle};
use self::connection::{KernelConnection, report_unended};
use crate::client::{Caller, Client, ConnectError, ConnectionLog, PressuredMemory, RemovedNames};
use crate::fuse::cache::{CacheNoticeTasks, Lapse, MountCache, relinquish, renew_window};
use crate::fuse::{InFlight, Presentation, VoidportFs};
use crate::guardian::{
    Guardian, GuardianError, Launch, Serving, SessionError, Unserved, Unstarted,
};
use crate::subscribe::{CacheNotices, Subscription};
use crate::url::MountUrl;

pub(crate) const FSNAME: &str = "voidport";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountOptions {
    pub reach: Reach,
    pub access: Access,
    pub auto_unmount: AutoUnmount,
    pub privileged_bits: Privileged,
    pub file_io: FileIo,
    pub mutability: Mutability,
}

impl Default for MountOptions {
    fn default() -> Self {
        Self {
            reach: Reach::MountingUser,
            access: Access::ReadWrite,
            auto_unmount: AutoUnmount::IfPossible,
            privileged_bits: Privileged::Present,
            file_io: FileIo::AsServed,
            mutability: Mutability::Mutable,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    MountingUser,
    EveryUser,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    ReadWrite,
    ReadOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AutoUnmount {
    IfPossible,
    Never,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Privileged {
    #[default]
    Present,
    Masked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileIo {
    AsServed,
    Direct,
}

impl MountOptions {
    #[must_use]
    fn fuse_options(&self, auto_unmount: Option<Fusermount>) -> voidport_fuse::MountOptions {
        voidport_fuse::MountOptions {
            source: voidport_fuse::MountSource::new(FSNAME).expect("the name is a plain word"),
            default_permissions: true,
            allow_other: self.reach == Reach::EveryUser,
            read_only: self.access == Access::ReadOnly,
            auto_unmount,
        }
    }

    fn auto_unmount_helper(&self) -> Option<Fusermount> {
        (self.auto_unmount == AutoUnmount::IfPossible && self.reach == Reach::EveryUser)
            .then(voidport_fuse::fusermount)
            .flatten()
    }

    #[must_use]
    pub fn auto_unmounts(&self) -> bool {
        self.auto_unmount_helper().is_some()
    }
}

#[derive(Debug)]
pub struct Mount {
    mountpoint: PathBuf,
    client: Arc<Client>,
    cache: Arc<MountCache>,
    held: Option<Lapse>,
    inflight: Arc<InFlight>,
    connection: KernelConnection,
    unmounts_itself: bool,
    guardian: Option<Guardian>,
    session: Option<Serving>,
    tasks: Arc<Tasks>,
    runtime: Option<tokio::runtime::Runtime>,
}

impl Mount {
    pub fn new(
        url: &MountUrl,
        mountpoint: &Path,
        options: &MountOptions,
        guardian: &Launch,
        memory: PressuredMemory,
    ) -> Result<Self, MountError> {
        if options.mutability == Mutability::Immutable {
            return Err(MountError::ImmutableOverFuse);
        }
        let (memory, outside) = memory.into_parts();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("voidport-client")
            .build()
            .map_err(MountError::Runtime)?;
        let client = runtime.block_on(Client::mount_with(
            &url.endpoint,
            url.namespace.as_str(),
            &url.subpath,
            RemovedNames::Asked,
            Arc::clone(&memory),
            ConnectionLog::Mount(mountpoint.to_path_buf()),
        ))?;

        let inflight = Arc::<InFlight>::default();
        let tasks = Arc::new(Tasks::new("a mount"));
        tasks.spawn_on(outside, runtime.handle());
        let feed = Unstarted::new(&memory).map_err(MountError::Guardian)?;
        let filesystem = VoidportFs::new(
            Arc::clone(&client),
            runtime.handle().clone(),
            Arc::clone(&tasks),
            Presentation {
                privileged: options.privileged_bits,
            },
            options.file_io,
            Arc::clone(&inflight),
            Arc::clone(&feed.feed),
        )
        .map_err(MountError::Drops)?;
        let cache = filesystem.cache();
        let notices = CacheNoticeTasks {
            cache: Arc::clone(&cache),
            client: Arc::clone(&client),
            tasks: Arc::clone(&tasks),
        };
        let shares = runtime.block_on(subscribe_for_cache(&client, Arc::new(notices)))?;
        if shares.is_some() {
            start_renewing(&runtime, &tasks, &cache, &client);
        }
        let auto_unmount = options.auto_unmount_helper();
        let unmounts_itself = auto_unmount.is_some();
        let started = Session::mount(
            mountpoint,
            &options.fuse_options(auto_unmount),
            memory,
            |init| filesystem.negotiate(init),
        );
        let session = started.map_err(|source| MountError::Mount {
            mountpoint: mountpoint.display().to_string(),
            source,
        })?;
        cache.attach(session.notifier());
        let connection = KernelConnection::of(mountpoint);
        let lost = relinquish(Arc::clone(&cache), Arc::clone(&client));
        let started = Guardian::start(guardian, session, feed, runtime.handle(), &tasks, lost);
        let (guardian, session) = match started {
            Ok(started) => started,
            Err(unserved) => {
                report_unended(connection.abort());
                if !unmounts_itself {
                    discard(mountpoint);
                }
                return Err(match unserved {
                    Unserved::Session(source) => MountError::Serve(source),
                    Unserved::Guardian(source) => MountError::Guardian(source),
                });
            }
        };

        if let Some(shares) = shares {
            serve_subscription(runtime.handle(), &tasks, shares);
        }

        if options.auto_unmount == AutoUnmount::IfPossible {
            report_auto_unmount(unmounts_itself);
        }
        tracing::info!(
            mountpoint = %mountpoint.display(),
            url = %url,
            "voidport mounted"
        );
        Ok(Self {
            mountpoint: mountpoint.to_path_buf(),
            client,
            cache,
            held: None,
            inflight,
            connection,
            unmounts_itself,
            guardian: Some(guardian),
            session: Some(session),
            tasks,
            runtime: Some(runtime),
        })
    }

    #[must_use]
    pub fn abort_handle(&self) -> AbortHandle {
        self.connection.abort_handle()
    }

    #[must_use]
    pub fn guardian_id(&self) -> Option<u32> {
        self.guardian.as_ref().map(Guardian::id)
    }

    #[must_use]
    pub fn client(&self) -> Arc<Client> {
        Arc::clone(&self.client)
    }

    pub fn catch_signals(&self) -> Result<Signals, SignalError> {
        use tokio::signal::unix::{SignalKind, signal};

        let runtime = self.runtime.as_ref().ok_or(SignalError::Ended)?;
        let _guard = runtime.enter();
        let mut interrupt = signal(SignalKind::interrupt()).map_err(SignalError::Handler)?;
        let mut terminate = signal(SignalKind::terminate()).map_err(SignalError::Handler)?;
        let second = Arc::new(
            eventfd(0, EventfdFlags::CLOEXEC)
                .map_err(|errno| SignalError::Handler(errno.into()))?,
        );
        let (ended, endings) = channel();
        let (task, mut ending) = tokio::sync::oneshot::channel();
        let (raised, raised_again) = (ended.clone(), Arc::clone(&second));
        let (inflight, client, abort) = (
            Arc::clone(&self.inflight),
            Arc::clone(&self.client),
            self.connection.abort_handle(),
        );
        self.tasks.spawn_on(
            async move {
                let signal = tokio::select! {
                    _ = &mut ending => return,
                    signal = next_signal(&mut interrupt, &mut terminate) => signal,
                };
                let _mount_ended = raised.send(Ending::Signal(signal));
                let signal = tokio::select! {
                    _ = &mut ending => return,
                    signal = next_signal(&mut interrupt, &mut terminate) => signal,
                };
                tracing::info!(
                    signal = signal.name(),
                    "The mount ends now. Programs with open files get errors."
                );
                let _mount_ended = raised.send(Ending::Signal(signal));
                report_unended(abort.abort());
                inflight.interrupt_all();
                client.close();
                let _counted = rustix::io::write(&*raised_again, &1_u64.to_ne_bytes());
            },
            runtime.handle(),
        );
        Ok(Signals {
            ended,
            endings,
            second,
            task: SignalTask(task),
        })
    }

    pub fn serve_until_signalled(mut self, signals: Signals) -> Result<(), TeardownError> {
        let Some(session) = self.session.take() else {
            return Ok(());
        };
        let Signals {
            ended,
            endings,
            second,
            task,
        } = signals;
        let (thread, stopper) = session.split();
        let joining = std::thread::Builder::new()
            .name("voidport-session".to_owned())
            .spawn(move || {
                let _reports_the_end = SessionEnded(ended);
                thread.join()
            })
            .map_err(TeardownError::Join)?;

        match next_ending(&endings) {
            Ending::Session => {
                drop(task);
                drop(stopper);
                let served = join(joining);
                if served.is_err() {
                    report_unended(self.connection.abort());
                    if !self.unmounts_itself {
                        discard(&self.mountpoint);
                    }
                }
                drop(self.guardian.take());
                self.client.close();
                self.end_runtime();
                served
            }
            Ending::Signal(signal) => {
                tracing::info!(signal = signal.name(), "unmounting on signal");
                self.teardown_on_signal(task, joining, stopper, &endings, second.as_fd())
            }
        }
    }

    fn teardown_on_signal(
        &mut self,
        task: SignalTask,
        joining: JoinHandle<Result<(), SessionError>>,
        stopper: Stopper,
        endings: &Receiver<Ending>,
        second: BorrowedFd<'_>,
    ) -> Result<(), TeardownError> {
        let unmounted = match self.unmount_or_detach() {
            Ok(unmounted) => unmounted,
            Err(error) => {
                task.end();
                self.client.close();
                drop(stopper);
                if let Err(error) = join(joining) {
                    tracing::error!(%error, "the session of the mount ended with an error");
                }
                if let Some(runtime) = self.runtime.take() {
                    runtime.shutdown_background();
                }
                return Err(TeardownError::Unmount(error));
            }
        };
        let served = match unmounted {
            Unmounted::AtOnce => {
                task.end();
                self.client.stop_reconnecting();
                self.end_serving(stopper, || join(joining))
            }
            Unmounted::Detached => {
                tracing::warn!(
                    mountpoint = %self.mountpoint.display(),
                    "New programs see an empty folder. Programs with open files can still use them. The client exits after the last program closes those files. Press Ctrl-C again to end the mount now."
                );
                match next_ending(endings) {
                    Ending::Session => {
                        let served = join(joining);
                        let ended = self.end_after_the_kernel_ended(stopper, served, Some(second));
                        task.end();
                        ended
                    }
                    Ending::Signal(_) => {
                        task.end();
                        drop(stopper);
                        join(joining)
                    }
                }
            }
        };
        self.end_runtime();
        served
    }

    fn end_runtime(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.block_on(async {
                self.tasks.abort_and_join().await;
                self.cache.close().await;
            });
        }
    }

    fn unmount_with_recovery_paused(&self) -> io::Result<()> {
        self.client.pause_recovery();
        let unmounted = unmount(&self.mountpoint);
        if unmounted.is_err() {
            self.client.resume_recovery();
        }
        unmounted
    }

    fn unmount_or_detach(&self) -> io::Result<Unmounted> {
        match self.unmount_with_recovery_paused() {
            Ok(()) => Ok(Unmounted::AtOnce),
            Err(error) if error.raw_os_error() == Some(Errno::BUSY.raw_os_error()) => {
                detach(&self.mountpoint).map(|()| Unmounted::Detached)
            }
            Err(error) => Err(error),
        }
    }

    fn give_up_leases(&mut self) -> bool {
        let (held, nodes) = self.cache.hold();
        self.held = Some(held);
        self.inflight.interrupt_all();
        let destroyed = self.connection.destroyed();
        let (cache, client) = (&self.cache, &self.client);
        let Some(runtime) = &self.runtime else {
            return false;
        };
        runtime.block_on(async {
            let gone = cache.shown_gone(nodes, destroyed).await;
            cache.close().await;
            if gone && let Err(errno) = client.relinquish(Caller::default()).await {
                tracing::warn!(%errno, "the server was not told that the mount caches no page, so the leases of the session remain until the window has passed");
            }
            gone
        })
    }

    pub fn unmount(&mut self) -> Result<(), TeardownError> {
        let Some(session) = self.session.take() else {
            return Ok(());
        };
        if let Err(error) = self.unmount_with_recovery_paused() {
            self.session = Some(session);
            return Err(TeardownError::Unmount(error));
        }
        self.take_down(session, Unmounted::AtOnce)
    }

    pub fn unmount_once_unused(&mut self, detached: impl FnOnce()) -> Result<(), TeardownError> {
        let Some(session) = self.session.take() else {
            return Ok(());
        };
        match self.unmount_or_detach() {
            Ok(unmounted) => {
                if matches!(unmounted, Unmounted::Detached) {
                    detached();
                }
                self.take_down(session, unmounted)
            }
            Err(error) => {
                self.session = Some(session);
                Err(TeardownError::Unmount(error))
            }
        }
    }

    fn take_down(&mut self, session: Serving, unmounted: Unmounted) -> Result<(), TeardownError> {
        let ended = match unmounted {
            Unmounted::AtOnce => self.end_session(session),
            Unmounted::Detached => {
                let (thread, stopper) = session.split();
                let served = thread.join();
                self.end_after_the_kernel_ended(stopper, served, None)
            }
        };
        self.end_runtime();
        ended.map_err(TeardownError::Session)
    }

    fn end_after_the_kernel_ended<E>(
        &mut self,
        stopper: Stopper,
        served: Result<(), E>,
        stop: Option<BorrowedFd<'_>>,
    ) -> Result<(), E> {
        if served.is_ok() {
            self.connection.wait_until_destroyed(stop);
        }
        self.client.stop_reconnecting();
        report_unended(self.stop_serving());
        drop(stopper);
        served
    }

    fn end_session(&mut self, session: Serving) -> Result<(), SessionError> {
        let (thread, stopper) = session.split();
        self.end_serving(stopper, || thread.join())
    }

    fn end_serving<T>(&mut self, stopper: Stopper, wait_for_the_end: impl FnOnce() -> T) -> T {
        if let Err(unended) = self.stop_serving() {
            report_unended(Err(unended));
            drop(stopper);
            return wait_for_the_end();
        }
        let ended = wait_for_the_end();
        drop(stopper);
        ended
    }

    fn stop_serving(&mut self) -> Result<(), AbortError> {
        let gone = self.give_up_leases();
        let guardian = self.guardian.take();
        self.client.close();
        let aborted = self.connection.abort();
        if gone
            && !matches!(aborted, Err(AbortError::Write(_)))
            && let Some(guardian) = guardian
        {
            guardian.end();
        }
        aborted
    }
}

async fn subscribe_for_cache(
    client: &Arc<Client>,
    cache: Arc<dyn CacheNotices>,
) -> Result<Option<Subscription>, MountError> {
    recalls_offered(Subscription::open_for_cache(Arc::clone(client), cache).await)
}

fn serve_subscription(runtime: &Handle, tasks: &Tasks, mut shares: Subscription) {
    tasks.spawn_on(
        async move { while shares.next().await.is_some() {} },
        runtime,
    );
}

fn start_renewing(
    runtime: &tokio::runtime::Runtime,
    tasks: &Tasks,
    cache: &Arc<MountCache>,
    client: &Arc<Client>,
) {
    let (renewed, first) = tokio::sync::oneshot::channel();
    let reading_ahead = Arc::clone(client);
    let lapse_reading_ahead = move || reading_ahead.lapse_window();
    tasks.spawn_on(
        renew_window(
            Arc::clone(cache),
            Arc::clone(client),
            lapse_reading_ahead,
            renewed,
        ),
        runtime.handle(),
    );
    if runtime.block_on(first).is_err() {
        tracing::warn!(
            "the first renewal of the window ended without an answer, so the mount serves before the server leased it a window"
        );
    }
}

fn report_auto_unmount(unmounts_itself: bool) {
    if unmounts_itself {
        tracing::info!("the mount will be released by the kernel if this client dies");
    } else {
        tracing::info!(
            "auto-unmount is unavailable here (it needs the fusermount helper and \
             --allow-other); a killed client leaves a dead mountpoint that \
             `voidport umount` recovers"
        );
    }
}

async fn next_signal(
    interrupt: &mut tokio::signal::unix::Signal,
    terminate: &mut tokio::signal::unix::Signal,
) -> StopSignal {
    tokio::select! {
        Some(()) = interrupt.recv() => StopSignal::Interrupt,
        Some(()) = terminate.recv() => StopSignal::Terminate,
        else => std::future::pending().await,
    }
}

fn next_ending(endings: &Receiver<Ending>) -> Ending {
    endings.recv().unwrap_or(Ending::Session)
}

fn join(joining: JoinHandle<Result<(), SessionError>>) -> Result<(), TeardownError> {
    joining
        .join()
        .map_err(|_| TeardownError::SessionWaitPanicked)?
        .map_err(TeardownError::Session)
}

fn discard(mountpoint: &Path) {
    match unmount(mountpoint) {
        Ok(()) => {}
        Err(error) if error.raw_os_error() == Some(Errno::INVAL.raw_os_error()) => {}
        Err(error) => tracing::warn!(
            mountpoint = %mountpoint.display(),
            %error,
            "the mountpoint of a failed start could not be unmounted"
        ),
    }
}

#[derive(Debug)]
pub struct Signals {
    ended: Sender<Ending>,
    endings: Receiver<Ending>,
    second: Arc<OwnedFd>,
    task: SignalTask,
}

#[derive(Debug)]
enum Ending {
    Session,
    Signal(StopSignal),
}

struct SessionEnded(Sender<Ending>);

impl Drop for SessionEnded {
    fn drop(&mut self) {
        let _teardown_over = self.0.send(Ending::Session);
    }
}

#[derive(Clone, Copy, Debug)]
enum StopSignal {
    Interrupt,
    Terminate,
}

impl StopSignal {
    fn name(self) -> &'static str {
        match self {
            Self::Interrupt => "SIGINT",
            Self::Terminate => "SIGTERM",
        }
    }
}

#[derive(Debug)]
struct SignalTask(tokio::sync::oneshot::Sender<tokio::sync::oneshot::Sender<()>>);

impl SignalTask {
    fn end(self) {
        let (ended, task_ended) = tokio::sync::oneshot::channel();
        if self.0.send(ended).is_ok() {
            let _sender_dropped = task_ended.blocking_recv();
        }
    }
}

impl Drop for Mount {
    fn drop(&mut self) {
        if let Err(error) = self.unmount() {
            tracing::error!(
                mountpoint = %self.mountpoint.display(),
                %error,
                "the mount could not be unmounted and is still in place"
            );
        }
        let Some(session) = self.session.take() else {
            return;
        };
        self.client.stop_reconnecting();
        if let Err(error) = self.end_session(session) {
            tracing::error!(
                mountpoint = %self.mountpoint.display(),
                %error,
                "the session of a mount left in place ended with an error"
            );
        }
    }
}

pub fn unmount(mountpoint: &Path) -> io::Result<()> {
    rustix::mount::unmount(mountpoint, UnmountFlags::empty()).map_err(io::Error::from)
}

#[derive(Clone, Copy, Debug)]
enum Unmounted {
    AtOnce,
    Detached,
}

fn detach(mountpoint: &Path) -> io::Result<()> {
    rustix::mount::unmount(mountpoint, UnmountFlags::DETACH).map_err(io::Error::from)
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MountError {
    #[error("the client runtime could not be started")]
    Runtime(#[source] io::Error),
    #[error(transparent)]
    Connect(#[from] ConnectError),
    #[error(
        "the guardian of the mount could not be started; check that the program \
         that runs it can be started from here and runs the guardian, and that the \
         kernel has pidfds (Linux 5.3 or later)"
    )]
    Guardian(#[source] GuardianError),
    #[error("the mount could not subscribe to the recalls of the server")]
    Subscribe(#[source] Errno),
    #[error("cannot start cache-invalidation worker thread")]
    Drops(#[source] io::Error),
    #[error("cannot mount on {mountpoint}")]
    Mount {
        mountpoint: String,
        #[source]
        source: StartError,
    },
    #[error("the FUSE session could not be started")]
    Serve(#[source] SessionError),
    #[error(
        "an immutable mount needs the voidport kernel module, which connects only over \
         TCP and unix sockets. For a vsock URL, use a TCP or unix socket URL or a virtio \
         device instead. Otherwise, load the module and mount as a user allowed to mount. \
         Without --immutable, the FUSE client can mount this URL."
    )]
    ImmutableOverFuse,
}

fn recalls_offered<T>(subscribed: Result<T, Errno>) -> Result<Option<T>, MountError> {
    match subscribed {
        Ok(subscription) => Ok(Some(subscription)),
        Err(Errno::OPNOTSUPP) => {
            tracing::warn!(
                "the server does not send recalls to the mount, so a mapping of a file and a program run from the mount fail"
            );
            Ok(None)
        }
        Err(errno) => Err(MountError::Subscribe(errno)),
    }
}

#[derive(Debug, thiserror::Error)]
pub enum TeardownError {
    #[error("the mountpoint could not be unmounted")]
    Unmount(#[source] io::Error),
    #[error("the thread that waits for the session could not be started")]
    Join(#[source] io::Error),
    #[error("the session of the mount ended with an error")]
    Session(#[source] SessionError),
    #[error("the thread that waits for the session panicked")]
    SessionWaitPanicked,
}

#[derive(Debug, thiserror::Error)]
pub enum SignalError {
    #[error("the mount has ended")]
    Ended,
    #[error("the signal handlers could not be installed")]
    Handler(#[source] io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_and_allow_other_are_passed_to_the_kernel() {
        let mounted = MountOptions {
            access: Access::ReadOnly,
            reach: Reach::EveryUser,
            ..MountOptions::default()
        }
        .fuse_options(None);
        assert!(mounted.read_only);
        assert!(mounted.allow_other);
    }

    #[test]
    fn auto_unmount_is_only_asked_for_where_the_platform_takes_it() {
        let user_only = MountOptions::default();
        assert!(!user_only.auto_unmounts());

        let opted_out = MountOptions {
            reach: Reach::EveryUser,
            auto_unmount: AutoUnmount::Never,
            ..MountOptions::default()
        };
        assert!(!opted_out.auto_unmounts(), "--no-auto-unmount opts out");

        let widened = MountOptions {
            reach: Reach::EveryUser,
            ..MountOptions::default()
        };
        let helper = voidport_fuse::fusermount();
        assert_eq!(widened.auto_unmount_helper(), helper);
    }
}
