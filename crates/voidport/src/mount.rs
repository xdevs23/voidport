//! A mount is torn down in this order: unmount, close the connection, end the
//! kernel connection, join the FUSE session.
//!
//! 1. The kernel unmount takes the mountpoint away, so nothing in this mount
//!    namespace can send a callback any more. Every read and write is then
//!    blocked, and once the pages are shown gone the server is told that the
//!    guest caches no page of the session, so that it gives every lease of the
//!    session up at once (`Mount::give_up_leases`).
//! 2. Closing the connection fails every outstanding wire request, including a
//!    blocking `setlk` parked on the server, which nothing else would wake. The
//!    callbacks that the adapter still owns answer `EIO` instead of waiting
//!    forever.
//! 3. Ending the kernel connection lets the session loop finish where the
//!    unmount alone does not (`KernelConnection`). A session loop whose kernel
//!    connection could not be ended is stopped (`Mount::end_session`), and the
//!    guardian of the mount ends once the pages are shown gone and the kernel
//!    connection has ended (`Mount::stop_serving`).
//! 4. Joining completes, and only afterwards is the runtime that the callbacks
//!    reply from released, so that the join cannot wait on cancelled tasks.
//!
//! A signal can arrive between a dispatch loop taking a request and the reply
//! going back. Unmounting then returns `EIO` for work that may have completed,
//! and the caller waiting for the reply counts against the mountpoint, so the
//! unmount fails with `EBUSY`. The signalled teardown therefore waits for that
//! work first (`Mount::unmount_when_settled`).
//!
//! A mount that is reconnecting or degraded cancels its recovery before any of
//! the four steps, so that nothing dials a server or sleeps out a backoff while
//! the mountpoint comes down. The signalled teardown ends the recovery for good
//! ([`Client::stop_reconnecting`]). [`Mount::unmount`] only pauses it
//! ([`Client::pause_recovery`]), because the kernel may still fail the unmount
//! with `EBUSY`, and the mount that is still live then resumes it
//! ([`Client::resume_recovery`]).
//!
//! The FUSE layer never unmounts, so the end of the session unmounts nothing.
//! After a `SIGKILL`, only the `auto_unmount` option of the `fusermount3`
//! helper removes the mountpoint ([`AutoUnmount`]).

mod connection;

use std::io;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rustix::io::Errno;
use rustix::mount::UnmountFlags;
use tokio::runtime::Handle;
use tokio::sync::mpsc::UnboundedReceiver;
use voidport_fuse::{Fusermount, Session, StartError, Stopper};
use voidport_tasks::Tasks;

pub use self::connection::{AbortError, AbortHandle};
use self::connection::{KernelConnection, report_unended};
use crate::client::{Caller, Client, ConnectError, RemovedNames, Resilience};
use crate::defaults;
use crate::fuse::cache::{
    Lapse, MountCache, answer_recalls, drop_removed_names, relinquish, renew_window,
};
use crate::fuse::{InFlight, Presentation, VoidportFs};
use crate::guardian::{
    Guardian, GuardianError, Launch, Serving, SessionError, Unserved, Unstarted,
};
use crate::subscribe::{CacheNotices, Recall, RemovedName, Subscription};
use crate::url::MountUrl;

pub const FSNAME: &str = "voidport";

/// The kernel counts a request as queued until its caller has resumed, and the
/// caller still has its reference against the mountpoint until it has left the
/// syscall, so the unmount fails with EBUSY for a moment after that. Nothing
/// reports when the caller has left, so the unmount is tried again for this
/// long once nothing is owed or queued. The value was chosen without a
/// measurement.
const SETTLE_TAIL: Duration = Duration::from_millis(100);

/// How often the unmount is tried in [`SETTLE_TAIL`]. The value was chosen
/// without a measurement.
const SETTLE_STEP: Duration = Duration::from_millis(5);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountOptions {
    pub reach: Reach,
    pub access: Access,
    pub dispatch_threads: NonZeroUsize,
    pub reconnect_stall: Duration,
    pub auto_unmount: AutoUnmount,
    /// Masked, every attribute this mount presents has the bits masked and a
    /// chmod that would set one fails. A chmod through such a mount sends the
    /// bits stored on the server back unchanged, so mounts that show them are
    /// unaffected.
    pub privileged_bits: Privileged,
    /// Direct, reads and writes through this mount go past the page cache of
    /// the guest. Mappings of a file still use it, and over FUSE so do splice,
    /// sendfile and readahead hints until no handle of the file is left open.
    pub file_io: FileIo,
}

impl Default for MountOptions {
    fn default() -> Self {
        Self {
            reach: Reach::MountingUser,
            access: Access::ReadWrite,
            dispatch_threads: defaults::DISPATCH_THREADS,
            reconnect_stall: defaults::RECONNECT_STALL,
            auto_unmount: AutoUnmount::IfPossible,
            privileged_bits: Privileged::Present,
            file_io: FileIo::AsServed,
        }
    }
}

/// Who may reach a mount over FUSE. A mount through the kernel module is
/// reachable by every user already.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    MountingUser,
    EveryUser,
}

/// `ReadOnly` has the kernel refuse write-class operations as well, in
/// addition to the share modes of the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    ReadWrite,
    ReadOnly,
}

/// Whether the kernel is asked to release the mountpoint when the client is
/// killed. Asking needs the fusermount helper and [`Reach::EveryUser`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AutoUnmount {
    IfPossible,
    Never,
}

/// Unlike `nosuid`, which still shows the bits, masking hides them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Privileged {
    #[default]
    Present,
    Masked,
}

/// How the guest kernel reads and writes the data of a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileIo {
    /// Through the page cache whenever the server allows it for the open.
    AsServed,
    /// Past the page cache for every open.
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

    /// The helper found here is the one that mounts.
    fn auto_unmount_helper(&self) -> Option<Fusermount> {
        (self.auto_unmount == AutoUnmount::IfPossible && self.reach == Reach::EveryUser)
            .then(voidport_fuse::fusermount)
            .flatten()
    }

    #[must_use]
    pub fn auto_unmounts(&self) -> bool {
        self.auto_unmount_helper().is_some()
    }

    fn resilience(&self) -> Resilience {
        Resilience {
            stall: self.reconnect_stall,
        }
    }
}

#[derive(Debug)]
pub struct Mount {
    mountpoint: PathBuf,
    client: Arc<Client>,
    cache: Arc<MountCache>,
    /// Released when the mount is dropped, after the client is closed.
    held: Option<Lapse>,
    inflight: Arc<InFlight>,
    connection: KernelConnection,
    unmounts_itself: bool,
    guardian: Option<Guardian>,
    session: Option<Serving>,
    /// Aborted and joined on the runtime before the runtime goes.
    tasks: Arc<Tasks>,
    runtime: Option<tokio::runtime::Runtime>,
}

impl Mount {
    /// # Errors
    ///
    /// A [`MountError`] for a runtime, client, subscription, mount, session
    /// or guardian that cannot be started.
    pub fn new(
        url: &MountUrl,
        mountpoint: &Path,
        options: &MountOptions,
        guardian: &Launch,
    ) -> Result<Self, MountError> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("voidport-client")
            .build()
            .map_err(MountError::Runtime)?;
        let client = runtime.block_on(Client::mount_with(
            &url.endpoint,
            url.namespace.as_str(),
            &url.subpath,
            options.resilience(),
            RemovedNames::Asked,
        ))?;

        let (shares, notified) = runtime.block_on(subscribe_for_cache(&client))?;

        let inflight = Arc::<InFlight>::default();
        let tasks = Arc::new(Tasks::new("a mount"));
        let feed = Unstarted::new().map_err(MountError::Guardian)?;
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
        );
        let cache = filesystem.cache();
        if shares.is_some() {
            start_renewing(&runtime, &tasks, &cache, &client);
        }
        let auto_unmount = options.auto_unmount_helper();
        let unmounts_itself = auto_unmount.is_some();
        let started = Session::mount(mountpoint, &options.fuse_options(auto_unmount), |init| {
            filesystem.negotiate(init)
        });
        let session = started.map_err(|source| MountError::Mount {
            mountpoint: mountpoint.display().to_string(),
            source,
        })?;
        cache.attach(session.notifier());
        let connection = KernelConnection::of(mountpoint);
        let lost = relinquish(Arc::clone(&cache), Arc::clone(&client));
        let started = Guardian::start(
            guardian,
            session,
            options.dispatch_threads,
            feed,
            runtime.handle(),
            &tasks,
            lost,
        );
        let (guardian, session) = match started {
            Ok(started) => started,
            Err(unserved) => {
                // The session has ended while the page cache still has a
                // descriptor of it, so no request to the mount is answered.
                // Ending the connection fails every request, so that no caller
                // waiting on the mount keeps it busy for the unmount.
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
            serve_subscription(runtime.handle(), &tasks, shares, notified, &cache, &client);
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
    pub fn mountpoint(&self) -> &Path {
        &self.mountpoint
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

    /// A signal that arrives before [`Self::serve_until_signalled`] runs waits in
    /// the returned [`Signals`] and ends the mount as soon as that function runs.
    /// Dropping the [`Signals`] ends the wait for them.
    ///
    /// # Errors
    ///
    /// [`SignalError::Ended`] for a mount that has ended, and the error of the
    /// runtime when it cannot install the signal handlers.
    pub fn catch_signals(&self) -> Result<Signals, SignalError> {
        use tokio::signal::unix::{SignalKind, signal};

        let runtime = self.runtime.as_ref().ok_or(SignalError::Ended)?;
        let _guard = runtime.enter();
        let mut interrupt = signal(SignalKind::interrupt()).map_err(SignalError::Handler)?;
        let mut terminate = signal(SignalKind::terminate()).map_err(SignalError::Handler)?;
        let (ended, endings) = channel();
        let (task, mut ending) = tokio::sync::oneshot::channel();
        let raised = ended.clone();
        let (inflight, client) = (Arc::clone(&self.inflight), Arc::clone(&self.client));
        // The handlers live on the runtime of the mount, the only reactor this
        // process has. The teardown they trigger runs on the thread that calls
        // `serve_until_signalled`.
        self.tasks.spawn_on(
            async move {
                let signal = tokio::select! {
                    _ = &mut ending => return,
                    signal = next_signal(&mut interrupt, &mut terminate) => signal,
                };
                // Nothing receives this once the mount has ended.
                let _mount_ended = raised.send(Ending::Signal(signal));
                drop(raised);
                let signal = tokio::select! {
                    _ = &mut ending => return,
                    signal = next_signal(&mut interrupt, &mut terminate) => signal,
                };
                tracing::info!(
                    signal = signal.name(),
                    "ending the connection to the server, which fails every request still waiting for a reply"
                );
                inflight.interrupt_all();
                client.close();
            },
            runtime.handle(),
        );
        Ok(Signals {
            ended,
            endings,
            task: SignalTask(task),
        })
    }

    /// `SIGINT` and `SIGTERM` run the same teardown as a clean unmount, so that a
    /// Ctrl-C leaves no mountpoint behind. They are caught by
    /// [`Self::catch_signals`], which has to run first.
    ///
    /// The teardown first waits for a reply to every request in flight.
    /// A second signal during that wait cancels those requests and ends the
    /// connection to the server, which fails them. A signal after the wait
    /// changes nothing.
    ///
    /// A busy mountpoint still fails to unmount. The process then exits anyway,
    /// reporting the `EBUSY` of the kernel, and `voidport umount` recovers the
    /// mountpoint once it is idle.
    ///
    /// A session that ended with an error leaves the mount in place, and its
    /// guardian answers the requests to it. The connection is ended then, and
    /// the mountpoint unmounted, or left to the helper of an auto-unmount.
    ///
    /// # Errors
    ///
    /// Whatever ended the FUSE session, or the refusal of the kernel to unmount.
    pub fn serve_until_signalled(mut self, signals: Signals) -> Result<(), TeardownError> {
        let Some(session) = self.session.take() else {
            return Ok(());
        };
        let Signals {
            ended,
            endings,
            task,
        } = signals;
        let (thread, stopper) = session.split();
        // The join runs off this thread so a signal can be noticed while it is
        // still waiting.
        let joining = std::thread::Builder::new()
            .name("voidport-session".to_owned())
            .spawn(move || {
                let served = thread.join();
                // Nothing receives this once the teardown has joined.
                let _teardown_over = ended.send(Ending::Session);
                served
            })
            .map_err(TeardownError::Join)?;

        // The joining thread sends before it ends, so a closed channel means
        // it panicked, which its join reports.
        let ending = endings.recv().unwrap_or(Ending::Session);
        match ending {
            // The session ended under us. Without an error, somebody unmounted
            // the mountpoint and the kernel side is over. With one, the mount is
            // still there, so its connection is ended and the mountpoint
            // unmounted here, or by the helper of an auto-unmount once the mount
            // is dropped. Nothing shows that the pages are gone, so the guardian
            // gets no end, and drops them, since the dispatch threads have
            // ended.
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
                self.teardown_on_signal(task, joining, stopper)
            }
        }
    }

    fn teardown_on_signal(
        &mut self,
        task: SignalTask,
        joining: JoinHandle<Result<(), SessionError>>,
        stopper: Stopper,
    ) -> Result<(), TeardownError> {
        // A callback parked in a stall window would never settle, so the
        // recovery is cancelled before the wait below, and a stalled callback is
        // owed its answer now.
        self.client.stop_reconnecting();
        let unmounted = self.unmount_when_settled();
        task.end();
        if let Err(error) = unmounted {
            self.client.close();
            tracing::error!(
                mountpoint = %self.mountpoint.display(),
                %error,
                "the mountpoint could not be unmounted; `voidport umount` recovers it once it is idle"
            );
            // The guardian replies to the requests to the mountpoint once this
            // process has exited. The tasks of the runtime end with the process.
            drop(stopper);
            if let Err(error) = join(joining) {
                tracing::error!(%error, "the session of the mount ended with an error");
            }
            if let Some(runtime) = self.runtime.take() {
                runtime.shutdown_background();
            }
            return Err(TeardownError::Unmount(error));
        }
        let served = self.end_serving(stopper, || join(joining));
        self.end_runtime();
        served
    }

    /// A task of the mount that panicked is reported here, before the runtime
    /// it ran on goes.
    fn end_runtime(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.block_on(self.tasks.abort_and_join());
        }
    }

    /// Every callback the kernel is owed is waited for, also one for a request
    /// read during the wait. Nothing is cancelled, so the write-back that the
    /// unmount itself causes is sent to the server as well. The unmount is
    /// retried while a callback is owed or the kernel reports a request queued
    /// behind them ([`KernelConnection`]), and for [`SETTLE_TAIL`] after
    /// neither is.
    fn unmount_when_settled(&self) -> io::Result<()> {
        let mut unwarned = true;
        let mut idle_since = None;
        loop {
            self.inflight.settle(|unanswered| {
                if std::mem::take(&mut unwarned) {
                    tracing::warn!(
                        unanswered = unanswered.get(),
                        "waiting for the replies of the server; another SIGINT or SIGTERM ends the connection to the server"
                    );
                }
            });
            let unmounted = unmount(&self.mountpoint);
            let busy = matches!(
                &unmounted,
                Err(error) if error.raw_os_error() == Some(Errno::BUSY.raw_os_error())
            );
            let owes = !self.inflight.is_settled() || self.connection.is_waiting();
            let now = Instant::now();
            let tail_over = if owes {
                idle_since = None;
                false
            } else {
                now >= *idle_since.get_or_insert(now) + SETTLE_TAIL
            };
            if !busy || tail_over {
                return unmounted;
            }
            std::thread::sleep(SETTLE_STEP);
        }
    }

    /// Every read and write is blocked first, until the mount is dropped, and
    /// every request in flight is cancelled, so that a request waiting in the
    /// server ends and the pages it has locked unlock. The server is told only
    /// once the pages are shown gone: the kernel destroyed the connection, which
    /// it does with the superblock and every page of it once the last mount of
    /// the connection is gone, or else every page was dropped. A drop the kernel
    /// rejects for another reason, such as on a connection another process
    /// aborted, does not show that, and neither does a kernel without `fusectl`,
    /// where a destroyed connection cannot be told from a live one. The leases
    /// then remain until the window has passed. Without the runtime this returns
    /// `false`.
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
            if gone && let Err(errno) = client.relinquish(Caller::default()).await {
                tracing::warn!(%errno, "the server was not told that the mount caches no page, so the leases of the session remain until the window has passed");
            }
            gone
        })
    }

    /// # Errors
    ///
    /// [`TeardownError::Unmount`] for a mountpoint the kernel does not
    /// unmount, which leaves the mount serving, and
    /// [`TeardownError::Session`] for a session that ended with an error.
    pub fn unmount(&mut self) -> Result<(), TeardownError> {
        let Some(session) = self.session.take() else {
            return Ok(());
        };
        self.client.pause_recovery();
        if let Err(error) = unmount(&self.mountpoint) {
            // The mount is still live, so the recovery it was in the middle of
            // is handed back, not lost.
            self.client.resume_recovery();
            self.session = Some(session);
            return Err(TeardownError::Unmount(error));
        }
        // Ending the session waits for the replies of `stop_serving` to arrive at
        // the kernel, so the runtime that the replying tasks run on is released
        // last.
        let ended = self.end_session(session);
        self.end_runtime();
        ended.map_err(TeardownError::Session)
    }

    fn end_session(&mut self, session: Serving) -> Result<(), SessionError> {
        let (thread, stopper) = session.split();
        self.end_serving(stopper, || thread.join())
    }

    /// The session loop ends by itself once the abort of the kernel connection
    /// has ended the connection, so `wait_for_the_end` runs before the stopper
    /// is dropped. Where the connection could not be aborted, the session loop
    /// is stopped first instead, so that it does not wait for a copy of the
    /// mount in another mount namespace, and the kernel ends the connection
    /// once the guardian and this process have closed every descriptor of it.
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

    /// The leases are given up over the connection before it closes. The
    /// guardian replies, once this process exits, to the requests that the
    /// session loop read and left without a reply. It ends only once the pages
    /// are shown gone, and the abort ended the connection or the connection has
    /// no abort file. Without one, the kernel unmount ended the connection, or
    /// [`Self::end_session`] stops the session loop, whose callbacks reply to
    /// every request it read, and closes the descriptors of the connection in
    /// this process. Otherwise the guardian is dropped without an end, and drops
    /// the pages once the client can no longer reply.
    ///
    /// # Errors
    ///
    /// The [`AbortError`] of a kernel connection that could not be ended.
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

/// The server lets a session without a subscription cache no pages. It sends
/// recalls and removed names on the subscription.
async fn subscribe_for_cache(
    client: &Arc<Client>,
) -> Result<(Option<Subscription>, Notified), MountError> {
    let (recalls, recalled) = tokio::sync::mpsc::unbounded_channel();
    let (removed_names, removed) = tokio::sync::mpsc::unbounded_channel();
    let cache = CacheNotices {
        recalls,
        removed_names,
    };
    let shares = recalls_offered(Subscription::open_for_cache(Arc::clone(client), cache).await)?;
    Ok((shares, Notified { recalled, removed }))
}

/// What a subscription for the cache hands over.
struct Notified {
    recalled: UnboundedReceiver<Recall>,
    removed: UnboundedReceiver<RemovedName>,
}

/// The shares are read to their end, so the subscription remains open, each
/// recall sent on it gets a reply, and each removed name is dropped.
fn serve_subscription(
    runtime: &Handle,
    tasks: &Arc<Tasks>,
    mut shares: Subscription,
    notified: Notified,
    cache: &Arc<MountCache>,
    client: &Arc<Client>,
) {
    let Notified { recalled, removed } = notified;
    tasks.spawn_on(
        async move { while shares.next().await.is_some() {} },
        runtime,
    );
    let answering = answer_recalls(
        Arc::clone(cache),
        Arc::clone(client),
        recalled,
        Arc::clone(tasks),
    );
    tasks.spawn_on(answering, runtime);
    tasks.spawn_on(drop_removed_names(Arc::clone(cache), removed), runtime);
}

/// The server leases a file only within the window the mount renews, so the
/// first renewal is answered before the mount serves.
fn start_renewing(
    runtime: &tokio::runtime::Runtime,
    tasks: &Tasks,
    cache: &Arc<MountCache>,
    client: &Arc<Client>,
) {
    let (renewed, first) = tokio::sync::oneshot::channel();
    tasks.spawn_on(
        renew_window(Arc::clone(cache), Arc::clone(client), renewed),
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
    task: SignalTask,
}

#[derive(Debug)]
enum Ending {
    Session,
    Signal(StopSignal),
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

/// Dropped, it ends the task that catches the signals.
#[derive(Debug)]
struct SignalTask(tokio::sync::oneshot::Sender<tokio::sync::oneshot::Sender<()>>);

impl SignalTask {
    /// Returns once the task has ended, so that no signal acts after this. The
    /// task drops the sender handed to it as it ends, also where a second
    /// signal ended it first.
    fn end(self) {
        let (ended, task_ended) = tokio::sync::oneshot::channel();
        if self.0.send(ended).is_ok() {
            let _sender_dropped = task_ended.blocking_recv();
        }
    }
}

impl Drop for Mount {
    /// Nothing handles requests for the mount once this value is gone, so a
    /// mount whose kernel unmount fails is ended all the same: recovery stops
    /// for good, its pages are dropped, and the kernel connection ends, so every
    /// request to it fails. A thread of this process that waited for a reply
    /// instead would leave the descriptors of the connection open in this
    /// process, so the connection would never end, and neither would the thread
    /// or the process.
    ///
    /// The connection is aborted through its abort file in `fusectl`, because
    /// that ends it at once, whichever descriptors of it are open. Where that
    /// fails, the session loop is stopped instead, and the kernel aborts the
    /// connection once its last descriptor is closed (`fuse_dev_release`,
    /// `fs/fuse/dev.c`). The guardian closes its copy when it exits, and this
    /// process closes the others when the fields of the mount are dropped after
    /// this function.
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

/// A busy mountpoint surfaces the `EBUSY` of the kernel instead of being
/// detached behind the back of the guest.
///
/// # Errors
///
/// The error of the kernel, such as `EBUSY` for a busy mountpoint.
pub fn unmount(mountpoint: &Path) -> io::Result<()> {
    rustix::mount::unmount(mountpoint, UnmountFlags::empty()).map_err(io::Error::from)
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
    #[error("cannot mount on {mountpoint}")]
    Mount {
        mountpoint: String,
        #[source]
        source: StartError,
    },
    /// The connection was ended, and the mountpoint unmounted again, by the
    /// helper of an auto-unmount where the mount has one.
    #[error("the FUSE session could not be started")]
    Serve(#[source] SessionError),
}

/// Only a server that does not send recalls on the transport of the mount fails
/// the subscription with `EOPNOTSUPP`. Such a server does not lease a file to
/// the mount, so the mount does not cache a page, and a read into the page
/// cache fails.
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

    /// Asking for it anywhere other than on a mount with `--allow-other` and the
    /// helper would turn a convenience into a mount failure.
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

    #[test]
    fn the_stall_window_is_passed_to_the_client() {
        assert_eq!(
            MountOptions::default().resilience().stall,
            defaults::RECONNECT_STALL
        );
        assert_eq!(
            MountOptions {
                reconnect_stall: Duration::ZERO,
                ..MountOptions::default()
            }
            .resilience()
            .stall,
            Duration::ZERO,
            "zero is the fail-fast the contract keeps"
        );
    }
}
