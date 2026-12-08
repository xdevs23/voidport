//! A lease is placed on the one description a session reads and writes the
//! file through ([`LeaseFile`]): a read lease on one opened for reading only,
//! and a write lease on one opened for writing. A delegation is placed on a
//! description of its own, and takes a slot of the descriptor budget. A lease
//! takes one only once no handle of its session has the file open: before, its
//! description stays open for those handles anyway. Where the budget has no slot
//! for it then, the lease is recalled and given up. So the descriptors that the
//! server keeps open for a guest that reads many files stay within the budget,
//! beside those of its open handles and those of the leases in recall.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fmt;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, RawFd};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, Weak};
use std::thread::JoinHandle;

use rustix::io::Errno;
use rustix::process::Pid;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::{Notify, oneshot};
use tokio::task::AbortHandle;
use voidport_rules::EffectiveMode;
use voidport_tasks::Tasks;
use voidport_vhost::window_files::FileId;

use crate::data::cache::{FileCache, Unserved};
use crate::data::delegation::Delegation;
use crate::data::descriptor_budget::{AskedBack, DescriptorBudget, IdleLease, LeaseSlot};
use crate::data::node::shrink_if_drained;
use crate::data::recall::Recalls;
use crate::data::window_files::{Cut, WindowFiles};
use crate::host::Description;
use crate::host::attr::NodeIdentity;
use crate::host::closes::{Closed, Closes, WatchId};
use crate::host::lease::{self as host_lease, Breaks, Kind, LeaseError};

/// What keeps true what a guest caches of a node: the pages of a file, its
/// attributes, and its names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Coverage {
    /// A lease or a delegation of the host, which the kernel breaks before
    /// anyone changes what it covers.
    HostLease,
    /// The rule that admitted the node states that the host never changes
    /// it, so nothing is placed on the host, and only the server recalls what
    /// it granted: for a writer of the file among its own sessions, at a
    /// change of the rules, and when the guest can no longer keep it.
    Immutable,
}

impl Coverage {
    #[must_use]
    pub fn of(mode: EffectiveMode) -> Self {
        if mode.is_immutable() {
            Self::Immutable
        } else {
            Self::HostLease
        }
    }
}

/// What holds a lease or a delegation, to which the lease thread passes the
/// breaks.
pub trait Breakable: Send + Sync + fmt::Debug {
    /// The kernel may be breaking the lease or the delegation. The holder
    /// checks with the kernel: the signal of a descriptor closed meanwhile
    /// reads as nothing, or as one that is not breaking.
    fn broken(self: Arc<Self>);

    fn held(&self) -> bool;

    /// The server stops ([`Leases::recall_all`]): what the guest was granted
    /// under the lease or the delegation is recalled, and the lease or the
    /// delegation is given up once the guest replied. Returns the recalls of
    /// the session, whose replies the stop waits for.
    fn recall_for_stop(self: Arc<Self>) -> Arc<Recalls>;
}

/// Why [`Leases::take`] or [`Leases::delegate`] placed nothing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaseNotPlaced {
    Host(LeaseError),
    /// The server stops, and places no lease and no delegation any more
    /// ([`Leases::recall_all`]).
    Stopping,
}

type Watchers = Vec<Arc<dyn Watcher>>;

/// What waits for the openers of a file to change it or to close it.
pub trait Watcher: Send + Sync + fmt::Debug {
    fn opener_changed(self: Arc<Self>);

    /// The file can no longer be watched.
    fn unwatched(&self);
}

#[derive(Debug)]
pub struct Leases {
    files: Mutex<Files>,
    /// Signalled when the last open for a break ends ([`BreakOpen`]).
    break_opens_ended: Notify,
    budget: Arc<DescriptorBudget>,
    runtime: tokio::runtime::Handle,
    requests: tokio::runtime::Handle,
    closes: Closes,
    watches: Mutex<Watches>,
    /// The caches of each file, and the changes of the server to it that run
    /// ([`Writer`]), which decisions on the immutable leases and delegations
    /// of the file read under the same lock.
    caches: ByIdentity<FileCache, Writers>,
    delegations: ByIdentity<Delegation>,
    /// Whether the host kernel delegates at all, asked once at start.
    delegates: bool,
    mounts: Mutex<Mounts>,
    /// The thread that serves the leases while it does
    /// ([`Self::serve_here`]). Every break signal goes to it, since it sleeps
    /// only interruptibly.
    thread: RwLock<Option<Pid>>,
    /// The holders kept by [`Self::linger`], given up when the lease thread
    /// ends at the latest.
    lingering: Tasks,
    window_files: Arc<WindowFiles>,
}

/// The holders of the leases and the delegations, and what the stop of the
/// server waits for ([`Leases::recall_all`]).
#[derive(Debug, Default)]
struct Files {
    holders: HashMap<HolderKey, Weak<dyn Breakable>>,
    /// The holders registered without a descriptor so far.
    unplaced: u64,
    /// No lease, no delegation and no open for a break starts any more.
    stopping: bool,
    /// The opens in flight that wait for the break of a lease ([`BreakOpen`]).
    break_opens: usize,
}

/// An open that waits on a thread for the kernel to end the break of a lease
/// ([`crate::data::cache`]). The stop of the server waits for it: the guest
/// whose lease it may wait for replies to its recall only while the
/// connections of the server are up.
#[derive(Debug)]
pub struct BreakOpen(Arc<Leases>);

#[derive(Debug)]
struct Watches {
    watchers: HashMap<WatchId, Vec<Weak<dyn Watcher>>>,
    reading: bool,
}

#[derive(Debug)]
pub struct Watched {
    leases: Arc<Leases>,
    id: WatchId,
    watcher: Weak<dyn Watcher>,
}

/// What a lease or a delegation is registered by, for the breaks of the host
/// and for the stop of the server.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum HolderKey {
    /// The descriptor it is placed on.
    Descriptor(RawFd),
    /// The number it was registered under: an immutable lease or delegation,
    /// placed nowhere on the host.
    Unplaced(u64),
}

/// The holders of each host file, one per session that looked the file up,
/// and more where grafts show it under several names, beside what `S`
/// records of the file under the same lock.
#[derive(Debug)]
struct ByIdentity<T, S = ()>(Mutex<HashMap<NodeIdentity, Joined<T, S>>>);

#[derive(Debug)]
struct Joined<T, S> {
    holders: Holders<T>,
    shared: S,
}

/// Most files have one holder, which the record of the file stores without a
/// separate allocation.
#[derive(Debug)]
enum Holders<T> {
    None,
    One(Weak<T>),
    Many(Vec<Weak<T>>),
}

impl<T> Holders<T> {
    fn push(&mut self, holder: Weak<T>) {
        *self = match std::mem::replace(self, Self::None) {
            Self::None => Self::One(holder),
            // The `Vec` is grown infallibly here, so a refusal aborts the
            // process.
            Self::One(first) => Self::Many(vec![first, holder]),
            Self::Many(mut holders) => {
                holders.push(holder);
                Self::Many(holders)
            }
        };
    }

    /// Drops the holders that are gone.
    fn retain_live(&mut self) {
        *self = match std::mem::replace(self, Self::None) {
            Self::One(holder) if holder.strong_count() == 0 => Self::None,
            Self::Many(mut holders) => {
                holders.retain(|holder| holder.strong_count() > 0);
                match holders.len() {
                    0 => Self::None,
                    1 => holders.pop().map_or(Self::None, Self::One),
                    _ => Self::Many(holders),
                }
            }
            unchanged => unchanged,
        };
    }

    fn is_empty(&self) -> bool {
        matches!(self, Self::None)
    }

    fn iter(&self) -> impl Iterator<Item = &Weak<T>> {
        let (one, many) = match self {
            Self::None => (None, None),
            Self::One(holder) => (Some(holder), None),
            Self::Many(holders) => (None, Some(holders)),
        };
        one.into_iter().chain(many.into_iter().flatten())
    }
}

/// How many changes of the server to a file run ([`Writer`]).
#[derive(Debug, Default, Eq, PartialEq)]
struct Writers(usize);

/// A change of a session of the server to a host file, counted from before
/// the immutable leases and delegations of the file are recalled until the
/// value is dropped, once the change reached the host. No immutable lease or
/// delegation of the file is placed meanwhile, so none shows the file as it
/// was before the change.
#[derive(Debug)]
pub struct Writer {
    leases: Arc<Leases>,
    identity: NodeIdentity,
}

/// A change of the mount table of the server can change what a granted name
/// shows without breaking a delegation, so every grant is recalled, and none
/// is made until the guests replied.
#[derive(Debug, Default)]
struct Mounts {
    changes: u64,
    /// Whether the changes are watched, without which nothing is granted.
    watched: bool,
    /// The changes whose recalls have not all ended.
    recalling: usize,
}

/// Held by every recall sent for one change of the mount table.
#[derive(Debug)]
pub struct MountChange {
    leases: Arc<Leases>,
}

#[derive(Debug)]
pub struct LeaseFile {
    /// First, so that the descriptor is unregistered before it can close.
    _registered: Registered,
    description: Arc<Description>,
    /// `None` while the description stays open for an open handle anyway.
    slot: Option<LeaseSlot>,
}

/// The registration of a holder of a lease or a delegation, which ends with
/// the value.
#[derive(Debug)]
pub struct Registered {
    leases: Arc<Leases>,
    key: HolderKey,
}

/// Ends the break signals to the thread that served the leases once the
/// serving ends, also where it never started: the kernel can give the number of
/// an ended thread to another thread, which would then get them.
struct Served(Arc<Leases>);

impl Drop for Served {
    fn drop(&mut self) {
        *self
            .0
            .thread
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }
}

#[derive(Debug)]
pub struct LeaseTask(AbortHandle);

impl LeaseTask {
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.0.is_finished()
    }
}

impl Drop for LeaseTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Debug)]
pub struct LeaseThread {
    leases: Arc<Leases>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl LeaseThread {
    /// The tasks of the requests that wait for a lease run on `requests`, and
    /// the breaks are read on a thread of its own.
    pub fn start(
        budget: Arc<DescriptorBudget>,
        requests: tokio::runtime::Handle,
    ) -> io::Result<Self> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let (stop, stopped) = oneshot::channel();
        let (started, running) = std::sync::mpsc::sync_channel(1);
        let thread = std::thread::Builder::new()
            .name("voidportd-leases".into())
            .spawn(move || {
                runtime.block_on(async {
                    match Leases::serve_here(budget, requests) {
                        Ok((leases, serving)) => {
                            if started.send(Ok(Arc::clone(&leases))).is_ok() {
                                tokio::select! {
                                    _ = stopped => {}
                                    () = serving => {}
                                }
                            }
                            leases.lingering.abort_and_join().await;
                        }
                        Err(error) => {
                            // Nothing receives this once the caller is gone.
                            let _caller_gone = started.send(Err(error));
                        }
                    }
                });
            })?;
        let leases = running.recv().map_err(io::Error::other)??;
        Ok(Self {
            leases,
            stop: Some(stop),
            thread: Some(thread),
        })
    }

    #[must_use]
    pub fn leases(&self) -> &Arc<Leases> {
        &self.leases
    }
}

impl Drop for LeaseThread {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            tracing::error!("the thread that reads lease breaks panicked");
        }
    }
}

impl Leases {
    /// The leases, which are granted while the returned future runs on the
    /// runtime and the thread that call this: the break signals go to this
    /// thread, and the future reads them, the changes of the watched files and
    /// those of the mount table.
    pub fn serve_here(
        budget: Arc<DescriptorBudget>,
        requests: tokio::runtime::Handle,
    ) -> io::Result<(Arc<Self>, impl Future<Output = ()> + use<>)> {
        let breaks = Breaks::install()?;
        let closes = Closes::new()?;
        let runtime = tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
        let mounts = mount_table();
        let leases = Arc::new(Leases {
            files: Mutex::default(),
            break_opens_ended: Notify::new(),
            budget,
            runtime,
            requests,
            closes,
            watches: Mutex::new(Watches {
                watchers: HashMap::new(),
                reading: true,
            }),
            caches: ByIdentity::default(),
            delegations: ByIdentity::default(),
            delegates: host_lease::delegates(breaks.unknown()),
            mounts: Mutex::new(Mounts {
                watched: mounts.is_some(),
                ..Mounts::default()
            }),
            thread: RwLock::new(Some(rustix::thread::gettid())),
            lingering: Tasks::new("the lease thread"),
            window_files: WindowFiles::new(),
        });
        let served = Served(Arc::clone(&leases));
        Ok((leases, async move {
            let Served(serving) = &served;
            let ((), (), ()) = tokio::join!(
                serving.dispatch(&breaks),
                serving.changes(),
                serving.watch_mounts(mounts),
            );
        }))
    }

    /// A full budget returns the lease it asks back
    /// ([`DescriptorBudget::lease_slot`]).
    pub fn slot(&self, cache: &Arc<FileCache>) -> Result<LeaseSlot, AskedBack> {
        let holder: Weak<FileCache> = Arc::downgrade(cache);
        self.budget.lease_slot(holder, IdleLease::Pages)
    }

    /// As [`Self::slot`], asking back only delegations.
    pub fn delegation_slot(&self, delegation: &Arc<Delegation>) -> Result<LeaseSlot, AskedBack> {
        let holder: Weak<Delegation> = Arc::downgrade(delegation);
        self.budget.lease_slot(holder, IdleLease::Granted)
    }

    /// The host files mapped into the windows of the devices.
    #[must_use]
    pub fn window_files(&self) -> &Arc<WindowFiles> {
        &self.window_files
    }

    /// Readies a cut of the host file of `fd` to `size` bytes
    /// ([`WindowFiles::cut`]).
    ///
    /// # Errors
    ///
    /// `fstat` fails, or the wait until the cut can go ahead.
    pub fn cut_file(&self, fd: BorrowedFd<'_>, size: u64) -> Result<Cut, Unserved> {
        self.window_files.cut(FileId::of(fd)?, size, self)
    }

    /// The budget whose node slots an open of a lease file evicts where the
    /// host has no descriptor left.
    #[must_use]
    pub fn descriptor_budget(&self) -> &DescriptorBudget {
        &self.budget
    }

    pub fn join(&self, identity: NodeIdentity, cache: &Arc<FileCache>) {
        self.caches.join(identity, cache);
    }

    pub fn leave(&self, identity: NodeIdentity) {
        self.caches.leave(identity);
    }

    pub fn join_delegations(&self, identity: NodeIdentity, delegation: &Arc<Delegation>) {
        self.delegations.join(identity, delegation);
    }

    pub fn leave_delegations(&self, identity: NodeIdentity) {
        self.delegations.leave(identity);
    }

    #[must_use]
    pub fn others(&self, identity: NodeIdentity, cache: &FileCache) -> Vec<Arc<FileCache>> {
        self.arbitrate(identity, cache, <[Arc<FileCache>]>::to_vec)
    }

    /// No other cache of the file runs a decision meanwhile, so that two caches
    /// cannot both decide on what the other had before.
    pub fn arbitrate<R>(
        &self,
        identity: NodeIdentity,
        cache: &FileCache,
        decide: impl FnOnce(&[Arc<FileCache>]) -> R,
    ) -> R {
        self.caches.deciding(identity, Some(cache), decide)
    }

    /// Whether a change of the server to the file runs, or a cache of the
    /// file has a description that an open for reading would break the lease
    /// of.
    #[must_use]
    pub fn written(&self, identity: NodeIdentity) -> bool {
        self.written_except(identity, None)
    }

    /// [`Self::written`], leaving out the description of `except`.
    pub fn written_except(&self, identity: NodeIdentity, except: Option<&FileCache>) -> bool {
        self.caches
            .deciding_with(identity, except, |caches, writers| {
                writers.0 > 0
                    || caches
                        .iter()
                        .any(|cache| cache.holds().is_some_and(|held| held.excludes(Kind::Read)))
            })
    }

    /// Counts a change of the server to the file, which places no immutable
    /// lease and no immutable delegation of it until the returned value is
    /// dropped.
    pub fn count_writer(self: &Arc<Self>, identity: NodeIdentity) -> Writer {
        self.caches
            .deciding_with(identity, None, |_, writers| writers.0 += 1);
        Writer {
            leases: Arc::clone(self),
            identity,
        }
    }

    /// Recalls the grants of every session under the immutable delegations of
    /// the file before a session of the server changes it, since that change
    /// breaks none of them on the host. Returns the delegations whose recalls
    /// the change waits for.
    pub fn recall_immutable_delegations(&self, identity: NodeIdentity) -> Vec<Arc<Delegation>> {
        let mut delegations = self.delegations.deciding(identity, None, |delegations| {
            delegations
                .iter()
                .filter(|delegation| delegation.is_immutable())
                .cloned()
                .collect::<Vec<_>>()
        });
        for delegation in &delegations {
            delegation.recall();
        }
        delegations.retain(|delegation| delegation.recalling());
        delegations
    }

    /// Recalls the grants of every session under the delegations of the file.
    pub fn recall_delegations(&self, identity: NodeIdentity) {
        let delegations = self
            .delegations
            .deciding(identity, None, <[Arc<Delegation>]>::to_vec);
        for delegation in delegations {
            delegation.recall();
        }
    }

    #[must_use]
    pub fn delegates(&self) -> bool {
        self.delegates
    }

    /// The changes of the mount table so far, for [`Self::mounts_settled`].
    #[must_use]
    pub fn mount_changes(&self) -> u64 {
        self.mounted().changes
    }

    /// Whether the changes of the mount table are seen at all.
    #[must_use]
    pub fn mounts_watched(&self) -> bool {
        self.mounted().watched
    }

    /// Whether the mount table is watched and has not changed since
    /// [`Self::mount_changes`] returned `seen`, and no recall of a change is
    /// open.
    #[must_use]
    pub fn mounts_settled(&self, seen: u64) -> bool {
        let mounts = self.mounted();
        mounts.watched && mounts.recalling == 0 && mounts.changes == seen
    }

    /// Nothing can recall what that guest may still cache, so the next writer
    /// is delayed until `passed`, and a lease or a delegation broken meanwhile
    /// is given up at that instant too.
    pub fn linger(&self, mut holders: Vec<Arc<dyn Breakable>>, passed: std::time::Instant) {
        holders.retain(|holder| holder.held());
        if holders.is_empty() {
            return;
        }
        self.lingering.spawn_on(
            async move {
                tokio::time::sleep_until(tokio::time::Instant::from_std(passed)).await;
                drop(holders);
            },
            &self.runtime,
        );
    }

    /// After the lease thread ended, no lease is granted, since none of its
    /// breaks would arrive, and none once the server stops.
    pub fn take(&self, file: BorrowedFd<'_>, kind: Kind) -> Result<(), LeaseNotPlaced> {
        let signalled = self.signalled()?;
        self.unless_stopping(|| host_lease::take(file, kind, signalled))
    }

    /// As [`Self::take`], for a read delegation.
    pub fn delegate(&self, file: BorrowedFd<'_>) -> Result<(), LeaseNotPlaced> {
        let signalled = self.signalled()?;
        self.unless_stopping(|| host_lease::delegate(file, signalled))
    }

    /// Places an immutable lease or delegation of `holder` nowhere on the
    /// host, registered so that the stop recalls it, unless the server stops.
    /// It is placed under the lock the stop is marked under, as
    /// [`Self::unless_stopping`] describes.
    pub fn place_unplaced<H: Breakable + 'static>(
        self: &Arc<Self>,
        holder: &Arc<H>,
    ) -> Result<Registered, LeaseNotPlaced> {
        let mut files = self.locked();
        if files.stopping {
            return Err(LeaseNotPlaced::Stopping);
        }
        files.unplaced += 1;
        let key = HolderKey::Unplaced(files.unplaced);
        let holder: Weak<H> = Arc::downgrade(holder);
        drop(files.holders.insert(key, holder));
        drop(files);
        Ok(Registered {
            leases: Arc::clone(self),
            key,
        })
    }

    /// As [`Self::unless_stopping`], for a lease of a file whose description
    /// is registered already, placed nowhere on the host.
    pub fn place_immutable_lease(&self) -> Result<(), LeaseNotPlaced> {
        self.unless_stopping(|| Ok(()))
    }

    fn signalled(&self) -> Result<Pid, LeaseNotPlaced> {
        let thread = self.thread.read().unwrap_or_else(PoisonError::into_inner);
        thread.ok_or(LeaseNotPlaced::Host(LeaseError::Unavailable(Errno::SRCH)))
    }

    /// `place` runs under the lock that [`Self::recall_all`] marks the stop
    /// under, so a lease or a delegation is placed either before the stop,
    /// with its descriptor registered already ([`LeaseFile::new`]) and so
    /// recalled by it, or not at all.
    fn unless_stopping(
        &self,
        place: impl FnOnce() -> Result<(), LeaseError>,
    ) -> Result<(), LeaseNotPlaced> {
        let files = self.locked();
        if files.stopping {
            return Err(LeaseNotPlaced::Stopping);
        }
        let placed = place().map_err(LeaseNotPlaced::Host);
        drop(files);
        placed
    }

    #[must_use]
    pub fn is_stopping(&self) -> bool {
        self.locked().stopping
    }

    /// `None` once the server stops: no open for a break starts any more.
    #[must_use]
    pub fn admit_break_open(self: &Arc<Self>) -> Option<BreakOpen> {
        let mut files = self.locked();
        if files.stopping {
            return None;
        }
        files.break_opens += 1;
        Some(BreakOpen(Arc::clone(self)))
    }

    /// The server stops: it refuses every new lease, delegation, open for a
    /// break and map of a range into a window, and recalls every lease,
    /// delegation and range a guest maps into a window
    /// ([`WindowFiles::recall_all_for_stop`]). Returns once every guest that
    /// can still reply replied to every recall sent to it, and every open for
    /// a break ended, so a host call does not wait for the break of a lease
    /// that a recall could end. The connections stay up meanwhile: the guests
    /// receive the recalls, the replies come back, and the server answers the
    /// requests the guests send meanwhile.
    pub async fn recall_all(&self) {
        let holders: Vec<Arc<dyn Breakable>> = {
            let mut files = self.locked();
            files.stopping = true;
            files.holders.values().filter_map(Weak::upgrade).collect()
        };
        let mut guests: Vec<Arc<Recalls>> = holders
            .into_iter()
            .map(Breakable::recall_for_stop)
            .collect();
        guests.extend(self.window_files.recall_all_for_stop(self).await);
        for recalls in guests {
            recalls.answered().await;
        }
        loop {
            let ended = self.break_opens_ended.notified();
            if self.locked().break_opens == 0 {
                return;
            }
            ended.await;
        }
    }

    pub fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) -> LeaseTask {
        LeaseTask(self.runtime.spawn(task).abort_handle())
    }

    pub fn spawn_for_requests(&self, task: impl Future<Output = ()> + Send + 'static) -> LeaseTask {
        LeaseTask(self.requests.spawn(task).abort_handle())
    }

    async fn dispatch(&self, breaks: &Breaks) {
        let watched = breaks
            .descriptors()
            .try_clone()
            .and_then(|descriptors| {
                descriptors.set_nonblocking(true)?;
                tokio::net::UnixDatagram::from_std(descriptors)
            })
            .and_then(|descriptors| {
                let unknown = breaks.unknown().try_clone_to_owned()?;
                Ok((descriptors, AsyncFd::new(unknown)?))
            });
        let (descriptors, unknown) = match watched {
            Ok(watched) => watched,
            Err(error) => {
                tracing::error!(%error, "lease breaks cannot be read");
                return;
            }
        };
        let mut datagram = [0u8; size_of::<RawFd>()];
        loop {
            let read = tokio::select! {
                received = descriptors.recv(&mut datagram) => received.map(|len| {
                    if len == datagram.len() {
                        self.broken(RawFd::from_ne_bytes(datagram));
                    }
                }),
                ready = unknown.readable() => ready.map(|mut ready| {
                    // Reading the eventfd resets it; it may be empty already
                    // when a second wakeup raced the first.
                    match rustix::io::read(ready.get_inner(), &mut [0u8; 8]) {
                        Ok(_) | Err(Errno::AGAIN) => {}
                        Err(error) => tracing::error!(%error, "the eventfd of unknown lease breaks cannot be reset"),
                    }
                    ready.clear_ready();
                    for file in self.all() {
                        self.broken(file);
                    }
                }),
            };
            if let Err(error) = read {
                tracing::error!(%error, "lease breaks cannot be read");
                return;
            }
        }
    }

    pub fn watch<W: Watcher + 'static>(
        self: &Arc<Self>,
        file: BorrowedFd<'_>,
        watcher: &Arc<W>,
        kind: Kind,
    ) -> Option<Watched> {
        let mut table = self.watched();
        if !table.reading {
            return None;
        }
        let weak: Weak<W> = Arc::downgrade(watcher);
        match self.closes.watch(file, kind) {
            Ok(id) => {
                table.watchers.entry(id).or_default().push(weak.clone());
                Some(Watched {
                    leases: Arc::clone(self),
                    id,
                    watcher: weak,
                })
            }
            Err(error) => {
                tracing::warn!(%error, "a file whose writer broke a lease cannot be watched");
                None
            }
        }
    }

    async fn changes(&self) {
        let read = self.closes.read(|closed| {
            let (changed, lost) = self.waiting(&closed);
            for watcher in changed {
                watcher.opener_changed();
            }
            for watcher in lost {
                watcher.unwatched();
            }
        });
        if let Err(error) = read.await {
            tracing::error!(%error, "the changes of files cannot be read, so the reads that wait for a writer fail");
        }
        let watchers: Vec<Weak<dyn Watcher>> = {
            let mut watches = self.watched();
            watches.reading = false;
            watches.watchers.values().flatten().cloned().collect()
        };
        for watcher in watchers.iter().filter_map(Weak::upgrade) {
            watcher.unwatched();
        }
    }

    /// The watchers of the files that `closed` reports changed, and of those
    /// it reports lost.
    fn waiting(&self, closed: &Closed) -> (Watchers, Watchers) {
        let watches = self.watched();
        let live_watchers = |ids: &[WatchId]| -> Watchers {
            ids.iter()
                .filter_map(|id| watches.watchers.get(id))
                .flatten()
                .filter_map(Weak::upgrade)
                .collect()
        };
        let changed = if closed.overflowed {
            watches
                .watchers
                .values()
                .flatten()
                .filter_map(Weak::upgrade)
                .collect()
        } else {
            live_watchers(&closed.changed)
        };
        (changed, live_watchers(&closed.lost))
    }

    async fn watch_mounts(self: &Arc<Self>, table: Option<AsyncFd<File>>) {
        let Some(table) = table else {
            return;
        };
        loop {
            if let Err(error) = table.ready(Interest::PRIORITY).await.map(|mut changed| {
                changed.clear_ready();
            }) {
                tracing::error!(%error, "{UNWATCHED_MOUNTS}");
                self.mounted().watched = false;
                self.mounts_changed();
                return;
            }
            self.mounts_changed();
        }
    }

    pub(crate) fn mounts_changed(self: &Arc<Self>) {
        let change = MountChange::new(self);
        let delegations = self.delegations.all();
        for delegation in delegations {
            delegation.mounts_changed(&change);
        }
    }

    fn mounted(&self) -> MutexGuard<'_, Mounts> {
        self.mounts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn watched(&self) -> MutexGuard<'_, Watches> {
        self.watches.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn broken(&self, file: RawFd) {
        let holder = self
            .locked()
            .holders
            .get(&HolderKey::Descriptor(file))
            .and_then(Weak::upgrade);
        if let Some(holder) = holder {
            holder.broken();
        }
    }

    fn all(&self) -> Vec<RawFd> {
        self.locked()
            .holders
            .keys()
            .filter_map(|key| match key {
                HolderKey::Descriptor(fd) => Some(*fd),
                HolderKey::Unplaced(_) => None,
            })
            .collect()
    }

    fn locked(&self) -> MutexGuard<'_, Files> {
        self.files.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for BreakOpen {
    fn drop(&mut self) {
        let mut files = self.0.locked();
        files.break_opens -= 1;
        let ended = files.break_opens == 0;
        drop(files);
        if ended {
            self.0.break_opens_ended.notify_waiters();
        }
    }
}

const UNWATCHED_MOUNTS: &str =
    "the mount table cannot be watched, so the guests are granted no attributes and no names";

/// The kernel reports a change of the mount table as `POLLPRI` on `mountinfo`
/// (`mounts_poll`, `fs/proc_namespace.c`). Registered on the runtime of the
/// caller before the leases are served, so that nothing is granted before a
/// change can be seen.
fn mount_table() -> Option<AsyncFd<File>> {
    File::open("/proc/self/mountinfo")
        .and_then(|table| AsyncFd::with_interest(table, Interest::PRIORITY))
        .inspect_err(|error| tracing::error!(%error, "{UNWATCHED_MOUNTS}"))
        .ok()
}

impl<T, S: Default> Default for ByIdentity<T, S> {
    fn default() -> Self {
        Self(Mutex::default())
    }
}

impl<T, S: Default> Default for Joined<T, S> {
    fn default() -> Self {
        Self {
            holders: Holders::None,
            shared: S::default(),
        }
    }
}

impl<T, S: Default + PartialEq> ByIdentity<T, S> {
    fn join(&self, identity: NodeIdentity, holder: &Arc<T>) {
        self.locked()
            .entry(identity)
            .or_default()
            .holders
            .push(Arc::downgrade(holder));
    }

    /// The record of the file goes once no holder and nothing of `S` is left.
    fn leave(&self, identity: NodeIdentity) {
        let mut registry = self.locked();
        if let Some(joined) = registry.get_mut(&identity) {
            joined.holders.retain_live();
            if joined.holders.is_empty() && joined.shared == S::default() {
                drop(registry.remove(&identity));
                shrink_if_drained(&mut registry);
            }
        }
    }

    /// `decide` runs on the holders of `identity` but `except`, while no
    /// other decision on them runs.
    fn deciding<R>(
        &self,
        identity: NodeIdentity,
        except: Option<&T>,
        decide: impl FnOnce(&[Arc<T>]) -> R,
    ) -> R {
        self.deciding_with(identity, except, |holders, _| decide(holders))
    }

    /// [`Self::deciding`], with the state `S` recorded for the file. A file
    /// without a record gets one only where `decide` leaves `S` different from
    /// the default, so a decision that changes nothing does not allocate.
    fn deciding_with<R>(
        &self,
        identity: NodeIdentity,
        except: Option<&T>,
        decide: impl FnOnce(&[Arc<T>], &mut S) -> R,
    ) -> R {
        let mut registry = self.locked();
        let Some(joined) = registry.get_mut(&identity) else {
            let mut shared = S::default();
            let decided = decide(&[], &mut shared);
            if shared != S::default() {
                let joined = Joined {
                    holders: Holders::None,
                    shared,
                };
                drop(registry.insert(identity, joined));
            }
            return decided;
        };
        let holders: Vec<Arc<T>> = joined
            .holders
            .iter()
            .filter(|holder| except.is_none_or(|except| !std::ptr::eq(holder.as_ptr(), except)))
            .filter_map(Weak::upgrade)
            .collect();
        let decided = decide(&holders, &mut joined.shared);
        if joined.holders.is_empty() && joined.shared == S::default() {
            drop(registry.remove(&identity));
            shrink_if_drained(&mut registry);
        }
        // A holder whose last reference goes with `holders` leaves the
        // registry, which needs the registry lock.
        drop(registry);
        drop(holders);
        decided
    }

    /// The caller drops the holders outside the registry lock, as in
    /// [`Self::deciding`].
    fn all(&self) -> Vec<Arc<T>> {
        self.locked()
            .values()
            .flat_map(|joined| joined.holders.iter())
            .filter_map(Weak::upgrade)
            .collect()
    }

    fn locked(&self) -> MutexGuard<'_, HashMap<NodeIdentity, Joined<T, S>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.leases
            .caches
            .deciding_with(self.identity, None, |_, writers| writers.0 -= 1);
    }
}

impl MountChange {
    fn new(leases: &Arc<Leases>) -> Arc<Self> {
        let mut mounts = leases.mounted();
        mounts.changes += 1;
        mounts.recalling += 1;
        drop(mounts);
        Arc::new(Self {
            leases: Arc::clone(leases),
        })
    }
}

impl Drop for MountChange {
    fn drop(&mut self) {
        self.leases.mounted().recalling -= 1;
    }
}

impl LeaseFile {
    #[must_use]
    pub fn new<H: Breakable + 'static>(
        leases: &Arc<Leases>,
        description: Arc<Description>,
        slot: Option<LeaseSlot>,
        holder: &Arc<H>,
    ) -> Self {
        let fd = description.fd().as_raw_fd();
        let key = HolderKey::Descriptor(fd);
        let holder: Weak<H> = Arc::downgrade(holder);
        match leases.locked().holders.entry(key) {
            Entry::Vacant(vacant) => {
                let _registered = vacant.insert(holder);
            }
            Entry::Occupied(_) => {
                tracing::error!(fd, "an open descriptor number was registered twice");
            }
        }
        Self {
            _registered: Registered {
                leases: Arc::clone(leases),
                key,
            },
            description,
            slot,
        }
    }

    #[must_use]
    pub fn description(&self) -> &Arc<Description> {
        &self.description
    }

    #[must_use]
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.description.fd()
    }

    #[must_use]
    pub fn kind(&self) -> Kind {
        Kind::of(self.description.access())
    }

    #[must_use]
    pub fn slot(&self) -> Option<&LeaseSlot> {
        self.slot.as_ref()
    }

    pub fn set_slot(&mut self, slot: Option<LeaseSlot>) {
        self.slot = slot;
    }

    #[must_use]
    pub fn into_description(self) -> Arc<Description> {
        self.description
    }
}

impl Drop for Watched {
    fn drop(&mut self) {
        let mut watches = self.leases.watched();
        let Some(file_watchers) = watches.watchers.get_mut(&self.id) else {
            return;
        };
        // One watcher can have two watches of one file for a moment: the one
        // that replaces this, made before it goes.
        if let Some(at) = file_watchers
            .iter()
            .position(|watcher| watcher.ptr_eq(&self.watcher))
        {
            drop(file_watchers.swap_remove(at));
        }
        if file_watchers.is_empty() {
            drop(watches.watchers.remove(&self.id));
            self.leases.closes.unwatch(self.id);
        }
    }
}

impl Drop for Registered {
    /// Unregisters a descriptor before it can close, so that no break of a
    /// later descriptor with the same number is handed to the holder of this
    /// file.
    fn drop(&mut self) {
        let mut files = self.leases.locked();
        drop(files.holders.remove(&self.key));
        shrink_if_drained(&mut files.holders);
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;

    use voidport_test_host::TempDir;

    use super::*;

    fn holding(holders: &Holders<u8>) -> Vec<u8> {
        holders
            .iter()
            .filter_map(Weak::upgrade)
            .map(|held| *held)
            .collect()
    }

    /// A second holder moves the holders into a list. Dropped holders are
    /// removed from the list, and once one is left, it moves back out of the
    /// list.
    #[test]
    fn the_holders_of_a_file_are_kept_in_order_whether_one_or_many() {
        let (first, second, third) = (Arc::new(1), Arc::new(2), Arc::new(3));
        let mut holders = Holders::None;
        assert!(holders.is_empty());
        holders.push(Arc::downgrade(&first));
        assert!(matches!(holders, Holders::One(_)));
        holders.push(Arc::downgrade(&second));
        holders.push(Arc::downgrade(&third));
        assert_eq!(holding(&holders), [1, 2, 3]);
        drop((first, third));
        holders.retain_live();
        assert!(matches!(holders, Holders::One(_)));
        assert_eq!(holding(&holders), [2]);
        drop(second);
        holders.retain_live();
        assert!(holders.is_empty());
    }

    /// A lone holder that joins a file and leaves it repeatedly reuses the
    /// table of the registry, which is not freed when the registry empties, so
    /// the loop does not allocate after the first join.
    #[test]
    fn a_lone_holder_that_joins_and_leaves_again_allocates_nothing() {
        voidport_test_host::alone(|| {
            let registry = ByIdentity::<u8, u32>::default();
            let identity = NodeIdentity {
                device: 1,
                inode: 2,
                kind: crate::host::FileKind::Regular,
                birth: None,
            };
            let join_and_leave = |holder: Arc<u8>| {
                registry.join(identity, &holder);
                drop(holder);
                registry.leave(identity);
            };
            join_and_leave(Arc::new(0));
            let holders: Vec<Arc<u8>> = (1..4).map(Arc::new).collect();
            let refusal = crate::tests::ALLOC.refusal();
            refusal.refuse(&[voidport_test_alloc::Allocations::Every]);
            for holder in holders {
                join_and_leave(holder);
            }
            refusal.lift();
            assert_eq!(refusal.refused(), 0);
            assert!(registry.locked().is_empty());
        });
    }

    /// A registry that many files joined shrinks as they leave, until it is
    /// more than a quarter full counting room for one more file, and has room
    /// for one file after the last one left.
    #[test]
    fn a_registry_that_drains_gives_its_room_back() {
        let registry = ByIdentity::<u8, u32>::default();
        let identity = |inode| NodeIdentity {
            device: 1,
            inode,
            kind: crate::host::FileKind::Regular,
            birth: None,
        };
        let mut holders: Vec<Arc<u8>> = (0..64).map(Arc::new).collect();
        for (inode, holder) in (0..).zip(&holders) {
            registry.join(identity(inode), holder);
        }
        let full = registry.locked().capacity();
        for (inode, holder) in (1..).zip(holders.drain(1..)) {
            drop(holder);
            registry.leave(identity(inode));
        }
        let with_the_next = 2;
        let drained = registry.locked().capacity();
        assert!(drained < with_the_next * 4, "{drained} of {full} kept");
        drop(holders);
        registry.leave(identity(0));
        assert!(registry.locked().is_empty());
        assert_ne!(registry.locked().capacity(), 0, "room for the next file");
    }

    /// A decision on a file without a record creates one only where it changes
    /// the shared state from the default, and the record is removed once the
    /// state is back to the default.
    #[test]
    fn a_decision_on_a_file_without_a_record_allocates_nothing() {
        voidport_test_host::alone(|| {
            let registry = ByIdentity::<u8, u32>::default();
            let identity = NodeIdentity {
                device: 1,
                inode: 2,
                kind: crate::host::FileKind::Regular,
                birth: None,
            };
            let refusal = crate::tests::ALLOC.refusal();
            refusal.refuse(&[voidport_test_alloc::Allocations::Every]);
            let looked =
                registry.deciding_with(identity, None, |holders, count| (holders.len(), *count));
            let recorded = registry.locked().len();
            refusal.lift();
            assert_eq!(refusal.refused(), 0);
            assert_eq!((looked, recorded), ((0, 0), 0));

            registry.deciding_with(identity, None, |_, count| *count += 1);
            assert_eq!(registry.locked().len(), 1, "the count is recorded");
            registry.deciding_with(identity, None, |_, count| *count -= 1);
            assert!(registry.locked().is_empty(), "the record went with it");
        });
    }

    /// The break signals of a lease would go to a thread that no longer serves
    /// them, such as one whose runtime stopped first.
    #[tokio::test]
    async fn no_lease_is_granted_once_the_serving_was_dropped_before_it_ran() {
        let (leases, serving) =
            Leases::serve_here(DescriptorBudget::new(1), tokio::runtime::Handle::current())
                .expect("the leases are served");
        drop(serving);
        let scratch = TempDir::new("leases-unserved");
        let file = std::fs::File::open(scratch.write("file", b"data")).expect("the file opens");
        assert!(matches!(
            leases.take(file.as_fd(), Kind::Read),
            Err(LeaseNotPlaced::Host(LeaseError::Unavailable(Errno::SRCH)))
        ));
    }
}
