//! Nothing blocks the dispatch loop. The dispatch thread reads and dispatches
//! one request at a time, so a callback that waited for the server would stall
//! every other operation of the mount, and a blocking `setlk` would stall it for
//! as long as another mount holds the lock. Each callback captures what it
//! needs, hands the work to the async runtime of the mount, and replies from
//! there. A forget is queued with the client, which sends it from a task. The
//! loop calls into one adapter, which has no state that a callback mutates in
//! place. `VoidportFs::negotiate` runs during the `FUSE_INIT` exchange, before
//! the loop exists.
//!
//! The kernel node id is the server node id.
//!
//! `access` never arrives, because the mount sets `default_permissions`, so the
//! guest kernel checks the presented bits itself.

pub mod attr;
pub mod cache;
pub mod dir;
mod inflight;
mod invalidate;
mod kept;
pub mod pages;

pub(crate) use inflight::InFlight;

use std::ffi::OsStr;
use std::future::Future;
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::sync::Arc;
use std::time::Duration;

use rustix::io::Errno;
use rustix::process::Pid;
use voidport_fuse::{
    Access, Attributes, Child, Create, Entry, ErrorReply as _, FileLock, FilesystemStats, Flush,
    FopenFlags, Forget, Fsync, Getattr, Getlk, Getxattr, Init, InitFlags, Ioctl, Link, Listxattr,
    LockType, MissingCapabilities, Mkdir, Mknod, Open, Operation, Poll, PollEvents, Read, Readdir,
    Readlink, Release, Removexattr, Rename, RenameFlags, ReplyAttr, ReplyCreate, ReplyData,
    ReplyDirectory, ReplyDirectoryPlus, ReplyEmpty, ReplyEntry, ReplyInterrupt, ReplyIoctl,
    ReplyLock, ReplyOpen, ReplyPoll, ReplyStatfs, ReplyWrite, ReplyXattr, Request, Setattr, Setlk,
    Setxattr, Statfs, Symlink, Write, XattrFlags,
};
use voidport_memory::Buffer;
use voidport_proto::ops::dir::rename_flags;
use voidport_proto::ops::file::{LockDomain, ReadInto};
use voidport_proto::ops::recall::Granted;
use voidport_proto::ops::xattr::setxattr_flags;
use voidport_session::backoff::Pauses;
use voidport_session::metadata::{self, MaskedChmod};
use voidport_session::write::{self, Next};
use voidport_tasks::Tasks;

use crate::client::{
    AttrChange, Caller, Client, Data, Interrupt, Lock, LockKind, NewFile, Origin, Pages, Placement,
    Streamed,
};
use crate::fuse::attr::{present_attributes, time_change, timespec};
use crate::fuse::cache::MountCache;
use crate::fuse::dir::{
    DirectoryEntry, DirectoryRead, DirectorySink, OpenDirectories, read_directory,
};
use crate::fuse::inflight::{Delivery, Signals};
use crate::fuse::kept::{Epoch, Kept};
use crate::fuse::pages::PageCache;
use crate::guardian::Feed;
use crate::mount::{FileIo, Privileged};
use crate::signal::{SignalState, Wait};

/// A leased file caches its pages across opens (`FOPEN_KEEP_CACHE`), because the
/// server recalls them before anybody else writes it. A file that others may
/// write unnoticed is read past the page cache (`FOPEN_DIRECT_IO`). A shared
/// mapping of it works where the kernel takes `FUSE_DIRECT_IO_ALLOW_MMAP`
/// ([`VoidportFs::negotiate`]), and fails with `ENODEV` on a kernel without it.
#[must_use]
fn fopen_flags(pages: Pages) -> FopenFlags {
    match pages {
        Pages::Kept => FopenFlags::KEEP_CACHE,
        Pages::UntilClose => FopenFlags::empty(),
        Pages::Uncached => FopenFlags::DIRECT_IO,
    }
}

impl FileIo {
    /// `Direct` adds `FOPEN_DIRECT_IO` to the flags for what the server
    /// returns. The flags of a leased file still contain `FOPEN_KEEP_CACHE`,
    /// since without it every open drops the pages that mappings of the file
    /// use, such as those of a program that runs from it.
    #[must_use]
    fn open_flags(self, pages: Pages) -> FopenFlags {
        match self {
            Self::AsServed => fopen_flags(pages),
            Self::Direct => fopen_flags(pages) | FopenFlags::DIRECT_IO,
        }
    }

    /// `Direct` drops the pages of a file at the release of its last handle,
    /// because the guest kernel fills the page cache for a splice, a sendfile
    /// or a readahead hint even on a file opened with `FOPEN_DIRECT_IO`
    /// (`fuse_splice_read`, `fs/fuse/file.c`).
    fn drops_pages_at_last_release(self) -> bool {
        match self {
            Self::AsServed => false,
            Self::Direct => true,
        }
    }

    /// `Direct` opens every file past the page cache, and the guest kernel
    /// fails a shared mapping of such a file unless it `granted`
    /// `FUSE_DIRECT_IO_ALLOW_MMAP`. A mapping has to work, so without that
    /// flag the mount reads and writes as served. The server leases the file
    /// before a page of such a mapping is read.
    fn keeping_mappings(self, granted: InitFlags) -> Self {
        match self {
            Self::Direct if !granted.contains(InitFlags::DIRECT_IO_ALLOW_MMAP) => Self::AsServed,
            file_io => file_io,
        }
    }
}

/// How long the guest kernel may use a name or attributes from a reply before
/// it asks the server again. Nothing recalls what the server did not grant, so
/// a host change is seen by the next request only when the guest caches them
/// for zero time.
const NO_VALIDITY: Duration = Duration::ZERO;

/// The kernel cuts this to its longest timeout (`fuse_time_to_jiffies`,
/// `fs/fuse/dir.c`).
const UNTIL_RECALLED: Duration = Duration::MAX;

fn validity(kept: Kept) -> Duration {
    match kept {
        Kept::UntilRecalled => UNTIL_RECALLED,
        Kept::Asked => NO_VALIDITY,
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Presentation {
    pub(crate) privileged: Privileged,
}

impl Presentation {
    fn entry(self, entry: &crate::client::Entry) -> Entry {
        Self::entry_of(
            entry.node_id,
            entry.generation,
            present_attributes(&entry.attr, self.privileged),
        )
    }

    fn entry_of(node: u64, generation: u64, attributes: Attributes) -> Entry {
        Entry {
            node,
            generation,
            attributes,
            entry_valid: NO_VALIDITY,
            attr_valid: NO_VALIDITY,
        }
    }
}

#[derive(Debug)]
pub(crate) struct VoidportFs {
    client: Arc<Client>,
    runtime: tokio::runtime::Handle,
    /// The tasks of the requests, which belong to the mount.
    tasks: Arc<Tasks>,
    present: Presentation,
    inflight: Arc<InFlight>,
    cache: Arc<MountCache>,
    directories: Arc<OpenDirectories>,
}

impl VoidportFs {
    /// # Errors
    ///
    /// The refusal of the host to start the first thread that sends the drops
    /// of the cache.
    pub(crate) fn new(
        client: Arc<Client>,
        runtime: tokio::runtime::Handle,
        tasks: Arc<Tasks>,
        present: Presentation,
        file_io: FileIo,
        inflight: Arc<InFlight>,
        feed: Arc<Feed>,
    ) -> io::Result<Self> {
        let memory = Arc::clone(client.memory());
        Ok(Self {
            client,
            runtime,
            tasks,
            present,
            inflight,
            cache: Arc::new(MountCache::new(feed, file_io, memory)?),
            directories: Arc::default(),
        })
    }

    /// Each capability is required: without `FUSE_DO_READDIRPLUS` the kernel
    /// sends plain readdir, for which it does no `nlookup` accounting; without
    /// `FUSE_POSIX_LOCKS` it satisfies record locks guest-locally and the server
    /// never sees them, and so `flock(2)` locks without `FUSE_FLOCK_LOCKS`;
    /// without `FUSE_AUTO_INVAL_DATA` a same-size overwrite from
    /// elsewhere stays invisible to a held-open descriptor indefinitely; without
    /// `FUSE_HAS_RESEND` the guardian cannot have the requests a dead client had
    /// read sent again, so a page it cached could outlive the client. A kernel
    /// without them fails the mount.
    ///
    /// `FUSE_DIRECT_IO_ALLOW_MMAP` is asked for only on `--direct-io`
    /// (`FileIo::Direct`), where the server leases a file before a mapping
    /// reads its pages. On an ordinary mount, a file opened past the page
    /// cache has no recalls behind it, so a shared mapping of it must stay
    /// refused with `ENODEV`. Where `--direct-io` is asked for on a kernel
    /// without `FUSE_DIRECT_IO_ALLOW_MMAP`, the mount falls back to reading as
    /// served (`FileIo::keeping_mappings`).
    ///
    /// FUSE sends no `flock(2)` lock of a directory (`fuse_dir_operations` in
    /// `fs/fuse/dir.c` has no `flock`), so those stay guest-local per mount.
    pub(crate) fn negotiate(self, init: &mut Init) -> Result<Self, MissingCapabilities> {
        init.require(
            InitFlags::DO_READDIRPLUS
                | InitFlags::POSIX_LOCKS
                | InitFlags::FLOCK_LOCKS
                | InitFlags::AUTO_INVAL_DATA
                | InitFlags::HAS_RESEND,
        )?;
        let pages = self.cache.pages();
        let asked = pages.file_io();
        let granted = if asked == FileIo::Direct {
            init.request_if_offered(InitFlags::DIRECT_IO_ALLOW_MMAP)
        } else {
            InitFlags::empty()
        };
        let file_io = asked.keeping_mappings(granted);
        if file_io != asked {
            tracing::warn!(
                "kernel lacks FUSE_DIRECT_IO_ALLOW_MMAP; disabling --direct-io so mmap remains available"
            );
        }
        pages.settle_file_io(file_io);
        Ok(self)
    }

    #[must_use]
    pub(crate) fn cache(&self) -> Arc<MountCache> {
        Arc::clone(&self.cache)
    }

    fn pages(&self) -> Arc<PageCache> {
        Arc::clone(self.cache.pages())
    }

    #[must_use]
    pub(crate) fn client(&self) -> Arc<Client> {
        Arc::clone(&self.client)
    }

    fn entry(&self) -> EntryReply {
        EntryReply {
            cache: self.cache(),
            present: self.present,
        }
    }

    fn spawn<F>(&self, request: Request, work: impl FnOnce(Interrupt) -> F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.spawn_waiting(request, Wait::Killable, work);
    }

    /// The callback is counted as owed from here, before the dispatch loop is
    /// let go, so there is no instant where the kernel has handed over a request
    /// that nothing accounts for, until the work is finished or dropped.
    fn spawn_waiting<F>(&self, request: Request, wait: Wait, work: impl FnOnce(Interrupt) -> F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let (owed, interrupt) = self.inflight.owe(request.unique, request.thread(), wait);
        let work = work(interrupt);
        self.tasks.spawn_on(
            async move {
                work.await;
                drop(owed);
            },
            &self.runtime,
        );
    }
}

impl voidport_fuse::Filesystem for VoidportFs {
    fn handle(&self, request: Request, operation: Operation<'_>) {
        match operation {
            Operation::Lookup(lookup, reply) => self.lookup(request, lookup, reply),
            Operation::Forget(forget) => self.forget(request, forget),
            Operation::Getattr(getattr, reply) => self.getattr(request, getattr, reply),
            Operation::Setattr(change, reply) => self.setattr(request, change, reply),
            Operation::Readlink(readlink, reply) => self.readlink(request, readlink, reply),
            Operation::Mknod(mknod, reply) => self.mknod(request, mknod, reply),
            Operation::Mkdir(mkdir, reply) => self.mkdir(request, mkdir, reply),
            Operation::Unlink(child, reply) => self.unlink(request, child, reply),
            Operation::Rmdir(child, reply) => self.rmdir(request, child, reply),
            Operation::Symlink(symlink, reply) => self.symlink(request, symlink, reply),
            Operation::Rename(rename, reply) => self.rename(request, rename, reply),
            Operation::Link(link, reply) => self.link(request, link, reply),
            Operation::Open(open, reply) => self.open(request, open, reply),
            Operation::Read(read, reply) => self.read(request, read, reply),
            Operation::Write(write, reply) => self.write(request, write, reply),
            Operation::Flush(flush, reply) => self.flush(request, flush, reply),
            Operation::Release(release, reply) => self.release(request, release, reply),
            Operation::Fsync(fsync, reply) | Operation::Fsyncdir(fsync, reply) => {
                self.fsync(request, fsync, reply);
            }
            Operation::Opendir(open, reply) => self.opendir(request, open, reply),
            Operation::Readdir(read, reply) => self.readdir(request, read, reply),
            Operation::Readdirplus(read, reply) => self.readdirplus(request, read, reply),
            Operation::Releasedir(release, reply) => self.releasedir(request, release, reply),
            Operation::Statfs(statfs, reply) => self.statfs(request, statfs, reply),
            Operation::Setxattr(setxattr, reply) => self.setxattr(request, setxattr, reply),
            Operation::Getxattr(getxattr, reply) => self.getxattr(request, getxattr, reply),
            Operation::Listxattr(listxattr, reply) => self.listxattr(request, listxattr, reply),
            Operation::Removexattr(removexattr, reply) => {
                self.removexattr(request, removexattr, reply);
            }
            Operation::Create(create, reply) => self.create(request, create, reply),
            Operation::Getlk(getlk, reply) => self.getlk(request, getlk, reply),
            Operation::Setlk(setlk, reply) => self.setlk(request, setlk, reply),
            Operation::Poll(poll, reply) => poll_ready(&poll, reply),
            Operation::Ioctl(ioctl, reply) => refuse_ioctl(&ioctl, reply),
            Operation::Interrupt(interrupt, reply) => self.interrupt(interrupt, reply),
        }
    }
}

impl VoidportFs {
    fn lookup(&self, request: Request, lookup: Child<'_>, reply: ReplyEntry) {
        let (client, caller, entry) = (self.client(), caller_of(request), self.entry());
        let name = client.copy_of(lookup.name.as_bytes());
        self.spawn(request, |interrupt| async move {
            let origin = Origin {
                caller,
                interrupt: &interrupt,
            };
            let epoch = entry.cache.kept().epoch();
            let looked_up = client.lookup(origin, lookup.parent, &name).await;
            entry.looked_up(reply, epoch, looked_up).await;
        });
    }

    /// The wire has only a single-node form, so a batch becomes one FORGET
    /// per node.
    fn forget(&self, request: Request, forget: Forget) {
        self.cache.forget(forget.node, forget.lookups);
        self.client
            .queue_forget(caller_of(request), forget.node, forget.lookups);
    }

    /// The kernel interrupts a request for every signal that wakes the thread
    /// that made the request, also for one that the thread then discards,
    /// catches or stops on (`request_wait_answer` in `fs/fuse/dev.c`, Linux
    /// 6.18). A local filesystem ends a read or a lookup only for a signal that
    /// ends the process and finishes it after any other, but an `EINTR` from
    /// the server is passed to the program as it is, and programs such as
    /// Node.js do not repeat such a read. So an interrupt ends the request only
    /// when a signal pending for that thread ends a call that waits as the
    /// request does. A request whose caller thread is outside the pid
    /// namespace of the connection, or has signals that cannot be read, runs
    /// to its answer.
    ///
    /// The kernel sends one interrupt for a request and then waits through
    /// later signals without telling the server. So while no pending signal
    /// ends the call, a task of the mount reads the signals of the caller
    /// thread again until one does or the request has its answer
    /// ([`InFlight::raise_once_signalled`]). The interrupt itself is taken,
    /// so the kernel does not send it again.
    ///
    /// An interrupt for a request whose callback is not registered, because
    /// the request was answered meanwhile, is answered `EAGAIN` at once. Once
    /// the request has its reply, the kernel stops sending interrupts for it.
    fn interrupt(&self, interrupt: voidport_fuse::Interrupt, reply: ReplyInterrupt) {
        match self.inflight.interrupt(interrupt.target, signals_of) {
            Delivery::Unregistered => reply.retry(),
            Delivery::Raised | Delivery::Declined => {}
            Delivery::Postponed(answered) => {
                let inflight = Arc::clone(&self.inflight);
                self.tasks.spawn_on(
                    async move {
                        inflight
                            .raise_once_signalled(answered, jittered_pauses(), signals_of)
                            .await;
                    },
                    &self.runtime,
                );
            }
        }
    }

    fn getattr(&self, request: Request, getattr: Getattr, reply: ReplyAttr) {
        let (client, caller, present) = (self.client(), caller_of(request), self.present);
        let cache = self.cache();
        self.spawn(request, |interrupt| async move {
            let origin = Origin {
                caller,
                interrupt: &interrupt,
            };
            let epoch = cache.kept().epoch();
            match client.getattr(origin, getattr.node, getattr.handle).await {
                Ok(granted) => {
                    let kept = cache
                        .keep_attributes(getattr.node, epoch, granted.grants)
                        .await;
                    reply.attr(
                        &present_attributes(&granted.value, present.privileged),
                        validity(kept),
                    );
                }
                Err(error) => reply.error(error),
            }
        });
    }

    fn setattr(&self, request: Request, setattr: Setattr, reply: ReplyAttr) {
        let (client, caller, present) = (self.client(), caller_of(request), self.present);
        let change = AttrChange {
            mode: setattr.mode,
            uid: setattr.uid,
            gid: setattr.gid,
            size: setattr.size,
            atime: setattr.atime.map(time_change),
            mtime: setattr.mtime.map(time_change),
            ctime: setattr.ctime.map(timespec),
            handle: setattr.handle,
        };
        let chmod = match setattr.mode {
            Some(mode) if present.privileged.is_masked() => match metadata::chmod_mode(mode) {
                Some(chmod) => Some(chmod),
                None => return reply.error(Errno::PERM),
            },
            _ => None,
        };
        let node = setattr.node;
        self.spawn(request, |interrupt| async move {
            let origin = Origin {
                caller,
                interrupt: &interrupt,
            };
            let change = match preserve_privileged(&client, origin, node, change, chmod).await {
                Ok(change) => change,
                Err(error) => return reply.error(error),
            };
            match client.setattr(origin, node, change).await {
                Ok(attr) => reply.attr(&present_attributes(&attr, present.privileged), NO_VALIDITY),
                Err(error) => reply.error(error),
            }
        });
    }

    fn readlink(&self, request: Request, readlink: Readlink, reply: ReplyData) {
        let (client, caller) = (self.client(), caller_of(request));
        self.spawn(request, |interrupt| async move {
            let origin = Origin {
                caller,
                interrupt: &interrupt,
            };
            match client.readlink(origin, readlink.node).await {
                Ok(target) => reply.data(&target),
                Err(error) => reply.error(error),
            }
        });
    }

    /// A device node is refused here, before the wire, so `mknod /dev/…` costs
    /// no round trip and cannot depend on the posture of the server. The host
    /// inode is a marker: once this reply says `S_IFIFO`, the guest kernel
    /// installs its own pipe operations and no open, read or write for it
    /// reaches the server, so pipe data and `AF_UNIX` rendezvous live in this
    /// guest's kernel.
    fn mknod(&self, request: Request, mknod: Mknod<'_>, reply: ReplyEntry) {
        if metadata::mknod_kind(mknod.mode).is_none() {
            reply.error(Errno::PERM);
            return;
        }
        let (client, caller, entry) = (self.client(), caller_of(request), self.entry());
        let name = client.copy_of(mknod.name.as_bytes());
        self.spawn(request, |interrupt| async move {
            let origin = Origin {
                caller,
                interrupt: &interrupt,
            };
            let made = client
                .mknod(
                    origin,
                    mknod.parent,
                    &name,
                    mknod.mode,
                    mknod.umask,
                    mknod.rdev,
                )
                .await;
            entry.reply(reply, made).await;
        });
    }

    fn mkdir(&self, request: Request, mkdir: Mkdir<'_>, reply: ReplyEntry) {
        let (client, caller, entry) = (self.client(), caller_of(request), self.entry());
        let name = client.copy_of(mkdir.name.as_bytes());
        self.spawn(request, |interrupt| async move {
            let origin = Origin {
                caller,
                interrupt: &interrupt,
            };
            let made = client
                .mkdir(origin, mkdir.parent, &name, mkdir.mode, mkdir.umask)
                .await;
            entry.reply(reply, made).await;
        });
    }

    fn unlink(&self, request: Request, child: Child<'_>, reply: ReplyEmpty) {
        let (client, caller) = (self.client(), caller_of(request));
        let name = client.copy_of(child.name.as_bytes());
        self.spawn(request, |interrupt| async move {
            let origin = Origin {
                caller,
                interrupt: &interrupt,
            };
            answer(reply, client.unlink(origin, child.parent, &name).await);
        });
    }

    fn rmdir(&self, request: Request, child: Child<'_>, reply: ReplyEmpty) {
        let (client, caller) = (self.client(), caller_of(request));
        let name = client.copy_of(child.name.as_bytes());
        self.spawn(request, |interrupt| async move {
            let origin = Origin {
                caller,
                interrupt: &interrupt,
            };
            answer(reply, client.rmdir(origin, child.parent, &name).await);
        });
    }

    fn symlink(&self, request: Request, symlink: Symlink<'_>, reply: ReplyEntry) {
        let (client, caller, entry) = (self.client(), caller_of(request), self.entry());
        let name = client.copy_of(symlink.name.as_bytes());
        let target = client.copy_of(symlink.target.as_bytes());
        self.spawn(request, |interrupt| async move {
            let origin = Origin {
                caller,
                interrupt: &interrupt,
            };
            let made = client.symlink(origin, symlink.parent, &name, &target).await;
            entry.reply(reply, made).await;
        });
    }

    fn rename(&self, request: Request, rename: Rename<'_>, reply: ReplyEmpty) {
        let (client, caller) = (self.client(), caller_of(request));
        let name = client.copy_of(rename.name.as_bytes());
        let new_name = client.copy_of(rename.new_name.as_bytes());
        let (parent, new_parent) = (rename.parent, rename.new_parent);
        let flags = wire_rename_flags(rename.flags);
        self.spawn(request, |interrupt| async move {
            let origin = Origin {
                caller,
                interrupt: &interrupt,
            };
            answer(
                reply,
                client
                    .rename(origin, parent, &name, new_parent, &new_name, flags)
                    .await,
            );
        });
    }

    fn link(&self, request: Request, link: Link<'_>, reply: ReplyEntry) {
        let (client, caller, entry) = (self.client(), caller_of(request), self.entry());
        let name = client.copy_of(link.new_name.as_bytes());
        let (node, new_parent) = (link.node, link.new_parent);
        self.spawn(request, |interrupt| async move {
            let origin = Origin {
                caller,
                interrupt: &interrupt,
            };
            entry
                .reply(reply, client.link(origin, node, new_parent, &name).await)
                .await;
        });
    }

    /// The flags are forwarded verbatim: the server decides which flags a reopen
    /// may honour, and `O_APPEND` reaches the host descriptor only because
    /// nothing here filters it out. Interpreting flags on this side would put
    /// the decision in two places.
    fn open(&self, request: Request, open: Open, reply: ReplyOpen) {
        let (client, caller, cache) = (self.client(), caller_of(request), self.pages());
        self.spawn(request, |interrupt| async move {
            let origin = Origin {
                caller,
                interrupt: &interrupt,
            };
            match client.open_file(origin, open.node, open.flags.bits()).await {
                Ok((handle, pages)) => reply.opened(handle, cache.opened(open.node, pages).await),
                Err(error) => reply.error(error),
            }
        });
    }

    /// A short FUSE read means end of file, so a short wire answer that is not
    /// the end, one whose closing piece lacks the exhausted bit, is continued
    /// here from where it stopped, into the same buffer.
    fn read(&self, request: Request, read: Read, reply: ReplyData) {
        let (client, caller, pages) = (self.client(), caller_of(request), self.pages());
        self.spawn(request, |interrupt| async move {
            let origin = Origin {
                caller,
                interrupt: &interrupt,
            };
            let Read {
                node,
                handle,
                offset,
                size,
                access,
            } = read;
            // Before the request goes out, so that a recall of the node can
            // hold it back.
            let filled = pages.fill_for(&client, node, offset, u64::from(size), access);
            if let Err(error) = filled.await {
                return reply.error(error);
            }
            let into = match access {
                Access::PageCache => ReadInto::PageCache,
                Access::Direct => ReadInto::Caller,
            };
            match serial_read(&client, origin, node, handle, offset, size, into).await {
                Ok(received) => received.reply(reply),
                Err(error) => reply.error(error),
            }
        });
    }

    /// On a handle the guest opened `O_APPEND` the offset is advisory, since
    /// the host places the data at the end of the file. The suid-kill mark of
    /// the kernel is sent with the continuation too, because stripping twice
    /// changes nothing.
    fn write(&self, request: Request, write: Write<'_>, reply: ReplyWrite) {
        let (client, caller, pages) = (self.client(), caller_of(request), self.pages());
        // Set by the kernel on a direct-io write by a caller without the
        // file-mode privilege. Nothing is negotiated for it, so the kernel
        // still strips the bits everywhere else. This is the one case the
        // kernel cannot handle itself, because the bits are recorded on the
        // server.
        let strip = write.kill_suid_gid;
        let access = write.access;
        // The data borrows the buffer of the dispatch thread, which reads the
        // next request into it once this callback returns, so the copy lives
        // until the write is settled.
        let data = client.copy_of(write.data);
        let at = Placement {
            node_id: write.node,
            handle: write.handle,
            offset: write.offset,
        };
        self.spawn(request, |interrupt| async move {
            let origin = Origin {
                caller,
                interrupt: &interrupt,
            };
            // Held back like a read: the kernel stores the bytes of a write
            // in its page cache, and the writeback of a dirty page, which a
            // drop of the pages starts, arrives here.
            let filled = pages.fill_for(&client, at.node_id, at.offset, data.len() as u64, access);
            if let Err(error) = filled.await {
                return reply.error(error);
            }
            let placed = serial_write(&client, origin, at, &data, strip).await;
            match placed {
                Ok(written) => reply.written(written),
                Err(error) => reply.error(error),
            }
        });
    }

    /// No interrupt ends it: the kernel has closed the descriptor already, and
    /// the locks of a program that released them must not remain in the server.
    fn flush(&self, request: Request, flush: Flush, reply: ReplyEmpty) {
        let (client, caller) = (self.client(), caller_of(request));
        self.spawn(request, |_| async move {
            let flushed = client
                .flush(caller, flush.node, flush.handle, flush.lock_owner)
                .await;
            answer(reply, flushed);
        });
    }

    /// Releases a handle. No interrupt ends it, as no interrupt ends a flush.
    /// A drop of the pages runs before the reply, while the kernel still has
    /// a reference to the inode for the release (`fuse_prepare_release`).
    fn release(&self, request: Request, release: Release, reply: ReplyEmpty) {
        let (client, caller, pages) = (self.client(), caller_of(request), self.pages());
        self.spawn(request, |_| async move {
            if let Err(error) = pages.released(release.node).await
                && !error.is_teardown()
            {
                tracing::warn!(node_id = release.node, %error, "the kernel did not drop the pages of a file whose last handle was released");
            }
            answer(reply, release_handle(&client, caller, release).await);
        });
    }

    /// Also called for fsyncdir. The wire has one sync request, and the server
    /// syncs a file or a directory by the kind of the handle.
    fn fsync(&self, request: Request, fsync: Fsync, reply: ReplyEmpty) {
        let (client, caller) = (self.client(), caller_of(request));
        self.spawn(request, |interrupt| async move {
            let origin = Origin {
                caller,
                interrupt: &interrupt,
            };
            let synced = client
                .fsync(origin, fsync.node, fsync.handle, fsync.datasync)
                .await;
            answer(reply, synced);
        });
    }

    /// No page cache flags here: a directory handle has no file data, and its
    /// listing never reads through the page cache. `FOPEN_CACHE_DIR` is not set
    /// either.
    fn opendir(&self, request: Request, open: Open, reply: ReplyOpen) {
        let (client, caller) = (self.client(), caller_of(request));
        let directories = Arc::clone(&self.directories);
        self.spawn(request, |interrupt| async move {
            let origin = Origin {
                caller,
                interrupt: &interrupt,
            };
            let opened = match client.open(origin, open.node, open.flags.bits()).await {
                Ok(handle) => directories
                    .open(client.memory(), handle)
                    .await
                    .map(|()| handle),
                Err(error) => Err(error),
            };
            match opened {
                Ok(handle) => reply.opened(handle, FopenFlags::empty()),
                Err(error) => reply.error(error),
            }
        });
    }

    /// The handle names the cursor table its `opendir` made, which a handle
    /// the kernel never opened has none of.
    fn directory_read(&self, read: Readdir) -> Result<DirectoryRead, Errno> {
        let cursors = self.directories.cursors(read.handle).ok_or(Errno::BADF)?;
        Ok(DirectoryRead {
            node_id: read.node,
            handle: read.handle,
            offset: read.offset,
            cursors,
        })
    }

    /// The kernel does no `nlookup` accounting for this call, so every entry
    /// returned is given straight back with a compensating `forget`. Once
    /// `FUSE_DO_READDIRPLUS` is negotiated the kernel does not take this path; it
    /// exists so that a kernel which does cannot leak server nodes.
    fn readdir(&self, request: Request, read: Readdir, reply: ReplyDirectory) {
        let (client, caller) = (self.client(), caller_of(request));
        let privileged = self.present.privileged;
        let read = match self.directory_read(read) {
            Ok(read) => read,
            Err(error) => return reply.error(error),
        };
        self.spawn(request, |interrupt| async move {
            let origin = Origin {
                caller,
                interrupt: &interrupt,
            };
            let (sink, outcome) =
                read_directory(&client, origin, read, privileged, PlainSink { reply }).await;
            if let Some(sink) = sink {
                match outcome {
                    Ok(()) => sink.reply.ok(),
                    Err(error) => sink.reply.error(error),
                }
            }
        });
    }

    fn readdirplus(&self, request: Request, read: Readdir, reply: ReplyDirectoryPlus) {
        let (client, caller, present) = (self.client(), caller_of(request), self.present);
        let pages = self.pages();
        let read = match self.directory_read(read) {
            Ok(read) => read,
            Err(error) => return reply.error(error),
        };
        self.spawn(request, |interrupt| async move {
            let origin = Origin {
                caller,
                interrupt: &interrupt,
            };
            let sink = PlusSink {
                reply,
                taken: Vec::new(),
            };
            let (sink, outcome) =
                read_directory(&client, origin, read, present.privileged, sink).await;
            if let Some(sink) = sink {
                match outcome {
                    Ok(()) => {
                        for node_id in sink.taken {
                            pages.looked_up(node_id).await;
                        }
                        sink.reply.ok();
                    }
                    Err(error) => sink.reply.error(error),
                }
            }
        });
    }

    /// No interrupt ends it, as no interrupt ends a release. A directory does
    /// not have pages to drop. Its cursor table goes with it.
    fn releasedir(&self, request: Request, release: Release, reply: ReplyEmpty) {
        let (client, caller) = (self.client(), caller_of(request));
        self.directories.close(release.handle);
        self.spawn(request, |_| async move {
            answer(reply, release_handle(&client, caller, release).await);
        });
    }

    fn statfs(&self, request: Request, statfs: Statfs, reply: ReplyStatfs) {
        let (client, caller) = (self.client(), caller_of(request));
        self.spawn(request, |interrupt| async move {
            let origin = Origin {
                caller,
                interrupt: &interrupt,
            };
            match client.statfs(origin, statfs.node).await {
                Ok(stat) => reply.statfs(&FilesystemStats {
                    blocks: stat.blocks.get(),
                    free_blocks: stat.bfree.get(),
                    available_blocks: stat.bavail.get(),
                    files: stat.files.get(),
                    free_files: stat.ffree.get(),
                    block_size: stat.bsize.get(),
                    name_length: stat.namelen.get(),
                    fragment_size: stat.frsize.get(),
                }),
                Err(error) => reply.error(error),
            }
        });
    }

    fn setxattr(&self, request: Request, setxattr: Setxattr<'_>, reply: ReplyEmpty) {
        let (client, caller) = (self.client(), caller_of(request));
        let name = client.copy_of(setxattr.name.as_bytes());
        let value = client.copy_of(setxattr.value);
        let (node, flags) = (setxattr.node, wire_xattr_flags(setxattr.flags));
        self.spawn(request, |interrupt| async move {
            let origin = Origin {
                caller,
                interrupt: &interrupt,
            };
            answer(
                reply,
                client.setxattr(origin, node, &name, &value, flags).await,
            );
        });
    }

    fn getxattr(&self, request: Request, getxattr: Getxattr<'_>, reply: ReplyXattr) {
        let (client, caller) = (self.client(), caller_of(request));
        let name = client.copy_of(getxattr.name.as_bytes());
        let (node, size) = (getxattr.node, getxattr.size);
        self.spawn(request, |interrupt| async move {
            let origin = Origin {
                caller,
                interrupt: &interrupt,
            };
            match client.getxattr(origin, node, &name, size).await {
                Ok(value) if size == 0 => reply.size(value.size),
                Ok(value) => reply.data(&value.value),
                Err(error) => reply.error(error),
            }
        });
    }

    /// The wire sizes the answer in guest bytes, the length of the list built
    /// here, so `ERANGE` is decided by the server against the number the kernel
    /// compares against.
    fn listxattr(&self, request: Request, listxattr: Listxattr, reply: ReplyXattr) {
        let (client, caller) = (self.client(), caller_of(request));
        let Listxattr { node, size } = listxattr;
        self.spawn(request, |interrupt| async move {
            let origin = Origin {
                caller,
                interrupt: &interrupt,
            };
            match client.listxattr(origin, node, size).await {
                Ok(names) if size == 0 => reply.size(names.size),
                Ok(names) => reply.data(&names.list),
                Err(error) => reply.error(error),
            }
        });
    }

    fn removexattr(&self, request: Request, removexattr: Removexattr<'_>, reply: ReplyEmpty) {
        let (client, caller) = (self.client(), caller_of(request));
        let name = client.copy_of(removexattr.name.as_bytes());
        let node = removexattr.node;
        self.spawn(request, |interrupt| async move {
            let origin = Origin {
                caller,
                interrupt: &interrupt,
            };
            answer(reply, client.removexattr(origin, node, &name).await);
        });
    }

    fn create(&self, request: Request, create: Create<'_>, reply: ReplyCreate) {
        let (client, caller, entry) = (self.client(), caller_of(request), self.entry());
        let name = client.copy_of(create.name.as_bytes());
        self.spawn(request, |interrupt| async move {
            let origin = Origin {
                caller,
                interrupt: &interrupt,
            };
            let file = NewFile {
                parent: create.parent,
                name: &name,
                flags: create.flags.bits(),
                mode: create.mode,
                umask: create.umask,
            };
            entry
                .created(reply, client.create(origin, file).await)
                .await;
        });
    }

    /// The kernel resolves the conflicting pid through its own pid namespace and
    /// finds nothing there, because an OFD lock on the host has no owning
    /// process, so a guest sees a conflict pid of 0.
    fn getlk(&self, request: Request, getlk: Getlk, reply: ReplyLock) {
        let (client, caller) = (self.client(), caller_of(request));
        let lock = wire_lock(getlk.owner, &getlk.lock);
        self.spawn(request, |interrupt| async move {
            let origin = Origin {
                caller,
                interrupt: &interrupt,
            };
            match client.getlk(origin, getlk.node, getlk.handle, lock).await {
                Ok(conflict) => reply.lock(&FileLock {
                    start: conflict.start,
                    end: conflict.end,
                    lock_type: conflict.kind.into(),
                    pid: conflict.pid,
                }),
                Err(error) => reply.error(error),
            }
        });
    }

    /// A waiting lock parks on the server until the range frees. This callback
    /// returns immediately and waits on the runtime, so the mount keeps serving
    /// everything else meanwhile.
    ///
    /// A caught signal ends a waiting lock as it ends `F_SETLKW` on a local
    /// filesystem: the kernel turns its `EINTR` into `ERESTARTSYS`
    /// (`fuse_setlk` in `fs/fuse/file.c`), and the call starts again after a
    /// handler installed with `SA_RESTART`.
    fn setlk(&self, request: Request, setlk: Setlk, reply: ReplyEmpty) {
        let (client, caller) = (self.client(), caller_of(request));
        let lock = wire_lock(setlk.owner, &setlk.lock);
        let wait = if setlk.wait {
            Wait::Interruptible
        } else {
            Wait::Killable
        };
        self.spawn_waiting(request, wait, |interrupt| async move {
            let origin = Origin {
                caller,
                interrupt: &interrupt,
            };
            let domain = if setlk.flock {
                LockDomain::Flock
            } else {
                LockDomain::Record
            };
            let placed = client
                .place_lock(origin, setlk.node, setlk.handle, lock, setlk.wait, domain)
                .await;
            answer(reply, placed);
        });
    }
}

fn wire_lock(owner: u64, lock: &FileLock) -> Lock {
    Lock {
        start: lock.start,
        end: lock.end,
        owner,
        pid: lock.pid,
        kind: lock.lock_type.into(),
    }
}

impl From<LockType> for LockKind {
    fn from(lock_type: LockType) -> Self {
        match lock_type {
            LockType::Read => Self::Read,
            LockType::Write => Self::Write,
            LockType::Unlock => Self::Unlock,
        }
    }
}

impl From<LockKind> for LockType {
    fn from(kind: LockKind) -> Self {
        match kind {
            LockKind::Read => Self::Read,
            LockKind::Write => Self::Write,
            LockKind::Unlock => Self::Unlock,
        }
    }
}

/// A namespace contains regular files, directories and symlinks, and only the
/// first two are ever open, so the ready set is the requested set, narrowed to
/// the events such a node can report. No notification is ever owed, so
/// `FUSE_POLL_SCHEDULE_NOTIFY` is ignored. Nothing here waits, so this replies
/// on the dispatch loop, not through the runtime.
fn poll_ready(poll: &Poll, reply: ReplyPoll) {
    reply.ready(poll.events.intersection(ALWAYS_READY));
}

/// A terminal query (`TCGETS2`, issued by `tcgetattr(3)` and `isatty(3)`) gets
/// `ENOTTY`, as the host filesystem answers it. The wire has no ioctl
/// operation, and passing it to the host would produce the same `ENOTTY` after
/// a round trip.
///
/// Any other command gets the unmapped reply, `ENOSYS` with a warning. The
/// kernel turns that `ENOSYS` into `ENOTTY` for the caller and keeps sending
/// `FUSE_IOCTL` for the next command (`fs/fuse/ioctl.c`), so every unmapped
/// ioctl warns again. That is why the terminal query gets its `ENOTTY` here: a program that
/// issues it on every file it opens would otherwise write one warning per call.
fn refuse_ioctl(ioctl: &Ioctl<'_>, reply: ReplyIoctl) {
    if ioctl_type(ioctl.command) == TERMINAL_IOCTL {
        return reply.error(Errno::NOTTY);
    }
    tracing::warn!(
        ino = ioctl.node,
        fh = ioctl.handle,
        flags = format_args!("{:#x}", ioctl.flags),
        cmd = format_args!("{:#x}", ioctl.command),
        in_data = ioctl.input.len(),
        out_size = ioctl.output_size,
        "unimplemented ioctl"
    );
    reply.error(Errno::NOSYS);
}

/// What a node that is always ready may report: data to read, room to write, and
/// the two `*NORM` spellings. `POLLERR`, `POLLHUP` and `POLLPRI` are never
/// invented.
const ALWAYS_READY: PollEvents = PollEvents::POLLIN
    .union(PollEvents::POLLOUT)
    .union(PollEvents::POLLRDNORM)
    .union(PollEvents::POLLWRNORM);

const TERMINAL_IOCTL: u32 = b'T' as u32;

/// The type field of an ioctl command number, in the Linux encoding: direction,
/// size, type, number.
const fn ioctl_type(cmd: u32) -> u32 {
    (cmd >> 8) & 0xff
}

/// Sends the release with the fields set by the kernel. A directory release
/// never has a lock holder, since FUSE passes `flock(2)` locks to the server
/// only for files.
async fn release_handle(client: &Client, caller: Caller, release: Release) -> Result<(), Errno> {
    client
        .release(
            caller,
            release.node,
            release.handle,
            release.flags,
            release.lock_owner,
            release.flush,
        )
        .await
}

/// A read that received bytes before an errno or an interrupt answers with
/// those bytes, as a local read that fails partway returns what it read. One
/// that received none answers the errno. A short answer keeps only the memory
/// of its bytes, so the answers and the buffer of the next read hold at most
/// the memory of `size` bytes.
async fn serial_read(
    client: &Client,
    origin: Origin<'_>,
    node_id: u64,
    handle: u64,
    offset: u64,
    size: u32,
    into: ReadInto,
) -> Result<Received, rustix::io::Errno> {
    let mut received = Received::default();
    let mut remaining = size as usize;
    while remaining > 0 {
        received.make_room(client).await;
        let data = Data::new(client.buffer(remaining).await);
        let at = offset + received.len as u64;
        let Ok((mut data, outcome)) = client.read(origin, node_id, handle, at, data, into).await
        else {
            return received.or_if_empty(Errno::INTR);
        };
        let taken = data.filled().len();
        if taken < remaining {
            data.shrink_to_filled();
        }
        remaining -= taken;
        received.push(data);
        match outcome {
            Ok(Streamed {
                exhausted,
                failed: None,
            }) if !exhausted && taken > 0 => {}
            Ok(Streamed {
                failed: Some(error),
                ..
            })
            | Err(error)
                if received.len == 0 =>
            {
                return Err(error);
            }
            Ok(_) | Err(_) => break,
        }
    }
    Ok(received)
}

/// The bytes of a read, in the order they arrived. Each continuation of a
/// short answer reads into a buffer of its own, because the buffer goes with a
/// request that an interrupt ends, and the reply sends every buffer as it is.
#[derive(Default)]
struct Received {
    segments: Vec<Segment>,
    len: usize,
}

enum Segment {
    Read(Data),
    /// The segments before, copied together once a reply would take no more.
    Joined(Buffer),
}

impl Segment {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Read(data) => data.filled(),
            Self::Joined(bytes) => bytes,
        }
    }
}

impl Received {
    /// Room for one more segment, so that no allocation waits after the read.
    /// The segments are joined into one first once a reply takes no more.
    async fn make_room(&mut self, client: &Client) {
        if self.segments.len() >= ReplyData::MAX_SLICES {
            let mut joined = client.buffer(self.len).await;
            let mut at = 0;
            for segment in self.segments.drain(..) {
                let bytes = segment.bytes();
                joined[at..at + bytes.len()].copy_from_slice(bytes);
                at += bytes.len();
            }
            self.segments.push(Segment::Joined(joined));
        }
        client
            .memory()
            .obtain(|attempt| attempt.reserve(&mut self.segments, 1))
            .await;
    }

    /// Within the room of [`Self::make_room`].
    fn push(&mut self, data: Data) {
        self.len += data.filled().len();
        self.segments.push(Segment::Read(data));
    }

    /// The bytes received, or `error` where none were.
    fn or_if_empty(self, error: Errno) -> Result<Self, Errno> {
        if self.len > 0 { Ok(self) } else { Err(error) }
    }

    fn reply(&self, reply: ReplyData) {
        let mut room = [io::IoSlice::new(&[]); ReplyData::MAX_SLICES];
        match self.slices(&mut room) {
            Some(slices) => reply.data_vectored(slices),
            None => reply.error(Errno::IO),
        }
    }

    /// One slice per segment, in `room`, which has a place for each.
    fn slices<'a>(&'a self, room: &'a mut [io::IoSlice<'a>]) -> Option<&'a [io::IoSlice<'a>]> {
        let slices = room.get_mut(..self.segments.len())?;
        for (slice, segment) in slices.iter_mut().zip(&self.segments) {
            *slice = io::IoSlice::new(segment.bytes());
        }
        Some(slices)
    }
}

async fn serial_write(
    client: &Client,
    origin: Origin<'_>,
    at: Placement,
    data: &[u8],
    strip: bool,
) -> Result<u32, rustix::io::Errno> {
    let length = data.len() as u64;
    let mut next = write::start(length);
    loop {
        match next {
            Next::Send { from } => {
                let rest = usize::try_from(from)
                    .ok()
                    .and_then(|from| data.get(from..))
                    .ok_or(rustix::io::Errno::IO)?;
                let from_here = Placement {
                    offset: at.offset + from,
                    ..at
                };
                let reply = client.write(origin, from_here, rest, strip).await;
                next = write::next(length, from, reply);
            }
            Next::Return(written) => {
                return u32::try_from(written).map_err(|_| rustix::io::Errno::IO);
            }
            Next::Fail(error) => return Err(error),
            Next::Overrun => return Err(rustix::io::Errno::IO),
        }
    }
}

struct EntryReply {
    cache: Arc<MountCache>,
    present: Presentation,
}

impl EntryReply {
    async fn reply(self, reply: ReplyEntry, entry: Result<crate::client::Entry, Errno>) {
        match entry {
            Ok(entry) => reply.entry(&self.counted(&entry).await),
            Err(error) => reply.error(error),
        }
    }

    async fn looked_up(
        self,
        reply: ReplyEntry,
        epoch: Epoch,
        looked_up: Result<Granted<crate::client::Entry>, Errno>,
    ) {
        match looked_up {
            Ok(granted) => {
                let counted = self.counted(&granted.value).await;
                let kept = self.cache.kept().keep_name(epoch, granted.grants);
                reply.entry(&Entry {
                    entry_valid: validity(kept),
                    ..counted
                });
            }
            Err(error) => reply.error(error),
        }
    }

    async fn created(
        self,
        reply: ReplyCreate,
        created: Result<(crate::client::Entry, u64, Pages), Errno>,
    ) {
        match created {
            Ok((entry, handle, pages)) => {
                let flags = self.cache.pages().opened(entry.node_id, pages).await;
                reply.created(&self.counted(&entry).await, handle, flags);
            }
            Err(error) => reply.error(error),
        }
    }

    /// The lookup is counted before the reply is sent, so that the forget that
    /// gives it back finds it counted.
    async fn counted(&self, entry: &crate::client::Entry) -> Entry {
        self.cache.pages().looked_up(entry.node_id).await;
        self.present.entry(entry)
    }
}

fn answer(reply: ReplyEmpty, outcome: Result<(), Errno>) {
    match outcome {
        Ok(()) => reply.ok(),
        Err(error) => reply.error(error),
    }
}

fn signals_of(thread: Pid, wait: Wait) -> Signals {
    match SignalState::of(thread) {
        Ok(state) if state.ends_a_call(wait) => Signals::EndTheCall,
        Ok(_) => Signals::LeaveItRunning,
        Err(error) => {
            tracing::debug!(
                thread = thread.as_raw_pid(),
                %error,
                "the signals of the thread are unreadable, so the interrupt is declined"
            );
            Signals::Unreadable
        }
    }
}

/// The pauses between the tries of something the kernel tells no one about
/// when it changes. The seed only has to differ between two mounts, so that
/// they do not try in lockstep, and the hash builder the standard library
/// seeds from the system is that much randomness.
fn jittered_pauses() -> Pauses {
    use std::hash::{BuildHasher as _, Hasher as _, RandomState};

    Pauses::seeded(RandomState::new().build_hasher().finish())
}

fn caller_of(request: Request) -> Caller {
    Caller {
        uid: request.uid,
        gid: request.gid,
        pid: request.pid,
    }
}

/// A chmod through a masked mount needs the mode the server has: one extra round
/// trip, on a chmod, on a mount that opted out, and nothing on every other mount
/// and operation.
async fn preserve_privileged(
    client: &Client,
    origin: Origin<'_>,
    node_id: u64,
    change: AttrChange,
    chmod: Option<MaskedChmod>,
) -> Result<AttrChange, rustix::io::Errno> {
    let Some(chmod) = chmod else {
        return Ok(change);
    };
    let held = client.getattr(origin, node_id, None).await?.value;
    Ok(AttrChange {
        mode: Some(chmod.mode(held.mode.get())),
        ..change
    })
}

fn wire_rename_flags(flags: RenameFlags) -> u32 {
    let mut wire = 0;
    if flags.contains(RenameFlags::NOREPLACE) {
        wire |= rename_flags::NOREPLACE;
    }
    if flags.contains(RenameFlags::EXCHANGE) {
        wire |= rename_flags::EXCHANGE;
    }
    if flags.contains(RenameFlags::WHITEOUT) {
        wire |= rename_flags::WHITEOUT;
    }
    wire
}

fn wire_xattr_flags(flags: XattrFlags) -> u32 {
    let mut wire = 0;
    if flags.contains(XattrFlags::CREATE) {
        wire |= setxattr_flags::CREATE;
    }
    if flags.contains(XattrFlags::REPLACE) {
        wire |= setxattr_flags::REPLACE;
    }
    wire
}

struct PlusSink {
    reply: ReplyDirectoryPlus,
    taken: Vec<u64>,
}

impl DirectorySink for PlusSink {
    fn offer(&mut self, listed: &DirectoryEntry<'_>) -> bool {
        let entry = Presentation::entry_of(listed.node_id, listed.generation, *listed.attributes);
        let full = self
            .reply
            .add(OsStr::from_bytes(listed.name), listed.offset, &entry);
        if !full {
            self.taken.push(listed.node_id);
        }
        full
    }

    fn counts_lookups(&self) -> bool {
        true
    }

    fn remaining(&self) -> u32 {
        self.reply.remaining()
    }
}

struct PlainSink {
    reply: ReplyDirectory,
}

impl DirectorySink for PlainSink {
    fn offer(&mut self, entry: &DirectoryEntry<'_>) -> bool {
        self.reply.add(
            entry.attributes.ino,
            entry.offset,
            entry.kind,
            OsStr::from_bytes(entry.name),
        )
    }

    fn counts_lookups(&self) -> bool {
        false
    }

    fn remaining(&self) -> u32 {
        self.reply.remaining()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use voidport_linux_limits::LIMITS;
    use voidport_proto::frame::{FRAME_HEADER_LEN, Frame, FrameWriter, Parsed};
    use voidport_proto::ops::file::ReadResponse;
    use voidport_proto::ops::node::GetattrResponse;
    use voidport_proto::piece::{self, Closing};
    use voidport_test_alloc::Scope;
    use voidport_test_host::alone_on_a_runtime;
    use zerocopy::FromZeros as _;

    use crate::client::Memory;
    use crate::client::tests::{RefusingMemory, endpoint_path, join_reply};
    use crate::url::Endpoint;

    pub(super) async fn next_request(server: &mut tokio::net::UnixStream) -> u64 {
        let mut bytes = vec![0u8; FRAME_HEADER_LEN];
        let _filled = server.read_exact(&mut bytes).await.expect("a request");
        loop {
            let needed = match Frame::parse_prefix(&bytes, &LIMITS).expect("a frame") {
                Parsed::Frame(frame) => return frame.request_id(),
                Parsed::Need(needed) => needed,
            };
            let have = bytes.len();
            bytes.resize(needed, 0);
            let _filled = server
                .read_exact(&mut bytes[have..])
                .await
                .expect("the rest of the request");
        }
    }

    /// The answer of a short read: `bytes`, and a closing piece that does not
    /// mark the end of the file.
    fn short_answer(request_id: u64, bytes: &[u8]) -> Vec<u8> {
        let mut buffer = [0u8; 64];
        let mut answer = FrameWriter::response(&mut buffer, &LIMITS, request_id, &ReadResponse)
            .and_then(FrameWriter::finish)
            .expect("encodable")
            .to_vec();
        answer.extend(piece::length(bytes.len()).expect("a length"));
        answer.extend(bytes);
        answer.extend(Closing::done(false).encode());
        answer
    }

    pub(super) async fn mounted(name: &str) -> (Arc<Client>, tokio::net::UnixStream) {
        mounted_with(name, Memory::host()).await
    }

    pub(crate) async fn mounted_with(
        name: &str,
        memory: Arc<Memory>,
    ) -> (Arc<Client>, tokio::net::UnixStream) {
        let path = endpoint_path(name);
        let listener = tokio::net::UnixListener::bind(&path).expect("a listener");
        let serving = async {
            let (mut accepted, _) = listener.accept().await.expect("the mount dials");
            let hello = next_request(&mut accepted).await;
            let reply = join_reply(hello, 1, b"t");
            accepted.write_all(&reply).await.expect("the reply");
            accepted
        };
        let endpoint = Endpoint::Unix { path: path.clone() };
        let (client, server) = tokio::join!(Client::mount(&endpoint, "", b"", memory), serving);
        std::fs::remove_file(&path).expect("the socket file is removed");
        (client.expect("the mount"), server)
    }

    /// The refusal is in place only on the thread that copies the name, so
    /// the request of the other thread allocates as before.
    #[test]
    fn a_refused_name_copy_parks_its_dispatch_thread_alone() {
        alone_on_a_runtime(async || {
            const NAME: &[u8] = b"held";
            let refusals = RefusingMemory::bytes(NAME.len());
            let memory = Arc::clone(&refusals.memory);
            let (client, mut server) = mounted_with("parked-name", Arc::clone(&memory)).await;
            Scope::leave_current_thread();
            refusals.refuse();
            let naming = tokio::task::spawn_blocking({
                let (client, scope) = (Arc::clone(&client), refusals.scope());
                move || {
                    scope.enlist_current_thread();
                    client.copy_of(NAME).to_vec()
                }
            });
            let parked = refusals.until_parked().await;

            let answering = tokio::spawn(async move {
                let request_id = next_request(&mut server).await;
                let mut answer = vec![0u8; FrameWriter::response_len::<GetattrResponse>(0)];
                let answer = FrameWriter::response(
                    &mut answer,
                    &LIMITS,
                    request_id,
                    &GetattrResponse::new_zeroed(),
                )
                .and_then(FrameWriter::finish)
                .expect("encodable");
                server.write_all(answer).await.expect("the answer");
                server
            });
            let attributes = tokio::task::spawn_blocking({
                let (client, runtime) = (Arc::clone(&client), tokio::runtime::Handle::current());
                move || {
                    let asked = client.getattr(Origin::default(), 1, None);
                    runtime.block_on(asked).is_ok()
                }
            });
            let answered = attributes.await;
            let parked_meanwhile = memory.parked();
            let server = answering.await;

            refusals.lift();
            assert_eq!(parked, 1, "the name copy parks");
            assert!(
                answered.expect("joined"),
                "a request from another thread is answered"
            );
            assert_eq!(parked_meanwhile, 1, "the name copy is still parked");
            let server = server.expect("joined");
            assert_eq!(naming.await.expect("joined"), NAME);
            assert_eq!(memory.parked(), 0);
            drop(server);
        });
    }

    /// The target is copied once its answer is read, which the client does
    /// only once the test yields after writing it.
    #[test]
    fn a_refused_link_target_copy_parks_its_request_until_a_wake() {
        use voidport_proto::length::wire_len;
        use voidport_proto::ops::node::ReadlinkResponse;

        alone_on_a_runtime(async || {
            const TARGET: &[u8] = b"parked/link/target";
            let refusals = RefusingMemory::bytes(TARGET.len());
            let (client, mut server) =
                mounted_with("parked-link", Arc::clone(&refusals.memory)).await;
            let reading = tokio::spawn({
                let client = Arc::clone(&client);
                async move {
                    let target = client.readlink(Origin::default(), 1).await;
                    target.expect("a target").to_vec()
                }
            });
            let request_id = next_request(&mut server).await;
            let body = ReadlinkResponse {
                target_len: wire_len(TARGET.len()).expect("a short target"),
            };
            let mut answer = vec![0u8; FrameWriter::response_len::<ReadlinkResponse>(TARGET.len())];
            let mut writer =
                FrameWriter::response(&mut answer, &LIMITS, request_id, &body).expect("room");
            writer.payload(TARGET).expect("room");
            server
                .write_all(writer.finish().expect("a frame"))
                .await
                .expect("the answer");

            refusals.refuse();
            let parked = refusals.until_parked().await;
            refusals.lift();
            assert_eq!(parked, 1, "the target copy parks");
            assert_eq!(reading.await.expect("joined"), TARGET);
        });
    }

    #[tokio::test]
    async fn a_read_interrupted_while_it_continues_returns_the_bytes_received_before() {
        let (client, mut server) = mounted("serial-read").await;
        let (raise, interrupt) = Interrupt::new();
        let reading = tokio::spawn({
            let client = Arc::clone(&client);
            async move {
                let origin = Origin {
                    caller: Caller::default(),
                    interrupt: &interrupt,
                };
                serial_read(&client, origin, 2, 3, 0, 8, ReadInto::Caller)
                    .await
                    .map(|received| replied(&received))
            }
        });
        let first = next_request(&mut server).await;
        server
            .write_all(&short_answer(first, b"abc"))
            .await
            .expect("the short answer");
        let continuation = next_request(&mut server).await;
        assert_ne!(
            continuation, first,
            "the continuation is a request of its own"
        );
        raise.raise();
        assert_eq!(reading.await.expect("joined"), Ok(vec![b"abc".to_vec()]));
    }

    /// The slices of the reply of `received`, each as bytes of its own.
    fn replied(received: &Received) -> Vec<Vec<u8>> {
        let mut room = [io::IoSlice::new(&[]); ReplyData::MAX_SLICES];
        let slices = received
            .slices(&mut room)
            .expect("a place for each segment");
        slices.iter().map(|slice| slice.to_vec()).collect()
    }

    /// The bytes of memory the segments of `received` hold.
    fn held(received: &Received) -> usize {
        let held = received.segments.iter().map(|segment| match segment {
            Segment::Read(data) => data.held(),
            Segment::Joined(bytes) => bytes.held(),
        });
        held.sum()
    }

    #[tokio::test]
    async fn a_read_continued_after_short_answers_holds_the_memory_of_its_size_at_most() {
        const SIZE: u32 = 64 * 1024;
        const ANSWER: usize = 4096;
        let (client, mut server) = mounted("serial-held").await;
        let (raise, interrupt) = Interrupt::new();
        let reading = tokio::spawn({
            let client = Arc::clone(&client);
            async move {
                let origin = Origin {
                    caller: Caller::default(),
                    interrupt: &interrupt,
                };
                let received =
                    serial_read(&client, origin, 2, 3, 0, SIZE, ReadInto::Caller).await?;
                Ok::<_, Errno>((held(&received), replied(&received).concat()))
            }
        });
        let file: Vec<u8> = (0..=250u8).cycle().take(SIZE as usize).collect();
        for answer in file.chunks(ANSWER) {
            let request_id = next_request(&mut server).await;
            server
                .write_all(&short_answer(request_id, answer))
                .await
                .expect("the short answer");
        }
        let (held, bytes) = reading.await.expect("joined").expect("the bytes");
        assert!(
            held <= SIZE as usize,
            "the answers hold {held} bytes of memory"
        );
        assert!(bytes == file, "the reply has every answer in order");
        drop(raise);
    }

    #[tokio::test]
    async fn a_read_continued_after_short_answers_replies_with_each_answer_in_order() {
        let (client, mut server) = mounted("serial-segments").await;
        let (raise, interrupt) = Interrupt::new();
        let reading = tokio::spawn({
            let client = Arc::clone(&client);
            async move {
                let origin = Origin {
                    caller: Caller::default(),
                    interrupt: &interrupt,
                };
                serial_read(&client, origin, 2, 3, 0, 8, ReadInto::Caller)
                    .await
                    .map(|received| replied(&received))
            }
        });
        for bytes in [b"abc".as_slice(), b"de", b"fgh"] {
            let request_id = next_request(&mut server).await;
            server
                .write_all(&short_answer(request_id, bytes))
                .await
                .expect("the short answer");
        }
        let segments = [b"abc".to_vec(), b"de".to_vec(), b"fgh".to_vec()];
        assert_eq!(reading.await.expect("joined"), Ok(segments.to_vec()));
        drop(raise);
    }

    #[test]
    fn a_direct_io_mount_opens_every_file_past_the_page_cache() {
        for (pages, flags) in [
            (Pages::Kept, FopenFlags::DIRECT_IO | FopenFlags::KEEP_CACHE),
            (Pages::UntilClose, FopenFlags::DIRECT_IO),
            (Pages::Uncached, FopenFlags::DIRECT_IO),
        ] {
            assert_eq!(FileIo::Direct.open_flags(pages), flags, "{pages:?}");
        }
    }

    #[test]
    fn a_direct_io_mount_reads_as_served_where_the_kernel_cannot_map_a_file_read_past_the_page_cache()
     {
        assert_eq!(
            FileIo::Direct.keeping_mappings(InitFlags::empty()),
            FileIo::AsServed
        );
        assert_eq!(
            FileIo::Direct.keeping_mappings(InitFlags::DIRECT_IO_ALLOW_MMAP),
            FileIo::Direct
        );
        for granted in [InitFlags::empty(), InitFlags::DIRECT_IO_ALLOW_MMAP] {
            assert_eq!(
                FileIo::AsServed.keeping_mappings(granted),
                FileIo::AsServed,
                "granted {granted:?}"
            );
        }
    }

    /// After a forget, the server answers the next lookup of the same host
    /// inode with a new node id and generation, but with the same `ino`.
    #[test]
    fn a_new_node_id_after_a_forget_keeps_the_presented_inode_number() {
        let present = Presentation {
            privileged: Privileged::Present,
        };
        let attr = voidport_proto::attr::Attr {
            ino: zerocopy::byteorder::little_endian::U64::new(4242),
            ..Default::default()
        };
        let before = present.entry(&crate::client::Entry {
            node_id: 9,
            generation: 1,
            attr,
        });
        let after = present.entry(&crate::client::Entry {
            node_id: 10,
            generation: 2,
            attr,
        });
        assert_ne!(before.node, after.node);
        assert_eq!(before.attributes.ino, 4242);
        assert_eq!(after.attributes.ino, before.attributes.ino);
    }

    #[test]
    fn the_terminal_ioctls_are_told_apart_from_the_others() {
        // The rest of the terminal family gets the same error. `FICLONE` (type
        // `0x94`) remains unmapped.
        assert_eq!(ioctl_type(0x802C_542A), TERMINAL_IOCTL, "TCGETS2");
        assert_eq!(ioctl_type(0x5401), TERMINAL_IOCTL, "TCGETS");
        assert_eq!(ioctl_type(0x5413), TERMINAL_IOCTL, "TIOCGWINSZ");
        assert_ne!(ioctl_type(0x4020_9409), TERMINAL_IOCTL, "FICLONE");
    }

    #[test]
    fn polling_answers_the_requested_events_a_ready_node_has() {
        let asked = PollEvents::POLLIN | PollEvents::POLLOUT;
        assert_eq!(asked.intersection(ALWAYS_READY), asked);
        assert_eq!(
            PollEvents::POLLIN.intersection(ALWAYS_READY),
            PollEvents::POLLIN
        );
        assert_eq!(
            (PollEvents::POLLPRI | PollEvents::POLLHUP).intersection(ALWAYS_READY),
            PollEvents::empty()
        );
        assert_eq!(
            PollEvents::all().intersection(ALWAYS_READY),
            PollEvents::POLLIN
                | PollEvents::POLLOUT
                | PollEvents::POLLRDNORM
                | PollEvents::POLLWRNORM
        );
    }
}
