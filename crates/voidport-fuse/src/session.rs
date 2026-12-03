use std::io;
use std::num::NonZeroUsize;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::thread;

use rustix::io::Errno;
use voidport_memory::{Attempt, Memory, Refused, Reserved, Room};
use zerocopy::IntoBytes as _;
use zerocopy::byteorder::native_endian::{I64, U32, U64};

use crate::abi::{self, NotifyCode, opcode};
use crate::device::Device;
use crate::init::{self, Init, InitError, LimitError, Limits, MissingCapabilities, Negotiated};
use crate::mount::{self, AutoUnmountCopy, MountError, MountOptions, UnmountError};
use crate::reply::{Reply, ReplyEmpty, ReplyInterrupt};
use crate::request::{self, Message, Operation, Refusal, Request};
use crate::stop::Stop;

/// One value answers every dispatch thread, so it is shared between them.
pub trait Filesystem: Sync {
    /// The dispatch thread reads the next request once this returns, so an
    /// operation that takes time moves its reply to another thread and
    /// answers there. Names and data in the operation borrow from the buffer
    /// of the dispatch thread and are gone once this returns.
    fn handle(&self, request: Request, operation: Operation<'_>);
}

#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// The limits of this host on one request do not fit the protocol.
    /// Nothing was mounted.
    #[error(transparent)]
    Limits(#[from] LimitError),
    #[error(transparent)]
    Mount(#[from] MountError),
    /// The `FUSE_INIT` exchange failed, and the mount was unmounted again.
    #[error(transparent)]
    Init(InitError),
    /// The `FUSE_INIT` exchange failed, and the mount could not be unmounted
    /// again: the one start error that leaves a mount. Every request to it
    /// fails.
    #[error("FUSE_INIT failed ({init}), and the mount could not be unmounted again")]
    Unmount {
        init: InitError,
        #[source]
        source: UnmountError,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    #[error("a request could not be read from /dev/fuse")]
    Read(#[source] Errno),
    #[error("the kernel sent a request whose header does not describe the bytes read")]
    Malformed,
}

/// Why a session ended with an error. `E` is the error of the code run
/// before the first read of a dispatch thread.
#[derive(Debug, thiserror::Error)]
pub enum ServeError<E = io::Error> {
    #[error("the connection could not be cloned for a further dispatch thread")]
    Clone(#[source] io::Error),
    /// A dispatch thread could not be started. No thread read a request.
    #[error("a dispatch thread could not be started")]
    Spawn(#[source] io::Error),
    /// The code run before the first read of a dispatch thread failed, and
    /// that thread read nothing.
    #[error("the code run before dispatch thread {thread} reads failed")]
    Prepare {
        thread: usize,
        #[source]
        source: E,
    },
    #[error("dispatch thread {thread} stopped reading")]
    Read {
        thread: usize,
        #[source]
        source: ReadError,
    },
    #[error("dispatch thread {thread} panicked")]
    Panicked { thread: usize },
}

/// The session never unmounts. A mount made with
/// [`auto_unmount`](MountOptions::auto_unmount) is unmounted by its helper
/// once the session and every [`Notifier`] of it are dropped, which waits
/// for the helper, or once this process is gone, and in either case only
/// once every copy made with [`Session::clone_connection`] is closed.
#[derive(Debug)]
pub struct Session<F> {
    device: Arc<Device>,
    negotiated: Negotiated,
    filesystem: F,
    /// Where the buffers of the dispatch threads come from.
    memory: Arc<Memory>,
}

impl<F> Session<F> {
    /// `negotiate` sees the capabilities the kernel offers, asks for those
    /// the filesystem needs, and returns the filesystem. It runs before this
    /// returns, on the calling thread.
    ///
    /// # Errors
    ///
    /// [`StartError::Limits`] when the limits of this host do not fit the
    /// protocol, [`StartError::Mount`] when the mount failed, and
    /// [`StartError::Init`] when the exchange failed or `negotiate` rejected
    /// what the kernel offers. The mount made for the exchange is unmounted
    /// again then, and [`StartError::Unmount`] says that it could not be.
    pub fn mount(
        mountpoint: &Path,
        options: &MountOptions,
        memory: Arc<Memory>,
        negotiate: impl FnOnce(&mut Init) -> Result<F, MissingCapabilities>,
    ) -> Result<Self, StartError> {
        let limits = Limits::of_host()?;
        let mounted = mount::mount(mountpoint, options)?;
        match init::exchange(&mounted.device, limits, &memory, negotiate) {
            Ok((filesystem, negotiated)) => Ok(Self {
                device: Arc::new(mounted.device),
                negotiated,
                filesystem,
                memory,
            }),
            Err(init) => match mounted.unmount(mountpoint) {
                Ok(()) => Err(StartError::Init(init)),
                Err(source) => Err(StartError::Unmount { init, source }),
            },
        }
    }

    /// A [`Connection`] made from a clone of this session needs it.
    #[must_use]
    pub fn negotiated(&self) -> Negotiated {
        self.negotiated
    }

    #[must_use]
    pub fn notifier(&self) -> Notifier {
        Notifier {
            device: Arc::clone(&self.device),
            expires_names: self.negotiated.expires_names,
        }
    }

    /// # Errors
    ///
    /// The error of opening `/dev/fuse`, of attaching the new descriptor, or
    /// of duplicating the socket of the helper of the auto-unmount.
    pub fn clone_connection(&self) -> io::Result<ClonedConnection> {
        Ok(ClonedConnection {
            connection: self.device.clone_connection()?.into(),
            auto_unmount: self.device.copy_auto_unmount()?,
        })
    }
}

#[derive(Debug)]
pub struct ClonedConnection {
    /// The new descriptor. While it is open, the connection lives on.
    pub connection: OwnedFd,
    /// For a mount made with [`auto_unmount`](MountOptions::auto_unmount),
    /// a copy of the auto-unmount. The helper checks whether to unmount only
    /// once every copy of the end of its socket is closed, so the process
    /// that reads the connection closes the copy only after `connection`.
    pub auto_unmount: Option<AutoUnmountCopy>,
}

impl<F: Filesystem> Session<F> {
    /// The first thread reads the descriptor of the session, and each
    /// further one a clone of it. Each thread runs `prepare` with its index,
    /// from 0, before it reads its first request. A thread whose `prepare`
    /// fails reads nothing and ends with that error, of a type the caller
    /// chooses, and the other threads go on.
    ///
    /// The connection ends when the last mount of it is gone, when it is
    /// aborted, or when its last descriptor is closed. A stop ends each
    /// thread before its next read, and the requests the kernel has queued
    /// are still queued on the connection. This returns once every thread
    /// has ended, so that nothing uses the filesystem afterwards.
    ///
    /// # Errors
    ///
    /// The error of the first thread, in the order of their indices, that
    /// ended with one, or the error that stopped the threads from starting.
    pub fn serve<P, E>(
        self,
        threads: NonZeroUsize,
        stop: &Stop,
        prepare: P,
    ) -> Result<(), ServeError<E>>
    where
        P: Fn(usize) -> Result<(), E> + Sync,
        E: Send + 'static,
    {
        let count = threads.get();
        let mut cloned = self
            .memory
            .obtain_blocking(|attempt| attempt.reserved::<Arc<Device>>(count));
        cloned.push(Arc::clone(&self.device));
        for _ in 1..count {
            let clone = self.device.clone_connection().map_err(ServeError::Clone)?;
            // `Arc::new` cannot return an error, so a refusal of a device
            // aborts the process.
            cloned.push(Arc::new(clone));
        }
        // `Arc::from` cannot return an error, so a refusal of the shared
        // slice aborts the process.
        let devices: Arc<[_]> = Arc::from(std::mem::take(&mut *cloned));
        // Set once every thread is started: `true` lets them read, and `false`
        // ends those already started when one could not be.
        let start = OnceLock::<bool>::new();
        thread::scope(|scope| {
            let mut spawned = Spawned(Vec::new());
            self.memory
                .obtain_blocking(|attempt| attempt.reserve(&mut spawned, count));
            let spawning = devices.iter().enumerate().try_for_each(|(index, device)| {
                let dispatcher = Dispatcher {
                    filesystem: &self.filesystem,
                    device: Arc::clone(device),
                    devices: Arc::clone(&devices),
                    stop,
                    read_size: init::read_size(self.negotiated.max_write),
                    memory: &self.memory,
                };
                let (start, prepare) = (&start, &prepare);
                // `format!` cannot return an error, so a refusal of the
                // name aborts the process.
                let name = format!("fuse-dispatch-{index}");
                let handle = thread::Builder::new()
                    .name(name)
                    .spawn_scoped(scope, move || dispatch(index, start, prepare, &dispatcher))?;
                // Within the room reserved above, so this cannot allocate again.
                spawned.0.push(handle);
                Ok(())
            });
            let _decided = start.get_or_init(|| spawning.is_ok());
            spawning.map_err(ServeError::Spawn)?;
            join(std::mem::take(&mut spawned.0))
        })
    }
}

struct Spawned<'scope, E>(Vec<thread::ScopedJoinHandle<'scope, Result<(), ServeError<E>>>>);

impl<E: 'static> Room for Spawned<'_, E> {
    // The element has the same layout as the scoped handle. Its longer lifetime
    // exists only for the allocation kind the memory host selects.
    type Element = thread::ScopedJoinHandle<'static, Result<(), ServeError<E>>>;

    fn spare(&self) -> usize {
        self.0.capacity() - self.0.len()
    }

    fn try_grow(&mut self, additional: usize) -> Result<(), Refused> {
        self.0.try_reserve(additional).map_err(|_| Refused)
    }
}

/// The work of dispatch thread `index` once it is started.
fn dispatch<F: Filesystem, E>(
    index: usize,
    start: &OnceLock<bool>,
    prepare: &impl Fn(usize) -> Result<(), E>,
    dispatcher: &Dispatcher<'_, F>,
) -> Result<(), ServeError<E>> {
    if !*start.wait() {
        return Ok(());
    }
    prepare(index).map_err(|source| ServeError::Prepare {
        thread: index,
        source,
    })?;
    dispatcher.run().map_err(|source| ServeError::Read {
        thread: index,
        source,
    })
}

fn join<E>(
    handles: Vec<thread::ScopedJoinHandle<'_, Result<(), ServeError<E>>>>,
) -> Result<(), ServeError<E>> {
    handles
        .into_iter()
        .enumerate()
        .map(|(thread, handle)| {
            handle
                .join()
                .unwrap_or(Err(ServeError::Panicked { thread }))
        })
        .fold(Ok(()), Result::and)
}

struct Dispatcher<'a, F> {
    filesystem: &'a F,
    device: Arc<Device>,
    /// Every descriptor of the session, which an interrupt is answered
    /// through.
    devices: Arc<[Arc<Device>]>,
    stop: &'a Stop,
    read_size: usize,
    memory: &'a Arc<Memory>,
}

impl<F: Filesystem> Dispatcher<'_, F> {
    /// Dispatches until the connection ends, the kernel sends `FUSE_DESTROY`,
    /// or the session stops.
    fn run(&self) -> Result<(), ReadError> {
        let mut buffer = self
            .memory
            .obtain_blocking(|attempt| attempt.buffer(self.read_size, 1));
        while let Some(message) = read_request(&self.device, &mut buffer, self.stop)? {
            if message.opcode() == opcode::DESTROY {
                ReplyEmpty(self.reply(&message)).ok();
                return Ok(());
            }
            self.dispatch(&message);
        }
        Ok(())
    }

    fn reply(&self, message: &Message<'_>) -> Reply {
        Reply::new(Arc::clone(&self.device), message.unique())
    }

    fn dispatch(&self, message: &Message<'_>) {
        let request = message.request();
        let hand_over = |operation| self.filesystem.handle(request, operation);
        let handed = match message.opcode() {
            opcode::FORGET => {
                request::forget(message).map(|forget| hand_over(Operation::Forget(forget)))
            }
            opcode::BATCH_FORGET => request::batch_forget(message)
                .map(|forgets| forgets.for_each(|forget| hand_over(Operation::Forget(forget)))),
            opcode::INTERRUPT => request::interrupt(message).map(|interrupt| {
                let reply = ReplyInterrupt::new(Arc::clone(&self.devices), message.unique());
                hand_over(Operation::Interrupt(interrupt, reply));
            }),
            opcode::INIT => {
                tracing::warn!(
                    unique = message.unique(),
                    "FUSE_INIT arrived again, answered EIO"
                );
                self.reply(message).error(Errno::IO);
                Ok(())
            }
            _ => request::decode(message, || self.reply(message), self.memory).map(hand_over),
        };
        if let Err(refusal) = handed {
            if message.expects_reply() {
                log_refusal(message, refusal);
                self.reply(message).error(refusal.errno());
            } else {
                ignore(message, refusal);
            }
        }
    }
}

fn ignore(message: &Message<'_>, refusal: Refusal) {
    tracing::warn!(
        opcode = message.opcode(),
        unique = message.unique(),
        ?refusal,
        "a FUSE request without a reply does not decode and is dropped"
    );
}

fn log_refusal(message: &Message<'_>, refusal: Refusal) {
    let (opcode, unique) = (message.opcode(), message.unique());
    match refusal {
        Refusal::Unsupported => {
            tracing::warn!(
                opcode,
                unique,
                "unsupported FUSE operation, answered ENOSYS"
            );
        }
        Refusal::HasFallback => {
            tracing::debug!(
                opcode,
                unique,
                "a FUSE operation the kernel does without, answered ENOSYS"
            );
        }
        Refusal::Malformed => {
            tracing::warn!(
                opcode,
                unique,
                "a FUSE request does not decode, answered EIO"
            );
        }
        Refusal::OffsetTooLarge => {
            tracing::debug!(
                opcode,
                unique,
                "a FUSE request names an offset past any file, answered EINVAL"
            );
        }
    }
}

fn read_request<'b>(
    device: &Device,
    buffer: &'b mut [u8],
    stop: &Stop,
) -> Result<Option<Message<'b>>, ReadError> {
    let Some(read) = device.read_unless_stopped(buffer, stop).transpose() else {
        return Ok(None);
    };
    message_in(read, buffer)
}

/// A read of a connection that ended fails with `ENODEV`, or with
/// `ECONNABORTED` where the connection was aborted with an error
/// (`fuse_dev_do_read` in `fs/fuse/dev.c`, Linux 7.3).
fn message_in(read: Result<usize, Errno>, buffer: &[u8]) -> Result<Option<Message<'_>>, ReadError> {
    let length = match read {
        Ok(length) => length,
        Err(Errno::NODEV | Errno::CONNABORTED) => return Ok(None),
        Err(error) => return Err(ReadError::Read(error)),
    };
    Message::parse(&buffer[..length])
        .map(Some)
        .ok_or(ReadError::Malformed)
}

#[derive(Clone, Debug)]
pub struct Notifier {
    device: Arc<Device>,
    expires_names: bool,
}

impl Notifier {
    /// Drops the cached attributes of `node`, and its cached pages from
    /// `offset` on, for `length` bytes or to the end of the file for none.
    ///
    /// This returns once the kernel has dropped them. The kernel waits for
    /// every page under a read in progress, so the thread that calls this
    /// must not be one that the reply to such a read depends on.
    ///
    /// # Errors
    ///
    /// `EINVAL` for an `offset` or a `length` past the largest file offset,
    /// and otherwise the error of the kernel. A node the kernel no longer
    /// knows has nothing cached and counts as success.
    pub fn invalidate_pages(
        &self,
        node: u64,
        offset: u64,
        length: Option<u64>,
    ) -> Result<(), Errno> {
        let offset = i64::try_from(offset).map_err(|_| Errno::INVAL)?;
        let length = match length {
            // The wire reads a length of 0 as the end of the file.
            None => 0,
            Some(0) => return self.invalidate_attributes(node),
            Some(length) => i64::try_from(length).map_err(|_| Errno::INVAL)?,
        };
        self.invalidate_inode(node, offset, length)
    }

    /// # Errors
    ///
    /// The error of the kernel. A node the kernel no longer knows has
    /// nothing cached and counts as success.
    pub fn invalidate_attributes(&self, node: u64) -> Result<(), Errno> {
        // A negative offset leaves the pages in place.
        self.invalidate_inode(node, -1, 0)
    }

    fn invalidate_inode(&self, node: u64, offset: i64, length: i64) -> Result<(), Errno> {
        let notification = abi::NotifyInvalInodeOut {
            ino: U64::new(node),
            off: I64::new(offset),
            len: I64::new(length),
        };
        match self
            .device
            .notify(NotifyCode::InvalInode, [notification.as_bytes(), &[]])
        {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Drops `name` in the directory `parent` from the names the kernel
    /// caches, and with it the attributes and the listing of `parent`. A name
    /// in use stays until nothing uses it, and the kernel then drops an inode
    /// that no other name refers to (`fuse_reverse_inval_entry` in
    /// `fs/fuse/dir.c`).
    ///
    /// This is `FUSE_NOTIFY_INVAL_ENTRY` and not `FUSE_NOTIFY_DELETE`: the
    /// latter clears the link count of the inode, which is wrong for a name of
    /// a file that has another name, and it fails for a directory in use.
    ///
    /// # Errors
    ///
    /// `ENAMETOOLONG` for a name longer than the kernel takes, and otherwise
    /// the error of the kernel. A name the kernel does not cache counts as
    /// success.
    pub fn invalidate_entry(&self, parent: u64, name: &[u8]) -> Result<(), Errno> {
        let notification = abi::NotifyInvalEntryOut {
            parent: U64::new(parent),
            namelen: U32::new(u32::try_from(name.len()).map_err(|_| Errno::NAMETOOLONG)?),
            flags: U32::ZERO,
        };
        // The kernel reads the name up to a zero byte it requires.
        let terminated = [name, &[0]].concat();
        match self.device.notify(
            NotifyCode::InvalEntry,
            [notification.as_bytes(), &terminated],
        ) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// # Errors
    ///
    /// The error of the kernel: `EINVAL` from a kernel without
    /// `FUSE_NOTIFY_RESEND`, and before `FUSE_INIT` is answered.
    pub fn resend(&self) -> Result<(), Errno> {
        self.device.notify(NotifyCode::Resend, [&[], &[]])
    }

    /// Makes every name the kernel caches of the mount stale, so that the next
    /// walk through each looks it up again. A lookup in progress caches its
    /// name as stale too (`fuse_lookup` and `fuse_dentry_revalidate` in
    /// `fs/fuse/dir.c`). The notification takes no lock, so it cannot block
    /// on a request the kernel is waiting for.
    ///
    /// # Errors
    ///
    /// The kernel returns `EINVAL` when it lacks `FUSE_NOTIFY_INC_EPOCH`
    /// ([`Notifier::expires_names`]).
    pub fn expire_names(&self) -> Result<(), Errno> {
        self.device.notify(NotifyCode::IncEpoch, [&[], &[]])
    }

    /// Whether the kernel takes [`Notifier::expire_names`].
    #[must_use]
    pub fn expires_names(&self) -> bool {
        self.expires_names
    }
}

#[derive(Debug)]
pub struct Connection {
    device: Arc<Device>,
    negotiated: Negotiated,
}

impl Connection {
    /// Takes a descriptor attached to a connection whose `FUSE_INIT` exchange
    /// settled `negotiated`, as [`Session::negotiated`] returns it.
    ///
    /// # Errors
    ///
    /// The error of moving a descriptor numbered like a standard stream to a
    /// higher number, or of making its reads return at once.
    pub fn new(descriptor: OwnedFd, negotiated: Negotiated) -> io::Result<Self> {
        Ok(Self::over(Device::new(descriptor)?, negotiated))
    }

    fn over(device: Device, negotiated: Negotiated) -> Self {
        Self {
            // `Arc::new` cannot return an error, so a refusal of the device
            // aborts the process.
            device: Arc::new(device),
            negotiated,
        }
    }

    /// Room for the buffer [`Self::refuse_requests`] reads into, which is not
    /// filled until then.
    ///
    /// # Errors
    ///
    /// [`Refused`] when the host fails to allocate the room.
    pub fn read_room(&self, attempt: &Attempt<'_>) -> Result<Reserved<u8>, Refused> {
        attempt.reserved(init::read_size(self.negotiated.max_write))
    }

    #[must_use]
    pub fn notifier(&self) -> Notifier {
        Notifier {
            device: Arc::clone(&self.device),
            expires_names: self.negotiated.expires_names,
        }
    }

    /// Answers every request read through this descriptor with `error`,
    /// except `FUSE_FORGET`, `FUSE_BATCH_FORGET` and `FUSE_INTERRUPT`, which
    /// the kernel does not expect a reply to. It returns once the connection
    /// ends, or once `stop` is requested.
    ///
    /// The requests are read into `room`, which [`Self::read_room`] made.
    ///
    /// # Errors
    ///
    /// A read error other than the end of the connection, or a request
    /// whose header does not describe the bytes read.
    pub fn refuse_requests(
        &self,
        error: Errno,
        stop: &Stop,
        mut room: Reserved<u8>,
    ) -> Result<(), ReadError> {
        // Within the capacity reserved, so this cannot allocate.
        let len = room.capacity();
        room.resize(len, 0);
        while let Some(message) = read_request(&self.device, &mut room, stop)? {
            if message.expects_reply() {
                Reply::new(Arc::clone(&self.device), message.unique()).error(error);
            }
        }
        Ok(())
    }
}

impl AsFd for Connection {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.device.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;

    use zerocopy::FromBytes as _;

    use super::*;
    use crate::device::tests::{answer, kernel};
    use crate::reply::ErrorReply as _;
    use crate::request::tests::{UNKNOWN_OPCODE, request};
    use voidport_memory::Ask;

    #[derive(Default)]
    struct Recorder(Mutex<Vec<String>>);

    impl Filesystem for Recorder {
        fn handle(&self, request: Request, operation: Operation<'_>) {
            let recorded = match operation {
                Operation::Forget(forget) => format!("forget {} {}", forget.node, forget.lookups),
                Operation::Interrupt(interrupt, reply) => {
                    reply.retry();
                    format!("interrupt {}", interrupt.target)
                }
                Operation::Lookup(lookup, reply) => {
                    reply.error(Errno::NOENT);
                    format!(
                        "lookup {} {:?} by {}",
                        lookup.parent, lookup.name, request.uid
                    )
                }
                other => {
                    other.unsupported();
                    "other".to_owned()
                }
            };
            self.0.lock().expect("not poisoned").push(recorded);
        }
    }

    const DESTROY_UNIQUE: u64 = 1000;

    const NEGOTIATED: Negotiated = Negotiated {
        max_write: 4096,
        expires_names: true,
    };

    fn dispatch(requests: &[Vec<u8>]) -> (Vec<String>, Result<(), ReadError>, UnixDatagram) {
        dispatch_with(requests, &Memory::host(), init::read_size(4096))
    }

    /// Dispatches on one thread that makes its request buffer of
    /// `read_size` bytes through `memory`.
    fn dispatch_with(
        requests: &[Vec<u8>],
        memory: &Arc<Memory>,
        read_size: usize,
    ) -> (Vec<String>, Result<(), ReadError>, UnixDatagram) {
        let mut requests = requests.to_vec();
        requests.push(request(opcode::DESTROY, 0, DESTROY_UNIQUE, &[]));
        let (device, kernel) = kernel(&requests);
        let device = Arc::new(device);
        let recorder = Recorder::default();
        let (stop, _running) = crate::stop().expect("a stop");
        let dispatcher = Dispatcher {
            filesystem: &recorder,
            device: Arc::clone(&device),
            devices: Arc::from([device]),
            stop: &stop,
            read_size,
            memory,
        };
        let ended = dispatcher.run();
        (
            recorder.0.into_inner().expect("not poisoned"),
            ended,
            kernel,
        )
    }

    fn header(kernel: &UnixDatagram) -> abi::OutHeader {
        answer(kernel).0
    }

    #[test]
    fn each_request_reaches_the_filesystem_with_its_identity_and_its_reply() {
        let (recorded, ended, kernel) = dispatch(&[request(opcode::LOOKUP, 1, 6, &[b"a\0"])]);
        assert!(ended.is_ok());
        assert_eq!(recorded, ["lookup 1 \"a\" by 1000"]);
        let reply = header(&kernel);
        assert_eq!(
            (reply.unique.get(), reply.error.get()),
            (6, -Errno::NOENT.raw_os_error())
        );
    }

    #[test]
    fn a_refused_request_buffer_parks_its_dispatch_thread_alone_until_a_wake() {
        let refused_size = init::read_size(4096);
        let lifted = Arc::new(AtomicBool::new(false));
        let (failed, failures) = mpsc::channel();
        let memory = Memory::refusing({
            let lifted = Arc::clone(&lifted);
            move |ask| {
                let refused =
                    Ask::of::<u8>(refused_size) == Some(ask) && !lifted.load(Ordering::SeqCst);
                if refused {
                    failed.send(()).expect("the test counts the failures");
                }
                refused
            }
        });
        thread::scope(|scope| {
            let parked = scope.spawn(|| {
                dispatch_with(
                    &[request(opcode::LOOKUP, 1, 6, &[b"a\0"])],
                    &memory,
                    refused_size,
                )
            });
            // The buffer fails once, and once more after the park counts
            // itself.
            for _ in 0..2 {
                failures.recv().expect("the dispatch thread asks");
            }
            assert_eq!(memory.parked(), 1, "the dispatch thread parks");

            let (recorded, ended, _kernel) = dispatch_with(
                &[request(opcode::LOOKUP, 1, 8, &[b"b\0"])],
                &memory,
                init::read_size(8192),
            );
            assert!(ended.is_ok());
            assert_eq!(recorded, ["lookup 1 \"b\" by 1000"], "another thread reads");
            assert_eq!(memory.parked(), 1, "still parked");

            lifted.store(true, Ordering::SeqCst);
            memory.wake();
            let (recorded, ended, kernel) = parked.join().expect("the thread does not panic");
            assert!(ended.is_ok());
            assert_eq!(recorded, ["lookup 1 \"a\" by 1000"]);
            assert_eq!(header(&kernel).unique.get(), 6, "answered after the wake");
        });
    }

    #[test]
    fn forgets_are_handed_over_one_node_at_a_time_without_an_answer() {
        let batch = abi::BatchForgetIn {
            count: U32::new(2),
            dummy: U32::ZERO,
        };
        let one = |node: u64| abi::ForgetOne {
            nodeid: U64::new(node),
            nlookup: U64::new(1),
        };
        let forget = abi::ForgetIn {
            nlookup: U64::new(4),
        };
        let (recorded, _, kernel) = dispatch(&[
            request(opcode::FORGET, 9, 2, &[forget.as_bytes()]),
            request(
                opcode::BATCH_FORGET,
                0,
                4,
                &[batch.as_bytes(), one(3).as_bytes(), one(5).as_bytes()],
            ),
        ]);
        assert_eq!(recorded, ["forget 9 4", "forget 3 1", "forget 5 1"]);
        assert_eq!(
            header(&kernel).unique.get(),
            DESTROY_UNIQUE,
            "the first answer is the last one"
        );
    }

    #[test]
    fn an_interrupt_reaches_the_filesystem_with_the_request_it_names() {
        let interrupt = abi::InterruptIn {
            unique: U64::new(40),
        };
        let (recorded, _, kernel) =
            dispatch(&[request(opcode::INTERRUPT, 0, 41, &[interrupt.as_bytes()])]);
        assert_eq!(recorded, ["interrupt 40"]);
        let reply = header(&kernel);
        assert_eq!(
            (reply.unique.get(), reply.error.get()),
            (41, -Errno::AGAIN.raw_os_error())
        );
    }

    #[test]
    fn a_request_the_filesystem_cannot_take_is_answered_and_the_dispatch_goes_on() {
        let (recorded, _, kernel) = dispatch(&[
            request(opcode::LOOKUP, 1, 2, &[b"no terminator"]),
            request(UNKNOWN_OPCODE, 1, 4, &[]),
            request(opcode::INIT, 0, 6, &[]),
            request(opcode::LOOKUP, 1, 8, &[b"b\0"]),
        ]);
        assert_eq!(recorded, ["lookup 1 \"b\" by 1000"]);
        let errors: Vec<(u64, i32)> = (0..4)
            .map(|_| header(&kernel))
            .map(|reply| (reply.unique.get(), -reply.error.get()))
            .collect();
        assert_eq!(
            errors,
            [
                (2, Errno::IO.raw_os_error()),
                (4, Errno::NOSYS.raw_os_error()),
                (6, Errno::IO.raw_os_error()),
                (8, Errno::NOENT.raw_os_error()),
            ]
        );
    }

    #[test]
    fn a_forget_that_does_not_decode_gets_no_reply() {
        let (recorded, _, kernel) = dispatch(&[
            request(opcode::FORGET, 9, 2, &[]),
            request(opcode::LOOKUP, 1, 4, &[b"a\0"]),
        ]);
        assert_eq!(recorded, ["lookup 1 \"a\" by 1000"]);
        assert_eq!(
            header(&kernel).unique.get(),
            4,
            "the first reply is the one to the lookup"
        );
    }

    #[test]
    fn destroy_is_answered_and_ends_the_thread() {
        let (recorded, ended, kernel) = dispatch(&[
            request(opcode::DESTROY, 0, 2, &[]),
            request(opcode::LOOKUP, 1, 4, &[b"a\0"]),
        ]);
        assert!(ended.is_ok());
        assert_eq!(recorded, [] as [std::string::String; 0]);
        let (reply, payload) = answer(&kernel);
        assert_eq!((reply.unique.get(), reply.error.get()), (2, 0));
        assert_eq!(payload, [] as [u8; 0]);
        kernel.set_nonblocking(true).expect("non-blocking");
        assert!(
            kernel.recv(&mut [0; 64]).is_err(),
            "nothing after FUSE_DESTROY is answered"
        );
    }

    #[test]
    fn a_header_longer_than_the_request_ends_the_thread() {
        let mut short = request(opcode::LOOKUP, 1, 2, &[b"a\0"]);
        short.truncate(short.len() - 1);
        let (_, ended, kernel) = dispatch(&[short]);
        assert!(matches!(ended, Err(ReadError::Malformed)));
        kernel.set_nonblocking(true).expect("non-blocking");
        assert!(
            kernel.recv(&mut [0; 64]).is_err(),
            "the FUSE_DESTROY after it is not read"
        );
    }

    #[test]
    fn a_bare_connection_refuses_every_request_that_waits_for_an_answer() {
        let interrupt = abi::InterruptIn {
            unique: U64::new(40),
        };
        let forget = abi::ForgetIn {
            nlookup: U64::new(1),
        };
        let (device, kernel) = kernel(&[
            request(opcode::FORGET, 9, 2, &[forget.as_bytes()]),
            request(opcode::INTERRUPT, 0, 41, &[interrupt.as_bytes()]),
            request(opcode::READ, 5, 6, &[abi::ReadIn::default().as_bytes()]),
            request(opcode::DESTROY, 0, 8, &[]),
        ]);
        let connection = Connection::over(device, NEGOTIATED);
        let room = Memory::host()
            .optional(|attempt| connection.read_room(attempt))
            .expect("room for the reads");
        let (stop, _running) = crate::stop().expect("a stop");
        // The end of the input reads as a request of no bytes.
        assert!(matches!(
            connection.refuse_requests(Errno::IO, &stop, room),
            Err(ReadError::Malformed)
        ));
        for unique in [6, 8] {
            let reply = header(&kernel);
            assert_eq!(
                (reply.unique.get(), reply.error.get()),
                (unique, -Errno::IO.raw_os_error())
            );
        }
    }

    #[test]
    fn a_stopped_bare_connection_returns_without_reading() {
        let (device, kernel) = kernel(&[request(
            opcode::READ,
            5,
            6,
            &[abi::ReadIn::default().as_bytes()],
        )]);
        let connection = Connection::over(device, NEGOTIATED);
        let room = Memory::host()
            .optional(|attempt| connection.read_room(attempt))
            .expect("room for the reads");
        let (stop, stopper) = crate::stop().expect("a stop");
        drop(stopper);
        assert!(connection.refuse_requests(Errno::IO, &stop, room).is_ok());
        kernel.set_nonblocking(true).expect("non-blocking");
        assert!(kernel.recv(&mut [0; 64]).is_err(), "nothing is answered");
    }

    #[test]
    fn an_inode_invalidation_is_a_notification_with_its_range() {
        let (device, kernel) = kernel(&[]);
        let notifier = Notifier {
            device: Arc::new(device),
            expires_names: true,
        };
        notifier.invalidate_pages(5, 4096, None).expect("sent");
        notifier.invalidate_pages(5, 0, Some(8192)).expect("sent");
        notifier.invalidate_pages(5, 4096, Some(0)).expect("sent");
        notifier.invalidate_attributes(6).expect("sent");
        assert_eq!(
            notifier.invalidate_pages(5, 1 << 63, None),
            Err(Errno::INVAL),
            "an offset past the largest file offset"
        );
        notifier.resend().expect("sent");
        notifier.expire_names().expect("sent");

        for (node, offset, length) in [(5, 4096, 0), (5, 0, 8192), (5, -1, 0), (6, -1, 0)] {
            let (header, payload) = answer(&kernel);
            assert_eq!(
                (header.unique.get(), header.error.get()),
                (0, NotifyCode::InvalInode.wire())
            );
            let range = abi::NotifyInvalInodeOut::read_from_bytes(&payload).expect("one range");
            assert_eq!(
                (range.ino.get(), range.off.get(), range.len.get()),
                (node, offset, length)
            );
        }
        for code in [NotifyCode::Resend, NotifyCode::IncEpoch] {
            let (header, payload) = answer(&kernel);
            assert_eq!((header.unique.get(), header.error.get()), (0, code.wire()));
            assert_eq!(payload, [] as [u8; 0]);
        }
    }

    #[test]
    fn an_entry_invalidation_is_a_notification_with_its_parent_and_terminated_name() {
        let (device, kernel) = kernel(&[]);
        let notifier = Notifier {
            device: Arc::new(device),
            expires_names: true,
        };
        notifier.invalidate_entry(4, b"removed").expect("sent");

        let (header, payload) = answer(&kernel);
        assert_eq!(
            (header.unique.get(), header.error.get()),
            (0, NotifyCode::InvalEntry.wire())
        );
        let (entry, name) = abi::NotifyInvalEntryOut::read_from_prefix(&payload)
            .expect("the parent, the length and the flags");
        assert_eq!(
            (entry.parent.get(), entry.namelen.get(), entry.flags.get()),
            (4, 7, 0)
        );
        assert_eq!(name, b"removed\0");
    }

    struct Threads(Arc<Mutex<Vec<thread::ThreadId>>>);

    impl Filesystem for Threads {
        fn handle(&self, _request: Request, operation: Operation<'_>) {
            operation.unsupported();
            self.0
                .lock()
                .expect("not poisoned")
                .push(thread::current().id());
        }
    }

    fn session(
        requests: &[Vec<u8>],
    ) -> (
        Session<Threads>,
        Arc<Mutex<Vec<thread::ThreadId>>>,
        UnixDatagram,
    ) {
        let mut requests = requests.to_vec();
        requests.push(request(opcode::DESTROY, 0, DESTROY_UNIQUE, &[]));
        let (device, kernel) = kernel(&requests);
        let handled = Arc::new(Mutex::new(Vec::new()));
        let session = Session {
            device: Arc::new(device),
            negotiated: NEGOTIATED,
            filesystem: Threads(Arc::clone(&handled)),
            memory: Memory::host(),
        };
        (session, handled, kernel)
    }

    #[test]
    fn prepare_runs_on_the_thread_that_dispatches() {
        let (session, handled, _kernel) = session(&[request(opcode::LOOKUP, 1, 2, &[b"a\0"])]);
        let prepared = Mutex::new(Vec::new());
        let (stop, _running) = crate::stop().expect("a stop");
        session
            .serve(NonZeroUsize::MIN, &stop, |index| {
                prepared
                    .lock()
                    .expect("not poisoned")
                    .push((index, thread::current().id()));
                Ok::<(), io::Error>(())
            })
            .expect("served");
        let prepared = prepared.into_inner().expect("not poisoned");
        let handled = handled.lock().expect("not poisoned");
        assert_eq!(prepared.len(), 1);
        assert_eq!(prepared[0].0, 0);
        assert_eq!(*handled, [prepared[0].1]);
    }

    #[test]
    fn a_thread_whose_prepare_fails_reads_nothing() {
        let (session, handled, kernel) = session(&[request(opcode::LOOKUP, 1, 2, &[b"a\0"])]);
        let (stop, _running) = crate::stop().expect("a stop");
        let served = session.serve(NonZeroUsize::MIN, &stop, |_| {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        });
        assert!(matches!(served, Err(ServeError::Prepare { thread: 0, .. })));
        assert!(handled.lock().expect("not poisoned").is_empty());
        kernel.set_nonblocking(true).expect("non-blocking");
        assert!(kernel.recv(&mut [0; 64]).is_err(), "nothing is answered");
    }

    #[test]
    fn a_waiting_session_ends_once_the_stop_is_requested() {
        let (ours, _theirs) = UnixDatagram::pair().expect("a socket pair");
        let handled = Arc::new(Mutex::new(Vec::new()));
        let session = Session {
            device: Arc::new(Device::new(OwnedFd::from(ours)).expect("a device")),
            negotiated: NEGOTIATED,
            filesystem: Threads(Arc::clone(&handled)),
            memory: Memory::host(),
        };
        let (stop, stopper) = crate::stop().expect("a stop");
        thread::scope(|scope| {
            let serving = scope
                .spawn(|| session.serve(NonZeroUsize::MIN, &stop, |_| Ok::<(), io::Error>(())));
            drop(stopper);
            assert!(
                serving.join().expect("the session does not panic").is_ok(),
                "a stop ends the session without an error"
            );
        });
        assert!(handled.lock().expect("not poisoned").is_empty());
    }

    #[test]
    fn the_result_of_the_threads_is_the_first_error_in_their_order() {
        thread::scope(|scope| {
            let handles = vec![
                scope.spawn(|| Ok(())),
                scope.spawn(|| -> Result<(), ServeError> { panic!("a dispatch thread panics") }),
                scope.spawn(|| {
                    Err(ServeError::Read {
                        thread: 2,
                        source: ReadError::Malformed,
                    })
                }),
            ];
            assert!(matches!(
                join(handles),
                Err(ServeError::Panicked { thread: 1 })
            ));
        });
    }

    #[test]
    fn a_thread_that_panics_ends_the_session_with_its_index() {
        let (session, handled, _kernel) = session(&[request(opcode::LOOKUP, 1, 2, &[b"a\0"])]);
        let (stop, _running) = crate::stop().expect("a stop");
        let served = session.serve(NonZeroUsize::MIN, &stop, |_| -> Result<(), io::Error> {
            panic!("the code before the first read panics")
        });
        assert!(matches!(served, Err(ServeError::Panicked { thread: 0 })));
        assert!(handled.lock().expect("not poisoned").is_empty());
    }
}
