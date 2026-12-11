use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::sync::Arc;

use rustix::io::Errno;
use voidport_memory::{Attempt, Memory, Refused, Reserved};
use zerocopy::IntoBytes as _;
use zerocopy::byteorder::native_endian::{I64, U32, U64};

use crate::abi::{self, NotifyCode, opcode};
use crate::device::Device;
use crate::init::{self, Init, InitError, Limits, MissingCapabilities, Negotiated};
use crate::mount::{self, AutoUnmountCopy, MountError, MountOptions, UnmountError};
use crate::reply::{Reply, ReplyEmpty, ReplyInterrupt};
use crate::request::{self, Message, Operation, Refusal, Request};
use crate::stop::Stop;

pub trait Filesystem {
    fn handle(&self, request: Request, operation: Operation<'_>);
}

#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error(transparent)]
    Mount(#[from] MountError),
    #[error(transparent)]
    Init(InitError),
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

#[derive(Debug)]
pub struct Session<F> {
    device: Arc<Device>,
    negotiated: Negotiated,
    filesystem: F,
    memory: Arc<Memory>,
}

impl<F> Session<F> {
    pub fn mount(
        mountpoint: &Path,
        options: &MountOptions,
        memory: Arc<Memory>,
        negotiate: impl FnOnce(&mut Init) -> Result<F, MissingCapabilities>,
    ) -> Result<Self, StartError> {
        let limits = Limits::of_host();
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

    pub fn clone_connection(&self) -> io::Result<ClonedConnection> {
        Ok(ClonedConnection {
            connection: self.device.clone_connection()?.into(),
            auto_unmount: self.device.copy_auto_unmount()?,
        })
    }
}

#[derive(Debug)]
pub struct ClonedConnection {
    pub connection: OwnedFd,
    pub auto_unmount: Option<AutoUnmountCopy>,
}

impl<F: Filesystem> Session<F> {
    pub fn serve(self, stop: &Stop) -> Result<(), ReadError> {
        Dispatcher {
            filesystem: &self.filesystem,
            device: Arc::clone(&self.device),
            stop,
            read_size: init::read_size(self.negotiated.max_write),
            memory: &self.memory,
        }
        .run()
    }
}

struct Dispatcher<'a, F> {
    filesystem: &'a F,
    device: Arc<Device>,
    stop: &'a Stop,
    read_size: usize,
    memory: &'a Arc<Memory>,
}

impl<F: Filesystem> Dispatcher<'_, F> {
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
                let reply = ReplyInterrupt::new(Arc::clone(&self.device), message.unique());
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
    pub fn invalidate_pages(
        &self,
        node: u64,
        offset: u64,
        length: Option<u64>,
    ) -> Result<(), Errno> {
        let offset = i64::try_from(offset).map_err(|_| Errno::INVAL)?;
        let length = match length {
            None => 0,
            Some(0) => return self.invalidate_attributes(node),
            Some(length) => i64::try_from(length).map_err(|_| Errno::INVAL)?,
        };
        self.invalidate_inode(node, offset, length)
    }

    pub fn invalidate_attributes(&self, node: u64) -> Result<(), Errno> {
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

    pub fn invalidate_entry(&self, parent: u64, name: &[u8]) -> Result<(), Errno> {
        let notification = abi::NotifyInvalEntryOut {
            parent: U64::new(parent),
            namelen: U32::new(u32::try_from(name.len()).map_err(|_| Errno::NAMETOOLONG)?),
            flags: U32::ZERO,
        };
        let terminated = [name, &[0]].concat();
        match self.device.notify(
            NotifyCode::InvalEntry,
            [notification.as_bytes(), &terminated],
        ) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(error) => Err(error),
        }
    }

    pub fn resend(&self) -> Result<(), Errno> {
        self.device.notify(NotifyCode::Resend, [&[], &[]])
    }

    pub fn expire_names(&self) -> Result<(), Errno> {
        self.device.notify(NotifyCode::IncEpoch, [&[], &[]])
    }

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
    pub fn new(descriptor: OwnedFd, negotiated: Negotiated) -> io::Result<Self> {
        Ok(Self::over(Device::new(descriptor)?, negotiated))
    }

    fn over(device: Device, negotiated: Negotiated) -> Self {
        Self {
            device: Arc::new(device),
            negotiated,
        }
    }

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

    pub fn refuse_requests(
        &self,
        error: Errno,
        stop: &Stop,
        mut room: Reserved<u8>,
    ) -> Result<(), ReadError> {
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
    use std::thread;

    use voidport_test_alloc::{Allocations, Scope};
    use voidport_test_support::until_parked;
    use zerocopy::FromBytes as _;

    use super::*;
    use crate::device::tests::{answer, kernel};
    use crate::reply::ErrorReply as _;
    use crate::request::tests::{UNKNOWN_OPCODE, request};
    use crate::tests::ALLOC;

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
            device,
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
        voidport_test_host::alone_on_a_runtime(async || {
            let refused_size = init::read_size(4096);
            let memory = Memory::host();
            let refusal = ALLOC.refusal();
            let scope = refusal.scope();
            Scope::leave_current_thread();
            refusal.refuse(&[Allocations::bytes(refused_size).expect("a buffer length")]);
            let parked = thread::spawn({
                let memory = Arc::clone(&memory);
                move || {
                    scope.enlist_current_thread();
                    dispatch_with(
                        &[request(opcode::LOOKUP, 1, 6, &[b"a\0"])],
                        &memory,
                        refused_size,
                    )
                }
            });
            let parked_at_first = until_parked(&memory).await;
            let (recorded, ended, kernel_meanwhile) = dispatch_with(
                &[request(opcode::LOOKUP, 1, 8, &[b"b\0"])],
                &memory,
                init::read_size(8192),
            );
            let parked_meanwhile = memory.parked();

            refusal.lift();
            memory.wake();
            let woken = parked.join();
            assert_eq!(parked_at_first, 1, "the dispatch thread parks");
            assert!(ended.is_ok());
            assert_eq!(recorded, ["lookup 1 \"b\" by 1000"], "another thread reads");
            assert_eq!(
                header(&kernel_meanwhile).unique.get(),
                8,
                "answered meanwhile"
            );
            assert_eq!(parked_meanwhile, 1, "still parked");
            let (recorded, ended, kernel) = woken.expect("the thread does not panic");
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
    fn the_session_dispatches_on_the_thread_that_serves_it() {
        let (session, handled, _kernel) = session(&[
            request(opcode::LOOKUP, 1, 2, &[b"a\0"]),
            request(opcode::LOOKUP, 1, 4, &[b"b\0"]),
        ]);
        let (stop, _running) = crate::stop().expect("a stop");
        session.serve(&stop).expect("served");
        let serving = thread::current().id();
        assert_eq!(*handled.lock().expect("not poisoned"), [serving, serving]);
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
            let serving = scope.spawn(|| session.serve(&stop));
            drop(stopper);
            assert!(
                serving.join().expect("the session does not panic").is_ok(),
                "a stop ends the session without an error"
            );
        });
        assert!(handled.lock().expect("not poisoned").is_empty());
    }
}
