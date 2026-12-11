// SPDX-License-Identifier: GPL-2.0

use kernel::prelude::*;
use kernel::sync::aref::ARef;
use kernel::sync::{new_condvar, new_mutex, Arc, CondVar, Mutex};
use kernel::task::Task;

use crate::dial_failure::DialErrnos;
use crate::thread::Thread;
use voidport_proto::error::FramingError;
use voidport_proto::frame::{FrameWriter, FRAME_HEADER_LEN};
use voidport_proto::ops::handshake::{HelloReply, Mutability, RemovedNames, TOKEN_LEN_MAX};
use voidport_session::handshake::{self, HandshakeError, Negotiated, RefusalErrnos};

use crate::network::{NetworkWatch, WatchError};
use crate::socket::{Endpoint, Network, Stream, Unconnected};
use crate::virtio::{Channel, Device, Next, ShmWindow, Tag, Wait};
use crate::wire::{read_header, read_rest, ReadError, ReadFrame, Source, LIMITS};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Server {
    Socket(Endpoint),
    Device(Tag),
}

pub enum Link {
    Stream(Stream),
    Channel(Channel),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dial {
    FamilyUnavailable,
    Connect(Error),
    Transport(Error),
    Refused(Error),
    Handshake(HandshakeError),
    TooLong,
    NoDevice,
}

impl Dial {
    pub fn errno(self) -> Error {
        match self {
            Self::FamilyUnavailable | Self::NoDevice => ENODEV,
            Self::Connect(error) | Self::Transport(error) | Self::Refused(error) => error,
            Self::Handshake(_) => crate::errno::eproto(),
            Self::TooLong => crate::errno::enametoolong(),
        }
    }

    pub fn failure(self) -> handshake::Failure {
        use handshake::Failure;
        let errnos = dial_errnos();
        match self {
            Self::Refused(error) => Failure::Refused(errnos.refusal(error)),
            Self::Handshake(error) => {
                error.failure(|status| errnos.refusal(Error::from_errno(status)))
            }
            Self::Connect(error) => errnos.connect_failure(error),
            Self::Transport(_) | Self::NoDevice => Failure::Transport,
            Self::FamilyUnavailable | Self::TooLong => Failure::Local,
        }
    }
}

fn dial_errnos() -> DialErrnos<Error> {
    DialErrnos {
        refusals: RefusalErrnos {
            intr: EINTR,
            again: EAGAIN,
            busy: EBUSY,
            nomem: ENOMEM,
            mfile: EMFILE,
            nfile: ENFILE,
        },
        econnrefused: crate::errno::econnrefused(),
        enoent: ENOENT,
    }
}

pub type Token = Arc<KVec<u8>>;

pub struct Dialed<Kept = Token> {
    pub link: Link,
    pub negotiated: Negotiated,
    pub token: Kept,
}

type Outcome<Kept = Token> = core::result::Result<Dialed<Kept>, Dial>;

#[derive(Clone, Copy)]
enum Hello<'a> {
    Open {
        namespace: &'a [u8],
        path: &'a [u8],
        mutability: Mutability,
    },
    Join {
        token: &'a [u8],
        mutability: Mutability,
    },
}

impl Hello<'_> {
    fn len(self) -> usize {
        match self {
            Self::Open {
                namespace, path, ..
            } => handshake::request_len(namespace, path),
            Self::Join { token, .. } => handshake::join_request_len(token),
        }
    }

    fn encode(self, buffer: &mut [u8]) -> core::result::Result<&[u8], handshake::TooLong> {
        match self {
            Self::Open {
                namespace,
                path,
                mutability,
            } => handshake::request(
                buffer,
                &LIMITS,
                namespace,
                path,
                RemovedNames::Ignored,
                mutability,
            ),
            Self::Join { token, .. } => handshake::join_request(buffer, &LIMITS, token),
        }
    }

    fn reply_len(self) -> usize {
        let token_len = match self {
            Self::Open { .. } => TOKEN_LEN_MAX,
            Self::Join { token, .. } => token.len(),
        };
        FrameWriter::response_len::<HelloReply>(token_len)
    }

    fn mutability(self) -> Mutability {
        match self {
            Self::Open { mutability, .. } | Self::Join { mutability, .. } => mutability,
        }
    }

    fn frame(self) -> core::result::Result<KVVec<u8>, Dial> {
        let mut request =
            KVVec::from_elem(0u8, self.len(), GFP_KERNEL).map_err(|_| Dial::Transport(ENOMEM))?;
        let len = self.encode(&mut request).map_err(|_| Dial::TooLong)?.len();
        request.truncate(len);
        Ok(request)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Availability {
    Open,
    Closed,
}

enum AttemptState<Kept> {
    Idle,
    Running,
    Joined,
    Complete(Outcome<Kept>),
    Cancelled(Option<Outcome<Kept>>),
}

impl<Kept> AttemptState<Kept> {
    fn complete(&self) -> bool {
        matches!(
            self,
            Self::Complete(_) | Self::Cancelled(Some(_)) | Self::Joined
        )
    }

    fn cancelled(&self) -> bool {
        matches!(self, Self::Cancelled(_))
    }

    fn finish(&mut self, result: Outcome<Kept>) {
        *self = if self.cancelled() {
            Self::Cancelled(Some(result))
        } else {
            Self::Complete(result)
        };
    }

    fn cancel(&mut self) {
        *self = match core::mem::replace(self, Self::Idle) {
            Self::Complete(result) => Self::Cancelled(Some(result)),
            cancelled @ Self::Cancelled(_) => cancelled,
            Self::Idle | Self::Running | Self::Joined => Self::Cancelled(None),
        };
    }

    fn take_result(&mut self) -> Option<Outcome<Kept>> {
        match core::mem::replace(self, Self::Joined) {
            Self::Complete(result) | Self::Cancelled(Some(result)) => Some(result),
            Self::Idle | Self::Running | Self::Cancelled(None) | Self::Joined => None,
        }
    }
}

struct Progress<Kept> {
    availability: Availability,
    state: AttemptState<Kept>,
    task: Option<ARef<Task>>,
}

impl<Kept> Progress<Kept> {
    fn begin(&mut self) -> Result {
        if self.availability == Availability::Closed {
            return Err(EIO);
        }
        self.state = AttemptState::Running;
        self.task = None;
        Ok(())
    }
}

#[pin_data]
struct Attempt<Kept> {
    #[pin]
    progress: Mutex<Progress<Kept>>,
    #[pin]
    changed: CondVar,
}

impl<Kept: Send + Unpin + 'static> Attempt<Kept> {
    fn new() -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                progress <- new_mutex!(Progress {
                    availability: Availability::Open,
                    state: AttemptState::Idle,
                    task: None,
                }, "voidport::attempt"),
                changed <- new_condvar!("voidport::attempt_changed"),
            }),
            GFP_KERNEL,
        )
    }

    fn close(&self) {
        self.progress.lock().availability = Availability::Closed;
        self.changed.notify_all();
    }

    fn cancel(&self) {
        let mut progress = self.progress.lock();
        progress.state.cancel();
        if !progress.state.complete() {
            if let Some(task) = &progress.task {
                Thread::signal(task);
            }
        }
        drop(progress);
        self.changed.notify_all();
    }

    fn run(
        self: &Arc<Self>,
        dial: impl FnOnce() -> Outcome<Kept> + Send + 'static,
    ) -> Outcome<Kept> {
        self.progress.lock().begin().map_err(Dial::Transport)?;
        let (worker, cancellation) = (self.clone(), self.clone());
        let thread = match Thread::spawn(
            c"voidport-hello",
            move || worker.work(dial),
            move || cancellation.cancel(),
        ) {
            Ok(thread) => thread,
            Err(error) => {
                self.progress.lock().state = AttemptState::Joined;
                self.changed.notify_all();
                return Err(Dial::Transport(error));
            }
        };
        let mut progress = self.progress.lock();
        let failure = loop {
            if progress.availability == Availability::Closed {
                break Some(EIO);
            }
            if progress.state.complete() {
                break None;
            }
            if self.changed.wait_interruptible(&mut progress) {
                break Some(ERESTARTSYS);
            }
        };
        drop(progress);
        thread.stop();
        let mut progress = self.progress.lock();
        progress.task = None;
        let result = progress.state.take_result();
        drop(progress);
        self.changed.notify_all();
        match failure {
            Some(error) => Err(Dial::Transport(error)),
            None => result.unwrap_or(Err(Dial::Transport(EIO))),
        }
    }

    fn work(&self, dial: impl FnOnce() -> Outcome<Kept>) {
        let _scope = crate::task::NoFsScope::enter();
        Thread::allow_cancel();
        {
            let mut progress = self.progress.lock();
            progress.task = Some(ARef::from(&**kernel::current!()));
            if progress.state.cancelled() || progress.availability == Availability::Closed {
                progress.state.finish(Err(Dial::Transport(EIO)));
                drop(progress);
                self.changed.notify_all();
                return;
            }
        }
        let result = dial();
        let mut progress = self.progress.lock();
        progress.state.finish(result);
        drop(progress);
        self.changed.notify_all();
    }
}

pub struct Dialer {
    network: Network,
    server: Server,
    namespace: KVec<u8>,
    path: KVec<u8>,
    mutability: Mutability,
    attempt: Arc<Attempt<Token>>,
}

impl Dialer {
    pub fn new(
        network: Network,
        server: Server,
        namespace: KVec<u8>,
        path: KVec<u8>,
        mutability: Mutability,
    ) -> Result<Arc<Self>> {
        Ok(Arc::new(
            Self {
                network,
                server,
                namespace,
                path,
                mutability,
                attempt: Attempt::new()?,
            },
            GFP_KERNEL,
        )?)
    }

    pub fn watch_network<F: Fn() + Sync + 'static>(
        &self,
        changed: F,
    ) -> core::result::Result<Option<Pin<KBox<NetworkWatch<'_, F>>>>, WatchError> {
        match self.server {
            Server::Socket(Endpoint::Tcp { .. }) => {
                KBox::try_pin_init(NetworkWatch::new(&self.network, changed), GFP_KERNEL).map(Some)
            }
            Server::Socket(Endpoint::Unix(_)) | Server::Device(_) => Ok(None),
        }
    }

    pub fn shm_window(&self) -> Option<Arc<ShmWindow>> {
        match self.server {
            Server::Device(tag) => Device::find(&tag)?.shm_window(),
            Server::Socket(_) => None,
        }
    }

    pub fn namespace(&self) -> &[u8] {
        &self.namespace
    }

    pub fn path(&self) -> &[u8] {
        &self.path
    }

    pub fn close(&self) {
        self.attempt.close();
    }

    pub fn dial(self: &Arc<Self>) -> Outcome {
        let owner = self.clone();
        self.attempt.run(move || {
            dial(
                &owner.network,
                &owner.server,
                Hello::Open {
                    namespace: &owner.namespace,
                    path: &owner.path,
                    mutability: owner.mutability,
                },
                |token| {
                    let mut kept = KVec::new();
                    kept.extend_from_slice(token, GFP_KERNEL)?;
                    Ok(Arc::new(kept, GFP_KERNEL)?)
                },
            )
        })
    }

    pub fn join(self: &Arc<Self>, token: &Token) -> Outcome<()> {
        let (owner, token) = (self.clone(), token.clone());
        Attempt::new().map_err(Dial::Transport)?.run(move || {
            dial(
                &owner.network,
                &owner.server,
                Hello::Join {
                    token: &token,
                    mutability: owner.mutability,
                },
                |_| Ok(()),
            )
        })
    }
}

fn dial<Kept>(
    network: &Network,
    server: &Server,
    hello: Hello<'_>,
    keep: impl FnOnce(&[u8]) -> Result<Kept>,
) -> Outcome<Kept> {
    match server {
        Server::Socket(endpoint) => dial_stream(network, endpoint, hello, keep),
        Server::Device(tag) => dial_device(tag, hello, keep),
    }
}

fn dial_stream<Kept>(
    network: &Network,
    endpoint: &Endpoint,
    hello: Hello<'_>,
    keep: impl FnOnce(&[u8]) -> Result<Kept>,
) -> Outcome<Kept> {
    let socket = Unconnected::open(network, endpoint).map_err(|error| {
        if error == crate::errno::eafnosupport() {
            Dial::FamilyUnavailable
        } else {
            Dial::Connect(error)
        }
    })?;
    let stream = socket.connect().map_err(Dial::Connect)?;
    stream
        .send_interruptibly(&hello.frame()?)
        .map_err(Dial::Transport)?;
    let (negotiated, token) = accept(&stream, hello.mutability(), keep)?;
    Ok(Dialed {
        link: Link::Stream(stream),
        negotiated,
        token,
    })
}

fn dial_device<Kept>(
    tag: &Tag,
    hello: Hello<'_>,
    keep: impl FnOnce(&[u8]) -> Result<Kept>,
) -> Outcome<Kept> {
    let device = Device::find(tag).ok_or(Dial::NoDevice)?;
    device.wait_reset().map_err(Dial::Transport)?;
    let channel = device.open().map_err(Dial::Transport)?;
    let chain = channel
        .frame(&hello.frame()?, hello.reply_len())
        .map_err(Dial::Transport)?;
    channel
        .room(chain.descriptors(), Wait::Interruptible)
        .and_then(|room| room.make_available(chain))
        .map_err(Dial::Transport)?;
    let Next::Returned(returned) = channel.next(Wait::Interruptible).map_err(Dial::Transport)?
    else {
        return Err(Dial::Transport(crate::errno::econnreset()));
    };
    let reply = returned.reply();
    let (negotiated, token) = accept(&reply, hello.mutability(), keep)?;
    let extra = returned.written() - reply.consumed();
    if extra != 0 {
        let fault = FramingError::TrailingBytes { extra };
        return Err(Dial::Handshake(HandshakeError::Malformed { fault }));
    }
    Ok(Dialed {
        link: Link::Channel(channel),
        negotiated,
        token,
    })
}

fn accept<Kept>(
    source: &impl Source,
    asked: Mutability,
    keep: impl FnOnce(&[u8]) -> Result<Kept>,
) -> core::result::Result<(Negotiated, Kept), Dial> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    if !read_header(source, &mut header).map_err(read_failure)? {
        return Err(Dial::Transport(crate::errno::econnreset()));
    }
    let mut reply = KVVec::new();
    reply
        .extend_from_slice(&header, GFP_KERNEL)
        .map_err(|_| Dial::Transport(ENOMEM))?;
    let mut have = FRAME_HEADER_LEN;
    let len = loop {
        match read_rest(source, &mut reply, have).map_err(read_failure)? {
            ReadFrame::Whole(len, _) => break len,
            ReadFrame::BufferTooSmall {
                declared,
                have: read,
            } => {
                reply
                    .resize(declared, 0, GFP_KERNEL)
                    .map_err(|_| Dial::Transport(ENOMEM))?;
                have = read;
            }
        }
    };
    let accepted = match handshake::session(&reply[..len], &LIMITS, asked) {
        Ok(accepted) => accepted,
        Err(HandshakeError::Refused { status }) => {
            return Err(Dial::Refused(Error::from_errno(status)))
        }
        Err(error) => return Err(Dial::Handshake(error)),
    };
    let token = keep(accepted.token).map_err(Dial::Transport)?;
    Ok((accepted.negotiated, token))
}

fn read_failure(error: ReadError) -> Dial {
    match error {
        ReadError::Transport(error) => Dial::Transport(error),
        ReadError::Framing(fault) => Dial::Handshake(HandshakeError::Malformed { fault }),
    }
}
