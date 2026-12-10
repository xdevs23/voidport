// SPDX-License-Identifier: AGPL-3.0-only

mod held;
pub mod message;
mod payload;
mod serving;

use std::ffi::OsString;
use std::future::Future;
use std::io;
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::PathBuf;
use std::pin::{Pin, pin};
use std::process::{Child, ExitStatus};

use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use thiserror::Error;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::task::{JoinError, JoinHandle};
use voidport_control::Listener;
use voidport_spawn::{Program, SpawnError, Stream, channel};

use crate::endpoint::{BoundSocket, ListenerError};

use held::HandOverStep;
pub use held::{Held, LockDescriptors};
use message::HOLDER_MESSAGE_DESCRIPTORS;
pub use message::{Answer, HandOver, Handing, Outgoing, PairEnd, PairError, ToHolder};
pub use serving::{Handed, Holder, Ready, Serving, Stopped, serve};

pub const UNEXPECTED_END: &str = "The process that handles requests ended unexpectedly. voidportd is restarting it while the listening addresses are kept open. Clients connecting in the meantime wait until request processing resumes. The cause is in the lines above.";

pub const END_BEFORE_READY: &str = "The process that handles requests ended before it was ready, so voidportd is stopping and closing the listening addresses. Clients will continue to wait and retry. Fix the cause shown in the lines above, then start voidportd again.";

const NOTIFY_SOCKET: &str = "NOTIFY_SOCKET";

#[derive(Debug)]
pub struct Launch<'fd> {
    pub program: PathBuf,
    pub arguments: Vec<OsString>,
    pub stderr: Stream<'fd>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    Stopped,
    Failed,
}

pub async fn hold(
    held: &mut Held,
    launch: &Launch<'_>,
    stop: impl Future<Output = ()>,
    ready: impl FnOnce(),
) -> Ended {
    let mut stop = pin!(stop);
    let mut ready = Some(ready);
    loop {
        let (history, status) = follow(held, launch, stop.as_mut(), &mut ready).await;
        let status = status.map(tracing::field::display);
        match history.after_exit() {
            AfterExit::Restart => tracing::warn!(status, "{UNEXPECTED_END}"),
            AfterExit::Fail => {
                tracing::error!(status, "{END_BEFORE_READY}");
                return Ended::Failed;
            }
            AfterExit::Stop => return Ended::Stopped,
        }
    }
}

/// # Errors
/// Returns [`PairError`] if `pair` cannot be registered with Tokio.
pub async fn hold_in_process(
    held: &mut Held,
    pair: OwnedFd,
    ended: impl Future<Output = ()>,
    stop: impl Future<Output = ()>,
) -> Result<(), PairError> {
    let pair = PairEnd::new(pair)?;
    let exited = async {
        ended.await;
        Ok(())
    };
    let end = |error: ServingError| {
        tracing::error!(%error, "in-process holder exchange error");
        if let Err(shut_err) = pair.shut_down() {
            tracing::error!(error = %shut_err, "failed to shut down holder pair");
        }
    };
    let history = exchange(held, &pair, exited, pin!(stop), &mut None::<fn()>, end).await;
    tracing::trace!(?history, "in-process holder exchange ended");
    Ok(())
}

async fn follow(
    held: &mut Held,
    launch: &Launch<'_>,
    stop: Pin<&mut impl Future<Output = ()>>,
    ready: &mut Option<impl FnOnce()>,
) -> (ServingHistory, Option<ExitStatus>) {
    let ServingProcess {
        mut child,
        exited,
        pair,
    } = match ServingProcess::start(launch) {
        Ok(process) => process,
        Err(error) => {
            tracing::error!(%error, "failed to start serving process");
            return (ServingHistory::default(), None);
        }
    };
    let exited = async { exited.readable().await.map(drop) };
    let end = |error: ServingError| {
        tracing::error!(%error, "terminating serving process");
        kill(&mut child);
    };
    let history = exchange(held, &pair, exited, stop, ready, end).await;
    (history, reap(&mut child))
}

async fn exchange(
    held: &mut Held,
    pair: &PairEnd,
    exited: impl Future<Output = io::Result<()>>,
    mut stop: Pin<&mut impl Future<Output = ()>>,
    ready: &mut Option<impl FnOnce()>,
    mut end: impl FnMut(ServingError),
) -> ServingHistory {
    let mut history = ServingHistory::default();
    let mut exited = pin!(exited);
    let mut hand_over = HandOverStep::default();
    let mut stop_owed = false;
    let mut talking = true;
    let mut unsent: Option<message::Outgoing> = None;
    let mut binding: Option<Binding> = None;

    loop {
        if talking && unsent.is_none() {
            match next_unprompted(held, &mut hand_over, &mut stop_owed) {
                Ok(next) => unsent = next,
                Err(error) => {
                    end(ServingError::Exchange(error));
                    talking = false;
                }
            }
        }
        if history.stop_asked && (hand_over == HandOverStep::Done || !talking) {
            held.close_listeners();
        }
        let handled = tokio::select! {
            biased;
            () = stop.as_mut(), if !history.stop_asked => {
                history.stop_asked = true;
                stop_owed = true;
                Ok(())
            }
            (config, bound) = finished(&mut binding), if unsent.is_none() => {
                binding = None;
                history.answer_bound(held, config, bound).map(|answer| unsent = Some(answer))
            }
            received = pair.receive::<ToHolder>(HOLDER_MESSAGE_DESCRIPTORS), if talking && binding.is_none() && unsent.is_none() => {
                handle_received(received, &mut history, held, ready, &mut unsent, &mut binding, &mut talking)
            }
            sent = send_unsent(pair, unsent.as_ref()), if talking => sent.map(|()| unsent = None),
            exited = exited.as_mut() => {
                if let Err(error) = exited {
                    end(ServingError::Follow(error));
                }
                break;
            }
        };
        if let Err(error) = handled {
            end(ServingError::Exchange(error));
            talking = false;
        }
    }

    if let Some(task) = binding {
        drop(joined(task).await);
    }
    while talking {
        let drained = match pair.receive_queued::<ToHolder>(HOLDER_MESSAGE_DESCRIPTORS) {
            Ok(Some((message, descriptors))) => {
                if descriptors.is_empty() {
                    history.handle(held, ready, message).map(drop)
                } else {
                    Err(PairError::UnexpectedDescriptors)
                }
            }
            Ok(None) => break,
            Err(error) => Err(error),
        };
        if let Err(error) = drained {
            end(ServingError::Exchange(error));
            talking = false;
        }
    }
    history
}

fn handle_received(
    received: Result<Option<(ToHolder, Vec<OwnedFd>)>, PairError>,
    history: &mut ServingHistory,
    held: &mut Held,
    ready: &mut Option<impl FnOnce()>,
    unsent: &mut Option<message::Outgoing>,
    binding: &mut Option<Binding>,
    talking: &mut bool,
) -> Result<(), PairError> {
    match received {
        Ok(Some((message, descriptors))) => {
            if !descriptors.is_empty() {
                return Err(PairError::UnexpectedDescriptors);
            }
            match history.handle(held, ready, message)? {
                Handling::Answer(answer) => *unsent = Some(answer),
                Handling::Bind(config) => {
                    *binding = Some(tokio::task::spawn_blocking(move || {
                        let bound = BoundSocket::bind(&config);
                        (config, bound)
                    }));
                }
                Handling::Done => {}
            }
            Ok(())
        }
        Ok(None) => {
            *talking = false;
            Ok(())
        }
        Err(error) => Err(error),
    }
}

type Binding = JoinHandle<(Listener, Result<BoundSocket, ListenerError>)>;

async fn finished(binding: &mut Option<Binding>) -> (Listener, Result<BoundSocket, ListenerError>) {
    match binding {
        Some(task) => joined(task).await,
        None => std::future::pending().await,
    }
}

async fn joined<T>(task: impl Future<Output = Result<T, JoinError>>) -> T {
    task.await
        .unwrap_or_else(|failed| std::panic::resume_unwind(failed.into_panic()))
}

fn next_unprompted(
    held: &Held,
    hand_over: &mut HandOverStep,
    stop_owed: &mut bool,
) -> Result<Option<message::Outgoing>, PairError> {
    if let Some(message) = held.hand_over(hand_over)? {
        return Ok(Some(message));
    }
    if std::mem::take(stop_owed) {
        return message::Outgoing::new(&Answer::Stop, []).map(Some);
    }
    Ok(None)
}

async fn send_unsent(pair: &PairEnd, unsent: Option<&message::Outgoing>) -> Result<(), PairError> {
    match unsent {
        Some(message) => pair.send(message).await,
        None => std::future::pending().await,
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct ServingHistory {
    stop_asked: bool,
    ready: bool,
}

enum Handling {
    Done,
    Answer(message::Outgoing),
    Bind(Listener),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AfterExit {
    Restart,
    Fail,
    Stop,
}

impl ServingHistory {
    fn handle(
        &mut self,
        held: &mut Held,
        ready: &mut Option<impl FnOnce()>,
        message: ToHolder,
    ) -> Result<Handling, PairError> {
        match message {
            ToHolder::Ready => {
                self.ready = true;
                if let Some(cb) = ready.take() {
                    cb();
                }
                Ok(Handling::Done)
            }
            ToHolder::Bind { .. } if self.stop_asked => {
                message::Outgoing::new(&Answer::Stopping, []).map(Handling::Answer)
            }
            ToHolder::Bind { config } => Ok(Handling::Bind(config)),
            ToHolder::Close { id } => held.close(id).map(Handling::Answer),
        }
    }

    fn answer_bound(
        self,
        held: &mut Held,
        config: Listener,
        bound: Result<BoundSocket, ListenerError>,
    ) -> Result<message::Outgoing, PairError> {
        if self.stop_asked {
            drop(bound);
            return message::Outgoing::new(&Answer::Stopping, []);
        }
        held.add(config, bound)
    }

    const fn after_exit(self) -> AfterExit {
        if self.stop_asked {
            AfterExit::Stop
        } else if self.ready {
            AfterExit::Restart
        } else {
            AfterExit::Fail
        }
    }
}

struct ServingProcess {
    child: Child,
    exited: AsyncFd<OwnedFd>,
    pair: PairEnd,
}

impl ServingProcess {
    fn start(launch: &Launch<'_>) -> Result<Self, ServingError> {
        let (ours, theirs) = channel::pair().map_err(ServingError::Pair)?;
        let pair = PairEnd::new(ours).map_err(ServingError::Exchange)?;
        let spawned = Program::new(&launch.program)
            .args(&launch.arguments)
            .stdin(Stream::Descriptor(theirs.as_fd()))
            .stdout(Stream::Null)
            .stderr(launch.stderr)
            .env_remove(NOTIFY_SOCKET)
            .spawn()
            .map_err(ServingError::Spawn);
        drop(theirs);
        let mut child = spawned?;
        let exited = pidfd_open(Pid::from_child(&child), PidfdFlags::empty())
            .map_err(io::Error::from)
            .and_then(|pidfd| AsyncFd::with_interest(pidfd, Interest::READABLE));
        match exited {
            Ok(exited) => Ok(Self {
                child,
                exited,
                pair,
            }),
            Err(error) => {
                kill(&mut child);
                if reap(&mut child).is_none() {
                    tracing::debug!("failed serving child exit status unavailable");
                }
                Err(ServingError::Follow(error))
            }
        }
    }
}

fn kill(child: &mut Child) {
    if let Err(error) = child.kill() {
        tracing::error!(%error, "failed to kill serving child");
    }
}

fn reap(child: &mut Child) -> Option<ExitStatus> {
    match child.wait() {
        Ok(status) => Some(status),
        Err(error) => {
            tracing::error!(%error, "failed to reap serving child");
            None
        }
    }
}

#[derive(Debug, Error)]
enum ServingError {
    #[error("the socket pair for the serving process could not be created")]
    Pair(#[source] Errno),
    #[error("the exchange with the serving process failed")]
    Exchange(#[source] PairError),
    #[error("the serving process could not be started")]
    Spawn(#[source] SpawnError),
    #[error("could not watch serving process exit")]
    Follow(#[source] io::Error),
}

#[derive(Debug, Error)]
pub enum HolderError {
    #[error("the exchange with the holder process failed")]
    Exchange(#[source] PairError),
    #[error("the holder process ended before it handed over the sockets")]
    Ended,
    #[error("the holder process ended before it sent a reply")]
    Gone,
    #[error("the holder process sent a message out of order")]
    OutOfOrder,
    #[error("holder process message had an unexpected descriptor count")]
    Descriptors,
    #[error("could not read the bound address for a socket handed over by the holder process")]
    Adopt(#[source] ListenerError),
}
