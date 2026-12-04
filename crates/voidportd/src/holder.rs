//! voidportd runs as two processes of one binary. The holder takes the lock of
//! the state file, binds every listening socket and has them open for its
//! whole life. Each serving process it starts is handed copies over a socket
//! pair and runs them, so a connection made while the serving process is gone
//! is queued on its socket.

use std::ffi::OsString;
use std::io;
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::PathBuf;
use std::pin::{Pin, pin};
use std::process::{Child, ExitStatus};

use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::task::{JoinError, JoinHandle};
use voidport_control::Listener;
use voidport_spawn::{Program, SpawnError, Stream, channel};

use crate::data::listener::{BoundSocket, ListenerError};
use crate::error::render;

mod bind_failure;
mod held;
mod message;
mod serving;
#[cfg(test)]
pub(crate) mod tests;

use held::HandOverStep;
pub use held::Held;
pub use message::PairError;
use message::{Answer, Outgoing, PairEnd, ToHolder};
pub use serving::{Handed, Holder, Ready, Serving, Stopped, serve};

/// Logged at WARN after a serving process that was ready ended unasked.
pub const UNEXPECTED_END: &str = "The process that handles requests ended unexpectedly. voidportd is restarting it now, and the listening addresses remain open. Clients connecting in the meantime will wait until request processing resumes. The cause is in the lines above.";

/// Logged at ERROR after a serving process ended unasked before it was ready,
/// or could not be started.
pub const END_BEFORE_READY: &str = "The process that handles requests ended before it was ready, so voidportd is stopping and closing its listening addresses. Clients will continue to wait and retry. Fix the cause shown in the lines above, then start voidportd again.";

/// The environment variable that systemd sets for its readiness socket
/// (`sd_notify(3)`). Only the holder reports readiness.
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
    /// A serving process ended before it was ready, and the holder did not
    /// ask it to.
    Failed,
}

/// Starts one serving process after another until `stop` resolves or one
/// ends before it was ready. `ready` runs once the first one is.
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

/// Answers a serving side that runs in this process on the other end of
/// `pair`, until `ended` resolves once that side has returned.
///
/// # Errors
///
/// [`PairError`] where `pair` cannot be watched.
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
    // Shutting the pair down ends the serving side as a kill ends a process.
    let end = |error| {
        tracing::error!("{}", render(&error));
        if let Err(error) = pair.shut_down() {
            tracing::error!("{}", render(&error));
        }
    };
    let _history = exchange(held, &pair, exited, pin!(stop), &mut None::<fn()>, end).await;
    Ok(())
}

/// Returns once the serving process has exited, with its status where it
/// could be read.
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
            tracing::error!("{}", render(&error));
            return (ServingHistory::default(), None);
        }
    };
    let exited = async { exited.readable().await.map(drop) };
    let end = |error| {
        tracing::error!("{}", render(&error));
        kill(&mut child);
    };
    let history = exchange(held, &pair, exited, stop, ready, end).await;
    // The exit event has arrived, so the wait ends at once.
    (history, reap(&mut child))
}

/// Answers the serving side on `pair` until `exited` resolves, and then reads
/// what is still queued. `end` stops that side after an error, and the
/// exchange then waits for `exited`.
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
    // The one message being sent. The pair is not read while it is unsent, so
    // a serving side that does not read its answers is held back by the pair
    // instead of growing what the holder keeps.
    let mut unsent: Option<Outgoing> = None;
    // One request at a time is answered, in the order of the requests, so the
    // pair is not read while a bind runs.
    let mut binding = None;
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
        // No serving process runs the listeners after this one, which closes
        // its copies once the stop begins. A connection made during its drain
        // is refused instead of queued unanswered. A hand-over that the stop
        // interrupts still hands every listener first, so the serving process
        // never finds one missing and asks to bind it again.
        if history.stop_asked && (hand_over == HandOverStep::Done || !talking) {
            held.close_listeners();
        }
        // A stop or a message that arrives together with the exit still
        // counts, so their branches come first.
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
            received = pair.receive::<ToHolder>(0), if talking && binding.is_none() && unsent.is_none() => match received {
                Ok(Some((message, _none_contained))) => match history.handle(held, ready, message) {
                    Ok(Handling::Answer(answer)) => {
                        unsent = Some(answer);
                        Ok(())
                    }
                    Ok(Handling::Bind(config)) => {
                        // A bind can wait on the file system, and the exit,
                        // the stop and the pair are followed meanwhile.
                        binding = Some(tokio::task::spawn_blocking(move || {
                            let bound = BoundSocket::bind(&config);
                            (config, bound)
                        }));
                        Ok(())
                    }
                    Ok(Handling::Done) => Ok(()),
                    Err(error) => Err(error),
                },
                Ok(None) => {
                    talking = false;
                    Ok(())
                }
                Err(error) => Err(error),
            },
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
    // Nothing persists a listener for a process that has ended, so a bind that
    // is still running is waited for and its socket closed.
    if let Some(task) = binding {
        drop(joined(task).await);
    }
    // The messages sent before the exit are still queued on the pair, and a
    // `Ready` among them decides whether the process is restarted.
    while talking {
        let drained = match pair.receive_queued::<ToHolder>(0) {
            // Nobody reads an answer any more, and nobody persists a bind.
            Ok(Some((message, _none_contained))) => history.handle(held, ready, message).map(drop),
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

type Binding = JoinHandle<(Listener, Result<BoundSocket, ListenerError>)>;

/// Pending while no bind runs.
async fn finished(binding: &mut Option<Binding>) -> (Listener, Result<BoundSocket, ListenerError>) {
    match binding {
        Some(task) => joined(task).await,
        None => std::future::pending().await,
    }
}

/// A panic of the task continues in the caller.
async fn joined<T>(task: impl Future<Output = Result<T, JoinError>>) -> T {
    task.await
        .unwrap_or_else(|failed| std::panic::resume_unwind(failed.into_panic()))
}

/// The message the holder sends without a request: the hand-over first, and
/// then `Stop` once it is owed.
fn next_unprompted(
    held: &Held,
    hand_over: &mut HandOverStep,
    stop_owed: &mut bool,
) -> Result<Option<Outgoing>, PairError> {
    if let Some(message) = held.hand_over(hand_over)? {
        return Ok(Some(message));
    }
    if std::mem::take(stop_owed) {
        return Outgoing::new(&Answer::Stop, []).map(Some);
    }
    Ok(None)
}

/// Pending while nothing is to be sent.
async fn send_unsent(pair: &PairEnd, unsent: Option<&Outgoing>) -> Result<(), PairError> {
    match unsent {
        Some(message) => pair.send(message).await,
        None => std::future::pending().await,
    }
}

/// What the holder records about a serving process that has ended.
#[derive(Clone, Copy, Debug, Default)]
struct ServingHistory {
    stop_asked: bool,
    ready: bool,
}

/// What is left to do for a message of the serving process.
#[derive(Debug)]
enum Handling {
    Done,
    Answer(Outgoing),
    Bind(Listener),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AfterExit {
    Restart,
    Fail,
    Stop,
}

impl ServingHistory {
    /// Records `message` and says what is left to do for it.
    fn handle(
        &mut self,
        held: &mut Held,
        ready: &mut Option<impl FnOnce()>,
        message: ToHolder,
    ) -> Result<Handling, PairError> {
        match message {
            ToHolder::Ready => {
                self.ready = true;
                if let Some(ready) = ready.take() {
                    ready();
                }
                Ok(Handling::Done)
            }
            ToHolder::Bind { .. } if self.stop_asked => {
                Outgoing::new(&Answer::Stopping, []).map(Handling::Answer)
            }
            ToHolder::Bind { config } => Ok(Handling::Bind(config)),
            ToHolder::Close { id } => held.close(id).map(Handling::Answer),
        }
    }

    /// The answer to a `Bind` whose socket is `bound`. A bind that finishes
    /// once the stop is asked is closed instead of held, so no listener opens
    /// while the serving process drains.
    fn answer_bound(
        self,
        held: &mut Held,
        config: Listener,
        bound: Result<BoundSocket, ListenerError>,
    ) -> Result<Outgoing, PairError> {
        if self.stop_asked {
            drop(bound);
            return Outgoing::new(&Answer::Stopping, []);
        }
        held.add(config, bound)
    }

    fn after_exit(self) -> AfterExit {
        match self {
            Self {
                stop_asked: true, ..
            } => AfterExit::Stop,
            Self { ready: true, .. } => AfterExit::Restart,
            Self { ready: false, .. } => AfterExit::Fail,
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
        // The holder detects the end of the pair only once every other copy of
        // the child's end is closed.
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
                // Without an exit event, the child cannot be followed, so it is
                // killed and reaped here.
                kill(&mut child);
                let _status_of_a_killed_child = reap(&mut child);
                Err(ServingError::Follow(error))
            }
        }
    }
}

fn kill(child: &mut Child) {
    if let Err(error) = child.kill() {
        tracing::error!("{}", render(&ServingError::End(error)));
    }
}

fn reap(child: &mut Child) -> Option<ExitStatus> {
    match child.wait() {
        Ok(status) => Some(status),
        Err(error) => {
            tracing::error!("{}", render(&ServingError::Reap(error)));
            None
        }
    }
}

#[derive(Debug, thiserror::Error)]
enum ServingError {
    #[error("the socket pair for the process that handles requests could not be created")]
    Pair(#[source] Errno),
    #[error("the exchange with the process that handles requests failed")]
    Exchange(#[source] PairError),
    #[error("the process that handles requests could not be started")]
    Spawn(#[source] SpawnError),
    #[error("the exit of the process that handles requests could not be watched")]
    Follow(#[source] io::Error),
    #[error("the process that handles requests could not be stopped")]
    End(#[source] io::Error),
    #[error("the exit status of the process that handles requests could not be read")]
    Reap(#[source] io::Error),
}

#[derive(Debug, thiserror::Error)]
pub enum HolderError {
    #[error(
        "the exchange with the holder process of voidportd failed; check the voidportd log and fix the cause, then restart voidportd and run the command again"
    )]
    Exchange(#[source] PairError),
    #[error("the holder process of voidportd ended before it handed over the sockets")]
    Ended,
    #[error(
        "the holder process of voidportd ended before it sent a reply; check the voidportd log and fix the cause, then start voidportd again and run the command again"
    )]
    Gone,
    #[error("the holder process of voidportd sent a message out of order")]
    OutOfOrder,
    #[error(
        "a message from the holder process of voidportd contained the wrong number of descriptors"
    )]
    Descriptors,
    #[error(
        "the bound address of a socket handed over by the holder process of voidportd could not be read"
    )]
    Adopt(#[source] ListenerError),
}
