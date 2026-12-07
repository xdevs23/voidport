use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use voidport_control::Request;
use voidport_control::client::{ClientError, Closer};

use super::Session;
use crate::event::{Correlation, Event, Failure, Fetch};

pub(crate) const INITIAL_BACKOFF: Duration = Duration::from_millis(500);

pub(crate) const MAX_BACKOFF: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Backoff {
    pub initial: Duration,
    pub max: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Self {
            initial: INITIAL_BACKOFF,
            max: MAX_BACKOFF,
        }
    }
}

impl Backoff {
    fn next(self, previous: Option<Duration>) -> Duration {
        match previous {
            None => self.initial,
            Some(previous) => (previous * 2).min(self.max),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Fetch(Fetch),
    Mutate {
        correlation: Correlation,
        request: Request,
    },
}

#[derive(Debug)]
pub struct Worker {
    commands: Option<Sender<Command>>,
    stop: Arc<Stop>,
    thread: Option<JoinHandle<()>>,
}

impl Worker {
    #[must_use]
    pub fn spawn(session: Session, backoff: Backoff, events: Sender<Event>) -> Self {
        let socket = session.socket().to_path_buf();
        let (sender, commands) = channel();
        let stop = Arc::new(Stop::new(session.closer()));
        let thread = std::thread::spawn({
            let stop = Arc::clone(&stop);
            move || {
                run(Run {
                    session,
                    socket,
                    backoff,
                    commands,
                    events,
                    stop,
                });
            }
        });
        Self {
            commands: Some(sender),
            stop,
            thread: Some(thread),
        }
    }

    /// A command issued while the socket is down waits for the reconnection.
    pub fn send(&self, command: Command) {
        if let Some(commands) = &self.commands {
            let _worker_ended = commands.send(command);
        }
    }

    /// A thread inside a connect is left behind instead of joined, because only
    /// the listener or a signal ends a connect, and it returns without a trace
    /// once the connect does.
    ///
    /// # Errors
    ///
    /// The panic of the worker thread, whose message the panic hook printed.
    pub fn stop(&mut self) -> std::thread::Result<()> {
        self.commands = None;
        let joinable = self.stop.trigger();
        match self.thread.take() {
            Some(thread) if joinable => thread.join(),
            Some(_) | None => Ok(()),
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if self.stop().is_err() {
            eprintln!("the client worker thread of the interface panicked");
        }
    }
}

/// What [`Worker::stop`] has to end.
#[derive(Debug)]
enum Phase {
    Connected(Closer),
    Connecting,
    Waiting,
    Stopped,
}

/// A connection made after [`Stop::trigger`] is never served.
#[derive(Debug)]
struct Stop {
    phase: Mutex<Phase>,
    stopped: Condvar,
}

impl Stop {
    fn new(closer: Closer) -> Self {
        Self {
            phase: Mutex::new(Phase::Connected(closer)),
            stopped: Condvar::new(),
        }
    }

    /// Ends the call the worker waits on, and returns whether the worker thread
    /// then returns by itself, which it does unless it is inside a connect.
    fn trigger(&self) -> bool {
        let previous = std::mem::replace(&mut *self.lock(), Phase::Stopped);
        self.stopped.notify_all();
        match previous {
            Phase::Connected(closer) => {
                let _closed_by_the_server_already = closer.close();
                true
            }
            Phase::Connecting => false,
            Phase::Waiting | Phase::Stopped => true,
        }
    }

    /// False once the worker is stopped, and then the phase stays stopped.
    fn enter(&self, next: Phase) -> bool {
        let mut phase = self.lock();
        if matches!(*phase, Phase::Stopped) {
            return false;
        }
        *phase = next;
        true
    }

    fn is_stopped(&self) -> bool {
        matches!(*self.lock(), Phase::Stopped)
    }

    /// False when the worker was stopped during the nap.
    fn nap(&self, wait: Duration) -> bool {
        let phase = self
            .stopped
            .wait_timeout_while(self.lock(), wait, |phase| !matches!(phase, Phase::Stopped))
            .unwrap_or_else(PoisonError::into_inner)
            .0;
        !matches!(*phase, Phase::Stopped)
    }

    fn lock(&self) -> MutexGuard<'_, Phase> {
        self.phase.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct Run {
    session: Session,
    socket: PathBuf,
    backoff: Backoff,
    commands: Receiver<Command>,
    events: Sender<Event>,
    stop: Arc<Stop>,
}

impl Run {
    fn emit(&self, event: Event) -> bool {
        self.events.send(event).is_ok()
    }
}

fn run(mut state: Run) {
    if !state.emit(Event::Connected) {
        return;
    }
    loop {
        if !serve(&mut state) {
            return;
        }
        match reconnect(&state) {
            Some(session) => {
                state.session = session;
                if !state.emit(Event::Connected) {
                    return;
                }
            }
            None => return,
        }
    }
}

/// A call ended by [`Worker::stop`] is not reported, so a stopped worker emits
/// nothing more.
fn serve(state: &mut Run) -> bool {
    while let Ok(command) = state.commands.recv() {
        let (event, failure) = answer(&mut state.session, command);
        if state.stop.is_stopped() || !state.emit(event) {
            return false;
        }
        if let Some(failure) = failure {
            return state.emit(Event::Disconnected {
                reason: failure,
                attempt: 1,
            });
        }
    }
    false
}

/// A reply that this client cannot read, or a request it cannot encode, is a
/// fault of that one exchange: it is reported to the view and the connection
/// stays. Dropping a healthy connection would loop on reconnecting to the
/// server whose answers cannot be read.
fn answer(session: &mut Session, command: Command) -> (Event, Option<String>) {
    let request = match &command {
        Command::Fetch(fetch) => fetch.request(),
        Command::Mutate { request, .. } => request.clone(),
    };
    let (result, failure) = match session.call(&request) {
        Ok(Ok(reply)) => (Ok(reply), None),
        Ok(Err(error)) => (Err(Failure::Rejected(error)), None),
        Err(error) if error.is_disconnect() => {
            let reason = describe(&error);
            (Err(Failure::Transport(reason.clone())), Some(reason))
        }
        Err(error) => (Err(Failure::Unexpected(describe(&error))), None),
    };
    let event = match command {
        Command::Fetch(fetch) => Event::Fetched { fetch, result },
        Command::Mutate { correlation, .. } => Event::Answered {
            correlation,
            result,
        },
    };
    (event, failure)
}

fn reconnect(state: &Run) -> Option<Session> {
    let mut delay = None;
    let mut attempt = 1;
    loop {
        let wait = state.backoff.next(delay);
        delay = Some(wait);
        if !state.stop.nap(wait) || !state.stop.enter(Phase::Connecting) {
            return None;
        }
        let connected = Session::connect(&state.socket);
        let next = match &connected {
            Ok(session) => Phase::Connected(session.closer()),
            Err(_) => Phase::Waiting,
        };
        if !state.stop.enter(next) {
            return None;
        }
        match connected {
            Ok(session) => return Some(session),
            Err(error) => {
                attempt += 1;
                if !state.emit(Event::Disconnected {
                    reason: describe(&error),
                    attempt,
                }) {
                    return None;
                }
            }
        }
    }
}

fn describe(error: &ClientError) -> String {
    let mut message = error.to_string();
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    message
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_backoff_doubles_up_to_its_cap() {
        let backoff = Backoff::default();
        assert_eq!(backoff.next(None), INITIAL_BACKOFF);
        assert_eq!(backoff.next(Some(INITIAL_BACKOFF)), Duration::from_secs(1));
        assert_eq!(backoff.next(Some(Duration::from_secs(4))), MAX_BACKOFF);
        assert_eq!(backoff.next(Some(MAX_BACKOFF)), MAX_BACKOFF);
    }

    #[test]
    fn a_failure_is_described_with_its_whole_chain() {
        let error = ClientError::Connect {
            socket: PathBuf::from("/run/nope.sock"),
            source: std::io::Error::from(std::io::ErrorKind::NotFound),
        };
        let described = describe(&error);
        assert!(described.contains("/run/nope.sock"), "{described}");
        assert!(described.contains("not found"), "{described}");
    }
}
