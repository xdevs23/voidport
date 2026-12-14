// SPDX-License-Identifier: GPL-3.0-only

use std::io;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::thread::JoinHandle;
use std::time::Duration;

use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with};
use voidport_control::Request;
use voidport_control::client::{Client, ClientError, Closer};
use voidport_inotify::eventfd::Wake;
use voidport_inotify::{
    AppearanceWatchError, ReconnectError, ReconnectWait, WaitError, WaitStep, Woken,
};

use super::Session;
use crate::event::{Correlation, Event, Failure, Fetch, Part, Retry, Shortage, describe};
use crate::model::{Mode, Outage};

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
    interface_log: PathBuf,
    answering: Stoppable,
    following: Stoppable,
    events: Option<Weak<Sender<Event>>>,
}

impl Worker {
    pub fn spawn(
        session: Session,
        mode: Mode,
        interface_log: &Path,
        events: Sender<Event>,
    ) -> Result<Self, WaitError> {
        let socket = session.socket().to_path_buf();
        let wait = ReconnectWait::new(&socket)?;
        let follow_wait = ReconnectWait::new(&socket)?;
        let following = Stoppable::spawn(Part::Following, Phase::Waiting, follow_wait.wake(), {
            let socket = socket.clone();
            let events = events.clone();
            move |stop| {
                follow_changes(&mut Dialer {
                    part: Part::Following,
                    socket,
                    wait: follow_wait,
                    events,
                    stop,
                });
            }
        });
        let (sender, commands) = channel();
        let phase = Phase::Connected(session.closer());
        let lent = Arc::new(events.clone());
        let lendable = Arc::downgrade(&lent);
        let answering = Stoppable::spawn(Part::Answering, phase, wait.wake(), move |stop| {
            run(Run {
                session,
                mode,
                commands,
                dialer: Dialer {
                    part: Part::Answering,
                    socket,
                    wait,
                    events,
                    stop,
                },
            });
            drop(lent);
        });
        Ok(Self {
            commands: Some(sender),
            interface_log: interface_log.to_path_buf(),
            answering,
            following,
            events: Some(lendable),
        })
    }

    #[must_use]
    pub fn events(&self) -> Option<Sender<Event>> {
        let lent = self.events.as_ref()?.upgrade()?;
        Some(Sender::clone(&lent))
    }

    pub fn send(&self, command: Command) {
        if let Some(commands) = &self.commands
            && commands.send(command).is_err()
        {
            tracing::debug!("dropped TUI command after worker thread exited");
        }
    }

    pub fn restart(&self) {
        self.answering.stop.restart();
        self.following.stop.restart();
    }

    pub fn stop(&mut self) -> Result<(), StopError> {
        self.commands = None;
        self.events = None;
        let answering = self.answering.stop(&self.interface_log);
        let following = self.following.stop(&self.interface_log);
        answering.and(following)
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if let Err(error) = self.stop() {
            eprintln!("{}", describe(&error));
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum StopError {
    #[error(
        "control request thread panicked; details logged to {}",
        interface_log.display()
    )]
    AnsweringPanicked { interface_log: PathBuf },
    #[error(
        "change notice thread panicked; details logged to {}",
        interface_log.display()
    )]
    FollowingPanicked { interface_log: PathBuf },
    #[error("cannot wake control request thread during shutdown")]
    AnsweringWake(#[source] Errno),
    #[error("cannot wake change notice thread during shutdown")]
    FollowingWake(#[source] Errno),
}

#[derive(Debug)]
struct Stoppable {
    part: Part,
    stop: Arc<Stop>,
    thread: Option<JoinHandle<()>>,
}

impl Stoppable {
    fn spawn(
        part: Part,
        phase: Phase,
        wake: Wake,
        body: impl FnOnce(Arc<Stop>) + Send + 'static,
    ) -> Self {
        let stop = Arc::new(Stop {
            phase: Mutex::new(phase),
            changed: Condvar::new(),
            wake,
        });
        let thread = std::thread::spawn({
            let stop = Arc::clone(&stop);
            move || body(stop)
        });
        Self {
            part,
            stop,
            thread: Some(thread),
        }
    }

    fn stop(&mut self, interface_log: &Path) -> Result<(), StopError> {
        let Some(thread) = self.thread.take() else {
            return Ok(());
        };
        let part = self.part;
        self.stop.trigger().map_err(|errno| match part {
            Part::Answering => StopError::AnsweringWake(errno),
            Part::Following => StopError::FollowingWake(errno),
        })?;
        let interface_log = interface_log.to_path_buf();
        thread.join().map_err(|_panic| match part {
            Part::Answering => StopError::AnsweringPanicked { interface_log },
            Part::Following => StopError::FollowingPanicked { interface_log },
        })
    }
}

#[derive(Debug)]
enum Phase {
    Connected(Closer),
    Waiting,
    Halted,
    Stopped,
}

#[derive(Debug)]
struct Stop {
    phase: Mutex<Phase>,
    changed: Condvar,
    wake: Wake,
}

impl Stop {
    fn trigger(&self) -> Result<(), Errno> {
        let previous = std::mem::replace(&mut *self.lock(), Phase::Stopped);
        self.changed.notify_all();
        self.wake.signal()?;
        if let Phase::Connected(closer) = previous
            && let Err(error) = closer.close()
            && error.kind() != io::ErrorKind::NotConnected
        {
            tracing::debug!(%error, "shutdown of control socket failed");
        }
        Ok(())
    }

    fn pause(&self, pause: Duration) -> bool {
        let (phase, _elapsed) = self
            .changed
            .wait_timeout_while(self.lock(), pause, |phase| !matches!(phase, Phase::Stopped))
            .unwrap_or_else(PoisonError::into_inner);
        !matches!(*phase, Phase::Stopped)
    }

    fn halt_after(&self, announce: impl FnOnce() -> bool) -> bool {
        if !self.enter(Phase::Halted) {
            return false;
        }
        if !announce() {
            return false;
        }
        let phase = self
            .changed
            .wait_while(self.lock(), |phase| matches!(phase, Phase::Halted))
            .unwrap_or_else(PoisonError::into_inner);
        !matches!(*phase, Phase::Stopped)
    }

    fn restart(&self) {
        let mut phase = self.lock();
        if matches!(*phase, Phase::Halted) {
            *phase = Phase::Waiting;
            self.changed.notify_all();
        }
    }

    fn enter(&self, next: Phase) -> bool {
        let mut phase = self.lock();
        if matches!(*phase, Phase::Stopped) {
            return false;
        }
        *phase = next;
        self.changed.notify_all();
        true
    }

    fn is_stopped(&self) -> bool {
        matches!(*self.lock(), Phase::Stopped)
    }

    fn lock(&self) -> MutexGuard<'_, Phase> {
        self.phase.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct Run {
    session: Session,
    mode: Mode,
    commands: Receiver<Command>,
    dialer: Dialer,
}

fn run(mut state: Run) {
    if !state.dialer.emit(Event::Connected) {
        return;
    }
    while let Some((cause, answered)) = serve(&mut state) {
        if answered {
            state.dialer.wait.lost();
        } else {
            state.dialer.backoff();
        }
        let mut outage = Outage::new(cause);
        if !state.dialer.emit(Event::Disconnected(outage.clone())) {
            return;
        }
        let mode = state.mode;
        let socket = state.session.socket();
        let dialed = state.dialer.dial(|events, setback| {
            match setback {
                Setback::Refused { error, widest } => {
                    outage.failed = outage.failed.saturating_add(1);
                    record_failed_dial(mode, socket, outage.failed, &error);
                    outage.cause = Arc::new(error);
                    outage.widest = widest;
                }
                Setback::Unwatched => outage.unwatched = true,
                Setback::Watched => outage.unwatched = false,
                Setback::Resumed => {}
                Setback::Restarted => outage = Outage::new(Arc::clone(&outage.cause)),
            }
            events.send(Event::Disconnected(outage.clone())).is_ok()
        });
        let Some(client) = dialed else {
            return;
        };
        state.session = Session::from(client);
        if !state.dialer.emit(Event::Connected) {
            return;
        }
    }
}

struct Answered {
    event: Event,
    replied: bool,
    disconnected: Option<Arc<ClientError>>,
}

fn serve(state: &mut Run) -> Option<(Arc<ClientError>, bool)> {
    let mut answered = false;
    while let Ok(command) = state.commands.recv() {
        let outcome = answer(&mut state.session, command);
        if outcome.replied {
            answered = true;
            state.dialer.wait.connected();
        }
        if state.dialer.stop.is_stopped() || !state.dialer.emit(outcome.event) {
            return None;
        }
        if let Some(cause) = outcome.disconnected {
            return Some((cause, answered));
        }
    }
    None
}

fn answer(session: &mut Session, command: Command) -> Answered {
    let request = match &command {
        Command::Fetch(fetch) => fetch.request(),
        Command::Mutate { request, .. } => request.clone(),
    };
    let (result, replied, disconnected) = match session.call(&request) {
        Ok(Ok(reply)) => (Ok(reply), true, None),
        Ok(Err(error)) => (Err(Failure::Rejected(error)), true, None),
        Err(error) if error.is_disconnect() => {
            tracing::warn!(
                socket = %session.socket().display(),
                error = &error as &(dyn std::error::Error + 'static),
                "lost control connection to voidportd; reconnecting"
            );
            let reason = describe(&error);
            (
                Err(Failure::Transport(reason)),
                false,
                Some(Arc::new(error)),
            )
        }
        Err(error) => (Err(Failure::Unexpected(describe(&error))), false, None),
    };
    let event = match command {
        Command::Fetch(fetch) => Event::Fetched { fetch, result },
        Command::Mutate { correlation, .. } => Event::Answered {
            correlation,
            result,
        },
    };
    Answered {
        event,
        replied,
        disconnected,
    }
}

fn record_failed_dial(mode: Mode, socket: &Path, tries: u64, error: &ClientError) {
    let socket = socket.display();
    let error = error as &(dyn std::error::Error + 'static);
    match mode {
        Mode::Attach => tracing::info!(
            %socket,
            tries,
            error,
            "control socket reconnect failed; retrying until voidportd is reachable"
        ),
        Mode::Serving => tracing::info!(
            %socket,
            tries,
            error,
            "control socket reconnect failed; retrying"
        ),
    }
}

enum Setback {
    Refused { error: ClientError, widest: bool },
    Unwatched,
    Watched,
    Resumed,
    Restarted,
}

struct Dialer {
    part: Part,
    socket: PathBuf,
    wait: ReconnectWait,
    events: Sender<Event>,
    stop: Arc<Stop>,
}

impl Dialer {
    fn emit(&self, event: Event) -> bool {
        self.events.send(event).is_ok()
    }

    fn backoff(&mut self) {
        if !self.wait.failed() {
            tracing::debug!(
                socket = %self.socket.display(),
                part = ?self.part,
                "reconnect pause reached maximum width"
            );
        }
    }

    fn dial(&mut self, mut setback: impl FnMut(&Sender<Event>, Setback) -> bool) -> Option<Client> {
        let mut failed_waits = 0_u64;
        let mut unwatched = false;
        loop {
            match self.wait.wait(&[]) {
                Ok(Woken::Dial) => {
                    if failed_waits > 0 {
                        failed_waits = 0;
                        if !setback(&self.events, Setback::Resumed) {
                            return None;
                        }
                    }
                    if unwatched && self.wait.is_watching() {
                        unwatched = false;
                        if !setback(&self.events, Setback::Watched) {
                            return None;
                        }
                    }
                }
                Ok(Woken::Signalled | Woken::Ready) => {
                    if self.stop.is_stopped() {
                        return None;
                    }
                    continue;
                }
                Err(ReconnectError::Appearance(error)) => {
                    unwatched = true;
                    record_unwatched(&self.socket, &error);
                    if !setback(&self.events, Setback::Unwatched) {
                        return None;
                    }
                    continue;
                }
                Err(ReconnectError::Wait(error)) => {
                    failed_waits = failed_waits.saturating_add(1);
                    match self.recover(error, failed_waits)? {
                        Recovered::Paused => {}
                        Recovered::Restarted => {
                            failed_waits = 0;
                            unwatched = false;
                            if !setback(&self.events, Setback::Restarted) {
                                return None;
                            }
                        }
                    }
                    continue;
                }
            }
            if self.stop.is_stopped() {
                return None;
            }
            match connect_nonblocking(&self.socket) {
                Ok(client) => {
                    if !self.stop.enter(Phase::Connected(client.closer())) {
                        return None;
                    }
                    return Some(client);
                }
                Err(error) => {
                    let widest = !self.wait.failed();
                    if !setback(&self.events, Setback::Refused { error, widest }) {
                        return None;
                    }
                }
            }
        }
    }

    fn recover(&mut self, error: WaitError, tries: u64) -> Option<Recovered> {
        let cause = Arc::new(error);
        let part = self.part;
        let socket = self.socket.display();
        let error = &*cause as &(dyn std::error::Error + 'static);
        let Some(shortage) = shortage_of(&cause) else {
            match part {
                Part::Answering => tracing::error!(
                    %socket,
                    error,
                    "control socket wait failed permanently; reconnect halted until manual refresh"
                ),
                Part::Following => tracing::error!(
                    %socket,
                    error,
                    "change notice wait failed permanently; live updates halted until manual refresh"
                ),
            }
            if !self
                .stop
                .halt_after(|| self.emit(Event::WaitStopped { part, cause }))
            {
                return None;
            }
            self.wait.restart();
            return Some(Recovered::Restarted);
        };
        match part {
            Part::Answering => tracing::info!(
                %socket,
                tries,
                error,
                "control socket wait hit memory shortage; retrying after pause"
            ),
            Part::Following => tracing::info!(
                %socket,
                tries,
                error,
                "change notice wait hit memory shortage; retrying after pause"
            ),
        }
        let drawn = self.wait.wait_failed();
        let retry = Retry {
            tries,
            cause,
            shortage,
            widest: !drawn.grew,
        };
        let paused = self.emit(Event::WaitRetrying { part, retry })
            && self.stop.pause(drawn.pause.duration());
        paused.then_some(Recovered::Paused)
    }
}

fn record_unwatched(socket: &Path, error: &AppearanceWatchError) {
    let shortage = Shortage::of_appearance_watch(error);
    let socket = socket.display();
    let error = error as &(dyn std::error::Error + 'static);
    match shortage {
        None => tracing::warn!(
            %socket,
            error,
            "cannot watch control socket directory; reconnecting via retry pauses"
        ),
        Some(Shortage::Memory) => tracing::warn!(
            %socket,
            error,
            "cannot watch control socket directory due to memory shortage; reconnecting via retry pauses"
        ),
        Some(Shortage::Instances) => tracing::warn!(
            %socket,
            error,
            "cannot watch control socket directory due to inotify instance or open file limit"
        ),
        Some(Shortage::Files) => tracing::warn!(
            %socket,
            error,
            "cannot watch control socket directory due to system open file limit"
        ),
        Some(Shortage::Watches) => tracing::warn!(
            %socket,
            error,
            "cannot watch control socket directory due to inotify watch limit or memory shortage"
        ),
    }
}

enum Recovered {
    Paused,
    Restarted,
}

fn shortage_of(error: &WaitError) -> Option<Shortage> {
    match error.step {
        WaitStep::Poll => Shortage::of_poll(error.source),
        WaitStep::CreateWake | WaitStep::ReadWake => None,
    }
}

fn connect_nonblocking(socket: &Path) -> Result<Client, ClientError> {
    let failed = |source: io::Error| ClientError::Connect {
        socket: socket.to_path_buf(),
        source,
    };
    let address = SocketAddrUnix::new(socket).map_err(|errno| failed(io::Error::from(errno)))?;
    let descriptor = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .map_err(|errno| failed(io::Error::from(errno)))?;
    connect(&descriptor, &address).map_err(|errno| failed(io::Error::from(errno)))?;
    let stream = UnixStream::from(descriptor);
    stream.set_nonblocking(false).map_err(failed)?;
    Client::from_stream(socket, stream)
}

fn follow_changes(dialer: &mut Dialer) {
    let refresh = |dialer: &Dialer| dialer.emit(Event::Refresh);
    let quietly = |_: &Sender<Event>, _: Setback| true;
    while let Some(client) = dialer.dial(quietly) {
        let failure = match client.subscribe() {
            Ok(mut subscription) => {
                dialer.wait.connected();
                if !dialer.emit(Event::Following) {
                    return;
                }
                loop {
                    match subscription.changed() {
                        Ok(()) if refresh(dialer) => {}
                        Ok(()) => return,
                        Err(ended) => break ended,
                    }
                }
            }
            Err(failure) => failure,
        };
        if dialer.stop.is_stopped() || !dialer.stop.enter(Phase::Waiting) {
            return;
        }
        if failure.is_disconnect() {
            dialer.backoff();
            if !refresh(dialer) {
                return;
            }
            continue;
        }
        if !not_following(dialer, failure, false) || !until_server_stops(dialer) {
            return;
        }
    }
}

fn until_server_stops(dialer: &mut Dialer) -> bool {
    if dialer.stop.is_stopped() {
        return false;
    }
    let Ok(client) = connect_nonblocking(&dialer.socket) else {
        dialer.backoff();
        return true;
    };
    if !dialer.stop.enter(Phase::Connected(client.closer())) {
        return false;
    }
    let closed = client.closed();
    if dialer.stop.is_stopped() || !dialer.stop.enter(Phase::Waiting) {
        return false;
    }
    match closed {
        Ok(()) => {
            dialer.backoff();
            true
        }
        Err(error) if error.is_disconnect() => {
            dialer.backoff();
            true
        }
        Err(error) => {
            if !dialer
                .stop
                .halt_after(|| not_following(dialer, error, true))
            {
                return false;
            }
            dialer.wait.restart();
            true
        }
    }
}

fn not_following(dialer: &Dialer, cause: ClientError, ended: bool) -> bool {
    let error = &cause as &(dyn std::error::Error + 'static);
    match &cause {
        ClientError::SubscribeRefused(_) => tracing::warn!(
            error,
            "server refused change subscription; press r for manual refresh until server restarts"
        ),
        ClientError::NoticeFailed(_) => tracing::warn!(
            error,
            "server ended change stream with error; press r for manual refresh until server restarts"
        ),
        ClientError::UnexpectedNotice(_) => tracing::warn!(
            error,
            "received out-of-order change notice; press r for manual refresh until server restarts"
        ),
        ClientError::Malformed { .. } => tracing::warn!(
            error,
            "received unreadable change notice; press r for manual refresh until server restarts"
        ),
        ClientError::Unrequested { .. } => tracing::warn!(
            error,
            "server sent unexpected data on idle connection; press r to retry live updates"
        ),
        ClientError::Encode(_) => tracing::warn!(
            error,
            "failed to encode subscribe request; press r for manual refresh"
        ),
        _ => tracing::warn!(
            error,
            "change notices stopped unexpectedly; press r for manual refresh"
        ),
    }
    dialer.emit(Event::NotFollowing {
        cause: Arc::new(cause),
        ended,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::TryRecvError;

    use voidport_test_host::TempDir;

    use super::*;

    fn stop() -> Arc<Stop> {
        Arc::new(Stop {
            phase: Mutex::new(Phase::Waiting),
            changed: Condvar::new(),
            wake: Wake::new().expect("eventfd"),
        })
    }

    fn waiting(waits: fn(&Stop) -> bool) -> (Arc<Stop>, Receiver<bool>, JoinHandle<()>) {
        let stop = stop();
        let (returned, outcome) = channel();
        let thread = std::thread::spawn({
            let stop = Arc::clone(&stop);
            move || {
                returned
                    .send(waits(&stop))
                    .expect("test reads stop wait outcome");
            }
        });
        (stop, outcome, thread)
    }

    fn until_halted(stop: &Stop) {
        let phase = stop
            .changed
            .wait_while(stop.lock(), |phase| !matches!(phase, Phase::Halted))
            .unwrap_or_else(PoisonError::into_inner);
        assert!(matches!(*phase, Phase::Halted));
    }

    #[test]
    fn halted_thread_resumes_on_restart() {
        let (stop, outcome, thread) = waiting(|stop| stop.halt_after(|| true));
        until_halted(&stop);
        stop.restart();
        assert_eq!(outcome.recv(), Ok(true));
        thread.join().expect("wait thread finishes");
        assert!(matches!(*stop.lock(), Phase::Waiting));
    }

    #[test]
    fn restart_during_halt_announcement_is_not_lost() {
        let stop = stop();
        assert!(stop.halt_after(|| {
            stop.restart();
            true
        }));
        assert!(matches!(*stop.lock(), Phase::Waiting));
    }

    #[test]
    fn halted_thread_exits_on_stop() {
        let (stop, outcome, thread) = waiting(|stop| stop.halt_after(|| true));
        until_halted(&stop);
        assert_eq!(stop.trigger(), Ok(()));
        assert_eq!(outcome.recv(), Ok(false));
        thread.join().expect("wait thread finishes");
    }

    #[test]
    fn restart_ignores_non_halted_thread() {
        let stop = stop();
        stop.restart();
        assert!(matches!(*stop.lock(), Phase::Waiting));
        assert_eq!(stop.trigger(), Ok(()));
        assert!(!stop.halt_after(|| true));
    }

    #[test]
    fn stop_cancels_pause_immediately() {
        let (stop, outcome, thread) = waiting(|stop| stop.pause(Duration::MAX));
        assert!(matches!(outcome.try_recv(), Err(TryRecvError::Empty)));
        assert_eq!(stop.trigger(), Ok(()));
        assert_eq!(outcome.recv(), Ok(false));
        thread.join().expect("wait thread finishes");
    }

    #[test]
    fn zero_pause_completes_normally() {
        let (_stop, outcome, thread) = waiting(|stop| stop.pause(Duration::ZERO));
        assert_eq!(outcome.recv(), Ok(true));
        thread.join().expect("wait thread finishes");
    }

    #[test]
    fn panicked_worker_error_includes_log_path() {
        let mut panicking = Stoppable::spawn(
            Part::Following,
            Phase::Waiting,
            Wake::new().expect("eventfd"),
            |_| panic!("simulated panic"),
        );
        let error = panicking
            .stop(Path::new("/var/lib/voidport/tui.log"))
            .expect_err("panicked");
        assert!(
            matches!(error, StopError::FollowingPanicked { .. }),
            "{error}"
        );
        assert!(
            error.to_string().contains("/var/lib/voidport/tui.log"),
            "{error}"
        );
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Met {
        Refused,
        Unwatched,
        Watched,
        Resumed,
        Restarted,
    }

    #[test]
    fn unwatched_state_clears_when_later_dial_restores_watch() {
        let directory = TempDir::new("worker-watched-again");
        let blocker = directory.write("run", "");
        let socket = blocker.join("control.sock");
        let (events, _unread) = channel();
        let mut dialer = Dialer {
            part: Part::Answering,
            socket: socket.clone(),
            wait: ReconnectWait::new(&socket).expect("wake descriptor"),
            events,
            stop: stop(),
        };
        let mut met = Vec::new();
        let connected = dialer.dial(|_, setback| {
            met.push(match setback {
                Setback::Refused { .. } => Met::Refused,
                Setback::Unwatched => Met::Unwatched,
                Setback::Watched => Met::Watched,
                Setback::Resumed => Met::Resumed,
                Setback::Restarted => Met::Restarted,
            });
            if met == [Met::Unwatched, Met::Refused] {
                std::fs::remove_file(&blocker).expect("removes file");
                std::fs::create_dir(&blocker).expect("creates directory");
            }
            met.len() < 4
        });
        assert!(connected.is_none());
        assert_eq!(
            met,
            [Met::Unwatched, Met::Refused, Met::Watched, Met::Refused]
        );
    }

    #[test]
    fn only_poll_enomem_is_classified_as_transient_shortage() {
        let failure = |step, source| WaitError {
            path: PathBuf::from("/run/voidport/control.sock"),
            step,
            source,
        };
        assert_eq!(
            shortage_of(&failure(WaitStep::Poll, Errno::NOMEM)),
            Some(Shortage::Memory)
        );
        assert_eq!(shortage_of(&failure(WaitStep::Poll, Errno::INVAL)), None);
        assert_eq!(
            shortage_of(&failure(WaitStep::ReadWake, Errno::NOMEM)),
            None
        );
    }

    #[test]
    fn subscribe_dropped_before_confirmation_grows_backoff_instead_of_spinning() {
        let directory = TempDir::new("worker-drop-backoff");
        let socket = directory.join("control.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bindable socket");
        let server = std::thread::spawn(move || {
            for incoming in listener.incoming().take(3) {
                let stream = incoming.expect("connection");
                drop(stream);
            }
        });

        let (events, received) = channel();
        let wait = ReconnectWait::new(&socket).expect("wake descriptor");
        let stop = Arc::new(Stop {
            phase: Mutex::new(Phase::Waiting),
            changed: Condvar::new(),
            wake: wait.wake(),
        });
        let worker = std::thread::spawn({
            let socket = socket.clone();
            let stop = Arc::clone(&stop);
            move || {
                let mut dialer = Dialer {
                    part: Part::Following,
                    socket,
                    wait,
                    events,
                    stop,
                };
                follow_changes(&mut dialer);
                dialer.wait
            }
        });

        for _ in 0..3 {
            assert!(matches!(received.recv(), Ok(Event::Refresh)));
        }
        assert_eq!(stop.trigger(), Ok(()));
        let mut wait = worker.join().expect("follower exits");
        server.join().expect("fake server exits");
        let mut remaining_growths = 0_u32;
        while wait.failed() {
            remaining_growths += 1;
        }
        assert!(
            remaining_growths <= u16::BITS - 3,
            "expected backoff to advance across unanswered drops, remaining growths: {remaining_growths}"
        );
    }
}
