//! The server is a real process, because an in-process server cannot be killed
//! and a clean stop proves nothing about crash consistency.
//!
//! The servers come from a launcher started through `voidport_spawn`, whose
//! descriptor table contains no descriptor on a mount, so starting a server
//! makes no mount of the harness busy.
//!
//! The data address survives a restart: it is a unix path or a vsock port,
//! because a tcp listener on port 0 comes back on a different port.
//!
//! The readiness socket is read the way the suites read it, through
//! `voidport_test_host`.

use std::io::{self, BufRead as _, BufReader, Write as _};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use rustix::event::{PollFd, PollFlags, poll};
use rustix::io::{Errno, retry_on_intr};
use rustix::process::{Pid, Signal};
use voidport::url::MountUrl;
use voidport_spawn::{Program, Stream};
use voidport_test_host::{
    Pidfd, ReadinessSocket, Startup, TempDir, children_of, only_child, readable,
    try_kill_with_children,
};

use crate::connections::Connections;
use crate::resource::ServerPid;
use crate::wire;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    Graceful,
    Hard,
}

impl Stop {
    #[must_use]
    fn signal(self) -> Signal {
        match self {
            Self::Graceful => Signal::TERM,
            Self::Hard => Signal::KILL,
        }
    }

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Graceful => "graceful",
            Self::Hard => "hard",
        }
    }
}

#[derive(Debug)]
pub struct Supervisor {
    state: PathBuf,
    control: PathBuf,
    ready: MountUrl,
    pid: ServerPid,
    /// Held across a whole stop and a whole start, so the two cannot
    /// interleave.
    launcher: Mutex<Launcher>,
    /// Shared with the launcher, so an abort reaches the server while a stop
    /// or a start holds the launcher.
    launched: Arc<Mutex<Launched>>,
    /// The handshake that tells whether a started server serves, which an
    /// abort ends.
    handshakes: Arc<Connections>,
    /// Held shared by every worker performing a control-plane mutation, and
    /// exclusively by the restart arm while it takes the picture of the state
    /// file and signals. No other persist can happen in that window, so the
    /// bytes on disk after the signal are the bytes from before it or those
    /// published by the mutation of the restart arm.
    quiet: RwLock<()>,
    restarts: Mutex<Restarts>,
    _directory: TempDir,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Restarts {
    pub graceful: u64,
    pub hard: u64,
    /// Hard stops whose signal fell between the request and the reply of a
    /// control mutation, the interval of the persist of the server. A
    /// crash-consistency assertion that never met a persist asserts nothing.
    pub inside_mutation: u64,
}

impl Restarts {
    fn count(&mut self, stop: Stop) {
        match stop {
            Stop::Graceful => self.graceful += 1,
            Stop::Hard => self.hard += 1,
        }
    }
}

impl Supervisor {
    /// Call this before mounting anything: the launcher empties a copy of the
    /// descriptor table when it starts, so a launcher started after a mount is
    /// open closes its copies of the descriptors on that mount, and each close
    /// issues a `FLUSH` (see `voidport_spawn::start_launcher`).
    ///
    /// The supervisor shares `directory`, the directory the server writes
    /// into, so the directory is removed only once the server has stopped. The
    /// socket the server reports readiness on lives there too.
    ///
    /// # Errors
    ///
    /// Returns why the launcher or the server cannot be started, or the server
    /// exits before it reports readiness or fails its first handshake.
    pub fn start(
        binary: &Path,
        directory: &TempDir,
        state: &Path,
        control: &Path,
        ready: &MountUrl,
        log: &Path,
    ) -> anyhow::Result<Self> {
        let readiness = directory.join(&format!("voidport-torture-{}.notify", std::process::id()));
        let launcher = Launcher::start(binary, state, control, log, readiness)?;
        let supervisor = Self::with_launcher(launcher, directory, state, control, ready);
        supervisor.start_again()?;
        Ok(supervisor)
    }

    /// A supervisor of `launcher` that has started no server yet.
    fn with_launcher(
        launcher: Launcher,
        directory: &TempDir,
        state: &Path,
        control: &Path,
        ready: &MountUrl,
    ) -> Self {
        Self {
            state: state.to_path_buf(),
            control: control.to_path_buf(),
            ready: ready.clone(),
            pid: ServerPid::default(),
            launched: Arc::clone(&launcher.launched),
            launcher: Mutex::new(launcher),
            handshakes: Arc::new(Connections::default()),
            quiet: RwLock::new(()),
            restarts: Mutex::new(Restarts::default()),
            _directory: directory.clone(),
        }
    }

    #[must_use]
    pub fn state_file(&self) -> &Path {
        &self.state
    }

    #[must_use]
    pub fn control_socket(&self) -> &Path {
        &self.control
    }

    #[must_use]
    pub fn pid(&self) -> ServerPid {
        self.pid.clone()
    }

    #[must_use]
    pub fn restarts(&self) -> Restarts {
        *lock(&self.restarts)
    }

    pub fn note_stop_inside_mutation(&self) {
        lock(&self.restarts).inside_mutation += 1;
    }

    pub fn mutating(&self) -> RwLockReadGuard<'_, ()> {
        self.quiet.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn quiesce(&self) -> RwLockWriteGuard<'_, ()> {
        self.quiet.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits for the process, not for a refused connection: a killed server
    /// leaves its unix socket file behind and a terminated one unlinks it. The
    /// launcher reports the exit once it has reaped the server, so the pid is
    /// not reused before the next start. A stop that did not take still has the
    /// server running, because forgetting it would leave the next start racing
    /// a server that still listens on the address.
    ///
    /// The signal is sent while the server is held, so an abort cannot kill
    /// the server in the middle of a hard stop. A server that was aborted, or
    /// has exited on its own, is only waited for, and only a signal that
    /// reached the server counts as a restart. A server that fails its
    /// graceful stop, as by a crash, has exited on its own as well.
    ///
    /// The stop returns once the serving process has exited too, which a
    /// first process that has exited leaves running on its own: a graceful
    /// stop waits for it, and only an abort ends that wait for one that never
    /// exits, while a hard stop kills it.
    ///
    /// # Errors
    ///
    /// Returns why the signal cannot be sent, the reports of the launcher
    /// cannot be polled, or the launcher ended before it reported the exit.
    pub fn stop(&self, stop: Stop) -> anyhow::Result<Stopped> {
        let mut launcher = self.lock_launcher();
        let running = lock(&self.launched);
        let Some(pid) = running.pid else {
            return Ok(Stopped::BySignal);
        };
        self.pid.clear();
        let delivery = if running.aborted {
            None
        } else {
            let delivery = launcher.signal_server(|| match stop {
                Stop::Graceful => {
                    rustix::process::kill_process(pid, stop.signal()).map(|()| Delivery::Delivered)
                }
                Stop::Hard => try_kill_with_children(pid).map(|killed| {
                    if killed {
                        Delivery::Delivered
                    } else {
                        Delivery::ServerGone
                    }
                }),
            })?;
            if delivery == Delivery::Delivered {
                lock(&self.restarts).count(stop);
            }
            Some(delivery)
        };
        drop(running);
        let exit = launcher.exited()?;
        match stop {
            Stop::Graceful => exit.orphan.wait_for_exit(),
            Stop::Hard => exit.orphan.kill(),
        }
        Ok(match delivery {
            None => Stopped::BySignal,
            Some(Delivery::ServerGone) => Stopped::OnItsOwn,
            Some(Delivery::Delivered) => match stop {
                Stop::Graceful if self.failed_graceful_exit(exit.status) => {
                    report_graceful_exit(exit.status);
                    Stopped::OnItsOwn
                }
                Stop::Graceful | Stop::Hard => Stopped::BySignal,
            },
        })
    }

    /// The status of a server killed by an abort tells nothing about its
    /// graceful stop.
    fn failed_graceful_exit(&self, status: i32) -> bool {
        status != 0 && !lock(&self.launched).aborted
    }

    /// Stops the server with a `SIGTERM` at the end of a run, which leaves the
    /// state file as the last mutation wrote it. A server that has not exited
    /// once `stalled` becomes readable is killed. A server that was aborted,
    /// or has exited on its own, is only waited for. A server that fails its
    /// `SIGTERM`, as by a crash, has exited on its own as well.
    ///
    /// The serving process, which a first process that has exited leaves
    /// running on its own, is waited for too, and killed where it has not
    /// exited once `stalled` becomes readable. It counts as a stalled server
    /// only after a `SIGTERM` reached the first process: one left by a first
    /// process that exited before its `SIGTERM` is killed with the exit of the
    /// server reported.
    ///
    /// # Errors
    ///
    /// Returns why a signal cannot be sent, the reports of the launcher
    /// cannot be polled, or the launcher ended before it reported the exit.
    pub fn shut_down(&self, stalled: impl AsFd) -> anyhow::Result<Shutdown> {
        let mut launcher = self.lock_launcher();
        let running = lock(&self.launched);
        let Some(pid) = running.pid else {
            return Ok(Shutdown::Stopped);
        };
        self.pid.clear();
        let signalled = !running.aborted;
        let delivery = if signalled {
            Some(launcher.signal_server(|| {
                rustix::process::kill_process(pid, Stop::Graceful.signal())
                    .map(|()| Delivery::Delivered)
            })?)
        } else {
            None
        };
        drop(running);
        let server_gone = delivery == Some(Delivery::ServerGone);
        let server_exited = server_gone || launcher.exits_before(&stalled)?;
        if !server_exited {
            lock(&self.launched).kill()?;
        }
        let exit = launcher.exited()?;
        let serving_exited = exit.orphan.exits_before(&stalled)?;
        let exited_before_stall = server_exited && serving_exited;
        Ok(if server_gone {
            Shutdown::Exited
        } else if !exited_before_stall {
            Shutdown::Killed
        } else if signalled && self.failed_graceful_exit(exit.status) {
            report_graceful_exit(exit.status);
            Shutdown::Exited
        } else {
            Shutdown::Stopped
        })
    }

    /// "Serves" is a completed handshake on the data URL, not a bound socket: a
    /// server that accepts and then rejects the hello is not one a mount can
    /// heal against. The server reports readiness once its listeners are bound,
    /// so one handshake after the report tells.
    ///
    /// # Errors
    ///
    /// Returns an error where a server is already running, the launcher cannot
    /// start one, it exits before it reports readiness, or it fails the
    /// handshake.
    pub fn start_again(&self) -> anyhow::Result<()> {
        let mut launcher = self.lock_launcher();
        anyhow::ensure!(
            lock(&self.launched).pid.is_none(),
            "a server is already running"
        );
        let pid = launcher.launch()?;
        wire::Session::handshake(&self.ready, &self.handshakes)?;
        // The probe samples the serving process, the only child of voidportd.
        let serving = only_child(pid).map_err(|found| {
            anyhow::anyhow!("expected 1 serving process under voidportd, found {found}")
        })?;
        self.pid
            .set(serving.pid().as_raw_nonzero().get().unsigned_abs());
        lock(&self.launched).serving = Some(Arc::new(serving));
        Ok(())
    }

    /// Ends the server for good, for a run that stalled: a stop, a start or a
    /// handshake that waits for the server returns, and no server starts
    /// again. The serving process is killed after the first process of
    /// voidportd, and the abort returns once it has exited.
    ///
    /// # Errors
    ///
    /// Returns why the first process of voidportd cannot be killed.
    pub fn abort(&self) -> rustix::io::Result<()> {
        self.handshakes.end_all();
        let mut launched = lock(&self.launched);
        launched.aborted = true;
        launched.kill()
    }

    /// Only the restart arm stops the server on purpose, so a server that has
    /// exited while nobody stopped it has crashed.
    ///
    /// # Errors
    ///
    /// Returns why the reports of the launcher cannot be polled.
    pub fn has_exited(&self) -> io::Result<bool> {
        self.lock_launcher().has_exited()
    }

    fn lock_launcher(&self) -> MutexGuard<'_, Launcher> {
        lock(&self.launcher)
    }
}

/// How the server ended at the end of a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shutdown {
    /// It exited cleanly on its `SIGTERM`, was aborted before, or was not
    /// running.
    Stopped,
    /// It, or its serving process, had not exited on its `SIGTERM` once the
    /// run judged it stalled, and was killed.
    Killed,
    /// It had exited on its own before its `SIGTERM`, or exited with a
    /// failure status on it.
    Exited,
}

/// How a stop at a restart found the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stopped {
    /// It exited on the signal of the stop, was aborted before, or was not
    /// running.
    BySignal,
    /// It had exited on its own before the signal, or exited with a failure
    /// status on the signal of a graceful stop.
    OnItsOwn,
}

/// Whether a signal meant for the server reached it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Delivery {
    Delivered,
    ServerGone,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn report_graceful_exit(status: i32) {
    eprintln!("voidport-torture: server exited with status {status} on graceful stop");
}

/// A server that has exited already is killed as well.
fn kill_server(pid: Pid) -> rustix::io::Result<()> {
    match rustix::process::kill_process(pid, Signal::KILL) {
        Err(Errno::SRCH) => Ok(()),
        killed => killed,
    }
}

/// The server the launcher started last.
#[derive(Debug, Default)]
struct Launched {
    /// A server is a background job of the shell, so killing the shell leaves
    /// it running under init with the data address and the lock of the state
    /// file. Its pid is therefore held until the exit is reported.
    pid: Option<Pid>,
    /// The serving process of that server, once its first handshake passed.
    /// Shared with the [`Orphan`] that ends it once the exit of the server is
    /// read, and forgotten once it has ended.
    serving: Option<Arc<Pidfd>>,
    /// Set by [`Supervisor::abort`]. A server started afterwards is killed at
    /// once.
    aborted: bool,
}

impl Launched {
    /// The first process of voidportd is killed before any of its children,
    /// so it starts no serving process after them, also where the serving
    /// process is not known yet, as during a start. A process that has exited
    /// has passed its children to another parent, so the children are listed
    /// before the kill as well as after it: the listing after the kill finds a
    /// child started between the two only while the first process has not
    /// exited yet. Neither process is stopped first, as
    /// [`try_kill_with_children`] stops them: a first process that is already
    /// exiting, as after a `SIGTERM` or a crash, never stops. Returns once
    /// every child found has exited.
    fn kill(&self) -> rustix::io::Result<()> {
        let listed_before = self.pid.map(children_of).unwrap_or_default();
        let killed = self.pid.map_or(Ok(()), kill_server);
        let listed_after = self.pid.map(children_of).unwrap_or_default();
        self.kill_serving();
        for child in listed_before.iter().chain(&listed_after) {
            child.kill();
        }
        killed
    }

    /// Returns once the serving process has exited.
    fn kill_serving(&self) {
        if let Some(serving) = &self.serving {
            serving.kill();
        }
    }
}

/// A server whose exit the launcher reported.
#[derive(Debug)]
struct ServerExit<'a> {
    status: i32,
    orphan: Orphan<'a>,
}

/// The serving process of a server whose exit was read. A first process that
/// has exited leaves its serving process running on its own, and its pid may
/// name another process by now, so the serving process is ended through its
/// pidfd only. It stays recorded in [`Launched`] until the orphan drops, so
/// an abort meanwhile still kills it, and the drop kills it where it has not
/// exited and forgets it. The orphan borrows the launcher, so no server
/// starts before it has dropped.
#[derive(Debug)]
struct Orphan<'a> {
    launched: &'a Mutex<Launched>,
    serving: Option<Arc<Pidfd>>,
}

impl Orphan<'_> {
    /// Only an abort ends the wait for a serving process that never exits.
    fn wait_for_exit(self) {
        if let Some(serving) = &self.serving {
            serving.wait_for_exit();
        }
    }

    /// Returns once the serving process has exited.
    fn kill(self) {
        drop(self);
    }

    /// Waits until the serving process exits or `stalled` becomes readable,
    /// and returns whether the exit came first. Where both are ready, the
    /// exit counts. A serving process that has not exited is killed.
    fn exits_before(self, stalled: impl AsFd) -> io::Result<bool> {
        self.serving
            .as_deref()
            .map_or(Ok(true), |serving| first_readable(serving, stalled))
    }
}

impl Drop for Orphan<'_> {
    fn drop(&mut self) {
        if let Some(serving) = self.serving.take() {
            serving.kill();
        }
        lock(self.launched).serving = None;
    }
}

/// Waits until `first` or `second` becomes readable, and returns whether
/// `first` did. Where both are ready, `first` counts.
fn first_readable(first: impl AsFd, second: impl AsFd) -> io::Result<bool> {
    let mut events = [
        PollFd::new(&first, PollFlags::IN),
        PollFd::new(&second, PollFlags::IN),
    ];
    let ready = retry_on_intr(|| poll(&mut events, None))?;
    Ok(ready > 0 && !events[0].revents().is_empty())
}

/// What the launcher writes on its stdout, one JSON line each.
#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
enum LauncherReport {
    /// The process id of the server it started.
    Pid(i32),
    /// The exit status of that server, once the launcher has reaped it.
    Exit(i32),
}

#[derive(Debug)]
struct Launcher {
    shell: Child,
    /// One line written here starts one server.
    commands: ChildStdin,
    /// One report read back is the pid it started, and the next one its exit.
    reports: BufReader<ChildStdout>,
    readiness: ReadinessSocket,
    launched: Arc<Mutex<Launched>>,
}

/// The daemon binary and its three paths arrive as `$0` to `$3`, never
/// interpolated into the text, so no path is quoted into a script.
const LAUNCH: &str = "while IFS= read -r _command; do \
     \"$0\" --state \"$1\" --control-socket \"$2\" </dev/null >>\"$3\" 2>&1 & \
     printf '{\"pid\":%s}\\n' \"$!\"; \
     wait \"$!\"; \
     printf '{\"exit\":%s}\\n' \"$?\"; \
     done";

impl Launcher {
    fn start(
        daemon: &Path,
        state: &Path,
        control: &Path,
        log: &Path,
        readiness: PathBuf,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            daemon.exists(),
            "{} is missing: build the workspace first",
            daemon.display()
        );
        let readiness = ReadinessSocket::bind(readiness)?;
        let mut shell = Program::new("/bin/sh")
            .env("NOTIFY_SOCKET", readiness.path().as_os_str())
            .arg("-c")
            .arg(LAUNCH)
            .arg(daemon)
            .arg(state)
            .arg(control)
            .arg(log)
            .stdin(Stream::Piped)
            .stdout(Stream::Piped)
            .spawn()?;
        let commands = shell
            .stdin
            .take()
            .ok_or_else(|| anyhow::anyhow!("the launcher has no stdin"))?;
        let reports = BufReader::new(
            shell
                .stdout
                .take()
                .ok_or_else(|| anyhow::anyhow!("the launcher has no stdout"))?,
        );
        Ok(Self {
            shell,
            commands,
            reports,
            readiness,
            launched: Arc::default(),
        })
    }

    fn launch(&mut self) -> anyhow::Result<Pid> {
        let pid = self.spawn_server()?;
        // The launcher writes nothing more until the server exits, so a report
        // already read into the buffer, or a pipe that becomes readable, is the
        // exit.
        if !self.reports.buffer().is_empty()
            || self.readiness.wait(self.reports.get_ref())? == Startup::Exited
        {
            let status = self.exited()?.status;
            anyhow::bail!("server exited with status {status} before reporting readiness");
        }
        Ok(pid)
    }

    /// Starts a server without waiting for its readiness.
    fn spawn_server(&mut self) -> anyhow::Result<Pid> {
        writeln!(self.commands, "start")?;
        self.commands.flush()?;
        let LauncherReport::Pid(raw) = self.report()? else {
            anyhow::bail!("launcher reported server exit instead of started pid");
        };
        let pid =
            Pid::from_raw(raw).ok_or_else(|| anyhow::anyhow!("the launcher answered pid {raw}"))?;
        self.started(pid)?;
        Ok(pid)
    }

    /// A server started after an abort is killed at once, so the wait for its
    /// readiness ends.
    fn started(&self, pid: Pid) -> rustix::io::Result<()> {
        let mut launched = lock(&self.launched);
        launched.pid = Some(pid);
        if launched.aborted {
            launched.kill()?;
        }
        Ok(())
    }

    /// Returns the exit of the server once the launcher has reaped it. Its
    /// pid is forgotten, and its serving process is left to the returned
    /// [`Orphan`].
    fn exited(&mut self) -> anyhow::Result<ServerExit<'_>> {
        let LauncherReport::Exit(status) = self.report()? else {
            anyhow::bail!("launcher reported server start instead of exit");
        };
        let mut launched = lock(&self.launched);
        launched.pid = None;
        let serving = launched.serving.clone();
        drop(launched);
        Ok(ServerExit {
            status,
            orphan: Orphan {
                launched: &self.launched,
                serving,
            },
        })
    }

    /// The exit status of a killed server tells nothing. A server whose exit
    /// is reported is reaped, so its pid may name another process, and only
    /// the serving process, held by its pidfd, is killed then, also where the
    /// report cannot be read.
    fn kill_and_reap(&mut self) -> anyhow::Result<()> {
        match self.exit_reported() {
            Ok(true) => lock(&self.launched).kill_serving(),
            Ok(false) => {
                let killed = lock(&self.launched).kill();
                killed?;
            }
            Err(error) => {
                lock(&self.launched).kill_serving();
                return Err(error.into());
            }
        }
        self.exited().map(drop)
    }

    fn has_exited(&self) -> io::Result<bool> {
        Ok(lock(&self.launched).pid.is_none() || self.exit_reported()?)
    }

    /// The launcher writes nothing after the pid until the server exits.
    fn exit_reported(&self) -> io::Result<bool> {
        Ok(!self.reports.buffer().is_empty() || readable(self.reports.get_ref())?)
    }

    /// The launcher writes the exit report right after it reaps the server,
    /// and from the reap on the pid may name another process, so a server
    /// whose exit report is readable gets no signal. A signal that finds no
    /// process found a server reaped before its exit report arrived.
    fn signal_server(
        &self,
        send: impl FnOnce() -> Result<Delivery, Errno>,
    ) -> io::Result<Delivery> {
        if self.exit_reported()? {
            return Ok(Delivery::ServerGone);
        }
        match send() {
            Err(Errno::SRCH) => Ok(Delivery::ServerGone),
            outcome => outcome.map_err(io::Error::from),
        }
    }

    /// Waits until the launcher reports the exit of the server or `stalled`
    /// becomes readable, and returns whether the exit came first. Where both
    /// are ready, the exit counts.
    fn exits_before(&self, stalled: impl AsFd) -> io::Result<bool> {
        if !self.reports.buffer().is_empty() {
            return Ok(true);
        }
        first_readable(self.reports.get_ref(), stalled)
    }

    fn report(&mut self) -> anyhow::Result<LauncherReport> {
        let mut line = String::new();
        anyhow::ensure!(
            self.reports.read_line(&mut line)? > 0,
            "launcher exited without reporting status"
        );
        serde_json::from_str(&line)
            .map_err(|error| anyhow::anyhow!("invalid launcher report {line:?}: {error}"))
    }
}

impl Drop for Launcher {
    /// A run shuts its server down itself, so a server still running here
    /// belongs to a run that failed or panicked. It is killed, since it may
    /// never exit on a `SIGTERM`, and reaped before the shell goes.
    fn drop(&mut self) {
        let running = lock(&self.launched).pid.is_some();
        if running && let Err(error) = self.kill_and_reap() {
            eprintln!("voidport-torture: failed to stop server during cleanup: {error}");
        }
        // The shell is killed on purpose, so how it ended tells nothing.
        if let Err(error) = self.shell.kill().and_then(|()| self.shell.wait()) {
            eprintln!("voidport-torture: failed to stop launcher shell: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File, Permissions};
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::{TryLockError, mpsc};

    use rustix::event::{EventfdFlags, eventfd};
    use rustix::fs::{CWD, FileType, Mode, OFlags, mknodat, open};
    use rustix::process::{PidfdFlags, pidfd_open};
    use rustix::thread::gettid;
    use voidport_test_host::until_or_ended;

    use super::*;

    /// Ignores its `SIGTERM`, starts a child, and only then writes the pid of
    /// the child to its log.
    const SERVER_IGNORING_SIGTERM: &str = "#!/bin/sh
trap '' TERM
sleep infinity &
echo \"$!\"
wait
";

    /// Waits on the fifo it is given as its state file, and exits once the
    /// fifo is closed by its writer.
    const SERVER_EXITING_ON_RELEASE: &str = "#!/bin/sh
read -r release <\"$2\"
";

    /// Starts a child that outlives it, writes the pid of the child to its
    /// log, and then exits as [`SERVER_EXITING_ON_RELEASE`] does.
    const SERVER_LEAVING_ITS_CHILD_ON_RELEASE: &str = "#!/bin/sh
sleep infinity &
echo \"$!\"
read -r release <\"$2\"
";

    /// Starts a child that waits on the fifo `release` in the directory it is
    /// given as its control socket, and writes `released` to the file
    /// `released` there once a line arrives, and otherwise does as
    /// [`SERVER_LEAVING_ITS_CHILD_ON_RELEASE`]. A child that is killed, or
    /// finds the fifo closed without a line, writes nothing.
    const SERVER_LEAVING_ITS_WAITING_CHILD_ON_RELEASE: &str = "#!/bin/sh
{ read -r release && echo released >\"$4/released\"; } <\"$4/release\" &
echo \"$!\"
read -r release <\"$2\"
";

    /// Starts a child, writes the pid of the child to its log, and exits on
    /// its `SIGTERM`, which reaches the shell only and leaves the child
    /// running.
    const SERVER_LEAVING_ITS_CHILD_ON_SIGTERM: &str = "#!/bin/sh
sleep infinity &
echo \"$!\"
wait
";

    /// Exits on its `SIGTERM` with the status a shell gives a segfault, and
    /// writes to its log once it handles the `SIGTERM`.
    const SERVER_CRASHING_ON_SIGTERM: &str = "#!/bin/sh
trap 'kill \"$!\"; exit 139' TERM
sleep infinity &
echo handling
wait
";

    fn make_fifo(path: &Path) {
        mknodat(CWD, path, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0).expect("a fifo");
    }

    /// A supervisor whose launcher starts `server` as the server, with the
    /// given state file, control socket and log, and has started nothing yet.
    fn supervisor_of(
        directory: &TempDir,
        server: &str,
        state: &Path,
        control: &Path,
        log: &Path,
    ) -> Supervisor {
        let script = directory.join("server.sh");
        fs::write(&script, server).expect("the server script is written");
        fs::set_permissions(&script, Permissions::from_mode(0o700))
            .expect("the server script is executable");
        let readiness = directory.join("notify.sock");
        let launcher =
            Launcher::start(&script, state, control, log, readiness).expect("a launcher starts");
        let url = MountUrl::parse("voidport://127.0.0.1:1/@ns").expect("a url");
        Supervisor::with_launcher(launcher, directory, state, control, &url)
    }

    /// A supervisor whose server ran, was seen running, and then exited on
    /// its own, as [`release_server`] leaves it.
    fn supervisor_of_server_exited_on_its_own(directory: &TempDir) -> Supervisor {
        let release = directory.join("release.fifo");
        make_fifo(&release);
        let nothing = Path::new("/dev/null");
        let supervisor = supervisor_of(
            directory,
            SERVER_EXITING_ON_RELEASE,
            &release,
            nothing,
            nothing,
        );
        let started = supervisor
            .lock_launcher()
            .spawn_server()
            .expect("the server starts");
        release_server(&supervisor, &release, started);
        supervisor
    }

    /// Lets the server started as `started`, which waits on the fifo
    /// `release`, exit on its own. The exit report is written and not read
    /// yet, so the server is still recorded as started.
    fn release_server(supervisor: &Supervisor, release: &Path, started: Pid) {
        assert!(
            matches!(supervisor.has_exited(), Ok(false)),
            "the server waits on the fifo"
        );

        drop(
            File::options()
                .write(true)
                .open(release)
                .expect("the server opens the fifo"),
        );
        let launcher = supervisor.lock_launcher();
        let mut events = [PollFd::new(launcher.reports.get_ref(), PollFlags::IN)];
        let ready = retry_on_intr(|| poll(&mut events, None)).expect("the reports are polled");
        assert_eq!(ready, 1, "the launcher wrote a report");
        assert!(
            readable(launcher.reports.get_ref()).expect("the reports are polled"),
            "the exit report waits to be read"
        );
        drop(launcher);
        assert_eq!(
            lock(&supervisor.launched).pid,
            Some(started),
            "the exit report is not read yet"
        );
    }

    /// The first line the server writes to its log, the fifo `log`.
    fn first_log_line(log: &Path) -> String {
        let mut line = String::new();
        let read = BufReader::new(File::open(log).expect("the log opens"))
            .read_line(&mut line)
            .expect("the log is read");
        assert_ne!(read, 0, "the server wrote its log");
        line
    }

    /// The pid of the child the server reports as the first line of its log.
    fn logged_pid(log: &Path) -> Pid {
        let line = first_log_line(log);
        Pid::from_raw(line.trim().parse().expect("a pid")).expect("a valid pid")
    }

    /// A supervisor whose server runs and handles its `SIGTERM`. The log is a
    /// fifo, so the test learns when the handler is set.
    fn supervisor_of_server_crashing_on_sigterm(directory: &TempDir) -> Supervisor {
        let log = directory.join("server.log");
        make_fifo(&log);
        let nothing = Path::new("/dev/null");
        let supervisor = supervisor_of(
            directory,
            SERVER_CRASHING_ON_SIGTERM,
            nothing,
            nothing,
            &log,
        );
        let started = supervisor
            .lock_launcher()
            .spawn_server()
            .expect("the server starts");
        assert_eq!(lock(&supervisor.launched).pid, Some(started));
        assert_eq!(first_log_line(&log), "handling\n", "the handler is set");
        supervisor
    }

    #[test]
    fn a_server_crashing_on_a_graceful_stop_has_exited_on_its_own() {
        let directory = TempDir::new("torture-crashing-stop");
        let supervisor = supervisor_of_server_crashing_on_sigterm(&directory);

        assert_eq!(
            supervisor
                .stop(Stop::Graceful)
                .expect("the server is reaped"),
            Stopped::OnItsOwn
        );
        assert_eq!(
            lock(&supervisor.launched).pid,
            None,
            "the exit report was read"
        );
    }

    /// The stall descriptor never becomes readable, so the exit decides.
    #[test]
    fn a_server_crashing_on_its_shutdown_has_exited_on_its_own() {
        let directory = TempDir::new("torture-crashing-shutdown");
        let supervisor = supervisor_of_server_crashing_on_sigterm(&directory);

        let stalled = eventfd(0, EventfdFlags::CLOEXEC).expect("an eventfd");
        assert_eq!(
            supervisor
                .shut_down(&stalled)
                .expect("the server is reaped"),
            Shutdown::Exited
        );
        assert_eq!(
            lock(&supervisor.launched).pid,
            None,
            "the exit report was read"
        );
    }

    /// The stall descriptor never becomes readable, so a shutdown that
    /// signalled and waited would read the exit report as a stop.
    #[test]
    fn a_shutdown_after_the_server_exited_on_its_own_reports_the_exit() {
        let directory = TempDir::new("torture-exited-shutdown");
        let supervisor = supervisor_of_server_exited_on_its_own(&directory);
        assert!(matches!(supervisor.has_exited(), Ok(true)));

        let stalled = eventfd(0, EventfdFlags::CLOEXEC).expect("an eventfd");
        assert_eq!(
            supervisor
                .shut_down(&stalled)
                .expect("the server is reaped"),
            Shutdown::Exited
        );
        assert_eq!(
            lock(&supervisor.launched).pid,
            None,
            "the exit report was read"
        );
    }

    #[test]
    fn a_stop_after_the_server_exited_on_its_own_reaps_it_and_counts_no_restart() {
        let directory = TempDir::new("torture-exited-stop");
        let supervisor = supervisor_of_server_exited_on_its_own(&directory);

        assert_eq!(
            supervisor.stop(Stop::Hard).expect("the server is reaped"),
            Stopped::OnItsOwn
        );
        assert_eq!(
            lock(&supervisor.launched).pid,
            None,
            "the exit report was read"
        );
        assert_eq!(supervisor.restarts(), Restarts::default());
    }

    /// Starts the server of `supervisor`, which writes the pid of its only
    /// child to the fifo `log`, and records that child as its serving
    /// process, as a start records it. Returns the pid of the server and the
    /// pidfd of the child.
    fn start_with_serving_process(supervisor: &Supervisor, log: &Path) -> (Pid, OwnedFd) {
        let started = supervisor
            .lock_launcher()
            .spawn_server()
            .expect("the server starts");
        let child = logged_pid(log);
        let serving = only_child(started).expect("the server runs one child");
        assert_eq!(serving.pid(), child);
        let child = pidfd_open(child, PidfdFlags::empty()).expect("the child is open");
        lock(&supervisor.launched).serving = Some(Arc::new(serving));
        (started, child)
    }

    /// A supervisor whose server, `server`, started a child, which is
    /// recorded as its serving process as a start records it, and then
    /// exited on its own, as [`release_server`] leaves it. The child outlives
    /// the server, as a voidportd whose first process exits leaves its
    /// serving process. Returns the pidfd of the child too.
    fn supervisor_of_server_leaving_its_serving_process(
        directory: &TempDir,
        server: &str,
        control: &Path,
    ) -> (Supervisor, OwnedFd) {
        let release = directory.join("release.fifo");
        make_fifo(&release);
        let log = directory.join("server.log");
        make_fifo(&log);
        let supervisor = supervisor_of(directory, server, &release, control, &log);
        let (started, outliving) = start_with_serving_process(&supervisor, &log);
        release_server(&supervisor, &release, started);
        assert!(
            !readable(&outliving).expect("the child is polled"),
            "the serving process outlives the server"
        );
        (supervisor, outliving)
    }

    fn assert_server_forgotten(supervisor: &Supervisor) {
        let launched = lock(&supervisor.launched);
        assert_eq!(launched.pid, None, "the exit report was read");
        assert!(
            launched.serving.is_none(),
            "the serving process is forgotten"
        );
    }

    #[test]
    fn a_hard_stop_after_the_server_exited_on_its_own_kills_its_serving_process() {
        let directory = TempDir::new("torture-exited-serving-stop");
        let (supervisor, outliving) = supervisor_of_server_leaving_its_serving_process(
            &directory,
            SERVER_LEAVING_ITS_CHILD_ON_RELEASE,
            Path::new("/dev/null"),
        );

        assert_eq!(
            supervisor.stop(Stop::Hard).expect("the server is reaped"),
            Stopped::OnItsOwn
        );
        assert!(
            readable(&outliving).expect("the child is polled"),
            "the serving process has exited"
        );
        assert_server_forgotten(&supervisor);
        assert_eq!(supervisor.restarts(), Restarts::default());
    }

    /// What [`Launched`] records of the server.
    #[derive(Debug, PartialEq, Eq)]
    struct Recorded {
        pid: Option<Pid>,
        serving: bool,
    }

    /// What `launched` records, or `None` while another thread holds it.
    fn try_recorded(launched: &Mutex<Launched>) -> Option<Recorded> {
        let launched = match launched.try_lock() {
            Ok(launched) => launched,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return None,
        };
        Some(Recorded {
            pid: launched.pid,
            serving: launched.serving.is_some(),
        })
    }

    /// Whether the thread `thread` of the test process sleeps, as in a
    /// `poll`. A thread that has exited does not.
    fn sleeps(thread: Pid) -> bool {
        let stat = match fs::read_to_string(format!("/proc/self/task/{thread}/stat")) {
            Ok(stat) => stat,
            Err(error) => match Errno::from_io_error(&error) {
                Some(Errno::NOENT | Errno::SRCH) => return false,
                _ => panic!("the state of the thread {thread} cannot be read: {error}"),
            },
        };
        stat.rsplit(") ")
            .next()
            .is_some_and(|fields| fields.starts_with('S'))
    }

    /// Opens the fifo `path` for writing once the process `reader` has opened
    /// it for reading. The open does not block, so a reader that exits first
    /// fails the test instead of hanging it.
    fn open_fifo_read_by(path: &Path, reader: &OwnedFd) -> OwnedFd {
        let mut writer = None;
        assert!(
            until_or_ended(
                || readable(reader).expect("the reader is polled"),
                || match open(
                    path,
                    OFlags::WRONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                ) {
                    Ok(opened) => {
                        writer = Some(opened);
                        true
                    }
                    Err(Errno::NXIO) => false,
                    Err(error) => panic!("the fifo cannot be opened: {error}"),
                },
            ),
            "the reader exited before it opened the fifo"
        );
        writer.expect("the opened fifo is kept")
    }

    /// The stop reads the exit report, which is written already, and from
    /// then on sleeps only in its wait for the serving process, which waits
    /// for a line on a fifo the test holds open. The test looks at the stop
    /// once its thread sleeps: a stop that kills the serving process instead
    /// of waiting has sent the kill by then, so the serving process never
    /// writes its marker. The fifo belongs to the scope and is released
    /// before any assertion, so a failing test does not leave the stop
    /// waiting.
    #[test]
    fn a_graceful_stop_after_the_server_exited_on_its_own_waits_for_its_serving_process() {
        let directory = TempDir::new("torture-exited-serving-graceful-stop");
        let serving = directory.directory("serving");
        let release = serving.join("release");
        make_fifo(&release);
        let (supervisor, outliving) = supervisor_of_server_leaving_its_serving_process(
            &directory,
            SERVER_LEAVING_ITS_WAITING_CHILD_ON_RELEASE,
            &serving,
        );
        let writer = open_fifo_read_by(&release, &outliving);

        let stopped = std::thread::scope(|scope| {
            let (stopping_id_sender, stopping_id) = mpsc::channel();
            let supervisor = &supervisor;
            let stopping = scope.spawn(move || {
                stopping_id_sender
                    .send(gettid())
                    .expect("the test receives the id of the stopping thread");
                supervisor.stop(Stop::Graceful)
            });
            let stopping_id = stopping_id
                .recv()
                .expect("the stopping thread sends its id");
            let waits = until_or_ended(|| stopping.is_finished(), || sleeps(stopping_id));
            let recorded = try_recorded(&supervisor.launched);
            let finished = stopping.is_finished();
            let exited_while_waited_for = readable(&outliving);
            let released = rustix::io::write(&writer, b"\n");
            drop(writer);

            assert!(waits, "the stop waits for the serving process");
            assert!(!finished, "the stop returns only after the release");
            assert_eq!(
                recorded,
                Some(Recorded {
                    pid: None,
                    serving: true
                }),
                "while the stop waits, the exit report is read, the server is not held, and \
                 the serving process stays recorded for an abort"
            );
            assert!(
                matches!(exited_while_waited_for, Ok(false)),
                "the serving process runs until its release"
            );
            assert_eq!(released, Ok(1), "the serving process reads its release");
            stopping.join()
        });

        assert_eq!(
            stopped
                .expect("the stop does not panic")
                .expect("the server is reaped"),
            Stopped::OnItsOwn
        );
        assert!(
            readable(&outliving).expect("the child is polled"),
            "the serving process has exited"
        );
        assert_eq!(
            fs::read_to_string(serving.join("released")).ok().as_deref(),
            Some("released\n"),
            "the serving process exited on its release, not on a kill"
        );
        assert_server_forgotten(&supervisor);
        assert_eq!(supervisor.restarts(), Restarts::default());
    }

    /// The stall descriptor becomes readable only once the shutdown has read
    /// the exit report, so the `SIGTERM` ended the first process before the
    /// stall, and the serving process, which never exits by itself, decides.
    #[test]
    fn a_shutdown_whose_sigterm_ended_the_server_kills_a_serving_process_outlasting_the_stall() {
        let directory = TempDir::new("torture-sigterm-serving-shutdown");
        let log = directory.join("server.log");
        make_fifo(&log);
        let nothing = Path::new("/dev/null");
        let supervisor = supervisor_of(
            &directory,
            SERVER_LEAVING_ITS_CHILD_ON_SIGTERM,
            nothing,
            nothing,
            &log,
        );
        let (started, outliving) = start_with_serving_process(&supervisor, &log);
        assert_eq!(lock(&supervisor.launched).pid, Some(started));

        let parent = pidfd_open(started, PidfdFlags::empty()).expect("the server is open");
        let stalled = eventfd(0, EventfdFlags::CLOEXEC).expect("an eventfd");
        let stall = 1_u64.to_ne_bytes();
        let (exit_read, recorded, stall_written, shutdown) = std::thread::scope(|scope| {
            let (shutting_down_id_sender, shutting_down_id) = mpsc::channel();
            let supervisor_ref = &supervisor;
            let stalled_ref = &stalled;
            let shutting_down = scope.spawn(move || {
                shutting_down_id_sender
                    .send(gettid())
                    .expect("the test receives the id of the shutdown thread");
                supervisor_ref.shut_down(stalled_ref)
            });
            let shutting_down_id = shutting_down_id
                .recv()
                .expect("the shutdown thread sends its id");
            let exit_read = until_or_ended(
                || shutting_down.is_finished(),
                || {
                    readable(&parent).expect("the server is polled")
                        && sleeps(shutting_down_id)
                        && try_recorded(&supervisor.launched)
                            .is_none_or(|state| state.pid.is_none())
                },
            );
            let recorded = try_recorded(&supervisor.launched);
            let stall_written = rustix::io::write(&stalled, &stall);
            (exit_read, recorded, stall_written, shutting_down.join())
        });

        assert!(
            exit_read,
            "the shutdown read the exit report before the stall"
        );
        assert_eq!(
            recorded,
            Some(Recorded {
                pid: None,
                serving: true
            }),
            "after the exit report is read, the server is not held and the serving process stays \
             recorded"
        );
        assert_eq!(
            stall_written,
            Ok(stall.len()),
            "the run judges the server stalled"
        );
        assert_eq!(
            shutdown
                .expect("the shutdown does not panic")
                .expect("the server is ended"),
            Shutdown::Killed
        );
        assert!(
            readable(&outliving).expect("the child is polled"),
            "the serving process was killed"
        );
        assert_server_forgotten(&supervisor);
    }

    /// The stall descriptor is readable from the start and the serving
    /// process never exits by itself, so the stall decides. The first process
    /// exited before its `SIGTERM`, which is what the shutdown reports.
    #[test]
    fn a_shutdown_after_the_server_exited_on_its_own_kills_a_stalled_serving_process() {
        let directory = TempDir::new("torture-exited-serving-shutdown");
        let (supervisor, outliving) = supervisor_of_server_leaving_its_serving_process(
            &directory,
            SERVER_LEAVING_ITS_CHILD_ON_RELEASE,
            Path::new("/dev/null"),
        );

        let stalled = eventfd(1, EventfdFlags::CLOEXEC).expect("an eventfd");
        assert_eq!(
            supervisor
                .shut_down(&stalled)
                .expect("the server is reaped"),
            Shutdown::Exited
        );
        assert!(
            readable(&outliving).expect("the child is polled"),
            "the serving process was killed"
        );
        assert_server_forgotten(&supervisor);
    }

    /// The log is a fifo, so the test reads the pid of the child once the
    /// server ignores its `SIGTERM`. The stall descriptor is readable from the
    /// start, and the server never exits by itself, so the stall decides. The
    /// child was never recorded as serving, as during a start.
    #[test]
    fn a_server_that_outlasts_the_stall_is_killed_with_its_children() {
        let directory = TempDir::new("torture-shutdown");
        let log = directory.join("server.log");
        make_fifo(&log);
        let nothing = Path::new("/dev/null");
        let supervisor = supervisor_of(&directory, SERVER_IGNORING_SIGTERM, nothing, nothing, &log);

        let started = supervisor
            .lock_launcher()
            .spawn_server()
            .expect("the server starts");
        assert_eq!(lock(&supervisor.launched).pid, Some(started));
        let child = pidfd_open(logged_pid(&log), PidfdFlags::empty()).expect("the child is open");

        let stalled = eventfd(1, EventfdFlags::CLOEXEC).expect("an eventfd");
        assert_eq!(
            supervisor.shut_down(&stalled).expect("the server is ended"),
            Shutdown::Killed
        );
        assert_eq!(
            lock(&supervisor.launched).pid,
            None,
            "the launcher reported the exit"
        );
        assert!(
            readable(&child).expect("the child is polled"),
            "the child of the server has exited"
        );
    }

    #[test]
    fn the_two_stops_are_the_two_signals() {
        assert_eq!(Stop::Graceful.signal(), Signal::TERM);
        assert_eq!(Stop::Hard.signal(), Signal::KILL);
        assert_eq!(Stop::Graceful.name(), "graceful");
        assert_eq!(Stop::Hard.name(), "hard");
    }

    /// A shell given the options of the server refuses them and exits at once,
    /// without a readiness report.
    #[test]
    fn a_server_that_exits_before_it_reports_readiness_fails_its_start() {
        let directory = TempDir::new("torture-launcher");
        let nothing = Path::new("/dev/null");
        let mut launcher = Launcher::start(
            Path::new("/bin/sh"),
            nothing,
            nothing,
            nothing,
            directory.join("notify.sock"),
        )
        .expect("a launcher starts");

        let refused = launcher
            .launch()
            .expect_err("the server exits before it reports readiness");
        assert!(
            refused.to_string().contains("before reporting readiness"),
            "{refused:#}"
        );
        assert_eq!(lock(&launcher.launched).pid, None, "the exit was reported");
        assert!(matches!(launcher.has_exited(), Ok(true)));
    }

    #[test]
    fn a_missing_server_binary_is_reported_at_once() {
        let url = MountUrl::parse("voidport://127.0.0.1:1/@ns").expect("a url");
        let error = Supervisor::start(
            Path::new("/nonexistent/voidportd"),
            &TempDir::owned_elsewhere(Path::new("/nonexistent")),
            Path::new("/nonexistent/state.toml"),
            Path::new("/nonexistent/control.sock"),
            &url,
            Path::new("/dev/null"),
        )
        .expect_err("a server binary that is not there cannot be started");
        assert!(error.to_string().contains("is missing"), "{error:#}");
    }
}
