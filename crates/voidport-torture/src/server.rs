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
    launcher: Mutex<Launcher>,
    launched: Arc<Mutex<Launched>>,
    handshakes: Arc<Connections>,
    quiet: RwLock<()>,
    restarts: Mutex<Restarts>,
    _directory: TempDir,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Restarts {
    pub graceful: u64,
    pub hard: u64,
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

    fn failed_graceful_exit(&self, status: i32) -> bool {
        status != 0 && !lock(&self.launched).aborted
    }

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

    pub fn start_again(&self) -> anyhow::Result<()> {
        let mut launcher = self.lock_launcher();
        anyhow::ensure!(
            lock(&self.launched).pid.is_none(),
            "a server is already running"
        );
        let pid = launcher.launch()?;
        wire::Session::handshake(&self.ready, &self.handshakes)?;
        let serving = only_child(pid).map_err(|found| {
            anyhow::anyhow!("expected 1 serving process under voidportd, found {found}")
        })?;
        self.pid
            .set(serving.pid().as_raw_nonzero().get().unsigned_abs());
        lock(&self.launched).serving = Some(Arc::new(serving));
        Ok(())
    }

    pub fn abort(&self) -> rustix::io::Result<()> {
        self.handshakes.end_all();
        let mut launched = lock(&self.launched);
        launched.aborted = true;
        launched.kill()
    }

    pub fn has_exited(&self) -> io::Result<bool> {
        self.lock_launcher().has_exited()
    }

    fn lock_launcher(&self) -> MutexGuard<'_, Launcher> {
        lock(&self.launcher)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shutdown {
    Stopped,
    Killed,
    Exited,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stopped {
    BySignal,
    OnItsOwn,
}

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

fn kill_server(pid: Pid) -> rustix::io::Result<()> {
    match rustix::process::kill_process(pid, Signal::KILL) {
        Err(Errno::SRCH) => Ok(()),
        killed => killed,
    }
}

#[derive(Debug, Default)]
struct Launched {
    pid: Option<Pid>,
    serving: Option<Arc<Pidfd>>,
    aborted: bool,
}

impl Launched {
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

    fn kill_serving(&self) {
        if let Some(serving) = &self.serving {
            serving.kill();
        }
    }
}

#[derive(Debug)]
struct ServerExit<'a> {
    status: i32,
    orphan: Orphan<'a>,
}

#[derive(Debug)]
struct Orphan<'a> {
    launched: &'a Mutex<Launched>,
    serving: Option<Arc<Pidfd>>,
}

impl Orphan<'_> {
    fn wait_for_exit(self) {
        if let Some(serving) = &self.serving {
            serving.wait_for_exit();
        }
    }

    fn kill(self) {
        drop(self);
    }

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

fn first_readable(first: impl AsFd, second: impl AsFd) -> io::Result<bool> {
    let mut events = [
        PollFd::new(&first, PollFlags::IN),
        PollFd::new(&second, PollFlags::IN),
    ];
    let ready = retry_on_intr(|| poll(&mut events, None))?;
    Ok(ready > 0 && !events[0].revents().is_empty())
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
enum LauncherReport {
    Pid(i32),
    Exit(i32),
}

#[derive(Debug)]
struct Launcher {
    shell: Child,
    commands: ChildStdin,
    reports: BufReader<ChildStdout>,
    readiness: ReadinessSocket,
    launched: Arc<Mutex<Launched>>,
}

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
        if !self.reports.buffer().is_empty()
            || self.readiness.wait(self.reports.get_ref())? == Startup::Exited
        {
            let status = self.exited()?.status;
            anyhow::bail!("server exited with status {status} before reporting readiness");
        }
        Ok(pid)
    }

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

    fn started(&self, pid: Pid) -> rustix::io::Result<()> {
        let mut launched = lock(&self.launched);
        launched.pid = Some(pid);
        if launched.aborted {
            launched.kill()?;
        }
        Ok(())
    }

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

    fn exit_reported(&self) -> io::Result<bool> {
        Ok(!self.reports.buffer().is_empty() || readable(self.reports.get_ref())?)
    }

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
    fn drop(&mut self) {
        let running = lock(&self.launched).pid.is_some();
        if running && let Err(error) = self.kill_and_reap() {
            eprintln!("voidport-torture: failed to stop server during cleanup: {error}");
        }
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

    const SERVER_IGNORING_SIGTERM: &str = "#!/bin/sh
trap '' TERM
sleep infinity &
echo \"$!\"
wait
";

    const SERVER_EXITING_ON_RELEASE: &str = "#!/bin/sh
read -r release <\"$2\"
";

    const SERVER_LEAVING_ITS_CHILD_ON_RELEASE: &str = "#!/bin/sh
sleep infinity &
echo \"$!\"
read -r release <\"$2\"
";

    const SERVER_LEAVING_ITS_WAITING_CHILD_ON_RELEASE: &str = "#!/bin/sh
{ read -r release && echo released >\"$4/released\"; } <\"$4/release\" &
echo \"$!\"
read -r release <\"$2\"
";

    const SERVER_LEAVING_ITS_CHILD_ON_SIGTERM: &str = "#!/bin/sh
sleep infinity &
echo \"$!\"
wait
";

    const SERVER_CRASHING_ON_SIGTERM: &str = "#!/bin/sh
trap 'kill \"$!\"; exit 139' TERM
sleep infinity &
echo handling
wait
";

    fn make_fifo(path: &Path) {
        mknodat(CWD, path, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0).expect("a fifo");
    }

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

    fn first_log_line(log: &Path) -> String {
        let mut line = String::new();
        let read = BufReader::new(File::open(log).expect("the log opens"))
            .read_line(&mut line)
            .expect("the log is read");
        assert_ne!(read, 0, "the server wrote its log");
        line
    }

    fn logged_pid(log: &Path) -> Pid {
        let line = first_log_line(log);
        Pid::from_raw(line.trim().parse().expect("a pid")).expect("a valid pid")
    }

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

    #[derive(Debug, PartialEq, Eq)]
    struct Recorded {
        pid: Option<Pid>,
        serving: bool,
    }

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
