use std::mem::ManuallyDrop;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::process::Child;

use procfs::process::{ProcState, Process, Task};
use procfs::{ProcError, ProcResult};

use rustix::event::{PollFd, PollFlags, poll};
use rustix::io::{Errno, retry_on_intr};
use rustix::process::{
    Pid, PidfdFlags, Signal, WaitId, WaitIdOptions, kill_process, pidfd_open, pidfd_send_signal,
    waitid,
};

use crate::wait::{assert_reached, until_or_ended};
use crate::{TempDir, cleanup_failed};

pub fn kill_and_reap(child: &mut Child) {
    if let Err(error) = child.kill().and_then(|()| child.wait()) {
        cleanup_failed(format_args!(
            "the process {} is not ended: {error}",
            child.id()
        ));
    }
}

/// A program the test started, killed if the test ends before it exits, so
/// that no mount a test leaves behind remains busy.
#[derive(Debug)]
pub struct KilledOnDrop {
    pub child: Child,
    reach: Reach,
}

#[derive(Debug)]
enum Reach {
    Program,
    /// The program writes into the directory and starts processes of its
    /// own. Each of them is killed and has exited before the directory is
    /// released.
    WithChildren {
        _directory: TempDir,
    },
}

impl KilledOnDrop {
    #[must_use]
    pub fn new(child: Child) -> Self {
        Self {
            child,
            reach: Reach::Program,
        }
    }

    /// For a program such as a server, which writes into `directory` and
    /// starts processes of its own.
    #[must_use]
    pub fn with_children(child: Child, directory: &TempDir) -> Self {
        Self {
            child,
            reach: Reach::WithChildren {
                _directory: directory.clone(),
            },
        }
    }
}

impl Drop for KilledOnDrop {
    fn drop(&mut self) {
        match self.reach {
            Reach::WithChildren { .. } if is_running(&self.child) => {
                let pid = Pid::from_child(&self.child);
                if let Err(error) = kill_with_children(pid) {
                    cleanup_failed(format_args!("the process {pid} is not killed: {error}"));
                }
                if let Err(error) = self.child.wait() {
                    cleanup_failed(format_args!("the process {pid} is not reaped: {error}"));
                }
            }
            _ => kill_and_reap(&mut self.child),
        }
    }
}

/// Queries the kernel without reaping, because a reaped child may have given
/// its pid to an unrelated process. A child that has exited has passed its
/// children to another parent.
fn is_running(child: &Child) -> bool {
    let exited = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
    matches!(
        waitid(WaitId::Pid(Pid::from_child(child)), exited),
        Ok(None)
    )
}

/// A process the test did not start itself. Its pid is not reused while this
/// is open.
#[derive(Debug)]
pub struct Pidfd {
    pid: Pid,
    descriptor: OwnedFd,
}

impl Pidfd {
    #[must_use]
    pub fn pid(&self) -> Pid {
        self.pid
    }

    /// Returns once the process has exited.
    pub fn kill(&self) {
        match pidfd_send_signal(&self.descriptor, Signal::KILL) {
            Ok(()) | Err(Errno::SRCH) => self.wait_for_exit(),
            Err(error) => cleanup_failed(format_args!(
                "the process {} is not killed: {error}",
                self.pid
            )),
        }
    }

    pub fn wait_for_exit(&self) {
        if let Err(error) =
            retry_on_intr(|| poll(&mut [PollFd::new(&self.descriptor, PollFlags::IN)], None))
        {
            cleanup_failed(format_args!(
                "the exit of the process {} is not awaited: {error}",
                self.pid
            ));
        }
    }
}

/// Readable once the process has exited.
impl AsFd for Pidfd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.descriptor.as_fd()
    }
}

/// The children are listed again once their pidfds are open, so a pid reused
/// in between is not taken for a child.
#[must_use]
pub fn children_of(parent: Pid) -> Vec<Pidfd> {
    let opened: Vec<_> = listed_children(parent)
        .into_iter()
        .filter_map(|pid| match pidfd_open(pid, PidfdFlags::empty()) {
            Ok(descriptor) => Some(Pidfd { pid, descriptor }),
            Err(Errno::SRCH) => None,
            Err(error) => {
                cleanup_failed(format_args!(
                    "the child {pid} of the process {parent} cannot be opened: {error}"
                ));
                None
            }
        })
        .collect();
    let still_listed = listed_children(parent);
    opened
        .into_iter()
        .filter(|child| still_listed.contains(&child.pid))
        .collect()
}

/// Every thread lists the children it started in
/// `/proc/<pid>/task/<tid>/children` (`proc_pid_task_children(5)`). A thread
/// that ended meanwhile has passed its children on.
fn listed_children(parent: Pid) -> Vec<Pid> {
    threads_of(parent)
        .iter()
        .filter_map(|thread| {
            unless_gone(thread.children(), |error| {
                cleanup_failed(format_args!(
                    "the children of the thread {} of the process {parent} cannot be listed: {error}",
                    thread.tid
                ));
            })
        })
        .flatten()
        .filter_map(|child| {
            let pid = i32::try_from(child).ok().and_then(Pid::from_raw);
            if pid.is_none() {
                cleanup_failed(format_args!(
                    "the process {parent} lists {child} as a child, which is no process id"
                ));
            }
            pid
        })
        .collect()
}

/// The threads of `process`, empty for a process that is gone.
fn threads_of(process: Pid) -> Vec<Task> {
    let listed = Process::new(process.as_raw_pid()).and_then(|found| found.tasks());
    unless_gone(listed, |error| {
        cleanup_failed(format_args!(
            "the threads of the process {process} cannot be listed: {error}"
        ));
    })
    .into_iter()
    .flatten()
    .filter_map(|thread| {
        unless_gone(thread, |error| {
            cleanup_failed(format_args!(
                "a thread of the process {process} cannot be read: {error}"
            ));
        })
    })
    .collect()
}

/// The states of the threads of `process` that have not exited
/// (`proc_pid_stat(5)`).
fn live_thread_states(process: Pid) -> Vec<ProcState> {
    threads_of(process)
        .iter()
        .filter_map(|thread| {
            unless_gone(thread.stat().and_then(|stat| stat.state()), |error| {
                cleanup_failed(format_args!(
                    "the state of the thread {} of the process {process} cannot be read: {error}",
                    thread.tid
                ));
            })
        })
        .filter(|state| !matches!(state, ProcState::Zombie | ProcState::Dead))
        .collect()
}

/// `None` where the process or the file read by `read` is already gone, and
/// where `failed` has reported any other error.
fn unless_gone<T>(read: ProcResult<T>, failed: impl FnOnce(ProcError)) -> Option<T> {
    match read {
        Ok(value) => Some(value),
        Err(ProcError::NotFound(_)) => None,
        Err(error) => {
            failed(error);
            None
        }
    }
}

/// A process stopped by SIGSTOP in every thread, so it can neither start a
/// process nor react to the end of one. Dropping it kills the process.
struct Stopped(Pid);

impl Stopped {
    /// Returns once every thread of `process` has stopped, or `None` once
    /// `process` has ended by itself, which leaves nothing to kill. No event
    /// reports the stop of a process that is not a child of the caller.
    fn stop(process: Pid) -> rustix::io::Result<Option<Self>> {
        kill_process(process, Signal::STOP)?;
        let every_thread_stopped = until_or_ended(
            || live_thread_states(process).is_empty(),
            || {
                let states = live_thread_states(process);
                !states.is_empty() && states.iter().all(|&state| state == ProcState::Stopped)
            },
        );
        Ok(if every_thread_stopped {
            Some(Self(process))
        } else {
            None
        })
    }

    fn kill(self) -> rustix::io::Result<()> {
        let stopped = ManuallyDrop::new(self);
        kill_process(stopped.0, Signal::KILL)
    }
}

impl Drop for Stopped {
    fn drop(&mut self) {
        if let Err(error) = kill_process(self.0, Signal::KILL) {
            cleanup_failed(format_args!(
                "the stopped process {} is not killed: {error}",
                self.0
            ));
        }
    }
}

/// Every child is killed while the parent is stopped, so the parent cannot
/// start a child after the list is read, or react to the end of a child. A
/// child that is killed ends as a crash ends it, and the parent is killed
/// last. Returns once every child has exited, with the error from the stop or
/// the kill of the parent, if either fails.
///
/// # Errors
///
/// An error from a signal sent to `parent`.
///
/// # Panics
///
/// Panics when `parent` ends by itself before it has stopped.
pub fn kill_with_children(parent: Pid) -> rustix::io::Result<()> {
    assert_reached(try_kill_with_children(parent)?);
    Ok(())
}

/// [`kill_with_children`] for a parent that may be exiting, as after a crash.
/// Returns `false`, having signalled nothing after the `SIGSTOP`, where
/// `parent` ends by itself before it has stopped: its children have passed to
/// another parent then, and are not found from it any more.
///
/// # Errors
///
/// An error from a signal sent to `parent`.
pub fn try_kill_with_children(parent: Pid) -> rustix::io::Result<bool> {
    let Some(stopped) = Stopped::stop(parent)? else {
        return Ok(false);
    };
    for child in children_of(parent) {
        child.kill();
    }
    stopped.kill().map(|()| true)
}

/// # Errors
///
/// The number of children found where it is not one.
pub fn only_child(parent: Pid) -> Result<Pidfd, usize> {
    let children = children_of(parent);
    let found = children.len();
    <[Pidfd; 1]>::try_from(children)
        .map(|[child]| child)
        .map_err(|_children| found)
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader};
    use std::process::{Command, Stdio};

    use rustix::event::Timespec;

    use super::*;

    #[test]
    fn a_child_runs_until_it_exits_whether_or_not_it_was_reaped() {
        let mut child = Command::new("sleep")
            .arg("infinity")
            .spawn()
            .expect("sleep starts");
        assert!(is_running(&child));
        child.kill().expect("sleep is killed");
        let exited = pidfd_open(Pid::from_child(&child), PidfdFlags::empty()).expect("a pidfd");
        let _readable =
            poll(&mut [PollFd::new(&exited, PollFlags::IN)], None).expect("the exit is awaited");
        assert!(!is_running(&child), "an exited child that is not reaped");
        let _killed = child.wait().expect("sleep is reaped");
        assert!(!is_running(&child), "a reaped child");
    }

    /// A shell that starts `sleep` and waits for it, with the pid of `sleep`.
    fn shell_with_one_child() -> (Child, Pid) {
        let mut parent = Command::new("sh")
            .args(["-c", "sleep infinity & echo \"$!\"; wait"])
            .stdout(Stdio::piped())
            .spawn()
            .expect("sh starts");
        let mut started = String::new();
        let _read = BufReader::new(parent.stdout.take().expect("a piped stdout"))
            .read_line(&mut started)
            .expect("sh reports its child");
        let started = Pid::from_raw(started.trim().parse().expect("a pid")).expect("a valid pid");
        (parent, started)
    }

    #[test]
    fn a_killed_parent_takes_its_children_with_it() {
        let (mut parent, started) = shell_with_one_child();
        let child = only_child(Pid::from_child(&parent)).expect("sh runs one child");
        assert_eq!(child.pid(), started);

        kill_with_children(Pid::from_child(&parent)).expect("sh is killed");
        assert!(!parent.wait().expect("sh is reaped").success());
        let exited = poll(
            &mut [PollFd::new(&child, PollFlags::IN)],
            Some(&Timespec::default()),
        )
        .expect("the exit is read");
        assert_eq!(exited, 1, "the child has exited");
    }

    /// The parent has exited and is not reaped, so its pid still names it and
    /// takes the `SIGSTOP`, yet no thread of it ever stops.
    #[test]
    fn a_parent_that_ended_before_it_stopped_is_reported_and_not_killed() {
        let mut parent = Command::new("true").spawn().expect("true starts");
        let exited = pidfd_open(Pid::from_child(&parent), PidfdFlags::empty()).expect("a pidfd");
        let readable =
            poll(&mut [PollFd::new(&exited, PollFlags::IN)], None).expect("the exit is awaited");
        assert_eq!(readable, 1, "true has exited");

        assert_eq!(try_kill_with_children(Pid::from_child(&parent)), Ok(false));
        assert!(
            parent.wait().expect("true is reaped").success(),
            "true ended by itself, not by a signal"
        );
    }

    #[test]
    fn a_child_is_killed_before_the_end_of_the_parent_reaches_it() {
        // The child writes the marker once the read of a pipe ends, which
        // happens when the shell, the only writer, has ended.
        let directory = TempDir::new("process-kill-order");
        let mut parent = Command::new("sh")
            .args([
                "-c",
                r#"cd "$0" || exit
mkfifo pipe || exit
{ read -r line < pipe; : > marker; } &
exec 3> pipe
echo started
wait"#,
            ])
            .arg(directory.path())
            .stdout(Stdio::piped())
            .spawn()
            .expect("sh starts");
        let mut started = String::new();
        let _read = BufReader::new(parent.stdout.take().expect("a piped stdout"))
            .read_line(&mut started)
            .expect("the child of sh reads the pipe");

        kill_with_children(Pid::from_child(&parent)).expect("sh is killed");
        assert!(!parent.wait().expect("sh is reaped").success());
        assert!(
            !directory.join("marker").exists(),
            "the child wrote the marker after the end of sh"
        );
    }

    #[test]
    fn the_child_of_a_process_is_found_and_killed() {
        let (mut parent, started) = shell_with_one_child();
        let child = only_child(Pid::from_child(&parent)).expect("sh runs one child");
        assert_eq!(child.pid(), started);
        child.kill();
        assert!(
            parent.wait().expect("sh ends").success(),
            "the wait of sh ends with its child"
        );
    }
}
