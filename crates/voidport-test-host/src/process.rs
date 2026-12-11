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

#[derive(Debug)]
pub struct KilledOnDrop {
    pub child: Child,
    reach: Reach,
}

#[derive(Debug)]
enum Reach {
    Program,
    WithChildren { _directory: TempDir },
}

impl KilledOnDrop {
    #[must_use]
    pub fn new(child: Child) -> Self {
        Self {
            child,
            reach: Reach::Program,
        }
    }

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

fn is_running(child: &Child) -> bool {
    let exited = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
    matches!(
        waitid(WaitId::Pid(Pid::from_child(child)), exited),
        Ok(None)
    )
}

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

impl AsFd for Pidfd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.descriptor.as_fd()
    }
}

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

struct Stopped(Pid);

impl Stopped {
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

pub fn kill_with_children(parent: Pid) -> rustix::io::Result<()> {
    assert_reached(try_kill_with_children(parent)?);
    Ok(())
}

pub fn try_kill_with_children(parent: Pid) -> rustix::io::Result<bool> {
    let Some(stopped) = Stopped::stop(parent)? else {
        return Ok(false);
    };
    for child in children_of(parent) {
        child.kill();
    }
    stopped.kill().map(|()| true)
}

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
