use std::fs;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::process::Child;

use rustix::event::{PollFd, PollFlags, poll};
use rustix::io::{Errno, retry_on_intr};
use rustix::process::{
    Pid, PidfdFlags, Signal, WaitId, WaitIdOptions, kill_process, pidfd_open, pidfd_send_signal,
    waitid,
};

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
        .filter_map(|pid| {
            let descriptor = pidfd_open(pid, PidfdFlags::empty()).ok()?;
            Some(Pidfd { pid, descriptor })
        })
        .collect();
    let still_listed = listed_children(parent);
    opened
        .into_iter()
        .filter(|child| still_listed.contains(&child.pid))
        .collect()
}

/// Every thread lists the children it started in
/// `/proc/<pid>/task/<tid>/children` (`proc_pid_task_children(5)`).
fn listed_children(parent: Pid) -> Vec<Pid> {
    let tasks = match fs::read_dir(format!("/proc/{parent}/task")) {
        Ok(tasks) => tasks,
        Err(error) => {
            cleanup_failed(format_args!(
                "the threads of the process {parent} cannot be listed: {error}"
            ));
            return Vec::new();
        }
    };
    tasks
        .filter_map(Result::ok)
        // A thread that ended meanwhile has passed its children on.
        .filter_map(|task| fs::read_to_string(task.path().join("children")).ok())
        .flat_map(|listed| {
            listed
                .split_whitespace()
                .filter_map(|pid| pid.parse().ok().and_then(Pid::from_raw))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// The children are listed before the parent is killed, because they get
/// another parent once it has exited. Returns once every child has exited,
/// with the result of the signal to the parent.
///
/// # Errors
///
/// The failure of the signal to `parent`.
pub fn kill_with_children(parent: Pid) -> rustix::io::Result<()> {
    let children = children_of(parent);
    let killed = kill_process(parent, Signal::KILL);
    for child in children {
        child.kill();
    }
    killed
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
