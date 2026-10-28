// SPDX-License-Identifier: GPL-2.0

use super::trace_record::only_task;
use crate::Result;
use crate::supervision::fork_child;
use procfs::ProcError;
use procfs::process::{self, StatFlags};
use std::fs;
use std::io::{Read, Write};

pub(super) const CLEANUP_TASK: &str = "voidport-clean";

pub(super) const CONNECTION_TASK: &str = "voidport-conn";

pub(super) fn find_task_named(prefix: &str) -> Result<libc::pid_t> {
    Ok(only_task(prefix, live_tasks_named(prefix)?)?)
}

/// The name of the task `task`, and `None` once it has exited.
pub(super) fn task_name(task: libc::pid_t) -> std::io::Result<Option<String>> {
    match fs::read_to_string(format!("/proc/{task}/comm")) {
        Ok(name) => Ok(Some(name.trim_end_matches('\n').to_owned())),
        Err(error) if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => Ok(None),
        Err(error) => Err(error),
    }
}

/// The tasks whose name starts with `prefix`, apart from the tasks that have
/// begun to exit. A thread that the teardown of an earlier mount joined is
/// listed until the kernel releases it, which can be after the next mount.
fn live_tasks_named(prefix: &str) -> Result<Vec<libc::pid_t>> {
    let mut found = Vec::new();
    for task in process::all_processes()? {
        let stat = match task.and_then(|task| task.stat()) {
            Ok(stat) => stat,
            // A task that exited since the listing cannot be read.
            Err(ProcError::NotFound(_)) => continue,
            Err(error) => return Err(error.into()),
        };
        // A kernel can set flags that this version of `procfs` does not name.
        let exiting = StatFlags::from_bits_retain(stat.flags).contains(StatFlags::PF_EXITING);
        if !exiting && stat.comm.starts_with(prefix) {
            found.push(stat.pid);
        }
    }
    Ok(found)
}

/// The lookup by name finds a child while it runs, and leaves the child out
/// once it has begun to exit. `/proc` lists the killed child with `PF_EXITING`
/// set until it is reaped, as it lists a joined thread of the module.
pub(crate) fn exiting_task_unlisted() -> Result {
    const NAME: &std::ffi::CStr = c"exiting-probe";
    let prefix = NAME.to_str()?;
    let (mut named, ready) = std::io::pipe()?;
    let child = fork_child(|| {
        let renamed = unsafe { libc::prctl(libc::PR_SET_NAME, NAME.as_ptr()) } == 0;
        if !renamed || (&ready).write_all(&[0]).is_err() {
            return 1;
        }
        loop {
            unsafe { libc::pause() };
        }
    });
    if child < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    drop(ready);
    named.read_exact(&mut [0])?;
    let running = find_task_named(prefix);
    if unsafe { libc::kill(child, libc::SIGKILL) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // `WNOWAIT` leaves the child a zombie.
    let mut exited: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let zombie = libc::WEXITED | libc::WNOWAIT;
    if unsafe { libc::waitid(libc::P_PID, child.try_into()?, &mut exited, zombie) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let listed = live_tasks_named(prefix)?;
    let mut status = 0;
    if unsafe { libc::waitpid(child, &mut status, 0) } != child {
        return Err(std::io::Error::last_os_error().into());
    }
    assert_eq!(running?, child, "the running child is listed");
    assert!(
        listed.is_empty(),
        "the zombie is listed as live: {listed:?}"
    );
    println!("vfs acceptance: a task that has begun to exit is not found by its name");
    Ok(())
}
