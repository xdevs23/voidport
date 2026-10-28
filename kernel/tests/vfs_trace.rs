// SPDX-License-Identifier: GPL-2.0

use super::guest::exit_of;
use super::trace_record::{TraceRecord, records};
use crate::Result;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::os::fd::{AsRawFd, OwnedFd};

const TRACING: &str = "/sys/kernel/tracing";

fn define_probe(line: &str) -> Result {
    let path = format!("{TRACING}/kprobe_events");
    fs::OpenOptions::new()
        .append(true)
        .open(path)?
        .write_all(line.as_bytes())?;
    Ok(())
}

fn mount_tracing() -> Result {
    if fs::metadata(format!("{TRACING}/kprobe_events")).is_err() {
        let mounted = unsafe {
            libc::mount(
                c"tracefs".as_ptr(),
                c"/sys/kernel/tracing".as_ptr(),
                c"tracefs".as_ptr(),
                0,
                std::ptr::null(),
            )
        };
        assert_eq!(mounted, 0, "{}", std::io::Error::last_os_error());
    }
    Ok(())
}

/// Dropping the probe disables it and removes its filter, and a probe defined
/// for it, so a failing case does not leave it for the next case.
pub(super) struct Probe {
    pub(super) name: &'static str,
    defined: bool,
}

impl Probe {
    pub(super) fn define(name: &'static str, definition: &str) -> Result<Self> {
        Self::define_filtered(name, definition, "0")
    }

    /// Records the hits that pass `filter`, a filter of the trace events, and
    /// `"0"` records every hit.
    fn define_filtered(name: &'static str, definition: &str, filter: &str) -> Result<Self> {
        mount_tracing()?;
        define_probe(&format!("p:{name} {definition}"))?;
        Self {
            name,
            defined: true,
        }
        .start(filter)
    }

    /// Each record has the pid of the task that wakes `task`.
    pub(super) fn wakeups_of(task: libc::pid_t) -> Result<Self> {
        Self::tracepoint("sched/sched_waking", &format!("pid == {task}"))
    }

    /// The tracepoint `name` of the kernel, such as `sched/sched_waking`.
    fn tracepoint(name: &'static str, filter: &str) -> Result<Self> {
        mount_tracing()?;
        Self {
            name,
            defined: false,
        }
        .start(filter)
    }

    fn start(self, filter: &str) -> Result<Self> {
        fs::write(format!("{TRACING}/events/{}/filter", self.name), filter)?;
        // Opening the trace for writing with truncation empties it.
        fs::write(format!("{TRACING}/trace"), "")?;
        self.enable("1")?;
        Ok(self)
    }

    fn enable(&self, switch: &str) -> Result {
        fs::write(format!("{TRACING}/events/{}/enable", self.name), switch)?;
        Ok(())
    }

    pub(super) fn finish(self) -> Result<Vec<TraceRecord>> {
        self.enable("0")?;
        Ok(records(&fs::read_to_string(format!("{TRACING}/trace"))?)?)
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        let _ = self.enable("0");
        if self.defined {
            let _ = define_probe(&format!("-:{}", self.name));
        } else {
            let _ = fs::write(format!("{TRACING}/events/{}/filter", self.name), "0");
        }
    }
}

/// The tasks that hit a probe, in the order they hit it.
pub(super) struct ProbeHits {
    pipe: BufReader<File>,
    _probe: Probe,
}

impl ProbeHits {
    pub(super) fn record(name: &'static str, definition: &str) -> Result<Self> {
        Self::read(Probe::define(name, definition)?)
    }

    /// Records the hits of the task `task` alone.
    pub(super) fn record_of(
        name: &'static str,
        definition: &str,
        task: libc::pid_t,
    ) -> Result<Self> {
        let filter = format!("common_pid == {task}");
        Self::read(Probe::define_filtered(name, definition, &filter)?)
    }

    /// Records from here on, in place of the probe before, each time the task
    /// `task` goes to sleep in a wait that no signal but a fatal one ends. The
    /// trace has one pipe at a time, and a child forked while the probe before
    /// recorded holds this pipe open as well.
    pub(super) fn then_uninterruptible_sleeps_of(self, task: libc::pid_t) -> Result<Self> {
        drop(self._probe);
        // The tracepoint reports such a sleep as TASK_UNINTERRUPTIBLE, 2,
        // also for a killable one.
        let filter = format!("prev_pid == {task} && prev_state == 2");
        let probe = Probe::tracepoint("sched/sched_switch", &filter)?;
        // The probe empties the trace as it starts, and the hits of the probe
        // before that the pipe already read go with its buffer.
        Ok(Self::through(self.pipe.into_inner(), probe))
    }

    fn read(probe: Probe) -> Result<Self> {
        let pipe = File::open(format!("{TRACING}/trace_pipe"))?;
        Ok(Self::through(pipe, probe))
    }

    fn through(pipe: File, probe: Probe) -> Self {
        Self {
            pipe: BufReader::new(pipe),
            _probe: probe,
        }
    }

    /// Waits for the next hit by a task whose name starts with `prefix`.
    pub(super) fn next(&mut self, prefix: &str) -> Result<String> {
        loop {
            let record = self.next_record()?;
            let task = record.field("task")?;
            if task.starts_with(prefix) {
                return Ok(task.to_owned());
            }
        }
    }

    /// Waits for the next hit, which only the child `child` can bring about,
    /// and fails once the child has ended.
    pub(super) fn next_hit_while_running(&mut self, child: libc::pid_t) -> Result {
        let exit = exit_of(child)?;
        if self.pipe.buffer().is_empty() {
            let mut polled =
                [self.pipe.get_ref().as_raw_fd(), exit.as_raw_fd()].map(|fd| libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                });
            let count = libc::nfds_t::try_from(polled.len())?;
            // SAFETY: the array is live and as long as the count passed.
            if unsafe { libc::poll(polled.as_mut_ptr(), count, -1) } < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            if polled[0].revents == 0 {
                return Err(ChildEnded::of(child, &exit)?.into());
            }
        }
        self.next_record().map(drop)
    }

    fn next_record(&mut self) -> Result<TraceRecord> {
        let mut line = String::new();
        if self.pipe.read_line(&mut line)? == 0 {
            return Err("the trace pipe ended".into());
        }
        Ok(TraceRecord::parse(line.trim_end_matches('\n'))?)
    }
}

/// A child that ended while a probe waited for a hit that only the child
/// could bring about.
pub(super) enum ChildEnded {
    Exited {
        child: libc::pid_t,
        status: libc::c_int,
    },
    Killed {
        child: libc::pid_t,
        signal: libc::c_int,
    },
}

impl ChildEnded {
    /// Reads how the child `child` ended from `exit`, and leaves it to be
    /// reaped.
    fn of(child: libc::pid_t, exit: &OwnedFd) -> Result<Self> {
        // SAFETY: siginfo_t is plain data, for which zeroes are a value.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let fd = libc::id_t::try_from(exit.as_raw_fd())?;
        // SAFETY: `info` is live, and waitid writes only into it.
        let waited =
            unsafe { libc::waitid(libc::P_PIDFD, fd, &mut info, libc::WEXITED | libc::WNOWAIT) };
        if waited < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: waitid filled `info` for a child that ended.
        let status = unsafe { info.si_status() };
        Ok(if info.si_code == libc::CLD_EXITED {
            Self::Exited { child, status }
        } else {
            Self::Killed {
                child,
                signal: status,
            }
        })
    }
}

impl std::fmt::Display for ChildEnded {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exited { child, status } => write!(
                formatter,
                "the child {child} exited with the status {status} before the probe recorded a hit"
            ),
            Self::Killed { child, signal } => write!(
                formatter,
                "the child {child} was killed by the signal {signal} before the probe recorded a hit"
            ),
        }
    }
}

// The guest tests end with the error they return, which the test binary
// prints with `Debug`.
impl std::fmt::Debug for ChildEnded {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, formatter)
    }
}

impl std::error::Error for ChildEnded {}
