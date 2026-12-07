// SPDX-License-Identifier: GPL-2.0

use super::guest::exit_of;
use super::tasks::CONNECTION_TASK;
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
    probes: Vec<Probe>,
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
        drop(self.probes);
        // The tracepoint reports such a sleep as TASK_UNINTERRUPTIBLE, 2,
        // also for a killable one.
        let filter = format!("prev_pid == {task} && prev_state == 2");
        let probe = Probe::tracepoint("sched/sched_switch", &filter)?;
        // The probe empties the trace as it starts, and the hits of the probe
        // before that the pipe already read go with its buffer.
        Ok(Self::through(self.pipe.into_inner(), vec![probe]))
    }

    fn read(probe: Probe) -> Result<Self> {
        Self::read_all(vec![probe])
    }

    /// Reads the hits of every probe of `probes` in one pipe, in the order
    /// of their times.
    fn read_all(probes: Vec<Probe>) -> Result<Self> {
        let pipe = File::open(format!("{TRACING}/trace_pipe"))?;
        Ok(Self::through(pipe, probes))
    }

    fn through(pipe: File, probes: Vec<Probe>) -> Self {
        Self {
            pipe: BufReader::new(pipe),
            probes,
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
        match self.next_record_before(&exit)? {
            Some(_) => Ok(()),
            None => Err(ChildEnded::of(child, &exit)?.into()),
        }
    }

    /// Waits for the next hit, and returns `None` once `exit`, the exit of
    /// the task that the hit waits for, is readable while the trace has no
    /// hit.
    fn next_record_before(&mut self, exit: &OwnedFd) -> Result<Option<TraceRecord>> {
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
                return Ok(None);
            }
        }
        self.next_record().map(Some)
    }

    /// Whether the trace has a hit that a read takes without waiting.
    fn has_hit(&self) -> Result<bool> {
        if !self.pipe.buffer().is_empty() {
            return Ok(true);
        }
        let mut polled = libc::pollfd {
            fd: self.pipe.get_ref().as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: the descriptor is live, and poll writes only into it.
        let ready = unsafe { libc::poll(&mut polled, 1, 0) };
        if ready < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(ready > 0)
    }

    fn next_record(&mut self) -> Result<TraceRecord> {
        let mut line = String::new();
        if self.pipe.read_line(&mut line)? == 0 {
            return Err("the trace pipe ended".into());
        }
        Ok(TraceRecord::parse(line.trim_end_matches('\n'))?)
    }
}

/// Writes a reply on a connection of the mount in parts, each once the
/// thread that reads the connection took in every part before it and waits
/// for more. The connection is of the Unix domain, whose write wakes the
/// thread that waits to read it before the write returns, so that thread is
/// the one the write woke. The other threads of connections, such as one
/// that takes in the reply to a release, count for nothing.
pub(super) struct PacedWriter {
    /// The task that writes each part: the wakeups that the probe records
    /// are those of this task.
    writer: libc::pid_t,
    /// The thread of the connection that the first part woke, with its
    /// exit.
    thread: Option<(libc::pid_t, OwnedFd)>,
    hits: ProbeHits,
}

/// What the probe of a [`PacedWriter`] recorded of a thread of a connection.
enum Sched {
    /// The writer woke the thread.
    Woken(libc::pid_t),
    /// The thread went to sleep in a wait that any signal ends.
    Slept(libc::pid_t),
}

impl Sched {
    fn of(record: &TraceRecord) -> Result<Self> {
        Ok(match record.event()? {
            "sched_waking" => Self::Woken(record.field("pid")?.parse()?),
            "sched_switch" => Self::Slept(record.field("prev_pid")?.parse()?),
            _ => {
                return Err(PacingError::OtherEvent {
                    record: record.line().to_owned(),
                }
                .into());
            }
        })
    }
}

/// How far the thread of the connection got with a part.
enum Part {
    /// The write woke no thread of a connection.
    Unseen,
    /// The thread woke for the part.
    Woken,
    /// The thread went to sleep after the last wakeup of the part, with
    /// every byte of it taken in.
    TakenIn,
}

impl PacedWriter {
    /// Starts to record the wakeups that this task brings to the threads of
    /// connections, and each time a thread of a connection goes to sleep in a
    /// wait that any signal ends, such as a receive that waits for bytes.
    /// Each part goes out from this task.
    pub(super) fn start() -> Result<Self> {
        // SAFETY: gettid reads no memory and cannot fail.
        let writer = unsafe { libc::gettid() };
        let wakeups = format!("common_pid == {writer} && comm ~ \"{CONNECTION_TASK}*\"");
        let wakeups = Probe::tracepoint("sched/sched_waking", &wakeups)?;
        // The tracepoint reports such a sleep as TASK_INTERRUPTIBLE, 1.
        let sleeps = format!("prev_comm ~ \"{CONNECTION_TASK}*\" && prev_state == 1");
        let sleeps = Probe::tracepoint("sched/sched_switch", &sleeps)?;
        Ok(Self {
            writer,
            thread: None,
            hits: ProbeHits::read_all(vec![wakeups, sleeps])?,
        })
    }

    /// Writes `part` on `connection`, and returns once the thread of the
    /// connection took in every byte of it and waits for more. The thread
    /// waits for the part as it is written, so the write wakes it.
    pub(super) fn write<W: Write + ?Sized>(&mut self, connection: &mut W, part: &[u8]) -> Result {
        // SAFETY: gettid reads no memory and cannot fail.
        let caller = unsafe { libc::gettid() };
        if caller != self.writer {
            return Err(PacingError::OtherWriter {
                writer: self.writer,
                caller,
            }
            .into());
        }
        connection.write_all(part)?;
        // Every wakeup of the write is in the trace once the write returned.
        // A part of several buffers may wake the thread for each of them, and
        // only a sleep after the last wakeup comes with every byte taken in.
        let mut seen = Part::Unseen;
        while self.hits.has_hit()? {
            match Sched::of(&self.hits.next_record()?)? {
                Sched::Woken(task) => {
                    self.woke(task)?;
                    seen = Part::Woken;
                }
                Sched::Slept(task) if self.is_thread(task) && matches!(seen, Part::Woken) => {
                    seen = Part::TakenIn;
                }
                Sched::Slept(_) => {}
            }
        }
        match seen {
            Part::Unseen => Err(PacingError::NoneWoken.into()),
            Part::TakenIn => Ok(()),
            Part::Woken => self.wait_taken_in(),
        }
    }

    fn woke(&mut self, task: libc::pid_t) -> Result {
        match &self.thread {
            None => self.thread = Some((task, exit_of(task)?)),
            Some((thread, _)) if *thread == task => {}
            Some((thread, _)) => {
                return Err(PacingError::OtherWoken {
                    thread: *thread,
                    woken: task,
                }
                .into());
            }
        }
        Ok(())
    }

    fn is_thread(&self, task: libc::pid_t) -> bool {
        self.thread
            .as_ref()
            .is_some_and(|(thread, _)| *thread == task)
    }

    /// Waits until the thread woken for the part goes to sleep again.
    fn wait_taken_in(&mut self) -> Result {
        let (thread, exit) = self.thread.as_ref().ok_or(PacingError::NoneWoken)?;
        loop {
            let record = self
                .hits
                .next_record_before(exit)?
                .ok_or(PacingError::ThreadExited { thread: *thread })?;
            if matches!(Sched::of(&record)?, Sched::Slept(task) if task == *thread) {
                return Ok(());
            }
        }
    }
}

/// A part of a [`PacedWriter`] that no thread of a connection took in as
/// the writer expects.
pub(super) enum PacingError {
    OtherWriter {
        writer: libc::pid_t,
        caller: libc::pid_t,
    },
    NoneWoken,
    OtherWoken {
        thread: libc::pid_t,
        woken: libc::pid_t,
    },
    ThreadExited {
        thread: libc::pid_t,
    },
    OtherEvent {
        record: String,
    },
}

impl std::fmt::Display for PacingError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OtherWriter { writer, caller } => write!(
                formatter,
                "the task {caller} wrote a part, and only the wakeups of the task {writer} are recorded"
            ),
            Self::NoneWoken => write!(
                formatter,
                "the part woke no thread of a connection: the thread that reads the connection did not wait for bytes as the part was written"
            ),
            Self::OtherWoken { thread, woken } => write!(
                formatter,
                "the part woke the thread {woken} of a connection, and the parts before it woke the thread {thread}"
            ),
            Self::ThreadExited { thread } => write!(
                formatter,
                "the thread {thread} of the connection exited before it took in the part"
            ),
            Self::OtherEvent { record } => {
                write!(formatter, "the probe recorded another event: {record}")
            }
        }
    }
}

// The guest tests end with the error they return, which the test binary
// prints with `Debug`.
impl std::fmt::Debug for PacingError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, formatter)
    }
}

impl std::error::Error for PacingError {}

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
