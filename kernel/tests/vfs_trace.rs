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

pub(super) struct Probe {
    pub(super) name: &'static str,
    defined: bool,
}

impl Probe {
    pub(super) fn define(name: &'static str, definition: &str) -> Result<Self> {
        Self::define_filtered(name, definition, "0")
    }

    fn define_filtered(name: &'static str, definition: &str, filter: &str) -> Result<Self> {
        mount_tracing()?;
        define_probe(&format!("p:{name} {definition}"))?;
        Self {
            name,
            defined: true,
        }
        .start(filter)
    }

    pub(super) fn wakeups_of(task: libc::pid_t) -> Result<Self> {
        Self::tracepoint("sched/sched_waking", &format!("pid == {task}"))
    }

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

pub(super) struct ProbeHits {
    pipe: BufReader<File>,
    probes: Vec<Probe>,
}

impl ProbeHits {
    pub(super) fn record(name: &'static str, definition: &str) -> Result<Self> {
        Self::read(Probe::define(name, definition)?)
    }

    pub(super) fn record_of(
        name: &'static str,
        definition: &str,
        task: libc::pid_t,
    ) -> Result<Self> {
        let filter = format!("common_pid == {task}");
        Self::read(Probe::define_filtered(name, definition, &filter)?)
    }

    pub(super) fn then_uninterruptible_sleeps_of(self, task: libc::pid_t) -> Result<Self> {
        drop(self.probes);
        let filter = format!("prev_pid == {task} && prev_state == 2");
        let probe = Probe::tracepoint("sched/sched_switch", &filter)?;
        Ok(Self::through(self.pipe.into_inner(), vec![probe]))
    }

    fn read(probe: Probe) -> Result<Self> {
        Self::read_all(vec![probe])
    }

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

    pub(super) fn next(&mut self, prefix: &str) -> Result<String> {
        loop {
            let record = self.next_record()?;
            let task = record.field("task")?;
            if task.starts_with(prefix) {
                return Ok(task.to_owned());
            }
        }
    }

    pub(super) fn next_hit_while_running(&mut self, child: libc::pid_t) -> Result {
        let exit = exit_of(child)?;
        match self.next_record_before(&exit)? {
            Some(_) => Ok(()),
            None => Err(ChildEnded::of(child, &exit)?.into()),
        }
    }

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

pub(super) struct PacedWriter {
    writer: libc::pid_t,
    thread: Option<(libc::pid_t, OwnedFd)>,
    hits: ProbeHits,
}

enum Sched {
    Woken(libc::pid_t),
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

enum Part {
    Unseen,
    Woken,
    TakenIn,
}

impl PacedWriter {
    pub(super) fn start() -> Result<Self> {
        // SAFETY: gettid reads no memory and cannot fail.
        let writer = unsafe { libc::gettid() };
        let wakeups = format!("common_pid == {writer} && comm ~ \"{CONNECTION_TASK}*\"");
        let wakeups = Probe::tracepoint("sched/sched_waking", &wakeups)?;
        let sleeps = format!("prev_comm ~ \"{CONNECTION_TASK}*\" && prev_state == 1");
        let sleeps = Probe::tracepoint("sched/sched_switch", &sleeps)?;
        Ok(Self {
            writer,
            thread: None,
            hits: ProbeHits::read_all(vec![wakeups, sleeps])?,
        })
    }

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

impl std::fmt::Debug for PacingError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, formatter)
    }
}

impl std::error::Error for PacingError {}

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

impl std::fmt::Debug for ChildEnded {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, formatter)
    }
}

impl std::error::Error for ChildEnded {}
