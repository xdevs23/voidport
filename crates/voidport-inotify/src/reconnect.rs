// SPDX-License-Identifier: GPL-3.0-only

use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Instant;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
pub use voidport_session::backoff::DrawnPause;
use voidport_session::backoff::{Pause, Pauses};

use crate::appearance::{AppearanceWatch, AppearanceWatchError};
use crate::eventfd::Wake;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitStep {
    CreateWake,
    ReadWake,
    Poll,
}

#[derive(Debug, thiserror::Error)]
#[error("{}", format_wait_step(path, *step))]
pub struct WaitError {
    pub path: PathBuf,
    pub step: WaitStep,
    #[source]
    pub source: Errno,
}

fn format_wait_step(path: &Path, step: WaitStep) -> String {
    let path = path.display();
    match step {
        WaitStep::CreateWake => format!("cannot create wakeup descriptor for {path}"),
        WaitStep::ReadWake => format!("cannot read wakeup descriptor for {path}"),
        WaitStep::Poll => format!("cannot poll for {path}"),
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ReconnectError {
    #[error(transparent)]
    Appearance(AppearanceWatchError),
    #[error(transparent)]
    Wait(WaitError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Woken {
    Dial,
    Ready,
    Signalled,
}

enum PollOutcome {
    Ready,
    Signalled,
    Elapsed,
}

#[derive(Clone, Copy, Debug)]
enum NextDial {
    Now,
    Unwatched,
    After { since: Instant, pause: Pause },
    Dialing,
    Connected,
}

impl NextDial {
    fn remaining(self) -> Option<Pause> {
        match self {
            Self::Now | Self::Unwatched => Some(Pause::NONE),
            Self::After { since, pause } => Some(pause.left_after(since.elapsed())),
            Self::Dialing | Self::Connected => None,
        }
    }
}

#[derive(Debug)]
pub struct ReconnectWait {
    path: PathBuf,
    wake: Wake,
    pauses: Pauses,
    appearing: Option<AppearanceWatch>,
    next: NextDial,
}

impl ReconnectWait {
    pub fn new(path: &Path) -> Result<Self, WaitError> {
        let wake = Wake::new().map_err(|source| WaitError {
            path: path.to_path_buf(),
            step: WaitStep::CreateWake,
            source,
        })?;
        Ok(Self {
            path: path.to_path_buf(),
            wake,
            pauses: Pauses::from_entropy(),
            appearing: None,
            next: NextDial::Now,
        })
    }

    #[must_use]
    pub fn is_watching(&self) -> bool {
        self.appearing.is_some()
    }

    #[must_use]
    pub fn wake(&self) -> Wake {
        self.wake.clone()
    }

    pub fn connected(&mut self) {
        self.pauses.restart();
        self.appearing = None;
        self.next = NextDial::Connected;
    }

    pub fn lost(&mut self) {
        if matches!(self.next, NextDial::Connected) {
            self.pauses.restart();
            self.next = NextDial::Now;
        }
    }

    pub fn failed(&mut self) -> bool {
        let drawn = self.pauses.draw();
        self.next = NextDial::After {
            since: Instant::now(),
            pause: drawn.pause,
        };
        drawn.grew
    }

    pub fn wait_failed(&mut self) -> DrawnPause {
        self.pauses.draw()
    }

    pub fn restart(&mut self) {
        self.pauses.restart();
        self.appearing = None;
        self.next = NextDial::Now;
    }

    pub fn wait(&mut self, watched: &[OwnedFd]) -> Result<Woken, ReconnectError> {
        loop {
            let remaining = self.next.remaining();
            if remaining == Some(Pause::NONE) {
                return self.prepare_dial();
            }
            match self.poll_once(watched, remaining)? {
                PollOutcome::Ready => return Ok(Woken::Ready),
                PollOutcome::Signalled => return Ok(Woken::Signalled),
                PollOutcome::Elapsed => {}
            }
        }
    }

    fn prepare_dial(&mut self) -> Result<Woken, ReconnectError> {
        if !matches!(self.next, NextDial::Unwatched) {
            self.next = NextDial::Unwatched;
            match AppearanceWatch::new(&self.path) {
                Ok(watch) => self.appearing = Some(watch),
                Err(error) => {
                    self.appearing = None;
                    return Err(ReconnectError::Appearance(error));
                }
            }
        }
        self.next = NextDial::Dialing;
        Ok(Woken::Dial)
    }

    fn poll_once(
        &mut self,
        watched: &[OwnedFd],
        remaining: Option<Pause>,
    ) -> Result<PollOutcome, ReconnectError> {
        let appearing = self.appearing.as_ref();
        let mut descriptors: Vec<PollFd<'_>> = std::iter::once(self.wake.as_fd())
            .chain(watched.iter().map(AsFd::as_fd))
            .chain(appearing.map(AsFd::as_fd))
            .map(|descriptor| PollFd::from_borrowed_fd(descriptor, PollFlags::IN))
            .collect();
        let timeout = remaining.map(to_timespec);
        match poll(&mut descriptors, timeout.as_ref()) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(source) => return Err(self.wait_error(WaitStep::Poll, source)),
        }
        let signalled = descriptors
            .first()
            .is_some_and(|descriptor| !descriptor.revents().is_empty());
        let watched_ready = descriptors[1..=watched.len()]
            .iter()
            .any(|descriptor| !descriptor.revents().is_empty());
        let appeared = descriptors[1 + watched.len()..]
            .iter()
            .any(|descriptor| !descriptor.revents().is_empty());
        drop(descriptors);
        if signalled {
            self.wake
                .drain()
                .map_err(|source| self.wait_error(WaitStep::ReadWake, source))?;
        }
        if appeared {
            self.read_appearance()?;
        }
        Ok(if watched_ready {
            PollOutcome::Ready
        } else if signalled {
            PollOutcome::Signalled
        } else {
            PollOutcome::Elapsed
        })
    }

    fn read_appearance(&mut self) -> Result<(), ReconnectError> {
        let Some(watch) = &self.appearing else {
            return Ok(());
        };
        match watch.may_have_appeared() {
            Ok(true) => {
                self.next = NextDial::Now;
                Ok(())
            }
            Ok(false) => Ok(()),
            Err(error) => {
                self.appearing = None;
                Err(ReconnectError::Appearance(error))
            }
        }
    }

    fn wait_error(&self, step: WaitStep, source: Errno) -> ReconnectError {
        ReconnectError::Wait(WaitError {
            path: self.path.clone(),
            step,
            source,
        })
    }
}

fn to_timespec(pause: Pause) -> Timespec {
    let millis = pause.millis();
    Timespec {
        tv_sec: (millis / 1000).into(),
        tv_nsec: (u32::from(millis % 1000) * 1_000_000).into(),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::net::UnixListener;

    use rustix::event::{EventfdFlags, eventfd};
    use voidport_test_host::TempDir;

    use super::*;

    const FAILURES_TO_WIDEST: u32 = u16::BITS;

    fn after_widest_pause(path: &Path) -> ReconnectWait {
        let mut wait = ReconnectWait::new(path).expect("a wake descriptor");
        assert_eq!(wait.wait(&[]).expect("first dial"), Woken::Dial);
        for _ in 0..FAILURES_TO_WIDEST {
            assert!(wait.failed());
        }
        wait
    }

    #[test]
    fn pause_grows_until_u16_width_then_plateaus() {
        let directory = TempDir::new("reconnect-widest");
        let mut wait = ReconnectWait::new(&directory.join("control.sock")).expect("a wake");
        for attempt in 1..=FAILURES_TO_WIDEST + 4 {
            assert_eq!(wait.failed(), attempt <= u16::BITS, "attempt {attempt}");
        }
    }

    #[test]
    fn socket_appearance_wakes_paused_wait() {
        let directory = TempDir::new("reconnect-appear");
        let socket = directory.join("control.sock");
        let mut wait = after_widest_pause(&socket);
        let _listener = UnixListener::bind(&socket).expect("socket file");
        assert_eq!(wait.wait(&[]).expect("woken by appearance"), Woken::Dial);
    }

    #[test]
    fn watched_descriptor_readiness_wakes_wait_during_pause() {
        let directory = TempDir::new("reconnect-ready");
        let socket = directory.join("control.sock");
        let mut wait = after_widest_pause(&socket);
        let descriptor =
            eventfd(1, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK).expect("eventfd");
        assert_eq!(wait.wait(&[descriptor]).expect("ready"), Woken::Ready);
    }

    #[test]
    fn wake_signal_interrupts_wait_while_connected() {
        let directory = TempDir::new("reconnect-wake");
        let socket = directory.join("control.sock");
        let mut wait = ReconnectWait::new(&socket).expect("a wake");
        wait.connected();
        wait.wake().signal().expect("signalled");
        assert_eq!(wait.wait(&[]).expect("signalled"), Woken::Signalled);
    }

    #[test]
    fn appearance_error_allows_subsequent_dial_without_watch() {
        let mut wait = ReconnectWait::new(Path::new("/")).expect("a wake");
        assert!(matches!(
            wait.wait(&[]),
            Err(ReconnectError::Appearance(
                AppearanceWatchError::NoName { .. }
            ))
        ));
        assert!(!wait.is_watching());
        assert_eq!(wait.wait(&[]).expect("dials unwatched"), Woken::Dial);
    }

    #[test]
    fn restart_resets_pause_and_dials_immediately() {
        let directory = TempDir::new("reconnect-restart");
        let socket = directory.join("control.sock");
        let mut wait = after_widest_pause(&socket);
        wait.restart();
        assert_eq!(wait.wait(&[]).expect("immediate dial"), Woken::Dial);
        assert!(wait.failed());
    }

    #[test]
    fn removing_watched_directory_reports_appearance_and_dials() {
        let directory = TempDir::new("reconnect-removed");
        let run = directory.directory("run");
        let socket = run.join("control.sock");
        let mut wait = after_widest_pause(&socket);
        fs::remove_dir(&run).expect("removed");
        assert_eq!(wait.wait(&[]).expect("woken on removal"), Woken::Dial);
    }

    #[test]
    fn dropping_before_connected_continues_backoff_without_resetting() {
        let directory = TempDir::new("reconnect-unanswered");
        let socket = directory.join("control.sock");
        let mut wait = ReconnectWait::new(&socket).expect("a wake");
        assert_eq!(wait.wait(&[]).expect("first dial"), Woken::Dial);
        for attempt in 1..=FAILURES_TO_WIDEST {
            assert!(wait.failed(), "attempt {attempt} should grow pause width");
            wait.lost();
        }
        assert!(
            !wait.failed(),
            "unanswered dials reach plateau instead of resetting"
        );
        let remaining = wait.next.remaining().expect("paused after failure");
        assert!(
            remaining.millis() >= (1 << (u16::BITS - 1)),
            "expected widest backoff window, got {remaining:?}"
        );
    }
}
