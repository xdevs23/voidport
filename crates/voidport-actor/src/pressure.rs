// SPDX-License-Identifier: AGPL-3.0-only

use std::cmp::Ordering;
use std::future::Future;
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustix::fs::{Mode, OFlags, open};
use rustix::io::{Errno, write};
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
use thiserror::Error;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;

const PSI_MEMORY_PATH: &str = "/proc/pressure/memory";
const NR_OPEN_PATH: &str = "/proc/sys/fs/nr_open";
// Linux Documentation/accounting/psi.rst ("Triggers"):
// trigger window bounds are 500ms..=10s; write format is "full <stall_us> <window_us>\0".
const PSI_MIN_WINDOW_US: u64 = 500_000;
const PSI_MAX_WINDOW_US: u64 = 10_000_000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum PressureLevel {
    #[default]
    Normal,
    Elevated,
    Critical,
}

impl PressureLevel {
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Normal => 0,
            Self::Elevated => 1,
            Self::Critical => 2,
        }
    }
}

impl Ord for PressureLevel {
    fn cmp(&self, other: &Self) -> Ordering {
        self.rank().cmp(&other.rank())
    }
}

impl PartialOrd for PressureLevel {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub trait PressureSource: Send + 'static {
    fn next_pressure(&mut self) -> impl Future<Output = Option<PressureLevel>> + Send;
}

enum PsiState {
    Unarmed(PathBuf),
    Armed {
        async_fd: AsyncFd<OwnedFd>,
        window: Duration,
        elevated: bool,
    },
    Disabled,
}

pub struct PsiPressureSource {
    state: PsiState,
}

impl PsiPressureSource {
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self {
            state: PsiState::Unarmed(path),
        }
    }

    #[must_use]
    pub fn system_default() -> Self {
        Self::new(PathBuf::from(PSI_MEMORY_PATH))
    }

    /// # Errors
    /// Returns an `io::Error` if opening the PSI file, arming a trigger window in
    /// `500_000..=10_000_000` us, or registering with the Tokio reactor fails.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let (async_fd, window) = arm_psi_trigger(path.as_ref())?;
        Ok(Self {
            state: PsiState::Armed {
                async_fd,
                window,
                elevated: false,
            },
        })
    }
}

fn arm_psi_trigger(path: &Path) -> io::Result<(AsyncFd<OwnedFd>, Duration)> {
    let fd = open(
        path,
        OFlags::RDWR | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)?;

    let mut window = PSI_MIN_WINDOW_US;
    loop {
        let payload = format!("full 1 {window}\0");
        match write(&fd, payload.as_bytes()) {
            Ok(_) => {
                return AsyncFd::with_interest(fd, Interest::PRIORITY)
                    .map(|async_fd| (async_fd, Duration::from_micros(window)));
            }
            Err(Errno::INVAL) if window < PSI_MAX_WINDOW_US => {
                window = window.saturating_mul(2).min(PSI_MAX_WINDOW_US);
            }
            Err(err) => return Err(io::Error::from(err)),
        }
    }
}

impl PressureSource for PsiPressureSource {
    async fn next_pressure(&mut self) -> Option<PressureLevel> {
        if let PsiState::Unarmed(path) = &self.state {
            match arm_psi_trigger(path) {
                Ok((async_fd, window)) => {
                    self.state = PsiState::Armed {
                        async_fd,
                        window,
                        elevated: false,
                    };
                }
                Err(err) => {
                    tracing::info!(
                        path = %path.display(),
                        error = %err,
                        "PSI memory trigger unavailable, disabling watcher"
                    );
                    self.state = PsiState::Disabled;
                    return None;
                }
            }
        }

        loop {
            let PsiState::Armed {
                async_fd,
                window,
                elevated,
            } = &mut self.state
            else {
                return None;
            };

            if *elevated {
                tokio::select! {
                    biased;
                    ready = async_fd.ready(Interest::PRIORITY) => match ready {
                        Ok(mut guard) => {
                            let priority = guard.ready().is_priority();
                            guard.clear_ready();
                            if priority {
                                return Some(PressureLevel::Elevated);
                            }
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "PSI priority wait failed, disabling watcher");
                            self.state = PsiState::Disabled;
                            return Some(PressureLevel::Normal);
                        }
                    },
                    () = tokio::time::sleep(*window) => {
                        *elevated = false;
                        return Some(PressureLevel::Normal);
                    }
                }
            } else {
                match async_fd.ready(Interest::PRIORITY).await {
                    Ok(mut guard) => {
                        let priority = guard.ready().is_priority();
                        guard.clear_ready();
                        if priority {
                            *elevated = true;
                            return Some(PressureLevel::Elevated);
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "PSI priority wait failed, disabling watcher");
                        self.state = PsiState::Disabled;
                        return None;
                    }
                }
            }
        }
    }
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("pressure receiver is closed")]
pub struct PressureClosed;

#[derive(Clone, Debug)]
pub struct ManualPressureHandle {
    tx: mpsc::UnboundedSender<PressureLevel>,
}

impl ManualPressureHandle {
    /// # Errors
    /// Returns [`PressureClosed`] if the paired [`ManualPressure`] receiver has been dropped.
    pub fn set(&self, level: PressureLevel) -> Result<(), PressureClosed> {
        self.tx.send(level).map_err(|_| PressureClosed)
    }
}

#[derive(Debug)]
pub struct ManualPressure {
    rx: mpsc::UnboundedReceiver<PressureLevel>,
}

impl ManualPressure {
    #[must_use]
    pub fn new() -> (ManualPressureHandle, Self) {
        let (tx, rx) = mpsc::unbounded_channel();
        (ManualPressureHandle { tx }, Self { rx })
    }
}

impl PressureSource for ManualPressure {
    async fn next_pressure(&mut self) -> Option<PressureLevel> {
        self.rx.recv().await
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NofileLimit {
    pub soft: Option<u64>,
    pub hard: Option<u64>,
}

/// # Errors
/// Returns an `io::Error` if reading `/proc/sys/fs/nr_open` fails unexpectedly or raising
/// the soft limit up to the permitted ceiling fails.
pub fn raise_nofile_to_os_maximum() -> io::Result<NofileLimit> {
    let initial = getrlimit(Resource::Nofile);
    let nr_open = read_nr_open()?;

    if let Some(kernel_max) = nr_open
        && initial.maximum.is_some_and(|hard| kernel_max > hard)
    {
        let elevated = Rlimit {
            current: Some(kernel_max),
            maximum: Some(kernel_max),
        };
        match setrlimit(Resource::Nofile, elevated) {
            Ok(()) => {
                let actual = getrlimit(Resource::Nofile);
                return Ok(NofileLimit {
                    soft: actual.current,
                    hard: actual.maximum,
                });
            }
            Err(Errno::PERM) => {}
            Err(err) => return Err(io::Error::from(err)),
        }
    }

    let target_soft = match (initial.maximum, nr_open) {
        (Some(hard), Some(kernel_max)) => Some(hard.min(kernel_max)),
        (Some(hard), None) => Some(hard),
        (None, Some(kernel_max)) => Some(kernel_max),
        (None, None) => None,
    };

    if let Some(target) = target_soft
        && initial.current.is_some_and(|soft| target > soft)
    {
        let raised = Rlimit {
            current: Some(target),
            maximum: initial.maximum,
        };
        setrlimit(Resource::Nofile, raised).map_err(io::Error::from)?;
    }

    let final_limit = getrlimit(Resource::Nofile);
    Ok(NofileLimit {
        soft: final_limit.current,
        hard: final_limit.maximum,
    })
}

fn read_nr_open() -> io::Result<Option<u64>> {
    match std::fs::read_to_string(NR_OPEN_PATH) {
        Ok(raw) => raw
            .trim()
            .parse::<u64>()
            .map(Some)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err)),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
            ) =>
        {
            Ok(None)
        }
        Err(err) => Err(err),
    }
}
