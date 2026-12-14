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
use tokio::time::Instant;

const PSI_MEMORY_PATH: &str = "/proc/pressure/memory";
const NR_OPEN_PATH: &str = "/proc/sys/fs/nr_open";
const PSI_MIN_WINDOW_US: u32 = 500_000;
const PSI_WINDOW_STEP_US: u32 = 1_000_000;
const PSI_CRITICAL_AVG10: f64 = 50.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PsiKind {
    Some,
    Full,
}

impl PsiKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Some => "some",
            Self::Full => "full",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PsiTriggerThreshold {
    AnyStall,
    Sustained,
}

impl PsiTriggerThreshold {
    const fn stall_us(self, window: u32) -> u32 {
        match self {
            Self::AnyStall => 1,
            Self::Sustained => {
                let quarter = window / 4;
                if quarter == 0 { 1 } else { quarter }
            }
        }
    }
}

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
    Armed(PsiWatcher),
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

    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let watcher = PsiWatcher::open(
            path.as_ref().to_path_buf(),
            PsiKind::Full,
            PsiTriggerThreshold::AnyStall,
        )?;
        Ok(Self {
            state: PsiState::Armed(watcher),
        })
    }
}

#[derive(Debug, Eq, PartialEq)]
enum WindowAnswer<T> {
    Accepted(T),
    Refused,
}

#[derive(Debug, Eq, PartialEq)]
enum WindowSearchError<E> {
    NoneAccepted,
    Failed(E),
}

fn find_smallest_window<T, E>(
    mut register: impl FnMut(u32) -> Result<WindowAnswer<T>, E>,
) -> Result<(u32, T), WindowSearchError<E>> {
    let mut lower = PSI_MIN_WINDOW_US;
    let mut window = PSI_MIN_WINDOW_US;
    let (mut upper, mut best) = loop {
        match register(window) {
            Ok(WindowAnswer::Accepted(registration)) => break (window, registration),
            Ok(WindowAnswer::Refused) if window < u32::MAX => {
                lower = window;
                window = (window / PSI_WINDOW_STEP_US + 1).saturating_mul(PSI_WINDOW_STEP_US);
            }
            Ok(WindowAnswer::Refused) => return Err(WindowSearchError::NoneAccepted),
            Err(error) => return Err(WindowSearchError::Failed(error)),
        }
    };
    while upper - lower > 1 {
        let middle = lower + (upper - lower) / 2;
        match register(middle) {
            Ok(WindowAnswer::Accepted(registration)) => {
                upper = middle;
                best = registration;
            }
            Ok(WindowAnswer::Refused) => lower = middle,
            Err(error) => return Err(WindowSearchError::Failed(error)),
        }
    }
    Ok((upper, best))
}

fn write_psi_trigger(fd: &OwnedFd, kind: PsiKind, stall_us: u32, window: u32) -> io::Result<bool> {
    let payload = format!("{} {stall_us} {window}\0", kind.as_str());
    let bytes = payload.as_bytes();
    loop {
        match write(fd, bytes) {
            Ok(written) if written == bytes.len() => return Ok(true),
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short write of PSI trigger",
                ));
            }
            Err(Errno::INTR) => {}
            Err(Errno::INVAL) => return Ok(false),
            Err(err) => return Err(io::Error::from(err)),
        }
    }
}

fn open_psi_fd(path: &Path) -> io::Result<OwnedFd> {
    open(
        path,
        OFlags::RDWR | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)
}

fn arm_psi_trigger(
    path: &Path,
    kind: PsiKind,
    threshold: PsiTriggerThreshold,
) -> io::Result<(AsyncFd<OwnedFd>, Duration)> {
    let mut spare: Option<OwnedFd> = None;
    let (window, fd) = find_smallest_window(|window| {
        let fd = match spare.take() {
            Some(fd) => fd,
            None => open_psi_fd(path)?,
        };
        if write_psi_trigger(&fd, kind, threshold.stall_us(window), window)? {
            Ok(WindowAnswer::Accepted(fd))
        } else {
            spare = Some(fd);
            Ok(WindowAnswer::Refused)
        }
    })
    .map_err(|err| match err {
        WindowSearchError::NoneAccepted => io::Error::new(
            io::ErrorKind::InvalidInput,
            "kernel accepted no PSI trigger window",
        ),
        WindowSearchError::Failed(io_err) => io_err,
    })?;

    AsyncFd::with_interest(fd, Interest::PRIORITY)
        .map(|async_fd| (async_fd, Duration::from_micros(u64::from(window))))
}

fn parse_psi_avg10(content: &str, kind: PsiKind) -> Option<f64> {
    let prefix = kind.as_str();
    content.lines().find_map(|line| {
        let mut tokens = line.split_whitespace();
        if tokens.next()? != prefix {
            return None;
        }
        tokens
            .find_map(|tok| tok.strip_prefix("avg10="))?
            .parse::<f64>()
            .ok()
    })
}

fn classify_psi_file(path: &Path, kind: PsiKind) -> PressureLevel {
    let severe = std::fs::read_to_string(path)
        .ok()
        .and_then(|content| parse_psi_avg10(&content, kind))
        .is_some_and(|avg| avg >= PSI_CRITICAL_AVG10);
    if severe {
        PressureLevel::Critical
    } else {
        PressureLevel::Elevated
    }
}

pub(crate) struct PsiWatcher {
    path: PathBuf,
    kind: PsiKind,
    async_fd: AsyncFd<OwnedFd>,
    window: Duration,
    elevated_until: Option<Instant>,
}

impl PsiWatcher {
    pub(crate) fn open(
        path: PathBuf,
        kind: PsiKind,
        threshold: PsiTriggerThreshold,
    ) -> io::Result<Self> {
        let (async_fd, window) = arm_psi_trigger(&path, kind, threshold)?;
        Ok(Self {
            path,
            kind,
            async_fd,
            window,
            elevated_until: None,
        })
    }

    pub(crate) async fn next_step(&mut self) -> PsiStep {
        match wait_next_psi_step(self.window, &mut self.elevated_until, &mut self.async_fd).await {
            PsiStep::Emit(PressureLevel::Elevated) => {
                PsiStep::Emit(classify_psi_file(&self.path, self.kind))
            }
            step => step,
        }
    }
}

enum PsiEvent {
    Priority,
    Ignored,
    Failed(io::Error),
}

trait PsiEventSource {
    fn next_event(&mut self) -> impl Future<Output = PsiEvent>;
}

impl PsiEventSource for AsyncFd<OwnedFd> {
    async fn next_event(&mut self) -> PsiEvent {
        match self.ready(Interest::PRIORITY).await {
            Ok(mut guard) => {
                let ready = guard.ready();
                let priority = ready.is_priority();
                let errored = ready.is_error();
                guard.clear_ready();
                if priority {
                    PsiEvent::Priority
                } else if errored {
                    PsiEvent::Failed(io::Error::other("PSI descriptor reported EPOLLERR"))
                } else {
                    PsiEvent::Ignored
                }
            }
            Err(err) => PsiEvent::Failed(err),
        }
    }
}

pub(crate) enum PsiStep {
    Emit(PressureLevel),
    Disable(Option<PressureLevel>),
}

async fn wait_next_psi_step<S: PsiEventSource>(
    window: Duration,
    elevated_until: &mut Option<Instant>,
    source: &mut S,
) -> PsiStep {
    loop {
        if let Some(deadline) = *elevated_until {
            tokio::select! {
                biased;
                event = source.next_event() => match event {
                    PsiEvent::Priority => {
                        *elevated_until = Some(Instant::now() + window);
                        return PsiStep::Emit(PressureLevel::Elevated);
                    }
                    PsiEvent::Ignored => {}
                    PsiEvent::Failed(err) => {
                        tracing::warn!(error = %err, "PSI priority wait failed, disabling watcher");
                        *elevated_until = None;
                        return PsiStep::Disable(Some(PressureLevel::Normal));
                    }
                },
                () = tokio::time::sleep_until(deadline) => {
                    *elevated_until = None;
                    return PsiStep::Emit(PressureLevel::Normal);
                }
            }
        } else {
            match source.next_event().await {
                PsiEvent::Priority => {
                    *elevated_until = Some(Instant::now() + window);
                    return PsiStep::Emit(PressureLevel::Elevated);
                }
                PsiEvent::Ignored => {}
                PsiEvent::Failed(err) => {
                    tracing::warn!(error = %err, "PSI priority wait failed, disabling watcher");
                    return PsiStep::Disable(None);
                }
            }
        }
    }
}

impl PressureSource for PsiPressureSource {
    async fn next_pressure(&mut self) -> Option<PressureLevel> {
        if let PsiState::Unarmed(path) = &self.state {
            match PsiWatcher::open(path.clone(), PsiKind::Full, PsiTriggerThreshold::AnyStall) {
                Ok(watcher) => {
                    self.state = PsiState::Armed(watcher);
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

        let PsiState::Armed(watcher) = &mut self.state else {
            return None;
        };

        match watcher.next_step().await {
            PsiStep::Emit(level) => Some(level),
            PsiStep::Disable(final_level) => {
                self.state = PsiState::Disabled;
                final_level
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

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::io;
    use std::time::Duration;

    use tokio::sync::mpsc;
    use tokio::time::Instant;

    use super::{
        PSI_MIN_WINDOW_US, PressureLevel, PsiEvent, PsiEventSource, PsiKind, PsiStep,
        PsiTriggerThreshold, WindowAnswer, WindowSearchError, find_smallest_window,
        parse_psi_avg10, wait_next_psi_step,
    };

    struct ChannelEvents(mpsc::UnboundedReceiver<PsiEvent>);

    impl PsiEventSource for ChannelEvents {
        async fn next_event(&mut self) -> PsiEvent {
            self.0
                .recv()
                .await
                .unwrap_or_else(|| PsiEvent::Failed(io::Error::other("closed")))
        }
    }

    #[test]
    fn find_smallest_window_matches_privileged_unprivileged_and_contiguous_accepts() {
        let mut calls = 0usize;
        let min_res = find_smallest_window(|w| {
            calls += 1;
            Ok::<_, ()>(WindowAnswer::Accepted(w))
        });
        assert_eq!(min_res, Ok((PSI_MIN_WINDOW_US, PSI_MIN_WINDOW_US)));
        assert_eq!(calls, 1);

        let unpriv = find_smallest_window(|w| {
            if w <= 10_000_000 && w.is_multiple_of(2_000_000) {
                Ok::<_, ()>(WindowAnswer::Accepted(w))
            } else {
                Ok(WindowAnswer::Refused)
            }
        });
        assert_eq!(unpriv, Ok((2_000_000, 2_000_000)));

        for threshold in [1_000_000u32, 1_234_567, 2_000_000, u32::MAX] {
            let found = find_smallest_window(|w| {
                if w >= threshold {
                    Ok::<_, ()>(WindowAnswer::Accepted(w))
                } else {
                    Ok(WindowAnswer::Refused)
                }
            });
            assert_eq!(found, Ok((threshold, threshold)));
        }

        let none = find_smallest_window(|_| Ok::<WindowAnswer<u32>, ()>(WindowAnswer::Refused));
        assert_eq!(none, Err(WindowSearchError::NoneAccepted));

        let err = find_smallest_window(|w| {
            if w == PSI_MIN_WINDOW_US {
                Ok(WindowAnswer::<u32>::Refused)
            } else {
                Err("boom")
            }
        });
        assert_eq!(err, Err(WindowSearchError::Failed("boom")));
    }

    #[tokio::test]
    async fn elevated_recovery_deadline_is_preserved_across_cancellation_and_errors_disable() {
        let (tx, rx) = mpsc::unbounded_channel::<PsiEvent>();
        let mut events = ChannelEvents(rx);
        let window = Duration::from_millis(20);
        let mut elevated_until: Option<Instant> = None;

        assert!(tx.send(PsiEvent::Priority).is_ok());
        let first = wait_next_psi_step(window, &mut elevated_until, &mut events).await;
        assert!(matches!(first, PsiStep::Emit(PressureLevel::Elevated)));
        let deadline = elevated_until;
        assert!(deadline.is_some());

        {
            let mut in_flight =
                std::pin::pin!(wait_next_psi_step(window, &mut elevated_until, &mut events));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(matches!(
                in_flight.as_mut().poll(&mut cx),
                std::task::Poll::Pending
            ));
        }
        assert_eq!(elevated_until, deadline);

        let recovered = wait_next_psi_step(window, &mut elevated_until, &mut events).await;
        assert!(matches!(recovered, PsiStep::Emit(PressureLevel::Normal)));
        assert!(elevated_until.is_none());

        elevated_until = Some(Instant::now() + window);
        assert!(
            tx.send(PsiEvent::Failed(io::Error::other("epollerr")))
                .is_ok()
        );
        let err_elev = wait_next_psi_step(window, &mut elevated_until, &mut events).await;
        assert!(matches!(
            err_elev,
            PsiStep::Disable(Some(PressureLevel::Normal))
        ));
        assert!(elevated_until.is_none());

        assert!(
            tx.send(PsiEvent::Failed(io::Error::other("epollerr")))
                .is_ok()
        );
        let err_norm = wait_next_psi_step(window, &mut elevated_until, &mut events).await;
        assert!(matches!(err_norm, PsiStep::Disable(None)));
    }

    #[test]
    fn parse_psi_avg10_reads_matching_kind() {
        let sample = "\
some avg10=12.50 avg60=4.00 avg300=1.00 total=100
full avg10=63.25 avg60=10.00 avg300=2.00 total=50
";
        assert_eq!(parse_psi_avg10(sample, PsiKind::Some), Some(12.50));
        assert_eq!(parse_psi_avg10(sample, PsiKind::Full), Some(63.25));
        assert_eq!(
            parse_psi_avg10("some avg10=notanumber", PsiKind::Some),
            None
        );
        assert_eq!(parse_psi_avg10("", PsiKind::Full), None);
    }

    #[test]
    fn psi_trigger_threshold_scales_sustained_stall_with_window() {
        for window in [0, 1, 3, 4, PSI_MIN_WINDOW_US, 2_000_000, u32::MAX] {
            assert_eq!(PsiTriggerThreshold::AnyStall.stall_us(window), 1);
        }

        assert_eq!(PsiTriggerThreshold::Sustained.stall_us(0), 1);
        assert_eq!(PsiTriggerThreshold::Sustained.stall_us(1), 1);
        assert_eq!(PsiTriggerThreshold::Sustained.stall_us(3), 1);
        assert_eq!(PsiTriggerThreshold::Sustained.stall_us(4), 1);
        assert_eq!(PsiTriggerThreshold::Sustained.stall_us(8), 2);
        assert_eq!(
            PsiTriggerThreshold::Sustained.stall_us(PSI_MIN_WINDOW_US),
            125_000
        );
        assert_eq!(PsiTriggerThreshold::Sustained.stall_us(2_000_000), 500_000);
        assert_eq!(
            PsiTriggerThreshold::Sustained.stall_us(u32::MAX),
            u32::MAX / 4
        );
    }
}
