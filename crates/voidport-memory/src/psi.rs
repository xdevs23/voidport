//! Linux pressure stall information reports a full memory stall of the host,
//! when all non-idle tasks are simultaneously stalled on memory.
//! The trigger uses the smallest accepted window at or above the documented
//! 500 ms minimum. The program finds it by asking the kernel
//! (Documentation/accounting/psi.rst, "Triggers", checked 2026-10-29).

use std::convert::Infallible;
use std::fmt;
use std::future::Future;
use std::io;
use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

use crate::{Memory, report_outside_pressure};

const PRESSURE_MEMORY: &str = "/proc/pressure/memory";
const STALL_KIND: &str = "full";
/// The trigger reports one microsecond of stall within its window.
const ANY_STALL_MICROS: u32 = 1;
/// The minimum trigger window in Documentation/accounting/psi.rst, "Triggers"
/// (checked 2026-10-29).
const MIN_WINDOW_MICROS: u32 = 500_000;
/// The search probes multiples of this interval after the first window.
const WINDOW_STEP_MICROS: u32 = 1_000_000;
const ANY_STALL_DIGITS: usize = ANY_STALL_MICROS.ilog10() as usize + 1;
/// The kernel reads the window with `%u`.
const MAX_WINDOW_DIGITS: usize = u32::MAX.ilog10() as usize + 1;
const TRIGGER_SEPARATORS: usize = 2;
/// The kernel's trigger format requires a trailing zero byte.
const TRAILING_ZERO: usize = 1;
const TRIGGER_ROOM: usize =
    STALL_KIND.len() + ANY_STALL_DIGITS + MAX_WINDOW_DIGITS + TRIGGER_SEPARATORS + TRAILING_ZERO;

/// Registers the smallest trigger at or above the documented minimum and
/// presses memory on each report. The future needs a runtime with I/O and a
/// blocking pool, and ends at once where PSI is absent or unusable.
pub(crate) fn press_on_stalls(memory: Arc<Memory>) -> impl Future<Output = ()> + Send + 'static {
    press_on_stalls_at(memory, PathBuf::from(PRESSURE_MEMORY))
}

async fn press_on_stalls_at(memory: Arc<Memory>, path: PathBuf) {
    let reports = match start(path).await {
        Ok(reports) => reports,
        Err(StartError::Cancelled) => return,
        Err(error) if error.is_unavailable() => {
            tracing::debug!(%error, "Linux pressure stall information is unavailable for the memory pressure source.");
            return;
        }
        Err(error) => {
            tracing::warn!(%error, "The PSI memory pressure source could not start.");
            return;
        }
    };
    tracing::debug!(
        window_micros = reports.window_micros,
        "The PSI memory pressure source started with the accepted trigger window."
    );
    let Err(error) = press_on_reports(reports, &memory).await;
    tracing::warn!(%error, "The running PSI memory pressure source stopped because readiness failed.");
}

async fn start(path: PathBuf) -> Result<KernelReports, StartError> {
    let trigger = match tokio::task::spawn_blocking(move || register_smallest_trigger(&path)).await
    {
        Ok(result) => result.map_err(StartError::Search)?,
        Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
        Err(_cancelled) => return Err(StartError::Cancelled),
    };
    let window_micros = trigger.window;
    let descriptor = AsyncFd::with_interest(trigger.descriptor, Interest::PRIORITY)
        .map_err(StartError::Watch)?;
    Ok(KernelReports {
        descriptor,
        window_micros,
    })
}

#[derive(Debug)]
enum StartError {
    Search(SearchError<TriggerError>),
    Watch(io::Error),
    Cancelled,
}

impl StartError {
    fn is_unavailable(&self) -> bool {
        match self {
            Self::Search(error) => search_is_unavailable(error),
            Self::Watch(_) | Self::Cancelled => false,
        }
    }
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Search(SearchError::NoneAccepted) => {
                f.write_str("kernel accepted no trigger window after the step phase tried every window through u32::MAX")
            }
            Self::Search(SearchError::Failed(error)) => fmt::Display::fmt(error, f),
            Self::Watch(error) => {
                write!(f, "failed to set up asynchronous watch for Linux memory pressure trigger: {error}")
            }
            Self::Cancelled => f.write_str("runtime cancelled the blocking task that starts the PSI memory pressure source"),
        }
    }
}

impl std::error::Error for StartError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Search(SearchError::Failed(error)) => Some(error),
            Self::Watch(error) => Some(error),
            Self::Search(SearchError::NoneAccepted) | Self::Cancelled => None,
        }
    }
}

fn search_is_unavailable(error: &SearchError<TriggerError>) -> bool {
    matches!(
        error,
        SearchError::Failed(TriggerError::Open(
            Errno::NOENT | Errno::ACCESS | Errno::ROFS
        ))
    )
}

#[derive(Debug)]
struct Trigger {
    window: u32,
    descriptor: OwnedFd,
}

/// A refused write registers no trigger, so the next try uses the same
/// descriptor. While a smaller window is tried, the search uses the accepted
/// descriptor. Dropping the previous value closes its descriptor when a
/// smaller one is accepted.
fn register_smallest_trigger(path: &Path) -> Result<Trigger, SearchError<TriggerError>> {
    let mut spare = None;
    let (window, descriptor) = find_smallest_window(|window| {
        let descriptor = match spare.take() {
            Some(descriptor) => descriptor,
            None => open_pressure(path).map_err(TriggerError::Open)?,
        };
        match write_trigger(&descriptor, window) {
            Ok(()) => Ok(Answer::Accepted(descriptor)),
            Err(TriggerError::Write(Errno::INVAL)) => {
                spare = Some(descriptor);
                Ok(Answer::Refused)
            }
            Err(error) => Err(error),
        }
    })?;
    Ok(Trigger { window, descriptor })
}

fn open_pressure(path: &Path) -> Result<OwnedFd, Errno> {
    rustix::fs::open(
        path,
        OFlags::RDWR | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

#[derive(Debug, Eq, PartialEq)]
enum TriggerError {
    Open(Errno),
    Write(Errno),
    ShortWrite { written: usize, len: usize },
}

impl fmt::Display for TriggerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open(error) => {
                write!(f, "failed to open Linux memory pressure file: {error}")
            }
            Self::Write(error) => {
                write!(f, "failed to write Linux memory pressure trigger: {error}")
            }
            Self::ShortWrite { written, len } => {
                write!(
                    f,
                    "short write of Linux memory pressure trigger: wrote {written} bytes of {len}-byte line"
                )
            }
        }
    }
}

impl std::error::Error for TriggerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Open(error) | Self::Write(error) => Some(error),
            Self::ShortWrite { .. } => None,
        }
    }
}

fn write_trigger(descriptor: &OwnedFd, window: u32) -> Result<(), TriggerError> {
    let mut line = [0; TRIGGER_ROOM];
    let len = format_trigger(window, &mut line);
    loop {
        match rustix::io::write(descriptor, &line[..len]) {
            Ok(written) if written == len => return Ok(()),
            Ok(written) => return Err(TriggerError::ShortWrite { written, len }),
            Err(Errno::INTR) => {}
            Err(error) => return Err(TriggerError::Write(error)),
        }
    }
}

fn format_trigger(window: u32, line: &mut [u8; TRIGGER_ROOM]) -> usize {
    let mut unwritten = line.as_mut_slice();
    unwritten
        .write_fmt(format_args!("{STALL_KIND} {ANY_STALL_MICROS} {window}\0"))
        .expect("the largest trigger line fits its stack array");
    TRIGGER_ROOM - unwritten.len()
}

#[derive(Debug, Eq, PartialEq)]
enum Answer<T> {
    Accepted(T),
    Refused,
}

#[derive(Debug, Eq, PartialEq)]
enum SearchError<E> {
    NoneAccepted,
    Failed(E),
}

/// Probes `MIN_WINDOW_MICROS`, then each multiple of `WINDOW_STEP_MICROS`
/// above it until a window is accepted. It then halves the gap between the
/// last refused step and the accepted one until the ends are adjacent. The
/// result is exact when every window above the smallest accepted one within
/// that last step is accepted too. Otherwise the result is an accepted window
/// that need not be the smallest.
fn find_smallest_window<T, E>(
    mut register: impl FnMut(u32) -> Result<Answer<T>, E>,
) -> Result<(u32, T), SearchError<E>> {
    let mut lower = MIN_WINDOW_MICROS;
    let mut window = MIN_WINDOW_MICROS;
    let (mut upper, mut best) = loop {
        match register(window) {
            Ok(Answer::Accepted(registration)) => break (window, registration),
            Ok(Answer::Refused) if window < u32::MAX => {
                lower = window;
                window = (window / WINDOW_STEP_MICROS + 1).saturating_mul(WINDOW_STEP_MICROS);
            }
            Ok(Answer::Refused) => return Err(SearchError::NoneAccepted),
            Err(error) => return Err(SearchError::Failed(error)),
        }
    };
    while upper - lower > 1 {
        let middle = lower + (upper - lower) / 2;
        match register(middle) {
            Ok(Answer::Accepted(registration)) => {
                upper = middle;
                best = registration;
            }
            Ok(Answer::Refused) => lower = middle,
            Err(error) => return Err(SearchError::Failed(error)),
        }
    }
    Ok((upper, best))
}

trait Reports {
    async fn next(&mut self) -> io::Result<()>;
}

struct KernelReports {
    descriptor: AsyncFd<OwnedFd>,
    window_micros: u32,
}

impl Reports for KernelReports {
    async fn next(&mut self) -> io::Result<()> {
        let mut ready = self.descriptor.ready(Interest::PRIORITY).await?;
        ready.clear_ready();
        Ok(())
    }
}

async fn press_on_reports(mut reports: impl Reports, memory: &Memory) -> io::Result<Infallible> {
    loop {
        reports.next().await?;
        report_outside_pressure(memory);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Refused;
    use crate::tests::pending;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::sync::mpsc;

    #[test]
    fn the_search_accepts_the_documented_minimum_immediately() {
        let mut calls = 0;
        let (window, registration) = find_smallest_window(|window| {
            calls += 1;
            Ok::<_, Errno>(Answer::Accepted(window))
        })
        .expect("the documented minimum is accepted");
        assert_eq!(window, 500_000);
        assert_eq!(registration, 500_000);
        assert_eq!(calls, 1);
    }

    #[test]
    fn the_search_finds_the_first_window_of_a_contiguous_accepted_set() {
        for minimum in [1_000_000, 1_000_001, 2_000_000, u32::MAX] {
            let (window, registration) = find_smallest_window(|window| {
                if window >= minimum {
                    Ok::<_, Errno>(Answer::Accepted(window))
                } else {
                    Ok(Answer::Refused)
                }
            })
            .expect("a window is accepted");
            assert_eq!(window, minimum);
            assert_eq!(registration, minimum);
        }
    }

    #[test]
    fn the_search_finds_the_window_required_without_privilege() {
        let (window, _) = find_smallest_window(|window| {
            // Documentation/accounting/psi.rst, "Triggers", checked 2026-10-29.
            if window <= 10_000_000 && window.is_multiple_of(2_000_000) {
                Ok::<_, Errno>(Answer::Accepted(window))
            } else {
                Ok(Answer::Refused)
            }
        })
        .expect("the unprivileged window is accepted");
        assert_eq!(window, 2_000_000);
    }

    #[test]
    fn the_search_finds_one_single_step_value() {
        let only = 3_000_000;
        let (window, _) = find_smallest_window(|window| {
            if window == only {
                Ok::<_, Errno>(Answer::Accepted(window))
            } else {
                Ok(Answer::Refused)
            }
        })
        .expect("the step value is accepted");
        assert_eq!(window, only);
    }

    #[test]
    fn the_search_fails_without_an_accepted_window() {
        let result = find_smallest_window::<u32, Errno>(|_| Ok(Answer::Refused));
        assert_eq!(result, Err(SearchError::NoneAccepted));
    }

    #[test]
    fn the_search_returns_an_accepted_window_that_is_not_the_smallest() {
        let (window, _) = find_smallest_window(|window| {
            if matches!(window, 1_250_000 | 2_000_000) {
                Ok::<_, Errno>(Answer::Accepted(window))
            } else {
                Ok(Answer::Refused)
            }
        })
        .expect("a window is accepted");
        assert_eq!(window, 2_000_000);
    }

    struct Live(Arc<AtomicUsize>);

    impl Live {
        fn new(live: &Arc<AtomicUsize>) -> Self {
            let _earlier = live.fetch_add(1, Ordering::SeqCst);
            Self(Arc::clone(live))
        }
    }

    impl Drop for Live {
        fn drop(&mut self) {
            let _earlier = self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn only_the_descriptor_of_the_window_found_is_still_open() {
        let live = Arc::new(AtomicUsize::new(0));
        let (window, best) = find_smallest_window(|window| {
            if window > 1_000_000 {
                Ok::<_, Errno>(Answer::Accepted(Live::new(&live)))
            } else {
                Ok(Answer::Refused)
            }
        })
        .expect("a window is accepted");
        assert_eq!(window, 1_000_001);
        assert_eq!(live.load(Ordering::SeqCst), 1);
        drop(best);
        assert_eq!(live.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn an_error_other_than_a_refused_window_ends_the_search() {
        let result = find_smallest_window(|window| match window {
            1_000_000 => Err(Errno::OPNOTSUPP),
            MIN_WINDOW_MICROS => Ok(Answer::Refused),
            _ => Ok(Answer::Accepted(window)),
        });
        assert_eq!(result, Err(SearchError::Failed(Errno::OPNOTSUPP)));
    }

    #[test]
    fn an_error_during_halving_is_returned_and_closes_the_accepted_descriptor() {
        let live = Arc::new(AtomicUsize::new(0));
        let result = find_smallest_window(|window| match window {
            1_500_000 => Err(Errno::OPNOTSUPP),
            window if window > 1_000_000 => Ok(Answer::Accepted(Live::new(&live))),
            _ => Ok(Answer::Refused),
        });
        let error = result.err().expect("the halving error is returned");
        assert_eq!(error, SearchError::Failed(Errno::OPNOTSUPP));
        assert_eq!(live.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_trigger_line_has_the_kernel_format_and_a_zero_byte() {
        let cases: [(u32, &[u8]); 3] = [
            (0, b"full 1 0\0"),
            (1, b"full 1 1\0"),
            (u32::MAX, b"full 1 4294967295\0"),
        ];
        for (window, expected) in cases {
            let mut line = [0; TRIGGER_ROOM];
            let len = format_trigger(window, &mut line);
            assert_eq!(&line[..len], expected);
        }
    }

    struct ChannelReports(mpsc::UnboundedReceiver<io::Result<()>>);

    impl Reports for ChannelReports {
        async fn next(&mut self) -> io::Result<()> {
            self.0.recv().await.ok_or(io::ErrorKind::UnexpectedEof)?
        }
    }

    #[tokio::test]
    async fn a_report_raises_pressure_and_wakes_a_parked_allocation_once() {
        let memory = Memory::host();
        let (send, receive) = mpsc::unbounded_channel();
        let mut watching = std::pin::pin!(press_on_reports(ChannelReports(receive), &memory));
        let giving = AtomicBool::new(false);
        let mut asked = std::pin::pin!(
            memory.obtain(|_| { giving.load(Ordering::SeqCst).then_some(()).ok_or(Refused) })
        );
        assert!(pending(asked.as_mut()).await, "the attempt is rejected");
        let pressure = memory.pressure();

        giving.store(true, Ordering::SeqCst);
        send.send(Ok(())).expect("the report is sent");
        tokio::select! {
            error = &mut watching => panic!("the watch ended: {error:?}"),
            ((), ()) = async { tokio::join!(pressure, asked) } => {}
        }

        let mut again = std::pin::pin!(memory.pressure());
        assert!(
            pending(again.as_mut()).await,
            "one report raises pressure once"
        );
        send.send(Ok(())).expect("the second report is sent");
        tokio::select! {
            error = &mut watching => panic!("the watch ended: {error:?}"),
            () = again.as_mut() => {}
        }
    }

    #[tokio::test]
    async fn an_error_of_the_reports_ends_the_watch() {
        let memory = Memory::host();
        let (send, receive) = mpsc::unbounded_channel();
        let watching = press_on_reports(ChannelReports(receive), &memory);
        send.send(Err(io::Error::other("the report failed")))
            .expect("the error is sent");
        assert_eq!(
            watching.await.expect_err("the error ends the watch").kind(),
            io::ErrorKind::Other
        );
    }

    #[tokio::test]
    async fn a_missing_pressure_file_ends_the_source() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        press_on_stalls_at(Memory::host(), scratch.path().join("missing")).await;
    }

    #[tokio::test]
    async fn the_running_kernel_accepts_only_the_smallest_trigger_at_or_above_the_minimum() {
        match register_smallest_trigger(Path::new(PRESSURE_MEMORY)) {
            Err(error) if search_is_unavailable(&error) => {
                press_on_stalls_at(Memory::host(), PathBuf::from(PRESSURE_MEMORY)).await;
            }
            Err(error) => panic!("the search failed with an error from the kernel: {error:?}"),
            Ok(trigger) => {
                assert!(
                    trigger.window == 500_000 || trigger.window.is_multiple_of(2_000_000),
                    "the kernel returned an unexpected window: {}",
                    trigger.window
                );
                assert_eq!(
                    write_trigger(&trigger.descriptor, trigger.window),
                    Err(TriggerError::Write(Errno::BUSY))
                );
                if trigger.window > MIN_WINDOW_MICROS {
                    let descriptor =
                        open_pressure(Path::new(PRESSURE_MEMORY)).expect("the pressure file opens");
                    assert_eq!(
                        write_trigger(&descriptor, trigger.window - 1),
                        Err(TriggerError::Write(Errno::INVAL))
                    );
                }
            }
        }
    }
}
