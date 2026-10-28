//! Linux pressure stall information reports a stall of any task on the host.
//! The trigger keeps the smallest window found by asking the kernel, rather
//! than a window chosen here (Documentation/accounting/psi.rst, "Triggers",
//! checked 2026-10-28).

use std::convert::Infallible;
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

use crate::Memory;

const PRESSURE_MEMORY: &str = "/proc/pressure/memory";
const WINDOW_STEP: u32 = 1_000_000;
const TRIGGER_ROOM: usize = "some 1 ".len() + u32::MAX.ilog10() as usize + 2;

/// The search is synchronous because each answer is one write to the kernel.
/// The entry point runs it on the blocking pool.
pub fn press_on_stalls(memory: Arc<Memory>) -> impl Future<Output = ()> + Send + 'static {
    press_on_stalls_at(memory, PathBuf::from(PRESSURE_MEMORY))
}

pub(crate) async fn press_on_stalls_at(memory: Arc<Memory>, path: PathBuf) {
    let descriptor = match tokio::task::spawn_blocking(move || register(&path)).await {
        Ok(Ok((_window, descriptor))) => descriptor,
        Ok(Err(RegistrationError::Unavailable(error))) => {
            tracing::debug!(
                %error,
                "Linux memory pressure stall information is unavailable. The program runs without the PSI pressure source."
            );
            return;
        }
        Ok(Err(RegistrationError::Failed(error))) => {
            warn_start_failure(error);
            return;
        }
        Err(error) => {
            warn_start_failure(error);
            return;
        }
    };
    let reports = match AsyncFd::with_interest(descriptor, Interest::PRIORITY) {
        Ok(descriptor) => KernelReports(descriptor),
        Err(error) => {
            warn_start_failure(error);
            return;
        }
    };
    let Err(error) = press_on_reports(reports, &memory).await;
    tracing::warn!(
        %error,
        "The PSI memory pressure source stopped. The other memory pressure sources keep running."
    );
}

fn warn_start_failure(error: impl std::fmt::Display) {
    tracing::warn!(
        %error,
        "The PSI memory pressure source could not start. The other memory pressure sources keep running."
    );
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RegistrationError {
    Unavailable(Errno),
    Failed(Errno),
}

fn register(path: &Path) -> Result<(u32, OwnedFd), RegistrationError> {
    smallest(|window| try_register(path, window)).map_err(|error| match error {
        Errno::NOENT | Errno::ACCESS | Errno::ROFS => RegistrationError::Unavailable(error),
        _ => RegistrationError::Failed(error),
    })
}

fn try_register(path: &Path, window: u32) -> Result<OwnedFd, Errno> {
    let descriptor = rustix::fs::open(
        path,
        OFlags::RDWR | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    write_trigger(&descriptor, window)?;
    Ok(descriptor)
}

fn write_trigger(descriptor: &OwnedFd, window: u32) -> Result<(), Errno> {
    let mut line = [0; TRIGGER_ROOM];
    let len = format_trigger(window, &mut line);
    loop {
        match rustix::io::write(descriptor, &line[..len]) {
            Ok(written) if written == len => return Ok(()),
            Ok(_) => return Err(Errno::IO),
            Err(Errno::INTR) => {}
            Err(error) => return Err(error),
        }
    }
}

fn format_trigger(window: u32, line: &mut [u8; TRIGGER_ROOM]) -> usize {
    let mut unwritten = line.as_mut_slice();
    unwritten
        .write_fmt(format_args!("some 1 {window}\0"))
        .expect("the largest trigger line fits its stack array");
    TRIGGER_ROOM - unwritten.len()
}

/// The accepted registration is kept while a smaller window is tried. Dropping
/// the previous value closes its descriptor when a smaller one is accepted.
fn smallest<T>(mut register: impl FnMut(u32) -> Result<T, Errno>) -> Result<(u32, T), Errno> {
    let mut lower = 0;
    let mut window = 0;
    let (mut upper, mut best) = loop {
        match register(window) {
            Ok(registration) => break (window, registration),
            Err(Errno::INVAL) if window < u32::MAX => {
                lower = window;
                window = window.saturating_add(WINDOW_STEP);
            }
            Err(error) => return Err(error),
        }
    };
    while upper - lower > 1 {
        let middle = lower + (upper - lower) / 2;
        match register(middle) {
            Ok(registration) => {
                upper = middle;
                best = registration;
            }
            Err(Errno::INVAL) => lower = middle,
            Err(error) => return Err(error),
        }
    }
    Ok((upper, best))
}

trait Reports {
    async fn next(&mut self) -> io::Result<()>;
}

struct KernelReports(AsyncFd<OwnedFd>);

impl Reports for KernelReports {
    async fn next(&mut self) -> io::Result<()> {
        let mut ready = self.0.ready(Interest::PRIORITY).await?;
        ready.clear_ready();
        Ok(())
    }
}

async fn press_on_reports(mut reports: impl Reports, memory: &Memory) -> io::Result<Infallible> {
    loop {
        reports.next().await?;
        memory.press();
        memory.wake();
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
    fn the_search_finds_the_first_window_of_a_contiguous_accepted_set() {
        for minimum in [1, WINDOW_STEP, WINDOW_STEP + 1, u32::MAX] {
            let (window, registration) = smallest(|window| {
                if window >= minimum {
                    Ok(window)
                } else {
                    Err(Errno::INVAL)
                }
            })
            .expect("a window is accepted");
            assert_eq!(window, minimum);
            assert_eq!(registration, minimum);
        }
    }

    #[test]
    fn the_search_finds_the_first_multiple_of_a_step() {
        let multiple = 2 * WINDOW_STEP;
        let (window, _) = smallest(|window| {
            if window > 0 && window % multiple == 0 {
                Ok(window)
            } else {
                Err(Errno::INVAL)
            }
        })
        .expect("a multiple is accepted");
        assert_eq!(window, multiple);
    }

    #[test]
    fn the_search_finds_one_single_step_value() {
        let only = 3 * WINDOW_STEP;
        let (window, _) = smallest(|window| {
            if window == only {
                Ok(window)
            } else {
                Err(Errno::INVAL)
            }
        })
        .expect("the step value is accepted");
        assert_eq!(window, only);
    }

    #[test]
    fn the_search_refuses_an_empty_accepted_set() {
        let result = smallest::<u32>(|_| Err(Errno::INVAL));
        assert_eq!(result, Err(Errno::INVAL));
    }

    #[test]
    fn the_search_makes_no_call_after_an_acceptance_at_zero() {
        let mut calls = 0;
        let (window, _) = smallest(|window| {
            calls += 1;
            Ok(window)
        })
        .expect("zero is accepted");
        assert_eq!(window, 0);
        assert_eq!(calls, 1);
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
    fn only_the_registration_of_the_window_found_stays_alive() {
        let live = Arc::new(AtomicUsize::new(0));
        let (window, best) = smallest(|window| {
            if window > WINDOW_STEP {
                Ok(Live::new(&live))
            } else {
                Err(Errno::INVAL)
            }
        })
        .expect("a window is accepted");
        assert_eq!(window, WINDOW_STEP + 1);
        assert_eq!(live.load(Ordering::SeqCst), 1);
        drop(best);
        assert_eq!(live.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn an_error_other_than_a_refused_window_ends_the_search() {
        let result = smallest(|window| match window {
            0 => Err(Errno::INVAL),
            WINDOW_STEP => Err(Errno::OPNOTSUPP),
            _ => Ok(window),
        });
        assert_eq!(result, Err(Errno::OPNOTSUPP));
    }

    #[test]
    fn a_trigger_line_has_the_kernel_format_and_a_zero_byte() {
        let cases: [(u32, &[u8]); 3] = [
            (0, b"some 1 0\0"),
            (1, b"some 1 1\0"),
            (u32::MAX, b"some 1 4294967295\0"),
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
        assert!(pending(asked.as_mut()).await, "the attempt is refused");
        let pressure = memory.pressure();

        giving.store(true, Ordering::SeqCst);
        send.send(Ok(())).expect("the report is sent");
        tokio::select! {
            error = &mut watching => panic!("the watch ended: {error:?}"),
            ((), ()) = async { tokio::join!(pressure, asked) } => {}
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
    async fn the_running_kernel_keeps_only_the_smallest_registered_trigger() {
        match register(Path::new(PRESSURE_MEMORY)) {
            Err(RegistrationError::Unavailable(_)) => {
                press_on_stalls_at(Memory::host(), PathBuf::from(PRESSURE_MEMORY)).await;
            }
            Err(error) => panic!("the running kernel refused the search: {error:?}"),
            Ok((window, trigger)) => {
                assert_eq!(write_trigger(&trigger, window), Err(Errno::BUSY));
                if window > 0 {
                    assert_eq!(
                        try_register(Path::new(PRESSURE_MEMORY), window - 1).map(|_| ()),
                        Err(Errno::INVAL)
                    );
                }
            }
        }
    }
}
