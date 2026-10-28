use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::{Context as _, Result};
use tokio::sync::{Notify, oneshot};
use tokio::task::JoinHandle;
use voidport_spawn::Stream;
use voidport_tui::{LaunchNotes, Options, Presentation, Serving, Stopper};
use voidportd::holder::Ended;
use voidportd::launch::LaunchSummary;

pub const LOG_FILE: &str = "voidportd.log";

/// The subscriber is installed before the command line is parsed, but the
/// launch logs while it is worked out and the destination is only known
/// afterwards. So the destination moves, because `tracing` allows one
/// subscriber per process.
#[derive(Debug)]
enum Destination {
    Stderr,
    File(std::fs::File),
    Discard,
}

static DESTINATION: OnceLock<Mutex<Destination>> = OnceLock::new();

struct Diagnostics;

impl Write for Diagnostics {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let mut destination = destination().lock().unwrap_or_else(|poisoned| {
            // A panicking writer must not silence the log that would explain it.
            poisoned.into_inner()
        });
        match &mut *destination {
            Destination::Stderr => io::stderr().write(buffer),
            Destination::File(file) => file.write(buffer),
            Destination::Discard => Ok(buffer.len()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut destination = destination()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &mut *destination {
            Destination::Stderr => io::stderr().flush(),
            Destination::File(file) => file.flush(),
            Destination::Discard => Ok(()),
        }
    }
}

fn destination() -> &'static Mutex<Destination> {
    DESTINATION.get_or_init(|| Mutex::new(Destination::Stderr))
}

/// Colour is off because the same records may end up in a log file.
pub fn install() {
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(|| Diagnostics)
        .with_env_filter(filter())
        .init();
}

/// An empty `RUST_LOG` counts as absent: `EnvFilter::try_from_default_env`
/// parses it into a filter that enables nothing. An unparseable value falls
/// back the same way.
fn filter() -> tracing_subscriber::EnvFilter {
    let default = || tracing_subscriber::EnvFilter::new("info");
    match std::env::var(tracing_subscriber::EnvFilter::DEFAULT_ENV) {
        Ok(directives) if !directives.trim().is_empty() => {
            tracing_subscriber::EnvFilter::try_new(directives).unwrap_or_else(|_| default())
        }
        _ => default(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Logging {
    Discard,
    File(PathBuf),
}

impl Logging {
    #[must_use]
    pub fn choose(log_file: Option<PathBuf>, state_file: Option<&Path>) -> Self {
        match (log_file, state_file) {
            (Some(path), _) => Self::File(path),
            (None, Some(state_file)) => Self::File(
                state_file
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join(LOG_FILE),
            ),
            (None, None) => Self::Discard,
        }
    }

    /// Called before the interface takes over the terminal, so no log line
    /// corrupts the frame.
    ///
    /// # Errors
    ///
    /// Fails if the log file cannot be opened, leaving the destination as it
    /// was.
    pub fn redirect(&self) -> Result<()> {
        let next = self.open()?.map_or(Destination::Discard, Destination::File);
        *destination()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next;
        Ok(())
    }

    /// `None` where the log is discarded.
    #[must_use]
    pub fn file(&self) -> Option<&Path> {
        match self {
            Self::Discard => None,
            Self::File(path) => Some(path),
        }
    }

    /// Like [`Self::redirect`], and opens the file once more for the serving
    /// process.
    ///
    /// # Errors
    ///
    /// Fails if the log file cannot be opened.
    pub fn redirect_serving(&self) -> Result<ServingLog> {
        self.redirect()?;
        self.open().map(ServingLog)
    }

    fn open(&self) -> Result<Option<File>> {
        match self {
            Self::Discard => Ok(None),
            Self::File(path) => std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map(Some)
                .with_context(|| format!("cannot open the log file {}", path.display())),
        }
    }
}

/// `None` discards the log of the serving process.
#[derive(Debug)]
pub struct ServingLog(Option<File>);

impl ServingLog {
    #[must_use]
    pub fn stream(&self) -> Stream<'_> {
        self.0
            .as_ref()
            .map_or(Stream::Null, |file| Stream::Descriptor(file.as_fd()))
    }
}

#[must_use]
pub fn notes(summary: &LaunchSummary) -> LaunchNotes {
    LaunchNotes {
        namespace: summary.namespace.to_string(),
        mounts: summary
            .mounts
            .iter()
            .map(std::string::ToString::to_string)
            .collect(),
        control_command: summary.control_command(),
        auth_note: summary.auth_note(),
    }
}

/// In raw mode Ctrl-C is a key press. A SIGTERM or SIGINT from another
/// terminal is passed to the interface as a stop.
///
/// # Errors
///
/// Returns the failure of the interface: an unreachable socket or an unusable
/// terminal.
pub async fn attach(
    socket: PathBuf,
    terminated: impl Future<Output = ()> + Send + 'static,
) -> Result<(), voidport_tui::Error> {
    let options = Options::new(socket);
    let (ready, stopper) = oneshot::channel::<Stopper>();
    let forwarding = tokio::spawn(async move {
        if let Ok(stopper) = stopper.await {
            terminated.await;
            stopper.stop();
        }
    });
    let presented = tokio::task::spawn_blocking(move || {
        voidport_tui::run(&options, Presentation::Attach, move |stopper| {
            ready
                .send(stopper)
                .expect("the forwarding task waits until the interface returns");
        })
    })
    .await
    .expect("the interface thread does not panic unobserved");
    forwarding.abort();
    presented
}

/// The interface presenting the server the holder process runs. The quit and
/// the interface's end both call `stop`.
#[must_use]
pub fn present_serving(
    socket: PathBuf,
    notes: Option<LaunchNotes>,
    stop: Arc<Notify>,
) -> Presenting {
    let (ready, stopper) = oneshot::channel();
    let interface = tokio::task::spawn_blocking(move || {
        let quit = Arc::clone(&stop);
        let presented = voidport_tui::run(
            &Options::new(socket),
            Presentation::Serving(Serving {
                notes,
                shutdown: Box::new(move || quit.notify_one()),
            }),
            move |stopper| {
                let _finished_without_it = ready.send(stopper);
            },
        );
        stop.notify_one();
        presented
    });
    Presenting { stopper, interface }
}

#[derive(Debug)]
pub struct Presenting {
    stopper: oneshot::Receiver<Stopper>,
    interface: JoinHandle<Result<(), voidport_tui::Error>>,
}

/// Shown by the interface as the reason the server stopped, after a serving
/// process ended before it was ready.
const SERVING_FAILED: &str = "the process that handles requests ended before it was ready; fix the cause shown in the log file, then start voidportd again";

impl Presenting {
    /// Called once the server has stopped. A stop that was asked for ends the
    /// interface as a SIGTERM would, and a failure is shown by it.
    ///
    /// # Errors
    ///
    /// Returns the failure of the interface.
    pub async fn finish(self, ended: Ended) -> Result<(), voidport_tui::Error> {
        // An interface that ended before it was ready dropped the sender.
        if let Ok(stopper) = self.stopper.await {
            let outcome = match ended {
                Ended::Stopped => {
                    stopper.stop();
                    Ok(())
                }
                Ended::Failed => Err(SERVING_FAILED.to_owned()),
            };
            stopper.server_stopped(outcome);
        }
        self.interface
            .await
            .expect("the interface thread does not panic unobserved")
    }
}
