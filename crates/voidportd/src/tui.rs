// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, mpsc};

use anyhow::{Context as _, Result};
use tokio::sync::{Notify, oneshot};
use tokio::task::JoinHandle;
use voidport_spawn::Stream;
use voidport_tui::{LaunchNotes, Options, Presentation, Serving, Stopper};
use voidportd::holder::Ended;
use voidportd::launch::LaunchSummary;

pub const LOG_FILE: &str = "voidportd.log";

#[derive(Debug)]
enum Destination {
    Stderr,
    File(File),
    Discard,
}

enum LogMsg {
    Write(Vec<u8>),
    Flush(mpsc::SyncSender<()>),
    Redirect(Destination, mpsc::SyncSender<()>),
}

static LOGGER: OnceLock<mpsc::SyncSender<LogMsg>> = OnceLock::new();

fn logger() -> &'static mpsc::SyncSender<LogMsg> {
    LOGGER.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<LogMsg>(1024);
        let spawned = std::thread::Builder::new()
            .name("voidport-log".to_owned())
            .spawn(move || {
                let mut destination = Destination::Stderr;
                while let Ok(msg) = rx.recv() {
                    match msg {
                        LogMsg::Write(bytes) => match &mut destination {
                            Destination::Stderr => {
                                if io::stderr().write_all(&bytes).is_err() {
                                    destination = Destination::Discard;
                                }
                            }
                            Destination::File(file) => {
                                if file.write_all(&bytes).is_err() {
                                    destination = Destination::Discard;
                                }
                            }
                            Destination::Discard => {}
                        },
                        LogMsg::Flush(ack) => {
                            match &mut destination {
                                Destination::Stderr => {
                                    if io::stderr().flush().is_err() {
                                        destination = Destination::Discard;
                                    }
                                }
                                Destination::File(file) => {
                                    if file.flush().is_err() {
                                        destination = Destination::Discard;
                                    }
                                }
                                Destination::Discard => {}
                            }
                            if ack.send(()).is_err() {
                                destination = Destination::Discard;
                            }
                        }
                        LogMsg::Redirect(next, ack) => {
                            destination = next;
                            if ack.send(()).is_err() {
                                destination = Destination::Discard;
                            }
                        }
                    }
                }
            });
        if spawned.is_err() {
            drop(io::stderr().write_all(b"voidportd: failed to start diagnostics thread\n"));
        }
        tx
    })
}

struct Diagnostics;

impl Write for Diagnostics {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match logger().try_send(LogMsg::Write(buffer.to_vec())) {
            Ok(()) | Err(mpsc::TrySendError::Full(_)) => Ok(buffer.len()),
            Err(mpsc::TrySendError::Disconnected(_)) => io::stderr().write(buffer),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        let (tx, rx) = mpsc::sync_channel(1);
        if logger().send(LogMsg::Flush(tx)).is_ok() && rx.recv().is_err() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "log thread ended",
            ));
        }
        Ok(())
    }
}

pub fn install() {
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(|| Diagnostics)
        .with_env_filter(filter())
        .init();
}

fn filter() -> tracing_subscriber::EnvFilter {
    let default = || tracing_subscriber::EnvFilter::new("info");
    match std::env::var(tracing_subscriber::EnvFilter::DEFAULT_ENV) {
        Ok(directives) if !directives.trim().is_empty() => {
            tracing_subscriber::EnvFilter::try_new(&directives).unwrap_or_else(|err| {
                eprintln!(
                    "voidportd: invalid {} ({directives:?}): {err}; falling back to info",
                    tracing_subscriber::EnvFilter::DEFAULT_ENV
                );
                default()
            })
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

    /// # Errors
    /// Fails if the log file cannot be opened, leaving the destination unchanged.
    pub fn redirect(&self) -> Result<()> {
        let next = self.open()?.map_or(Destination::Discard, Destination::File);
        let (tx, rx) = mpsc::sync_channel(1);
        if logger().send(LogMsg::Redirect(next, tx)).is_ok() && rx.recv().is_err() {
            anyhow::bail!("diagnostics thread stopped before redirect completed");
        }
        Ok(())
    }

    #[must_use]
    pub fn file(&self) -> Option<&Path> {
        match self {
            Self::Discard => None,
            Self::File(path) => Some(path),
        }
    }

    /// # Errors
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
                .with_context(|| format!("cannot open log file {}", path.display())),
        }
    }
}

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

/// # Errors
/// Returns an error if the control socket is unreachable or the terminal fails.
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
            drop(ready.send(stopper));
        })
    })
    .await
    .map_err(|_| voidport_tui::Error::Terminal(io::Error::other("interface thread panicked")))?;
    forwarding.abort();
    presented
}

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
                drop(ready.send(stopper));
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

const SERVING_FAILED: &str =
    "serving process ended before ready; fix the cause in the log file, then start voidportd again";

impl Presenting {
    /// # Errors
    /// Returns an error if the terminal interface fails.
    pub async fn finish(self, ended: Ended) -> Result<(), voidport_tui::Error> {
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
        self.interface.await.map_err(|_| {
            voidport_tui::Error::Terminal(io::Error::other("interface thread panicked"))
        })?
    }
}
