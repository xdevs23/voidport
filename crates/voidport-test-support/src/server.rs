use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle;

use tokio::sync::oneshot;
use voidport_actor::{ManualPressure, MemoryCoordinator};
use voidport_spawn::channel;
use voidportd::control::service::Service;
use voidportd::daemon::{self, Daemon, DaemonConfig, StartupError};
use voidportd::data::Transport;
use voidportd::holder::{self, Held, Serving};
use voidportd::launch::LaunchSummary;
use voidportd::state::Environment;

use crate::{ControlClient, TempDir, until};

/// The holder side and the serving side of the server both run in the test
/// process, so a test can read their descriptor table through `/proc/self/fd`.
#[derive(Debug)]
pub struct RunningServer {
    socket: PathBuf,
    data_tcp: Option<SocketAddr>,
    data_unix: Option<PathBuf>,
    service: Arc<Service>,
    launch_summary: Option<LaunchSummary>,
    shutdown: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
    _directory: TempDir,
}

impl RunningServer {
    /// The server shares `directory`, the directory its state file lies in.
    /// The directory is therefore removed only once the server is dropped.
    ///
    /// # Errors
    ///
    /// Returns why the daemon does not start.
    ///
    /// # Panics
    ///
    /// Panics where the state file does not lie in `directory`, a listener
    /// reports an endpoint that does not parse, the runtime or the socket pair
    /// cannot be made, the exchange between the holder side and the serving
    /// side fails or the control plane stops serving with an error.
    pub fn start(config: &DaemonConfig, directory: &TempDir) -> Result<Self, StartupError> {
        assert!(
            config.state_file.starts_with(directory.path()),
            "the state file {} lies in {}",
            config.state_file.display(),
            directory.path().display()
        );
        let (held, _document) = daemon::acquire(config)?;
        let launch_summary = config.seed.as_ref().map(|seed| held.launch_summary(seed));
        let socket = held.control_socket().to_path_buf();
        let (shutdown, shutdown_signal) = oneshot::channel();
        let (started, starting) = mpsc::channel();
        let thread = std::thread::spawn({
            let config = config.clone();
            let socket = socket.clone();
            move || hold_and_serve(held, &config, &socket, &started, shutdown_signal)
        });
        let service = match starting.recv() {
            Ok(Ok(service)) => service,
            Ok(Err(error)) => {
                thread.join().expect("the server thread exits cleanly");
                return Err(error);
            }
            Err(_thread_ended) => std::panic::resume_unwind(
                thread
                    .join()
                    .expect_err("the server thread reports its start before it returns"),
            ),
        };
        // The endpoints as reported by the control plane, where a configured
        // port 0 is resolved.
        let listeners = service.listeners();
        let bound = |transport: Transport| {
            listeners
                .iter()
                .find(|listener| listener.transport == transport.as_str())
                .map(|listener| listener.endpoint.as_str())
        };
        let data_tcp = bound(Transport::Tcp).map(|endpoint| {
            endpoint
                .parse()
                .expect("a tcp listener reports a socket address")
        });
        let data_unix = bound(Transport::Unix).map(PathBuf::from);
        Ok(Self {
            socket,
            data_tcp,
            data_unix,
            service,
            launch_summary,
            shutdown: Some(shutdown),
            thread: Some(thread),
            _directory: directory.clone(),
        })
    }

    /// What a launch with a seed prints.
    #[must_use]
    pub fn launch_summary(&self) -> Option<&LaunchSummary> {
        self.launch_summary.as_ref()
    }

    #[must_use]
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    #[must_use]
    pub fn service(&self) -> &Service {
        &self.service
    }

    /// # Panics
    ///
    /// Panics where no tcp data listener is configured.
    #[must_use]
    pub fn data_tcp(&self) -> SocketAddr {
        self.data_tcp.expect("a tcp data listener is configured")
    }

    /// # Panics
    ///
    /// Panics where no unix data listener is configured.
    #[must_use]
    pub fn data_unix(&self) -> &Path {
        self.data_unix
            .as_deref()
            .expect("a unix data listener is configured")
    }

    /// # Panics
    ///
    /// Panics where the control socket does not accept the connection.
    #[must_use]
    pub fn connect(&self) -> ControlClient {
        ControlClient::connect(&self.socket).expect("the control socket accepts connections")
    }

    /// Whether the server has been stopped or its thread has ended by itself.
    #[must_use]
    pub fn has_exited(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
    }

    pub fn until(&self, condition: impl FnMut() -> bool) {
        until(|| self.has_exited(), condition);
    }

    /// # Panics
    ///
    /// Panics where the server thread panicked.
    pub fn stop(&mut self) {
        // The sender dropped ends the wait of the server, as a sent value would.
        drop(self.shutdown.take());
        if let Some(thread) = self.thread.take() {
            thread.join().expect("the server thread exits cleanly");
        }
    }
}

/// Once `stop` returns, both planes have ended and the server has flushed
/// every record store. Nothing writes into the directory any more when the
/// fields are dropped.
impl Drop for RunningServer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Runs the holder side and the serving side over a socket pair, as the two
/// processes of voidportd do, until `shutdown` resolves. `started` gets the
/// service once it serves, or why it does not start.
fn hold_and_serve(
    mut held: Held,
    config: &DaemonConfig,
    control_socket: &Path,
    started: &mpsc::Sender<Result<Arc<Service>, StartupError>>,
    shutdown: oneshot::Receiver<()>,
) {
    let (holder_end, serving_end) = channel::pair().expect("a socket pair");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a tokio runtime");
    runtime.block_on(async {
        let (ended, serving_ended) = oneshot::channel::<()>();
        let serving = async {
            let served = holder::serve(
                serving_end,
                &config.state_file,
                control_socket,
                async |Serving {
                           handed,
                           holder,
                           ready,
                           stopped,
                       }| {
                    let (_pressure, source) = ManualPressure::new();
                    let memory = MemoryCoordinator::start(source);
                    let daemon = match Daemon::start_on(config, handed, holder, memory).await {
                        Ok(daemon) => daemon,
                        Err(error) => {
                            drop(started.send(Err(error)));
                            return Ok(());
                        }
                    };
                    ready.report().await?;
                    drop(started.send(Ok(daemon.service())));
                    let mut asked = Ok(());
                    daemon
                        .serve(async {
                            asked = stopped.asked().await;
                        })
                        .await
                        .expect("the control plane serves");
                    asked
                },
            )
            .await;
            drop(ended);
            served.expect("the serving side exchanges with the holder side");
        };
        let holding = holder::hold_in_process(
            &mut held,
            holder_end,
            async {
                drop(serving_ended.await);
            },
            async {
                drop(shutdown.await);
            },
        );
        let ((), held) = tokio::join!(serving, holding);
        held.expect("the holder side watches its end of the pair");
    });
}

#[must_use]
pub fn daemon_config(state_file: &Path) -> DaemonConfig {
    let directory = state_file.parent().unwrap_or_else(|| Path::new("."));
    DaemonConfig::new(state_file).with_control_socket(directory.join("control.sock"))
}

/// The real invoking identity, because only the identity of the server can be
/// applied without `CAP_CHOWN`.
#[must_use]
pub fn invoking_environment(state_dir: &Path) -> Environment {
    Environment::new(
        rustix::process::getuid().as_raw(),
        rustix::process::getgid().as_raw(),
        state_dir,
    )
}

#[must_use]
pub fn open_descriptors(path: &Path) -> usize {
    let Ok(entries) = fs::read_dir("/proc/self/fd") else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .filter(|entry| fs::read_link(entry.path()).is_ok_and(|target| target == path))
        .count()
}

/// The flags a descriptor was opened with are in `/proc/self/fdinfo`. The
/// request that asked for them cannot be read back.
#[must_use]
pub fn descriptor_flags(path: &Path) -> Vec<u32> {
    let Ok(entries) = fs::read_dir("/proc/self/fd") else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter(|entry| fs::read_link(entry.path()).is_ok_and(|target| target == path))
        .filter_map(|entry| {
            let info = fs::read_to_string(
                Path::new("/proc/self/fdinfo").join(entry.file_name().as_os_str()),
            )
            .ok()?;
            let flags = info.lines().find_map(|line| line.strip_prefix("flags:"))?;
            u32::from_str_radix(flags.trim(), 8).ok()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_directory_is_removed_only_once_the_server_is_dropped() {
        let directory = TempDir::new("server-directory");
        let state_file = directory.write("state.toml", "[server]\n");
        let server = RunningServer::start(&daemon_config(&state_file), &directory)
            .expect("the server starts");
        let path = directory.path().to_path_buf();
        drop(directory);
        assert!(path.exists(), "the server shares the directory");
        drop(server);
        assert!(!path.exists(), "the dropped server released the directory");
    }

    #[test]
    #[should_panic(expected = "lies in")]
    fn a_state_file_outside_the_directory_is_refused() {
        let directory = TempDir::new("server-directory");
        let elsewhere = TempDir::new("server-elsewhere");
        let state_file = elsewhere.write("state.toml", "[server]\n");
        drop(RunningServer::start(
            &daemon_config(&state_file),
            &directory,
        ));
    }
}
