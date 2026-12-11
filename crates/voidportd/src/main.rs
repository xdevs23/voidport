#![forbid(unsafe_code)]

mod cli;
mod tui;

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context as _, Result, anyhow};
use clap::Parser as _;
use rustix::process::{Signal, set_parent_process_death_signal};
use tokio::sync::Notify;
use voidport_actor::{MemoryCoordinator, PsiPressureSource};
use voidport_control::{NamespaceName, ShareMode, find_control_socket};
use voidport_spawn::{Program, Stream, channel};
use voidportd::daemon::{self, Daemon, DaemonConfig};
use voidportd::error::render;
use voidportd::holder::{self, Ended, HolderError, Launch, PairError, Serving};
use voidportd::launch::LaunchSummary;
use voidportd::reclaim;
use voidportd::seed::Seed;
use voidportd::seed::shared_path::SharedPath;
use voidportd::state::Listener;

use crate::cli::{Args, Command, SERVING_COMMAND, ServingArgs, ShareArgs, WorkerArgs};
use crate::tui::{Logging, Presenting, ServingLog};

fn main() -> ExitCode {
    // Installed before the command line is parsed: working out the launch
    // logs, and a later subscriber would drop those records.
    tui::install();
    let plan = match plan(Args::parse()) {
        Ok(plan) => plan,
        Err(error) => {
            eprintln!("voidportd: {error:#}");
            return ExitCode::FAILURE;
        }
    };
    // Before the runtime starts its worker threads, which `run` brings up.
    if matches!(plan, Plan::Serve { .. } | Plan::Worker { .. }) {
        reclaim::confine_arenas();
    }
    if matches!(plan, Plan::Serve { .. })
        && let Err(error) = set_parent_process_death_signal(Some(Signal::KILL))
    {
        tracing::warn!(%error, "failed to set PR_SET_PDEATHSIG for serving process");
    }
    run(plan)
}

#[tokio::main]
async fn run(plan: Plan) -> ExitCode {
    // Registered before anything is bound or written, so a failure is only a
    // launch that does not happen.
    let terminated = match terminated() {
        Ok(terminated) => terminated,
        Err(error) => {
            eprintln!("voidportd: {error}");
            return ExitCode::FAILURE;
        }
    };
    match plan {
        Plan::Attach { socket, logging } => {
            let socket = match attach_socket(socket) {
                Ok(socket) => socket,
                Err(error) => {
                    eprintln!("voidportd: {error:#}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(error) = logging.redirect() {
                eprintln!("voidportd: {error:#}");
                return ExitCode::FAILURE;
            }
            match tui::attach(socket, terminated).await {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("voidportd: {}", render(&error));
                    ExitCode::FAILURE
                }
            }
        }
        Plan::Hold { config, present } => hold(config, present, terminated).await,
        Plan::Serve {
            config,
            control_socket,
        } => {
            let code = match serve(&config, &control_socket).await {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("voidportd: {error:#}");
                    ExitCode::FAILURE
                }
            };
            drop(terminated);
            code
        }
        Plan::Worker { state_file } => {
            let code = match run_worker_process(state_file).await {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("voidportd: {error:#}");
                    ExitCode::FAILURE
                }
            };
            drop(terminated);
            code
        }
    }
}

async fn run_worker_process(state_file: PathBuf) -> Result<()> {
    let pair = channel::from_stdin().context("cannot read worker IPC descriptor from stdin")?;
    voidportd::mesh::run_worker(state_file, pair)
        .await
        .context("spillover worker failed")
}

async fn hold(
    config: DaemonConfig,
    present: Option<Logging>,
    terminated: impl Future<Output = ()>,
) -> ExitCode {
    // A plain launch logs to stderr, so stdout contains only the mount
    // commands. A presented launch moves the log of both processes off the
    // terminal.
    let serving_log = match present.as_ref().map(Logging::redirect_serving).transpose() {
        Ok(serving_log) => serving_log,
        Err(error) => {
            eprintln!("voidportd: {error:#}");
            return ExitCode::FAILURE;
        }
    };
    let (mut held, document) = match daemon::acquire(&config) {
        Ok(acquired) => acquired,
        Err(error) => {
            eprintln!("voidportd: {}", render(&error));
            return ExitCode::FAILURE;
        }
    };
    let control_socket = held.control_socket().to_path_buf();
    let launch = Launch {
        program: Program::current_executable().to_path_buf(),
        arguments: serving_arguments(&config, &control_socket),
        stderr: serving_log
            .as_ref()
            .map_or(Stream::Inherit, ServingLog::stream),
    };
    let summary = config.seed.as_ref().map(|seed| held.launch_summary(seed));
    let stop = Arc::new(Notify::new());
    let mut announced = None;
    let ended = holder::hold(
        &mut held,
        &launch,
        async {
            tokio::select! {
                () = terminated => {}
                () = stop.notified() => {}
            }
        },
        || {
            tracing::info!(
                state_file = %config.state_file.display(),
                control_socket = %control_socket.display(),
                namespaces = document.namespaces.len(),
                "voidportd started"
            );
            announced = Some(announce(
                present.is_some(),
                summary.as_ref(),
                &control_socket,
                &stop,
            ));
        },
    )
    .await;
    // Before an interface is told, so that it cannot connect to a socket
    // whose serving process has ended.
    drop(held);
    if !stopped_as_asked(ended, announced, present.as_ref()).await {
        return ExitCode::FAILURE;
    }
    tracing::info!("voidportd stopped");
    ExitCode::SUCCESS
}

/// What the holder did once the first serving process was ready.
enum Announced {
    /// Readiness could not be reported, so voidportd stops.
    Unreported,
    Printed,
    Presenting(Presenting),
}

fn announce(
    presented: bool,
    summary: Option<&LaunchSummary>,
    control_socket: &Path,
    stop: &Arc<Notify>,
) -> Announced {
    if let Err(error) = sd_notify::notify(&[sd_notify::NotifyState::Ready]) {
        eprintln!(
            "voidportd: cannot report readiness to the socket named by NOTIFY_SOCKET: {error}; \
             start the server with NOTIFY_SOCKET unset, or naming a socket that receives \
             datagrams"
        );
        stop.notify_one();
        return Announced::Unreported;
    }
    if presented {
        return Announced::Presenting(tui::present_serving(
            control_socket.to_path_buf(),
            summary.map(tui::notes),
            Arc::clone(stop),
        ));
    }
    if let Some(summary) = summary {
        println!("{summary}");
    }
    Announced::Printed
}

/// A presented launch logs into a file, so a start that fails before
/// anything was presented is reported on the terminal too.
async fn stopped_as_asked(
    ended: Ended,
    announced: Option<Announced>,
    present: Option<&Logging>,
) -> bool {
    match announced {
        Some(Announced::Unreported) => false,
        Some(Announced::Presenting(presenting)) => match presenting.finish(ended).await {
            Ok(()) => ended == Ended::Stopped,
            Err(error) => {
                eprintln!("voidportd: {}", render(&error));
                false
            }
        },
        Some(Announced::Printed) => ended == Ended::Stopped,
        None => {
            if ended == Ended::Failed
                && let Some(logging) = present
            {
                eprintln!("voidportd: {}", holder::END_BEFORE_READY);
                if let Some(log_file) = logging.file() {
                    eprintln!(
                        "voidportd: The cause is in the log file {}. Fix it, then start voidportd again.",
                        log_file.display()
                    );
                }
            }
            ended == Ended::Stopped
        }
    }
}

/// Read back by [`plan`] through [`ServingArgs`].
fn serving_arguments(config: &DaemonConfig, control_socket: &Path) -> Vec<OsString> {
    let mut arguments = vec![
        SERVING_COMMAND.into(),
        "--".into(),
        config.state_file.clone().into(),
        control_socket.into(),
    ];
    arguments.extend(config.log_file.clone().map(OsString::from));
    arguments
}

async fn serve(config: &DaemonConfig, control_socket: &Path) -> Result<()> {
    let pair = channel::from_stdin()
        .map_err(PairError::Prepare)
        .map_err(HolderError::Exchange)?;
    holder::serve(
        pair,
        &config.state_file,
        control_socket,
        async |Serving {
                   handed,
                   holder,
                   ready,
                   stopped,
               }| {
            let memory = MemoryCoordinator::start(PsiPressureSource::system_default());
            let daemon = Daemon::start_on(config, handed, holder, memory).await?;
            ready.report().await?;
            let mut asked = Ok(());
            daemon
                .serve(async {
                    asked = stopped.asked().await;
                })
                .await?;
            Ok(asked?)
        },
    )
    .await
}

#[derive(Debug)]
enum Plan {
    /// The process the operator starts, which has the sockets open and starts
    /// the process that serves them.
    Hold {
        config: DaemonConfig,
        present: Option<Logging>,
    },
    Serve {
        config: DaemonConfig,
        control_socket: PathBuf,
    },
    Worker {
        state_file: PathBuf,
    },
    Attach {
        /// `None` is resolved in [`attach_socket`], because the lookup connects.
        socket: Option<PathBuf>,
        logging: Logging,
    },
}

fn plan(args: Args) -> Result<Plan> {
    let Args {
        state,
        control_socket,
        tui,
        log_file,
        command,
    } = args;
    if tui && state.is_none() && command.is_none() {
        return Ok(Plan::Attach {
            socket: control_socket,
            logging: Logging::choose(log_file, None),
        });
    }
    let mut config = match command {
        None => {
            let state = state.context(
                "no state file: pass --state PATH, use `voidportd share <DIR>` to share a \
                 directory right away, or pass --tui alone to attach to a running server",
            )?;
            DaemonConfig::new(state)
        }
        Some(Command::Share(share)) => {
            let state = match state {
                Some(state) => state,
                None => default_state_file()?,
            };
            DaemonConfig::new(state).with_seed(seed(share)?)
        }
        Some(Command::Serving(ServingArgs {
            state_file,
            control_socket_path,
            log_file_path,
        })) => {
            let config = DaemonConfig::new(state_file)
                .with_worker_program(Program::current_executable().to_path_buf());
            return Ok(Plan::Serve {
                config: match log_file_path {
                    Some(path) => config.with_log_file(path),
                    None => config,
                },
                control_socket: control_socket_path,
            });
        }
        Some(Command::Worker(WorkerArgs { state_file })) => {
            return Ok(Plan::Worker { state_file });
        }
    };
    if let Some(path) = control_socket {
        config = config.with_control_socket(path);
    }
    let present = tui.then(|| Logging::choose(log_file, Some(&config.state_file)));
    // The Logs screen tails this file through `server-info` in either mode.
    if let Some(Logging::File(path)) = &present {
        config = config.with_log_file(path.clone());
    }
    Ok(Plan::Hold { config, present })
}

/// Runs after [`plan`], because the lookup connects.
fn attach_socket(socket: Option<PathBuf>) -> Result<PathBuf> {
    match socket {
        Some(socket) => Ok(socket),
        None => find_control_socket()
            .map_err(|error| anyhow!("{error}; pass --control-socket PATH to name one")),
    }
}

fn seed(share: ShareArgs) -> Result<Seed> {
    // `DIR` is taken as typed, so a link is shared as a link.
    let working_directory = std::env::current_dir().context("cannot read the working directory")?;
    let shared = SharedPath::from_typed(&share.directory, &working_directory)?;
    if let Some(notice) = shared.notice() {
        tracing::info!("{notice}");
    }
    let directory = shared.path().to_path_buf();
    let namespace = NamespaceName::new(share.name).context("invalid --name")?;
    let mode = if share.ro {
        ShareMode::Ro
    } else {
        ShareMode::Rw
    };
    // The vsock port is validated later through the port rule of the state
    // document, like a configured one.
    let listeners = share
        .addr
        .into_iter()
        .map(|addr| Listener::Tcp { addr })
        .chain(share.unix.into_iter().map(|path| Listener::Unix { path }))
        .chain(share.vsock.into_iter().map(Listener::vsock))
        .collect();
    Ok(Seed::new(directory, namespace, mode, listeners)?)
}

fn default_state_file() -> Result<PathBuf> {
    let directory = voidport_control::user_state_directory().context(
        "neither XDG_STATE_HOME nor HOME is set: pass --state PATH to say where the \
         state file should live",
    )?;
    std::fs::create_dir_all(&directory)
        .with_context(|| format!("cannot create {}", directory.display()))?;
    let state_file = directory.join("state.toml");
    tracing::info!(state_file = %state_file.display(), "sharing into the default state file");
    Ok(state_file)
}

/// Both signal streams are registered before the future exists, so a
/// registration failure is raised. A resolved future means stop.
fn terminated() -> io::Result<impl Future<Output = ()> + Send + 'static> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut interrupt =
        signal(SignalKind::interrupt()).map_err(|error| cannot_listen("SIGINT", &error))?;
    let mut terminate =
        signal(SignalKind::terminate()).map_err(|error| cannot_listen("SIGTERM", &error))?;
    Ok(async move {
        let signal = tokio::select! {
            _ = interrupt.recv() => "SIGINT",
            _ = terminate.recv() => "SIGTERM",
        };
        tracing::info!(signal, "shutting down");
    })
}

fn cannot_listen(signal: &str, error: &io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("cannot listen for {signal}: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_termination_future_is_pending_until_sigint_resolves_it() {
        use std::task::Poll;

        use rustix::process::{getpid, kill_process};

        let terminated = terminated().expect("SIGINT and SIGTERM can be listened for");
        tokio::pin!(terminated);
        let pending =
            std::future::poll_fn(|cx| Poll::Ready(terminated.as_mut().poll(cx).is_pending())).await;
        assert!(pending, "the shutdown future resolved without a signal");
        kill_process(getpid(), Signal::INT).expect("a process can signal itself");
        terminated.await;
    }

    #[test]
    fn a_refused_registration_names_the_signal_and_keeps_the_reason() {
        let error = cannot_listen("SIGTERM", &io::Error::from(io::ErrorKind::PermissionDenied));
        assert_eq!(
            error.to_string(),
            "cannot listen for SIGTERM: permission denied"
        );
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn the_serving_process_reads_the_paths_the_holder_passes() {
        let current = Program::current_executable().to_path_buf();
        let config = DaemonConfig::new("-state.toml")
            .with_log_file("voidportd.log")
            .with_worker_program(&current);
        let control_socket = Path::new("--control.sock");
        let arguments = std::iter::once(OsString::from("voidportd"))
            .chain(serving_arguments(&config, control_socket));
        let Plan::Serve {
            config: read,
            control_socket: read_socket,
        } = plan(Args::parse_from(arguments)).expect("a serving plan")
        else {
            panic!("the arguments start the serving process");
        };
        assert_eq!(read, config);
        assert_eq!(read_socket, control_socket);

        let config = DaemonConfig::new("state.toml").with_worker_program(&current);
        let arguments = std::iter::once(OsString::from("voidportd"))
            .chain(serving_arguments(&config, control_socket));
        let Plan::Serve { config: read, .. } =
            plan(Args::parse_from(arguments)).expect("a serving plan")
        else {
            panic!("the arguments start the serving process");
        };
        assert_eq!(read, config);

        let worker_args = [
            OsString::from("voidportd"),
            OsString::from(crate::cli::WORKER_COMMAND),
            OsString::from("--"),
            OsString::from("-worker-state.toml"),
        ];
        let Plan::Worker { state_file } =
            plan(Args::parse_from(worker_args)).expect("a worker plan")
        else {
            panic!("the arguments start the worker process");
        };
        assert_eq!(state_file, Path::new("-worker-state.toml"));
    }

    #[test]
    fn the_command_line_is_a_valid_clap_definition() {
        use clap::CommandFactory as _;

        Args::command().debug_assert();
    }
}
