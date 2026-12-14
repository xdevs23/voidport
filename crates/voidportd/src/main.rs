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
use tokio::signal::unix::{Signal as UnixSignal, SignalKind, signal};
use tokio::sync::Notify;
use voidport_actor::{MemoryCoordinator, PsiPressureSource};
use voidport_control::{NamespaceName, ShareMode, find_control_socket};
use voidport_spawn::{Program, Stream, channel};
use voidportd::daemon::{self, Daemon, DaemonConfig};
use voidportd::error::render;
use voidportd::holder::{self, Ended, HolderError, Launch, PairError, Serving, StopRequests};
use voidportd::launch::LaunchSummary;
use voidportd::seed::Seed;
use voidportd::seed::shared_path::SharedPath;
use voidportd::state::Listener;

use crate::cli::{Args, Command, SERVING_COMMAND, ServingArgs, ShareArgs, WorkerArgs};
use crate::tui::{Logging, Presenting, ServingLog};

fn main() -> ExitCode {
    tui::install();
    let plan = match plan(Args::parse()) {
        Ok(plan) => plan,
        Err(error) => {
            eprintln!("voidportd: {error:#}");
            return ExitCode::FAILURE;
        }
    };
    if matches!(plan, Plan::Serve { .. })
        && let Err(error) = set_parent_process_death_signal(Some(Signal::KILL))
    {
        tracing::warn!(%error, "failed to set PR_SET_PDEATHSIG for serving process");
    }
    run(plan)
}

#[tokio::main]
async fn run(plan: Plan) -> ExitCode {
    let mut termination = match Termination::listen() {
        Ok(termination) => termination,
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
            let interface_log = logging.file().to_path_buf();
            match tui::attach(socket, interface_log, async move {
                let signal_name = termination.next().await;
                tracing::debug!(signal = signal_name, "stopping attached TUI");
            })
            .await
            {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("voidportd: {}", render(&error));
                    ExitCode::FAILURE
                }
            }
        }
        Plan::Hold { config, present } => hold(config, present, termination).await,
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
            drop(termination);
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
            drop(termination);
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
    termination: Termination,
) -> ExitCode {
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
    let mut requests = Requests {
        termination,
        asked: &stop,
    };
    let ended = holder::hold(&mut held, &launch, &mut requests, || {
        tracing::info!(
            state_file = %config.state_file.display(),
            control_socket = %control_socket.display(),
            namespaces = document.namespaces.len(),
            "voidportd started"
        );
        announced = Some(announce(
            present.as_ref(),
            summary.as_ref(),
            &control_socket,
            &stop,
        ));
    })
    .await;
    drop(held);
    if !stopped_as_asked(ended, announced, present.as_ref()).await {
        return ExitCode::FAILURE;
    }
    tracing::info!("voidportd stopped");
    ExitCode::SUCCESS
}

enum Announced {
    Unreported,
    Printed,
    Presenting(Presenting),
}

fn announce(
    present: Option<&Logging>,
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
    if let Some(logging) = present {
        return Announced::Presenting(tui::present_serving(
            control_socket.to_path_buf(),
            logging.file().to_path_buf(),
            summary.map(tui::notes),
            Arc::clone(stop),
        ));
    }
    if let Some(summary) = summary {
        println!("{summary}");
    }
    Announced::Printed
}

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
                eprintln!(
                    "voidportd: inspect {} for the cause, fix it, then restart voidportd.",
                    logging.file().display()
                );
            }
            ended == Ended::Stopped
        }
    }
}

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
        let log_file = match log_file {
            Some(path) => path,
            None => default_interface_log()?,
        };
        return Ok(Plan::Attach {
            socket: control_socket,
            logging: Logging::new(log_file),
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
    let present = tui.then(|| Logging::beside_state(log_file, &config.state_file));
    if let Some(logging) = &present {
        config = config.with_log_file(logging.file().to_path_buf());
    }
    Ok(Plan::Hold { config, present })
}

fn attach_socket(socket: Option<PathBuf>) -> Result<PathBuf> {
    match socket {
        Some(socket) => Ok(socket),
        None => find_control_socket()
            .map_err(|error| anyhow!("{error}; pass --control-socket PATH to name one")),
    }
}

fn seed(share: ShareArgs) -> Result<Seed> {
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
    let directory = create_user_state_directory(
        "neither XDG_STATE_HOME nor HOME is set: pass --state PATH to choose the state file location",
    )?;
    let state_file = directory.join("state.toml");
    tracing::info!(state_file = %state_file.display(), "sharing into the default state file");
    Ok(state_file)
}

fn default_interface_log() -> Result<PathBuf> {
    let directory = create_user_state_directory(
        "neither XDG_STATE_HOME nor HOME is set: pass --log-file PATH to choose the TUI log location",
    )?;
    Ok(directory.join(tui::INTERFACE_LOG_FILE))
}

fn create_user_state_directory(unset: &'static str) -> Result<PathBuf> {
    let directory = voidport_control::user_state_directory().context(unset)?;
    std::fs::create_dir_all(&directory)
        .with_context(|| format!("cannot create {}", directory.display()))?;
    Ok(directory)
}

struct Termination {
    interrupt: UnixSignal,
    terminate: UnixSignal,
}

impl Termination {
    fn listen() -> io::Result<Self> {
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())
                .map_err(|error| cannot_listen("SIGINT", &error))?,
            terminate: signal(SignalKind::terminate())
                .map_err(|error| cannot_listen("SIGTERM", &error))?,
        })
    }

    async fn next(&mut self) -> &'static str {
        let signal_name = tokio::select! {
            _ = self.interrupt.recv() => "SIGINT",
            _ = self.terminate.recv() => "SIGTERM",
        };
        tracing::info!(signal = signal_name, "shutting down");
        signal_name
    }
}

struct Requests<'a> {
    termination: Termination,
    asked: &'a Notify,
}

impl StopRequests for Requests<'_> {
    async fn requested(&mut self) -> Option<&'static str> {
        tokio::select! {
            signal_name = self.termination.next() => Some(signal_name),
            () = self.asked.notified() => None,
        }
    }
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

        let mut termination =
            Termination::listen().expect("SIGINT and SIGTERM can be listened for");
        let next = termination.next();
        tokio::pin!(next);
        let pending =
            std::future::poll_fn(|cx| Poll::Ready(next.as_mut().poll(cx).is_pending())).await;
        assert!(pending, "the shutdown future resolved without a signal");
        kill_process(getpid(), Signal::INT).expect("a process can signal itself");
        assert_eq!(next.await, "SIGINT");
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
