#![forbid(unsafe_code)]

mod cli;

use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser as _;
use voidport::guardian::Launch;
use voidport::url::MountUrl;
use voidport_spawn::Program;
use voidport_test_host::TempDir;

use voidport_torture::mounts::GUARDIAN;
use voidport_torture::{Length, Plan, Probe, Seed, ServerPid, Supervisor};

fn main() -> ExitCode {
    let outcome = if cli::runs_the_guardian(std::env::args_os()) {
        voidport::guardian::serve()
            .map(|()| true)
            .map_err(|error| anyhow::Error::new(error).context("the guardian of a mount failed"))
    } else {
        torture(&cli::Cli::parse().run)
    };
    match outcome {
        Ok(passed) => {
            if passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(error) => {
            eprintln!("voidport-torture: {error:#}");
            ExitCode::FAILURE
        }
    }
}

/// The server is started first, before the plan is handed to the engine, so
/// before anything is mounted.
fn torture(arguments: &cli::Run) -> anyhow::Result<bool> {
    let control_socket = arguments.control_socket();
    let server = match (&arguments.server_binary, &arguments.server_state) {
        (Some(binary), Some(state)) => {
            let control = control_socket
                .clone()
                .ok_or_else(|| anyhow::anyhow!("a server needs a control socket"))?;
            let ready = MountUrl::parse(
                arguments
                    .urls
                    .first()
                    .ok_or_else(|| anyhow::anyhow!("a run needs a URL"))?,
            )?;
            // The directory is the operator's, so the run removes nothing.
            let directory = TempDir::owned_elsewhere(state.parent().unwrap_or(state));
            Some(Arc::new(Supervisor::start(
                binary,
                &directory,
                state,
                &control,
                &ready,
                &arguments.server_log,
            )?))
        }
        _ => None,
    };

    let plan = Plan {
        urls: arguments.urls.clone(),
        work_dir: arguments.work_dir.clone(),
        length: Length::Lasting(arguments.duration()),
        intensity: arguments.intensity,
        classes: arguments.classes()?,
        mounts: arguments.mounts,
        probe: Probe {
            pid: server
                .as_ref()
                .map(|server| server.pid())
                .or_else(|| arguments.server_pid.map(ServerPid::new)),
            control_socket,
        },
        log: arguments.log.clone(),
        seed: Seed::default(),
        server,
        guardian: Launch {
            program: Program::current_executable().to_path_buf(),
            arguments: vec![GUARDIAN.into()],
        },
    };
    let report = voidport_torture::run(&plan)?;
    eprint!("{report}");
    if arguments.json {
        println!("{}", serde_json::to_string(&report)?);
    }
    Ok(report.passed())
}
