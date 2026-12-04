#![forbid(unsafe_code)]

mod cli;

use std::io;
use std::num::NonZeroU32;
use std::process::ExitCode;

use anyhow::Context as _;
use clap::Parser as _;
use voidport_keeper::Config;
use voidport_socket::{AcceptMode, UnixSocket};
use voidport_vhost::device::FsConfig;

use self::cli::Args;

fn main() -> ExitCode {
    let args = Args::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(io::stderr)
        .init();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("voidport-keeper: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &Args) -> anyhow::Result<()> {
    let config = build_config(args)?;
    let socket = UnixSocket::bind_accepting(&args.vm, AcceptMode::Blocking)?;
    // From here on QEMU can be started: its connection waits in the queue of
    // the socket until the keeper accepts it.
    tracing::info!(socket = %args.vm.display(), "waiting for QEMU");
    let qemu = socket
        .accept()
        .with_context(|| format!("waiting for QEMU on {}", args.vm.display()))?;
    voidport_keeper::serve(qemu, &args.server, config)?;
    Ok(())
}

/// Checked before QEMU can connect, so a device QEMU cannot use is never
/// offered.
fn build_config(args: &Args) -> anyhow::Result<Config> {
    let fs_config = args
        .tag
        .as_deref()
        .map(|tag| FsConfig::new(tag, args.queues.map_or(1, NonZeroU32::get)))
        .transpose()
        .context("the tag and the request queues of the device")?;
    if let Some(len) = args.dax_window {
        voidport_keeper::check_window_len(len)?;
    }
    Ok(Config {
        fs_config,
        dax_window: args.dax_window,
    })
}
