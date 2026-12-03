#![forbid(unsafe_code)]

mod cli;
mod diagnostics;
mod events;
mod helper;
mod report;

use std::io::{self, Write as _};
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context as _, Result};
use clap::parser::ValueSource;
use clap::{ArgMatches, CommandFactory as _, FromArgMatches as _};
use voidport::client::{self, Client, Memory, PressuredMemory};
use voidport::defaults;
use voidport::guardian::Launch;
use voidport::kernel::{self, Availability, KernelError, KernelMountOptions, PendingMount};
use voidport::mount::{Access, AutoUnmount, FileIo, Mount, MountOptions, Privileged, Reach};
use voidport::subscribe::Subscription;
use voidport::url::{MountUrl, VIRTIO_SCHEME};
use voidport_spawn::Program;

use crate::cli::{Cli, Command};

fn main() -> ExitCode {
    if helper::invoked(std::env::args_os().next().as_deref()) {
        return helper::main();
    }
    // A command line the parser refuses never reaches a log; clap reports it
    // itself.
    let matches = Cli::command().get_matches();
    let arguments = Cli::from_arg_matches(&matches).unwrap_or_else(|error| error.exit());
    diagnostics::install();

    match run(arguments, &matches) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            report::report("voidport", error.as_ref());
            ExitCode::FAILURE
        }
    }
}

fn run(arguments: Cli, matches: &ArgMatches) -> Result<()> {
    match arguments.command {
        Command::Mount {
            url,
            mountpoint,
            allow_other,
            read_only,
            dispatch_threads,
            no_auto_unmount,
            no_privileged_bits,
            direct_io,
        } => {
            let parsed = MountUrl::parse(&url).with_context(|| format!("cannot mount {url}"))?;
            let options = MountOptions {
                reach: if allow_other {
                    Reach::EveryUser
                } else {
                    Reach::MountingUser
                },
                access: if read_only {
                    Access::ReadOnly
                } else {
                    Access::ReadWrite
                },
                dispatch_threads,
                auto_unmount: if no_auto_unmount {
                    AutoUnmount::Never
                } else {
                    AutoUnmount::IfPossible
                },
                privileged_bits: if no_privileged_bits {
                    Privileged::Masked
                } else {
                    Privileged::Present
                },
                file_io: if direct_io {
                    FileIo::Direct
                } else {
                    FileIo::AsServed
                },
            };
            let dispatch_threads_given = given(matches, "dispatch_threads");
            if !client::can_dial(&parsed.endpoint) {
                return mount_device(&url, &mountpoint, &options, dispatch_threads_given)
                    .with_context(|| format!("cannot mount {url}"));
            }
            // Of the sockets the module dials only TCP and unix ones, and a
            // process that may not mount gets its mount from the FUSE client.
            if kernel::can_dial(&parsed.endpoint) {
                match kernel::availability().with_context(|| format!("cannot mount {url}"))? {
                    Availability::Usable => {
                        return mount_through_kernel(
                            &url,
                            &mountpoint,
                            &options,
                            dispatch_threads_given,
                        )
                        .with_context(|| format!("cannot mount {url}"));
                    }
                    unavailable => {
                        tracing::debug!(?unavailable, "the mount goes over FUSE");
                    }
                }
            }
            let guardian = Launch {
                program: Program::current_executable().to_path_buf(),
                arguments: vec![defaults::GUARDIAN_COMMAND.into()],
            };
            let memory = PressuredMemory::host_wide();
            let mount = Mount::new(&parsed, &mountpoint, &options, &guardian, memory)
                .with_context(|| format!("cannot mount {url}"))?;
            // SIGINT and SIGTERM run the same ordered teardown as a clean
            // unmount, so a Ctrl-C leaves no mountpoint behind. They are caught
            // before readiness is reported, so a stop that follows the report
            // finds the handlers installed.
            let signals = mount
                .catch_signals()
                .context("the mount cannot catch SIGINT and SIGTERM")?;
            ready()?;
            mount
                .serve_until_signalled(signals)
                .context("the mount ended in error")
        }
        Command::Umount { mountpoint } => voidport::mount::unmount(&mountpoint)
            .with_context(|| format!("cannot unmount {}", mountpoint.display())),
        Command::Subscribe { url } => {
            let parsed =
                MountUrl::parse(&url).with_context(|| format!("cannot subscribe to {url}"))?;
            subscribe(&parsed).with_context(|| format!("cannot subscribe to {url}"))
        }
        Command::Guardian => voidport::guardian::serve().context("the guardian of a mount failed"),
    }
}

fn subscribe(url: &MountUrl) -> Result<()> {
    if !client::can_dial(&url.endpoint) {
        return Err(DeviceSubscriptionError.into());
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("the subscription needs a runtime")?;
    runtime.block_on(async move {
        let client = Client::mount(
            &url.endpoint,
            url.namespace.as_str(),
            &url.subpath,
            Memory::host(),
        )
        .await?;
        let mut shares = Subscription::open(client)
            .await
            .map_err(|errno| anyhow::anyhow!("the server refused the subscription: {errno}"))?;
        // Line-buffered by hand: a shell pipeline that mounts from this must
        // see each event as it happens, and not once a block fills.
        let mut out = std::io::stdout().lock();
        while let Some(event) = shares.next().await {
            writeln!(out, "{}", events::render(&event))?;
            out.flush()?;
        }
        Ok(())
    })
}

fn given(matches: &ArgMatches, id: &str) -> bool {
    matches
        .subcommand_matches("mount")
        .and_then(|mount| mount.value_source(id))
        == Some(ValueSource::CommandLine)
}

/// `--dispatch-threads` shapes only the FUSE client, so the mount fails when
/// `dispatch_threads_given` says it was given. `--allow-other` and
/// `--no-auto-unmount` match what a kernel mount does anyway. No readiness is
/// reported, because no process remains for a service manager to wait on.
fn mount_through_kernel(
    url: &str,
    mountpoint: &Path,
    options: &MountOptions,
    dispatch_threads_given: bool,
) -> Result<(), KernelMountError> {
    if dispatch_threads_given {
        return Err(KernelMountError::FuseOnly {
            flag: "--dispatch-threads",
        });
    }
    let options = KernelMountOptions::for_client(options);
    PendingMount::new(url, mountpoint, &options)?.make()?;
    Ok(())
}

/// The kernel module is the only way to a virtio device, so a module that is
/// missing or may not be used fails the mount instead of sending it to FUSE.
fn mount_device(
    url: &str,
    mountpoint: &Path,
    options: &MountOptions,
    dispatch_threads_given: bool,
) -> Result<(), KernelMountError> {
    mount_through_kernel(url, mountpoint, options, dispatch_threads_given).map_err(|error| {
        match error {
            KernelMountError::Kernel(
                source @ (KernelError::NoModule | KernelError::NotPermitted),
            ) => KernelMountError::DeviceNeedsModule { source },
            error => error,
        }
    })
}

#[derive(Debug, thiserror::Error)]
enum KernelMountError {
    #[error(
        "{flag} shapes only the FUSE client, and this mount goes through the voidport kernel module"
    )]
    FuseOnly { flag: &'static str },
    #[error("virtio mounts require the voidport kernel module (FUSE cannot mount a virtio device)")]
    DeviceNeedsModule {
        #[source]
        source: KernelError,
    },
    #[error(transparent)]
    Kernel(#[from] KernelError),
}

#[derive(Debug, thiserror::Error)]
#[error(
    "cannot subscribe on a {VIRTIO_SCHEME} URL; subscriptions require a TCP, unix socket, or vsock URL"
)]
struct DeviceSubscriptionError;

fn ready() -> Result<(), ReadyError> {
    sd_notify::notify(&[sd_notify::NotifyState::Ready]).map_err(|source| ReadyError { source })
}

#[derive(Debug, thiserror::Error)]
#[error("cannot report readiness to the socket named by NOTIFY_SOCKET")]
struct ReadyError {
    source: io::Error,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flag_counts_as_given_only_on_the_command_line() {
        use clap::CommandFactory as _;

        let matches = |arguments: &[&str]| Cli::command().get_matches_from(arguments);
        let mount = ["voidport", "mount", "voidport://h:1/@ns", "/mnt"];
        assert!(!given(&matches(&mount), "dispatch_threads"));
        let explicit = [&mount[..], &["--dispatch-threads", "1"]].concat();
        assert!(given(&matches(&explicit), "dispatch_threads"));
    }

    #[test]
    fn a_subscription_to_a_virtio_device_is_refused_before_any_connect() {
        let url = MountUrl::parse("voidport+virtio://voidport-0/@ns").expect("a virtio URL");
        assert!(
            subscribe(&url).is_err_and(|error| error.is::<DeviceSubscriptionError>()),
            "a virtio URL has no socket to subscribe on"
        );
    }

    #[test]
    fn the_command_line_is_a_valid_clap_definition() {
        use clap::CommandFactory as _;

        Cli::command().debug_assert();
    }
}
