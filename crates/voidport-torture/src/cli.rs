use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, Parser};

use voidport_torture::metrics::Class;
use voidport_torture::mounts::GUARDIAN;

/// The voidport torture harness.
#[derive(Debug, Parser)]
#[command(name = "voidport-torture", version, about)]
pub struct Cli {
    #[command(flatten)]
    pub run: Run,
}

/// Every mount of a run starts the guardian of the mount as this program with
/// the hidden first argument [`GUARDIAN`], so the command line of a run never
/// has to make room for it.
pub fn runs_the_guardian(mut arguments: impl Iterator<Item = OsString>) -> bool {
    arguments.nth(1).is_some_and(|first| first == GUARDIAN)
}

/// What a run does.
#[derive(Debug, Args)]
pub struct Run {
    /// The voidport URL to mount, as `voidport mount` takes it. Repeat it to
    /// put the run's mounts on more than one transport at once.
    #[arg(long = "url", value_name = "URL", required = true)]
    pub urls: Vec<String>,
    /// Where mountpoints and the files of the run live.
    #[arg(long, value_name = "PATH")]
    pub work_dir: PathBuf,
    /// How long to keep the load on, in seconds.
    #[arg(long, value_name = "SECONDS", default_value_t = 120)]
    pub duration: u64,
    /// Workers per class.
    #[arg(long, value_name = "N", default_value_t = 2)]
    pub intensity: u64,
    /// Mounts to hold open for the whole run. Two is what makes the
    /// contention class contend across mounts, not within one.
    #[arg(long, value_name = "N", default_value_t = 2)]
    pub mounts: u64,
    /// Which classes to run, comma-separated. Every class by default.
    #[arg(long, value_name = "LIST", value_delimiter = ',')]
    pub classes: Vec<String>,
    /// The server's control socket, for its session, node and handle counts,
    /// and for the classes that change its rules and its listeners.
    #[arg(long, value_name = "PATH")]
    pub control_socket: Option<PathBuf>,
    /// The server process, for its descriptor, thread and memory counts.
    ///
    /// Not needed with `--server-binary`: a server the harness starts is a
    /// server whose pid the harness already knows, and knows again after every
    /// restart.
    #[arg(long, value_name = "PID", conflicts_with = "server_binary")]
    pub server_pid: Option<u32>,
    /// Start a server and manage it, so the restart class has one to restart.
    ///
    /// Without it the harness attaches to a server somebody else runs, and the
    /// restart class is unavailable. The data address in the URL must be one
    /// that survives a restart, a unix path or a vsock port, because a tcp
    /// listener on port 0 comes back on another port.
    #[arg(long, value_name = "PATH", requires = "server_state")]
    pub server_binary: Option<PathBuf>,
    /// The state file used by that server.
    #[arg(long, value_name = "PATH", requires = "server_binary")]
    pub server_state: Option<PathBuf>,
    /// Where the output of the server goes, appended across restarts.
    #[arg(long, value_name = "PATH", default_value = "/dev/null")]
    pub server_log: PathBuf,
    /// Append every sample and violation to this file, as JSON lines.
    #[arg(long, value_name = "PATH")]
    pub log: Option<PathBuf>,
    /// Print the report as JSON on stdout as well as the summary on stderr.
    #[arg(long)]
    pub json: bool,
}

impl Run {
    pub fn classes(&self) -> anyhow::Result<Vec<Class>> {
        if self.classes.is_empty() {
            return Ok(Class::ALL.to_vec());
        }
        self.classes
            .iter()
            .map(|name| {
                Class::parse(name).map_err(|unknown| {
                    anyhow::anyhow!(
                        "unknown class {unknown:?}; the classes are {}",
                        Class::ALL
                            .iter()
                            .map(|class| class.name())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                })
            })
            .collect()
    }

    #[must_use]
    pub fn duration(&self) -> Duration {
        Duration::from_secs(self.duration)
    }

    #[must_use]
    pub fn control_socket(&self) -> Option<PathBuf> {
        self.control_socket
            .clone()
            .or_else(|| self.server_state.as_deref().map(default_control_socket))
    }
}

#[must_use]
fn default_control_socket(state: &Path) -> PathBuf {
    state
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("control.sock")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(arguments: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("voidport-torture").chain(arguments.iter().copied()))
    }

    fn command_line(arguments: &[&str]) -> impl Iterator<Item = OsString> {
        std::iter::once("voidport-torture")
            .chain(arguments.iter().copied())
            .map(OsString::from)
    }

    #[test]
    fn only_the_hidden_first_argument_runs_the_guardian() {
        assert!(runs_the_guardian(command_line(&[GUARDIAN])));
        assert!(!runs_the_guardian(command_line(&[])));
        assert!(!runs_the_guardian(command_line(&["--work-dir", GUARDIAN])));
    }

    #[test]
    fn a_run_is_given_by_its_arguments() {
        let run = parse(&["--url", "voidport+unix://x/@ns", "--work-dir", "/w"])
            .expect("a run parses")
            .run;
        assert_eq!(run.urls, ["voidport+unix://x/@ns"]);
        assert_eq!(run.work_dir, Path::new("/w"));
    }

    #[test]
    fn a_run_needs_its_required_arguments() {
        assert!(parse(&[]).is_err());
        assert!(parse(&["--work-dir", "/w"]).is_err());
    }
}
