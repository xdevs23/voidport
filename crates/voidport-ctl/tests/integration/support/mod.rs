//! Runs the real CLI against a real server.
//!
//! The server is the real `voidportd` library, started exactly as the daemon
//! binary starts it and served on its own thread by the runner the workspace's
//! suites share; the CLI is the real compiled binary, run as a separate
//! process. Only the process boundary between them is simulated.

use std::process::{Command, Output};

use voidport_test_support::daemon_config;

pub use voidport_test_support::{RunningServer, TempDir};

/// Starts the server the CLI runs against.
#[must_use]
pub fn server(directory: &TempDir, state: &str) -> RunningServer {
    let state_file = directory.write("state.toml", state);
    // A fixed identity, so what the CLI shows does not depend on who runs the
    // suite.
    let config = daemon_config(&state_file);
    RunningServer::start(&config, directory).expect("the server starts")
}

/// Running the real operator CLI against a running server.
pub trait Ctl {
    /// Runs the CLI, whatever it answers.
    fn ctl(&self, arguments: &[&str]) -> Output;

    /// Runs the CLI and requires success, returning its stdout.
    fn expect_ok(&self, arguments: &[&str]) -> String;

    /// Runs the CLI and requires success.
    fn require_ok(&self, arguments: &[&str]) {
        require_success(arguments, &self.ctl(arguments));
    }

    /// Runs the CLI and requires a nonzero exit, returning its stdout.
    fn expect_failure(&self, arguments: &[&str]) -> String;
}

impl Ctl for RunningServer {
    fn ctl(&self, arguments: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_voidport-ctl"))
            .arg("--socket")
            .arg(self.socket())
            .args(arguments)
            .output()
            .expect("the CLI binary runs")
    }

    fn expect_ok(&self, arguments: &[&str]) -> String {
        let output = self.ctl(arguments);
        require_success(arguments, &output);
        String::from_utf8(output.stdout).expect("utf-8 output")
    }

    fn expect_failure(&self, arguments: &[&str]) -> String {
        let output = self.ctl(arguments);
        assert!(
            !output.status.success(),
            "voidport-ctl {arguments:?} unexpectedly succeeded: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        String::from_utf8(output.stdout).expect("utf-8 output")
    }
}

fn require_success(arguments: &[&str], output: &Output) {
    assert!(
        output.status.success(),
        "voidport-ctl {arguments:?} failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
