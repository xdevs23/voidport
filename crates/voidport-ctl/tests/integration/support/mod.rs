use std::process::{Command, Output};

use voidport_test_support::daemon_config;

pub use voidport_test_support::{RunningServer, TempDir};

#[must_use]
pub fn server(directory: &TempDir, state: &str) -> RunningServer {
    let state_file = directory.write("state.toml", state);
    let config = daemon_config(&state_file);
    RunningServer::start(&config, directory).expect("the server starts")
}

pub trait Ctl {
    fn ctl(&self, arguments: &[&str]) -> Output;

    fn expect_ok(&self, arguments: &[&str]) -> String;

    fn require_ok(&self, arguments: &[&str]) {
        require_success(arguments, &self.ctl(arguments));
    }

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
