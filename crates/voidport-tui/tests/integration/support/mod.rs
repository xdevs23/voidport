pub mod pty;

use std::fs;

use voidport_test_support::{DaemonConfig, RunningServer, daemon_config};

pub use voidport_test_support::TempDir;

/// The path of the unix listener is filled in per fixture, because two
/// suites running side by side must not use the same socket.
pub const STATE: &str = r#"
[[server.listeners]]
transport = "tcp"
addr = "127.0.0.1:0"

[[server.listeners]]
transport = "unix"
path = "{data_socket}"

[[namespaces]]
name = "project"

[[namespaces.rules]]
path = "/project"
mode = "rw"
target = "project"
"#;

#[must_use]
pub fn state(directory: &TempDir) -> String {
    STATE.replace(
        "{data_socket}",
        &directory.join("data.sock").display().to_string(),
    )
}

#[must_use]
pub fn fixture(label: &str) -> (TempDir, RunningServer) {
    fixture_with(label, |config| config)
}

#[must_use]
pub fn fixture_with(
    label: &str,
    configure: impl FnOnce(DaemonConfig) -> DaemonConfig,
) -> (TempDir, RunningServer) {
    let directory = TempDir::new(label);
    drop(directory.directory("project"));
    drop(directory.directory("data"));
    let state_file = directory.join("state.toml");
    fs::write(&state_file, state(&directory)).expect("a writable state file");
    let config = configure(daemon_config(&state_file));
    let server = RunningServer::start(&config, &directory).expect("the server starts");
    (directory, server)
}
