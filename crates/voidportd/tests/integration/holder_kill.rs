// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::os::fd::AsFd as _;
use std::path::PathBuf;

use rustix::process::{Pid, Signal, kill_process};
use voidport_spawn::{Program, Stream};
use voidport_test_server::TempDir;
use voidport_test_server::wire::WireClient;
use voidport_test_support::{KilledOnDrop, Pidfd, ReadinessSocket, Startup, only_child};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct HolderCase {
    directory: TempDir,
    state_file: PathBuf,
    control: PathBuf,
    data: PathBuf,
}

impl HolderCase {
    fn new(label: &str) -> Self {
        let directory = TempDir::new(label);
        let data = directory.join("data.sock");
        let target = directory.directory("project");
        let state_file = directory.write(
            "state.toml",
            &format!(
                r#"
[[server.listeners]]
transport = "unix"
path = "{data}"

[[namespaces]]
name = "project"

[[namespaces.rules]]
path = "/project"
mode = "rw"
target = "{target}"
"#,
                data = data.display(),
                target = target.display(),
            ),
        );
        Self {
            control: directory.join("control.sock"),
            directory,
            state_file,
            data,
        }
    }
}

struct RunningDaemon {
    process: KilledOnDrop,
    log: PathBuf,
}

impl RunningDaemon {
    fn start(
        case: &HolderCase,
        readiness: &ReadinessSocket,
        log_name: &str,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let log = case.directory.join(log_name);
        let file = File::create(&log)?;
        let child = Program::new(env!("CARGO_BIN_EXE_voidportd"))
            .arg("--state")
            .arg(&case.state_file)
            .arg("--control-socket")
            .arg(&case.control)
            .env("NOTIFY_SOCKET", readiness.path())
            .stderr(Stream::Descriptor(file.as_fd()))
            .spawn()?;
        let daemon = Self {
            process: KilledOnDrop::with_children(child, &case.directory),
            log,
        };
        let startup = readiness.wait_for(&daemon.process.child)?;
        assert_eq!(startup, Startup::Ready, "{}", daemon.log()?);
        Ok(daemon)
    }

    fn pid(&self) -> Pid {
        Pid::from_child(&self.process.child)
    }

    fn serving(&self) -> Result<Pidfd, Box<dyn std::error::Error>> {
        only_child(self.pid())
            .map_err(|found| format!("expected 1 serving child, found {found}").into())
    }

    fn log(&self) -> Result<String, std::io::Error> {
        fs::read_to_string(&self.log)
    }

    fn stop(mut self) -> TestResult {
        kill_process(self.pid(), Signal::TERM)?;
        let status = self.process.child.wait()?;
        assert!(status.success(), "{status:?}: {}", self.log()?);
        Ok(())
    }
}

#[test]
fn holder_sigkill_exits_serving_child_and_releases_state_lock() -> TestResult {
    let case = HolderCase::new("holder-sigkill-lock");
    let readiness = ReadinessSocket::bind(case.directory.join("notify.sock"))?;
    let mut daemon = RunningDaemon::start(&case, &readiness, "first.log")?;
    let serving = daemon.serving()?;

    let mut client = WireClient::unix(&case.data)?;
    let hello = client
        .hello("project", "/project")
        .map_err(|errno| format!("hello failed with errno {errno}"))?;
    assert_ne!(hello.root_node_id.get(), 0);

    kill_process(daemon.pid(), Signal::KILL)?;
    let status = daemon.process.child.wait()?;
    assert!(!status.success());
    serving.wait_for_exit();
    drop(client);

    let replacement = RunningDaemon::start(&case, &readiness, "second.log")?;
    replacement.stop()?;
    Ok(())
}
