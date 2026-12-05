use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout};
use std::sync::Arc;

use rustix::io::Errno;
use rustix::process::{Pid, Signal};
use voidport::client::{Client, Memory, MountState, PressuredMemory};
use voidport::mount::{Mount, MountOptions};
use voidport::url::{Endpoint, MountUrl};
use voidport_control::{Reply, Request};
use voidport_spawn::{Program, Stream};
use voidport_test_support::{
    ControlClient, ReadinessSocket, Startup, bound_vsock_port, kill_with_children, readable, until,
};

use crate::{Guest, TempDir, daemon_binary, temp_dir_for_mounts};

#[derive(Clone, Debug)]
pub enum DataAddress {
    Unix(PathBuf),
    /// Served on the wildcard cid and dialled on the loopback cid, so vsock needs no VM.
    Vsock {
        /// Recorded in the state file, so a restart uses it again.
        port: u32,
    },
}

impl DataAddress {
    #[must_use]
    pub fn listener_block(&self) -> String {
        match self {
            Self::Unix(path) => format!(
                "[[server.listeners]]\ntransport = \"unix\"\npath = \"{}\"\n",
                path.display()
            ),
            Self::Vsock { port } => vsock_listener_block(*port),
        }
    }

    #[must_use]
    pub fn endpoint(&self) -> Endpoint {
        match self {
            Self::Unix(path) => Endpoint::Unix { path: path.clone() },
            Self::Vsock { port } => Endpoint::Vsock {
                cid: LOOPBACK_CID,
                port: *port,
            },
        }
    }

    #[must_use]
    pub fn url(&self, namespace: &str, subpath: &str) -> String {
        match self {
            Self::Unix(path) => {
                let socket = percent_encoding::percent_encode(
                    path.as_os_str().as_bytes(),
                    percent_encoding::NON_ALPHANUMERIC,
                );
                format!("voidport+unix://{socket}/@{namespace}{subpath}")
            }
            Self::Vsock { port } => {
                format!("voidport+vsock://{LOOPBACK_CID}:{port}/@{namespace}{subpath}")
            }
        }
    }

    #[must_use]
    pub fn accepts(&self) -> bool {
        match self {
            Self::Unix(path) => accepts(path),
            Self::Vsock { port } => {
                vsock::VsockStream::connect_with_cid_port(LOOPBACK_CID, *port).is_ok()
            }
        }
    }
}

/// Port 0 asks the server for a free port.
fn vsock_listener_block(port: u32) -> String {
    format!("[[server.listeners]]\ntransport = \"vsock\"\nport = {port}\n")
}

fn reported_vsock_port(control: &Path) -> u32 {
    let Reply::ServerInfo { listeners, .. } = ControlClient::connect(control)
        .expect("the control socket accepts connections")
        .expect_ok(&Request::ServerInfo {})
    else {
        panic!("server-info returns server info");
    };
    bound_vsock_port(&listeners)
}

/// A guest would name the cid of its host instead. A loopback connection exercises the same transport.
pub const LOOPBACK_CID: u32 = vsock::VMADDR_CID_LOCAL;

#[derive(Debug)]
pub struct Restartable {
    state: PathBuf,
    control: PathBuf,
    data: DataAddress,
    launcher: Launcher,
    _directory: TempDir,
}

impl Restartable {
    #[must_use]
    pub fn start(directory: &TempDir, state: &str) -> Self {
        Self::start_at(
            directory,
            state,
            DataAddress::Unix(directory.join("data.sock")),
        )
    }

    /// Only the caller that wrote the state text knows the address.
    #[must_use]
    pub fn start_at(directory: &TempDir, state: &str, data: DataAddress) -> Self {
        Self::start_with(directory, state, |_| data)
    }

    /// `state` builds the state text around a `[[server.listeners]]` block. Before
    /// this returns, the state file contains the port reported by the server. A
    /// change made through the control socket writes port 0 back, so a test that
    /// restarts after one calls [`Self::rewrite_state`] again.
    #[must_use]
    pub fn start_on_any_vsock_port(directory: &TempDir, state: impl Fn(&str) -> String) -> Self {
        let server = Self::start_with(directory, &state(&vsock_listener_block(0)), |control| {
            DataAddress::Vsock {
                port: reported_vsock_port(control),
            }
        });
        server.rewrite_state(&state(&server.data.listener_block()));
        server
    }

    /// `address` is called with the control socket once the server has reported
    /// readiness, so a server that chooses its port can be asked for it.
    fn start_with(
        directory: &TempDir,
        state: &str,
        address: impl FnOnce(&Path) -> DataAddress,
    ) -> Self {
        let state_file = directory.join("state.toml");
        let control = directory.join("control.sock");
        std::fs::write(&state_file, state).expect("a writable state file");
        let readiness = ReadinessSocket::bind(directory.join("notify.sock"))
            .expect("a bindable readiness socket");
        let mut launcher = Launcher::start(&daemon_binary(), &state_file, &control, readiness);
        launcher.launch();
        let data = address(&control);
        let server = Self {
            state: state_file,
            control,
            data,
            launcher,
            _directory: directory.clone(),
        };
        assert!(
            server.data.accepts(),
            "the acknowledged listener accepts connections"
        );
        server
    }

    #[must_use]
    pub fn state_file(&self) -> &Path {
        &self.state
    }

    #[must_use]
    pub fn control_socket(&self) -> &Path {
        &self.control
    }

    /// # Panics
    ///
    /// Panics where the control socket does not accept the connection.
    #[must_use]
    pub fn connect(&self) -> ControlClient {
        ControlClient::connect(&self.control).expect("the control socket accepts connections")
    }

    #[must_use]
    pub fn data(&self) -> &DataAddress {
        &self.data
    }

    /// # Panics
    ///
    /// Panics where the data plane of the server is a vsock port.
    #[must_use]
    pub fn data_socket(&self) -> &Path {
        match &self.data {
            DataAddress::Unix(path) => path,
            DataAddress::Vsock { .. } => panic!("this server's data plane is a vsock port"),
        }
    }

    #[must_use]
    pub fn endpoint(&self) -> Endpoint {
        self.data.endpoint()
    }

    #[must_use]
    pub fn url(&self, namespace: &str, subpath: &str) -> String {
        self.data.url(namespace, subpath)
    }

    /// # Panics
    ///
    /// Panics where the state file cannot be written.
    pub fn rewrite_state(&self, state: &str) {
        std::fs::write(&self.state, state).expect("a writable state file");
    }

    #[must_use]
    pub fn is_up(&self) -> bool {
        self.launcher.running.is_some()
    }

    #[must_use]
    pub fn pid(&self) -> Option<Pid> {
        self.launcher.running
    }

    /// Whether no server runs: none was started again since the last stop, or
    /// the one started has exited by itself.
    #[must_use]
    pub fn has_exited(&self) -> bool {
        self.launcher.running.is_none() || self.launcher.server_exited()
    }

    pub fn until(&self, condition: impl FnMut() -> bool) {
        until(|| self.has_exited(), condition);
    }

    /// The socket file is left behind.
    pub fn kill(&mut self) {
        self.launcher.kill();
    }

    pub fn terminate(&mut self) {
        self.launcher.signal(Signal::TERM);
    }

    /// # Panics
    ///
    /// Panics where a server is already running, or the started server does not
    /// report readiness or accept connections.
    pub fn start_again(&mut self) {
        assert!(
            self.launcher.running.is_none(),
            "a server is already running"
        );
        self.launcher.launch();
        assert!(
            self.data.accepts(),
            "the acknowledged listener accepts connections"
        );
    }

    pub fn restart(&mut self) {
        self.kill();
        self.start_again();
    }
}

impl Drop for Restartable {
    fn drop(&mut self) {
        self.kill();
    }
}

/// A server is never started with `Command::spawn` from the test process. At
/// `execve`, the forked child closes the descriptors it inherited on a mountpoint,
/// and that mount is busy until `execve` returns. The shell started through
/// [`voidport_spawn`] has no descriptor of a mount of this process.
#[derive(Debug)]
struct Launcher {
    shell: Child,
    /// One line written here starts one server.
    commands: ChildStdin,
    /// One line read back is the pid it started, and the next one its exit.
    started: BufReader<ChildStdout>,
    readiness: ReadinessSocket,
    running: Option<Pid>,
}

/// The input ends once this process has ended, however it ends. The shell then
/// kills its process group, which contains every server it started.
///
/// The daemon binary and the paths arrive as `$0`, `$1` and `$2`, so no path is
/// interpolated into the script.
const LAUNCH: &str = "while IFS= read -r _command; do \
     { \"$0\" --state \"$1\" --control-socket \"$2\" </dev/null & \
     printf '{\"pid\":%s}\\n' \"$!\"; \
     wait \"$!\"; \
     printf '{\"exit\":%s}\\n' \"$?\"; } & \
     done; \
     kill -s KILL 0";

impl Launcher {
    fn start(daemon: &Path, state: &Path, control: &Path, readiness: ReadinessSocket) -> Self {
        let mut shell = Program::new("/bin/sh")
            .env("NOTIFY_SOCKET", readiness.path())
            .arg("-c")
            .arg(LAUNCH)
            .arg(daemon)
            .arg(state)
            .arg(control)
            .stdin(Stream::Piped)
            .stdout(Stream::Piped)
            .in_new_process_group()
            .spawn()
            .expect("a shell to start servers from");
        let commands = shell.stdin.take().expect("a piped stdin");
        let started = BufReader::new(shell.stdout.take().expect("a piped stdout"));
        Self {
            shell,
            commands,
            started,
            readiness,
            running: None,
        }
    }

    fn launch(&mut self) {
        writeln!(self.commands, "start").expect("the launcher takes commands");
        self.commands.flush().expect("the launcher takes commands");
        let event = self.event();
        let raw = event
            .get("pid")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or_else(|| panic!("expected a started process, received {event}"));
        let pid = Pid::from_raw(i32::try_from(raw).expect("a process id")).expect("a valid pid");
        self.running = Some(pid);
        // The launcher writes nothing more until the server exits, so a line
        // already read into the buffer, or a pipe that becomes readable, is the
        // exit.
        if !self.started.buffer().is_empty()
            || self
                .readiness
                .wait(self.started.get_ref())
                .expect("waiting for the readiness of the server")
                == Startup::Exited
        {
            self.running = None;
            let event = self.event();
            panic!("the server exited before it reported readiness: {event}");
        }
    }

    fn signal(&mut self, signal: Signal) {
        let Some(pid) = self.running.take() else {
            return;
        };
        Self::signalled(pid, rustix::process::kill_process(pid, signal));
        self.exited();
    }

    /// A voidportd whose first process is killed leaves the serving process to
    /// finish its requests on its own, so that one is killed too.
    fn kill(&mut self) {
        let Some(pid) = self.running.take() else {
            return;
        };
        Self::signalled(pid, kill_with_children(pid));
        self.exited();
    }

    fn signalled(pid: Pid, signalled: rustix::io::Result<()>) {
        match signalled {
            // The launcher has reaped a server that exited by itself, and
            // reports that exit.
            Ok(()) | Err(Errno::SRCH) => {}
            Err(error) => {
                crate::cleanup_failed(format_args!("the server {pid} is not signalled: {error}"));
            }
        }
    }

    /// The launcher writes nothing after it reports the exit of the server.
    fn server_exited(&self) -> bool {
        !self.started.buffer().is_empty() || readable(self.started.get_ref())
    }

    fn event(&mut self) -> serde_json::Value {
        let mut line = String::new();
        assert_ne!(
            self.started.read_line(&mut line).expect("launcher output"),
            0,
            "the launcher exited before its expected acknowledgement"
        );
        serde_json::from_str(&line).expect("a structured launcher event")
    }

    fn exited(&mut self) {
        let event = self.event();
        assert!(
            event
                .get("exit")
                .and_then(serde_json::Value::as_u64)
                .is_some(),
            "expected a reaped process, received {event}"
        );
    }
}

impl Drop for Launcher {
    /// Killing the shell skips the `kill -s KILL 0` at the end of its script.
    /// A server it started is therefore killed and its exit read first.
    fn drop(&mut self) {
        self.kill();
        crate::kill_and_reap(&mut self.shell);
    }
}

/// A killed server leaves its socket file behind, and connecting to it fails.
#[must_use]
pub fn accepts(path: &Path) -> bool {
    UnixStream::connect(path).is_ok()
}

/// The end-to-end fixture is not reused here, because these suites need a fixed
/// unix listener path and a tree they may change.
#[must_use]
fn state_file_serving(socket: &Path, rules: &str) -> String {
    format!(
        r#"
[server]

[[server.listeners]]
transport = "unix"
path = "{socket}"

[[namespaces]]
name = "work"
{rules}"#,
        socket = socket.display(),
    )
}

#[must_use]
pub fn state_file(tree: &Path, socket: &Path) -> String {
    state_file_serving(
        socket,
        &format!(
            r#"
[[namespaces.rules]]
path = "/tree"
mode = "rw"
target = "{tree}"

[[namespaces.rules]]
path = "/readonly"
mode = "ro"
target = "{tree}"
"#,
            tree = tree.display(),
        ),
    )
}

#[must_use]
pub fn state_file_without_the_tree(socket: &Path) -> String {
    state_file_serving(socket, "")
}

#[must_use]
pub fn state_file_without_the_namespace(socket: &Path) -> String {
    format!(
        r#"
[server]

[[server.listeners]]
transport = "unix"
path = "{socket}"
"#,
        socket = socket.display(),
    )
}

/// A name hidden by the namespace cannot be created, and the server returns
/// `EACCES`.
#[must_use]
pub fn state_file_hiding_children(tree: &Path, socket: &Path) -> String {
    state_file_serving(
        socket,
        &format!(
            r#"
[[namespaces.rules]]
path = "/tree"
mode = "rw"
target = "{tree}"

[[namespaces.rules]]
path = "/tree/*"
mode = "hidden"
"#,
            tree = tree.display(),
        ),
    )
}

#[must_use]
pub fn state_file_read_only(tree: &Path, socket: &Path) -> String {
    state_file_serving(
        socket,
        &format!(
            r#"
[[namespaces.rules]]
path = "/tree"
mode = "ro"
target = "{tree}"
"#,
            tree = tree.display(),
        ),
    )
}

/// A node id from the old session matches no node in the new one.
#[must_use]
pub fn state_file_retargeted(elsewhere: &Path, socket: &Path) -> String {
    state_file_serving(
        socket,
        &format!(
            r#"
[[namespaces.rules]]
path = "/tree"
mode = "rw"
target = "{elsewhere}"
"#,
            elsewhere = elsewhere.display(),
        ),
    )
}

pub const CONTENTS: &[u8] = b"0123456789";

/// `alpha` and `beta` differ in length, so an id that points at the wrong one of
/// the two shows up in the data read.
pub struct Ground {
    pub server: Restartable,
    pub directory: TempDir,
    pub tree: PathBuf,
}

impl Ground {
    /// # Panics
    ///
    /// Panics where the tree cannot be written or the server does not start.
    #[must_use]
    pub fn start(label: &str) -> Self {
        let directory = temp_dir_for_mounts(label);
        let tree = directory.directory("tree");
        std::fs::write(tree.join("data.bin"), CONTENTS).expect("a writable tree");
        std::fs::write(tree.join("alpha"), b"alpha").expect("a writable tree");
        std::fs::write(tree.join("beta"), b"beta-beta").expect("a writable tree");
        let socket = directory.join("data.sock");
        let server = Restartable::start(&directory, &state_file(&tree, &socket));
        Self {
            server,
            directory,
            tree,
        }
    }

    #[must_use]
    pub fn socket(&self) -> PathBuf {
        self.server.data_socket().to_path_buf()
    }

    #[must_use]
    pub fn connect(&self, runtime: &tokio::runtime::Runtime) -> Arc<Client> {
        self.connect_to(runtime, &self.server.endpoint())
    }

    /// # Panics
    ///
    /// Panics where the mount is not established.
    #[must_use]
    pub fn connect_to(
        &self,
        runtime: &tokio::runtime::Runtime,
        endpoint: &Endpoint,
    ) -> Arc<Client> {
        runtime
            .block_on(Client::mount(endpoint, "work", b"", Memory::host()))
            .expect("the mount is established")
    }

    #[must_use]
    pub fn mount(&self, label: &str) -> Guest {
        self.mount_with(label, &MountOptions::default())
    }

    #[must_use]
    pub fn mount_with(&self, label: &str, options: &MountOptions) -> Guest {
        self.mount_with_url(label, &self.server.url("work", ""), options)
    }

    /// # Panics
    ///
    /// Panics where the URL does not parse or the mount cannot be made.
    #[must_use]
    pub fn mount_with_url(&self, label: &str, url: &str, options: &MountOptions) -> Guest {
        let mountpoint = self.directory.directory(&format!("mnt-{label}"));
        let parsed = MountUrl::parse(url).unwrap_or_else(|error| panic!("{url}: {error}"));
        let mount = Mount::new(
            &parsed,
            &mountpoint,
            options,
            &crate::guardian(),
            PressuredMemory::with_source(Memory::host(), std::future::pending()),
        )
        .unwrap_or_else(|error| panic!("mounting {url} failed: {error:?}"));
        Guest::adopt(mount, mountpoint)
    }
}

pub fn state_is(client: &Client, ready: impl Fn(MountState) -> bool) {
    wait_until(client, |client| ready(client.state()));
}

/// Runs `ending`, which ends the session the client is connected over, and waits
/// until the client is connected over a newer one. A client that has not yet
/// noticed the loss still reports `Connected` over the ended session, so waiting
/// for that state right after the loss can return before the session is replaced.
///
/// # Panics
///
/// Panics where the client was not connected when `ending` ran, or closes
/// before it is connected over a newer session.
pub fn reconnected_after(client: &Client, ending: impl FnOnce()) {
    let ended = client
        .connected_generation()
        .expect("the client was connected when the session was ended");
    ending();
    wait_until(client, |client| {
        client
            .connected_generation()
            .is_some_and(|generation| generation > ended)
    });
}

fn wait_until(client: &Client, reached: impl Fn(&Client) -> bool) {
    let mut changes = client.changes();
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a state waiter")
        .block_on(async {
            loop {
                if reached(client) {
                    return;
                }
                assert_ne!(
                    client.state(),
                    MountState::Closed,
                    "the client closed before the awaited state"
                );
                changes
                    .changed()
                    .await
                    .expect("the client state publisher remains live");
            }
        });
}

/// # Panics
///
/// Panics where the runtime cannot be built.
#[must_use]
pub fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .expect("a tokio runtime")
}
