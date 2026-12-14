#![forbid(unsafe_code)]

use voidport_test_server as support;

use std::fs::{self, File};
use std::mem::MaybeUninit;
use std::net::{SocketAddr, TcpStream};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use rustix::fs::inotify::{self, CreateFlags, WatchFlags};
use rustix::io::Errno;
use rustix::process::{Pid, Signal, kill_process};
use support::wire::WireClient;
use support::{ControlClient, TempDir};
use voidport_control::{ErrorCode, Listener, ListenerInfo, Reply, Request};
use voidport_spawn::{Program, Stream};
use voidport_test_support::{
    KilledOnDrop, Pidfd, ReadinessSocket, Startup, only_child, vsock_port,
};
use voidportd::data::Transport;
use voidportd::holder::{END_BEFORE_READY, UNEXPECTED_END};

struct Voidportd {
    process: KilledOnDrop,
    log: PathBuf,
}

impl Voidportd {
    fn start(case: &Case, readiness: &ReadinessSocket, log: &str) -> Self {
        let log = case.directory.join(log);
        let file = File::create(&log).expect("a log file");
        let child = Program::new(env!("CARGO_BIN_EXE_voidportd"))
            .arg("--state")
            .arg(&case.state_file)
            .arg("--control-socket")
            .arg(&case.control)
            .env("NOTIFY_SOCKET", readiness.path())
            .stderr(Stream::Descriptor(file.as_fd()))
            .spawn()
            .expect("the daemon binary runs");
        let voidportd = Self {
            process: KilledOnDrop::with_children(child, &case.directory),
            log,
        };
        assert_eq!(
            readiness
                .wait_for(&voidportd.process.child)
                .expect("waiting for the readiness of the daemon"),
            Startup::Ready,
            "{}",
            voidportd.log()
        );
        voidportd
    }

    fn pid(&self) -> Pid {
        Pid::from_child(&self.process.child)
    }

    fn serving(&self) -> Pidfd {
        only_child(self.pid()).unwrap_or_else(|found| {
            panic!("voidportd runs {found} serving processes, and it must run one")
        })
    }

    fn log(&self) -> String {
        fs::read_to_string(&self.log).expect("the log is text")
    }

    fn stop(mut self) -> String {
        kill_process(self.pid(), Signal::TERM).expect("the signal is delivered");
        let status = self.process.child.wait().expect("voidportd exits");
        assert!(status.success(), "{status:?}: {}", self.log());
        self.log()
    }
}

struct Case {
    directory: TempDir,
    state_file: PathBuf,
    control: PathBuf,
    data: PathBuf,
    vhost_user: PathBuf,
}

impl Case {
    fn new(label: &str) -> Self {
        let directory = TempDir::new(label);
        let data = directory.join("data.sock");
        let vhost_user = directory.join("vhost-user.sock");
        let state_file = directory.write(
            "state.toml",
            &format!(
                r#"
[[server.listeners]]
transport = "tcp"
addr = "127.0.0.1:0"

[[server.listeners]]
transport = "unix"
path = "{data}"

[[server.listeners]]
transport = "vsock"
port = 0

[[server.listeners]]
transport = "vhost-user"
path = "{vhost_user}"

[[namespaces]]
name = "project"

[[namespaces.rules]]
path = "/project"
mode = "rw"
target = "{target}"
"#,
                data = data.display(),
                vhost_user = vhost_user.display(),
                target = directory.directory("project").display(),
            ),
        );
        Self {
            control: directory.join("control.sock"),
            directory,
            state_file,
            data,
            vhost_user,
        }
    }

    fn paths(&self) -> [&Path; 3] {
        [
            self.control.as_path(),
            self.data.as_path(),
            self.vhost_user.as_path(),
        ]
    }
}

fn listeners(control: &mut ControlClient) -> Vec<ListenerInfo> {
    let Reply::ServerInfo { listeners, .. } = control.expect_ok(&Request::ServerInfo {}) else {
        panic!("expected server info");
    };
    listeners
}

fn endpoint(listeners: &[ListenerInfo], transport: Transport) -> &ListenerInfo {
    listeners
        .iter()
        .find(|listener| listener.transport == transport.as_str())
        .unwrap_or_else(|| panic!("a {} listener in {listeners:?}", transport.as_str()))
}

fn tcp_address(listeners: &[ListenerInfo]) -> SocketAddr {
    endpoint(listeners, Transport::Tcp)
        .endpoint
        .parse()
        .expect("a tcp listener reports a socket address")
}

#[test]
fn a_killed_serving_process_is_replaced_on_the_sockets_the_holder_has_open() {
    let case = Case::new("holder-restart");
    let readiness = ReadinessSocket::bind(case.directory.join("notify.sock"))
        .expect("a bindable readiness socket");
    let voidportd = Voidportd::start(&case, &readiness, "voidportd.log");
    let first = voidportd.serving();
    let before = listeners(&mut ControlClient::connect(&case.control).expect("connects"));

    first.kill();
    let mut tcp = WireClient::tcp(tcp_address(&before)).expect("tcp accepts");
    let mut unix = WireClient::unix(&case.data).expect("unix accepts");
    let mut vsock =
        WireClient::vsock(vsock_port(endpoint(&before, Transport::Vsock))).expect("vsock accepts");
    let vhost_user = UnixStream::connect(&case.vhost_user).expect("vhost-user accepts");
    let mut control = ControlClient::connect(&case.control).expect("the control socket accepts");
    for path in case.paths() {
        assert!(path.exists(), "{} still exists", path.display());
    }

    for client in [&mut tcp, &mut unix, &mut vsock] {
        client
            .hello("project", "/project")
            .map(drop)
            .expect("the next serving process replies");
    }
    assert_eq!(
        listeners(&mut control),
        before,
        "every port is the same as before"
    );
    assert_ne!(voidportd.serving().pid(), first.pid());

    drop((tcp, unix, vsock, vhost_user, control));
    let log = voidportd.stop();
    assert_eq!(log.matches(UNEXPECTED_END).count(), 1, "{log}");
    for path in case.paths() {
        assert!(!path.exists(), "{} is unlinked at the stop", path.display());
    }
    drop(Voidportd::start(&case, &readiness, "again.log").stop());
}

fn add(control: &mut ControlClient, listener: Listener) -> ListenerInfo {
    let Reply::Listener { listener } = control.expect_ok(&Request::ListenerAdd { listener }) else {
        panic!("listener-add returns the listener it bound");
    };
    listener
}

#[test]
fn a_listener_added_at_runtime_is_held_across_a_restart_until_it_is_removed() {
    let case = Case::new("holder-runtime-listeners");
    let readiness = ReadinessSocket::bind(case.directory.join("notify.sock"))
        .expect("a bindable readiness socket");
    let voidportd = Voidportd::start(&case, &readiness, "voidportd.log");
    let added = case.directory.join("added.sock");
    let mut control = ControlClient::connect(&case.control).expect("connects");
    let tcp = add(
        &mut control,
        Listener::Tcp {
            addr: "127.0.0.2:0".parse().expect("an address"),
        },
    );
    let unix = add(
        &mut control,
        Listener::Unix {
            path: added.clone(),
        },
    );
    let address: SocketAddr = tcp.endpoint.parse().expect("a bound address");
    let taken = control.expect_error(&Request::ListenerAdd {
        listener: Listener::Tcp { addr: address },
    });
    assert_eq!(taken.code, ErrorCode::BindFailed, "{taken}");
    assert!(taken.message.contains(&tcp.endpoint), "{taken}");
    let before = listeners(&mut control);
    drop(control);

    voidportd.serving().kill();
    let mut clients = [
        WireClient::tcp(address).expect("the added tcp listener accepts"),
        WireClient::unix(&added).expect("the added unix listener accepts"),
    ];
    for client in &mut clients {
        client
            .hello("project", "/project")
            .map(drop)
            .expect("the next serving process replies");
    }
    let mut control = ControlClient::connect(&case.control).expect("connects");
    assert_eq!(
        listeners(&mut control),
        before,
        "the added port is the same as before"
    );

    for added in [&tcp, &unix] {
        control.apply(&Request::ListenerRemove {
            endpoint: added.endpoint.clone(),
        });
    }
    assert_eq!(
        TcpStream::connect(address)
            .expect_err("nothing listens")
            .kind(),
        std::io::ErrorKind::ConnectionRefused
    );
    assert!(!added.exists(), "the holder unlinked the removed path");

    drop((clients, control));
    let log = voidportd.stop();
    assert_eq!(log.matches(UNEXPECTED_END).count(), 1, "{log}");
}

#[test]
fn sigint_and_sigterm_at_the_serving_process_alone_change_nothing() {
    let case = Case::new("holder-serving-signals");
    let readiness = ReadinessSocket::bind(case.directory.join("notify.sock"))
        .expect("a bindable readiness socket");
    let voidportd = Voidportd::start(&case, &readiness, "voidportd.log");
    let serving = voidportd.serving();

    for signal in [Signal::INT, Signal::TERM] {
        kill_process(serving.pid(), signal).expect("the signal is delivered");
    }
    drop(listeners(
        &mut ControlClient::connect(&case.control).expect("connects"),
    ));
    assert_eq!(voidportd.serving().pid(), serving.pid());

    let log = voidportd.stop();
    assert!(!log.contains(UNEXPECTED_END), "{log}");
}

#[test]
fn the_serving_process_ends_by_itself_once_the_holder_is_killed() {
    let case = Case::new("holder-killed");
    let readiness = ReadinessSocket::bind(case.directory.join("notify.sock"))
        .expect("a bindable readiness socket");
    let mut voidportd = Voidportd::start(&case, &readiness, "voidportd.log");
    let serving = voidportd.serving();

    voidportd
        .process
        .child
        .kill()
        .expect("the holder is killed");
    let _killed = voidportd.process.child.wait().expect("the holder exits");
    serving.wait_for_exit();

    drop(Voidportd::start(&case, &readiness, "again.log").stop());
}

#[test]
fn a_serving_process_that_cannot_load_the_state_file_stops_voidportd() {
    let case = Case::new("holder-unloadable");
    let readiness = ReadinessSocket::bind(case.directory.join("notify.sock"))
        .expect("a bindable readiness socket");
    let mut voidportd = Voidportd::start(&case, &readiness, "voidportd.log");
    let address = tcp_address(&listeners(
        &mut ControlClient::connect(&case.control).expect("connects"),
    ));

    fs::write(&case.state_file, "this is not toml").expect("the state file is replaced");
    voidportd.serving().kill();
    let status = voidportd.process.child.wait().expect("voidportd exits");
    let log = voidportd.log();
    assert!(!status.success(), "{log}");

    let killed = log
        .find(UNEXPECTED_END)
        .expect("the killed process is logged");
    let unloadable = log.find("invalid state file").expect("the cause is logged");
    let stopping = log.find(END_BEFORE_READY).expect("the stop is logged");
    assert!(killed < unloadable && unloadable < stopping, "{log}");
    assert_eq!(
        TcpStream::connect(address)
            .expect_err("nothing listens")
            .kind(),
        std::io::ErrorKind::ConnectionRefused
    );
    for path in case.paths() {
        assert!(!path.exists(), "{} is unlinked", path.display());
    }
}

#[test]
fn a_presented_launch_whose_serving_process_fails_at_start_says_so_on_the_terminal() {
    let directory = TempDir::new("holder-presented-failure");
    let state_file = directory.write(
        "state.toml",
        "[[namespaces]]\nname = \"project\"\n\n[[namespaces]]\nname = \"project\"\n",
    );
    let terminal = directory.join("terminal.txt");
    let file = File::create(&terminal).expect("a file for the terminal output");
    let child = Program::new(env!("CARGO_BIN_EXE_voidportd"))
        .arg("--tui")
        .arg("--state")
        .arg(&state_file)
        .arg("--control-socket")
        .arg(directory.join("control.sock"))
        .stderr(Stream::Descriptor(file.as_fd()))
        .spawn()
        .expect("the daemon binary runs");
    let mut voidportd = KilledOnDrop::with_children(child, &directory);

    let status = voidportd.child.wait().expect("voidportd exits");
    let shown = fs::read_to_string(&terminal).expect("the terminal output is text");
    assert!(!status.success(), "{shown}");
    assert!(shown.contains(END_BEFORE_READY), "{shown}");
    let log_file = directory.join("voidportd.log");
    assert!(shown.contains(&log_file.display().to_string()), "{shown}");
    let log = fs::read_to_string(&log_file).expect("the log is text");
    assert!(log.contains("declared twice"), "{log}");
}

fn watch_removal(path: &Path) -> OwnedFd {
    let watcher = inotify::init(CreateFlags::CLOEXEC).expect("inotify instance");
    let directory = path.parent().expect("socket has a parent directory");
    let watch = inotify::add_watch(&watcher, directory, WatchFlags::DELETE)
        .expect("watch socket directory for deletion");
    assert!(watch >= 0);
    watcher
}

fn wait_for_removal(watcher: &OwnedFd, path: &Path) {
    let mut buffer = [MaybeUninit::uninit(); 4096];
    while path.exists() {
        let mut events = inotify::Reader::new(watcher, &mut buffer);
        match events.next() {
            Ok(_) | Err(Errno::INTR) => {}
            Err(error) => {
                panic!(
                    "inotify read failed while waiting for {}: {error}",
                    path.display()
                );
            }
        }
    }
}

#[test]
fn second_stop_request_terminates_unresponsive_serving_process() {
    let case = Case::new("holder-second-stop");
    let readiness = ReadinessSocket::bind(case.directory.join("notify.sock"))
        .expect("a bindable readiness socket");
    let mut voidportd = Voidportd::start(&case, &readiness, "voidportd.log");
    let serving = voidportd.serving();
    let removal = watch_removal(&case.data);

    kill_process(serving.pid(), Signal::STOP).expect("pause serving process");
    kill_process(voidportd.pid(), Signal::TERM).expect("first stop request");
    wait_for_removal(&removal, &case.data);
    kill_process(voidportd.pid(), Signal::TERM).expect("second stop request");

    let status = voidportd.process.child.wait().expect("voidportd exits");
    assert!(status.success(), "{status:?}: {}", voidportd.log());
    serving.wait_for_exit();
    let log = voidportd.log();
    assert!(log.contains("second stop request"), "{log}");
}
