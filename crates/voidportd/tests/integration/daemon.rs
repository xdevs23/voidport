#![forbid(unsafe_code)]

use voidport_test_server as support;

use std::fs;
use std::io::Read;
use std::process::Child;

use rustix::fs::OFlags;
use rustix::process::{Pid, Resource, Rlimit, Signal, prlimit};
use support::wire::{DirCursor, DirEntry, ROOT, WireClient, status};
use support::{ControlClient, TempDir};
use voidport_control::{NamespaceName, NamespaceSpec, Reply, Request};
use voidport_spawn::{Program, Stream};
use voidport_test_support::{KilledOnDrop, ReadinessSocket, Startup, only_child};

fn ready(daemon: &KilledOnDrop, readiness: &ReadinessSocket) -> bool {
    readiness
        .wait_for(&daemon.child)
        .expect("waiting for the readiness of the daemon")
        == Startup::Ready
}

/// Graft targets are opened when a namespace is built, so the target is created
/// inside the temporary directory of the test before the daemon starts.
fn state(directory: &TempDir) -> String {
    format!(
        r#"
[[namespaces]]
name = "project"

[[namespaces.rules]]
path = "/project"
mode = "rw"
target = "{target}"
"#,
        target = directory.directory("project").display()
    )
}

fn spawn(
    directory: &TempDir,
    state_file: &std::path::Path,
    socket: &std::path::Path,
    readiness: &ReadinessSocket,
) -> KilledOnDrop {
    let child = Program::new(env!("CARGO_BIN_EXE_voidportd"))
        .arg("--state")
        .arg(state_file)
        .arg("--control-socket")
        .arg(socket)
        .env("NOTIFY_SOCKET", readiness.path())
        .stderr(Stream::Piped)
        .spawn()
        .expect("the daemon binary runs");
    KilledOnDrop::with_children(child, directory)
}

fn stderr_of(child: &mut Child) -> String {
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _length = pipe
            .read_to_string(&mut stderr)
            .expect("the error output of the daemon is text");
    }
    stderr
}

fn refused(mut daemon: KilledOnDrop, readiness: &ReadinessSocket) -> String {
    assert!(
        !ready(&daemon, readiness),
        "the daemon must refuse to start, but it is serving"
    );
    let status = daemon.child.wait().expect("the daemon exits");
    let stderr = stderr_of(&mut daemon.child);
    assert!(
        !status.success(),
        "the daemon must refuse to start: {stderr}"
    );
    stderr
}

#[test]
fn the_daemon_serves_a_state_file_and_stops_cleanly_on_each_signal() {
    for signal in [Signal::INT, Signal::TERM] {
        let directory = TempDir::new("daemon-signal");
        let state_file = directory.write("state.toml", &state(&directory));
        let socket = directory.join("control.sock");
        let readiness = ReadinessSocket::bind(directory.join("notify.sock"))
            .expect("a bindable readiness socket");

        let mut daemon = spawn(&directory, &state_file, &socket, &readiness);
        assert!(
            ready(&daemon, &readiness),
            "the daemon must serve the control socket"
        );

        let mut client = ControlClient::connect(&socket).expect("connects");
        let Reply::ServerInfo { namespaces, .. } = client.expect_ok(&Request::ServerInfo {}) else {
            panic!("expected server info");
        };
        assert_eq!(namespaces, 1);
        drop(client);

        let pid = Pid::from_raw(i32::try_from(daemon.child.id()).expect("a plausible pid"))
            .expect("a live pid");
        rustix::process::kill_process(pid, signal).expect("the signal is delivered");

        let status = daemon.child.wait().expect("the daemon exits");
        assert!(
            status.success(),
            "{signal:?} must be a clean shutdown, got {status:?}: {}",
            stderr_of(&mut daemon.child)
        );
        assert!(
            !socket.exists(),
            "a clean shutdown must unlink the control socket"
        );
    }
}

#[test]
fn a_daemon_that_cannot_report_readiness_exits_with_an_error_and_unlinks_its_socket() {
    let directory = TempDir::new("daemon-notify-unreachable");
    let state_file = directory.write("state.toml", &state(&directory));
    let socket = directory.join("control.sock");

    let child = Program::new(env!("CARGO_BIN_EXE_voidportd"))
        .arg("--state")
        .arg(&state_file)
        .arg("--control-socket")
        .arg(&socket)
        .env("NOTIFY_SOCKET", directory.join("nobody.notify"))
        .stderr(Stream::Piped)
        .spawn()
        .expect("the daemon binary runs");
    let mut daemon = KilledOnDrop::with_children(child, &directory);
    let status = daemon.child.wait().expect("the daemon exits");

    assert!(
        !status.success(),
        "the daemon must exit with an error: {}",
        stderr_of(&mut daemon.child)
    );
    assert!(!socket.exists(), "the exit must unlink the control socket");
}

#[test]
fn a_control_socket_from_the_state_file_uses_its_configured_spelling() {
    let directory = TempDir::new("daemon-relative-socket");
    let state_file = directory.write(
        "state.toml",
        &format!(
            "[server]\ncontrol_socket = \"control.sock\"\n{}",
            state(&directory)
        ),
    );
    let elsewhere = directory.directory("cwd");
    let readiness =
        ReadinessSocket::bind(directory.join("notify.sock")).expect("a bindable readiness socket");

    // The control socket is not a host target, so the process interprets its
    // relative spelling where the daemon was started.
    let child = Program::new(env!("CARGO_BIN_EXE_voidportd"))
        .arg("--state")
        .arg(&state_file)
        .current_dir(&elsewhere)
        .env("NOTIFY_SOCKET", readiness.path())
        .stderr(Stream::Piped)
        .spawn()
        .expect("the daemon binary runs");
    let mut daemon = KilledOnDrop::with_children(child, &directory);

    let socket = elsewhere.join("control.sock");
    assert!(
        ready(&daemon, &readiness),
        "the socket must use its process-relative configured spelling"
    );
    assert!(
        !directory.join("control.sock").exists(),
        "the control socket must not be resolved as a host target"
    );

    let mut client = ControlClient::connect(&socket).expect("connects");
    let Reply::ServerInfo { control_socket, .. } = client.expect_ok(&Request::ServerInfo {}) else {
        panic!("expected server info");
    };
    assert_eq!(control_socket, "control.sock");
    drop(client);

    let pid = Pid::from_raw(i32::try_from(daemon.child.id()).expect("a plausible pid"))
        .expect("a live pid");
    rustix::process::kill_process(pid, Signal::TERM).expect("the signal is delivered");
    let status = daemon.child.wait().expect("the daemon exits");
    assert!(status.success(), "{}", stderr_of(&mut daemon.child));
}

#[test]
fn a_second_daemon_process_on_the_same_state_file_is_refused() {
    let directory = TempDir::new("daemon-lock");
    let state_file = directory.write("state.toml", &state(&directory));
    let socket = directory.join("control.sock");
    // Every daemon of this test reports to one socket: the first reports once,
    // and the refused ones exit without a report.
    let readiness =
        ReadinessSocket::bind(directory.join("notify.sock")).expect("a bindable readiness socket");

    let mut first = spawn(&directory, &state_file, &socket, &readiness);
    assert!(ready(&first, &readiness), "the first daemon starts");

    let stderr = refused(
        spawn(
            &directory,
            &state_file,
            &directory.join("second.sock"),
            &readiness,
        ),
        &readiness,
    );
    assert!(stderr.contains("already owns"), "{stderr}");
    assert!(
        !directory.join("second.sock").exists(),
        "a refused startup must not leave a socket behind"
    );

    // The link follows the state file through the rename, so the claim has to be
    // about the file and not about the spelling.
    let mut client = ControlClient::connect(&socket).expect("connects");
    client.apply(&Request::NamespaceCreate {
        namespace: NamespaceSpec::new(NamespaceName::new("mutated").expect("a valid name")),
    });
    drop(client);

    let alias = directory.join("alias.toml");
    std::os::unix::fs::symlink(&state_file, &alias).expect("a link to the state file");
    let stderr = refused(
        spawn(
            &directory,
            &alias,
            &directory.join("third.sock"),
            &readiness,
        ),
        &readiness,
    );
    assert!(
        stderr.contains("already owns"),
        "a daemon reaching the same state file through a link must refuse: {stderr}"
    );
    assert!(
        !directory.join("third.sock").exists(),
        "a refused startup must not leave a socket behind"
    );

    let pid = Pid::from_raw(i32::try_from(first.child.id()).expect("a plausible pid"))
        .expect("a live pid");
    rustix::process::kill_process(pid, Signal::TERM).expect("the signal is delivered");
    assert!(first.child.wait().expect("the daemon exits").success());
}

#[test]
fn an_invalid_state_file_refuses_startup_and_says_why() {
    let directory = TempDir::new("daemon-invalid");
    let state_file = directory.write(
        "state.toml",
        r#"
        [[namespaces]]
        name = "project"
        [[namespaces.rules]]
        path = "/a"
        mode = "rw"
        target = "/srv/a"
        [[namespaces.rules]]
        path = "/a/secret"
        mode = "hidden"
        [[namespaces.rules]]
        path = "/a/secret/key"
        mode = "ro"
        "#,
    );
    let socket = directory.join("control.sock");

    let output = Program::new(env!("CARGO_BIN_EXE_voidportd"))
        .arg("--state")
        .arg(&state_file)
        .arg("--control-socket")
        .arg(&socket)
        .output()
        .expect("the daemon binary runs");
    assert!(
        !output.status.success(),
        "a dead configuration must not start"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("project"), "{stderr}");
    assert!(stderr.contains("/a/secret/key"), "{stderr}");
    assert!(!socket.exists(), "nothing was bound");
}

#[test]
fn a_missing_state_file_is_created_and_served() {
    let directory = TempDir::new("daemon-missing");
    let state_file = directory.join("absent.toml");
    let socket = directory.join("control.sock");
    let readiness =
        ReadinessSocket::bind(directory.join("notify.sock")).expect("a bindable readiness socket");

    let mut daemon = spawn(&directory, &state_file, &socket, &readiness);
    assert!(
        ready(&daemon, &readiness),
        "the daemon must serve the control socket: {}",
        stderr_of(&mut daemon.child)
    );
    assert_eq!(
        fs::read_to_string(&state_file).expect("the state file was created"),
        "[server]\n"
    );

    let mut client = ControlClient::connect(&socket).expect("connects");
    let Reply::ServerInfo { namespaces, .. } = client.expect_ok(&Request::ServerInfo {}) else {
        panic!("expected server info");
    };
    assert_eq!(namespaces, 0);
    drop(client);

    let pid = Pid::from_raw(i32::try_from(daemon.child.id()).expect("a plausible pid"))
        .expect("a live pid");
    rustix::process::kill_process(pid, Signal::TERM).expect("the signal is delivered");
    let status = daemon.child.wait().expect("the daemon exits");
    assert!(status.success(), "{}", stderr_of(&mut daemon.child));
}

fn nodes_held(control: &mut ControlClient) -> usize {
    let Reply::SessionList { sessions } = control.expect_ok(&Request::SessionList {}) else {
        panic!("expected a session list");
    };
    sessions.iter().map(|session| session.nodes).sum()
}

/// The descriptor limit belongs to a process, so the server runs in a process
/// of its own, and the limit is lowered for the serving process. The children
/// that exist only through a rule come last in a listing, so the entry of
/// another graft follows the host entries. The server opens it, while a host
/// entry it already has a node for costs a stat and no descriptor.
#[test]
fn a_listing_reply_that_fails_after_earlier_entries_leaves_no_node() {
    let directory = TempDir::new("daemon-listing-fails");
    let tree = directory.directory("tree");
    let elsewhere = directory.directory("elsewhere");
    for name in ["a", "b"] {
        fs::write(tree.join(name), name).expect("writable");
    }
    let data = directory.join("data.sock");
    let state_file = directory.write(
        "state.toml",
        &format!(
            r#"
[[server.listeners]]
transport = "unix"
path = "{data}"

[[namespaces]]
name = "listed"

[[namespaces.rules]]
path = "/tree"
mode = "rw"
target = "{tree}"

[[namespaces.rules]]
path = "/tree/elsewhere"
mode = "rw"
target = "{elsewhere}"
"#,
            data = data.display(),
            tree = tree.display(),
            elsewhere = elsewhere.display(),
        ),
    );
    let socket = directory.join("control.sock");
    let readiness =
        ReadinessSocket::bind(directory.join("notify.sock")).expect("a bindable readiness socket");
    let mut daemon = spawn(&directory, &state_file, &socket, &readiness);
    assert!(
        ready(&daemon, &readiness),
        "the daemon must serve: {}",
        stderr_of(&mut daemon.child)
    );
    // The serving process is the only child of voidportd.
    let pid = only_child(Pid::from_child(&daemon.child))
        .unwrap_or_else(|found| {
            panic!("voidportd runs {found} serving processes, and it must run one")
        })
        .pid();

    let mut control = ControlClient::connect(&socket).expect("connects");
    let mut client = WireClient::unix(&data).expect("unix accepts");
    client
        .hello("listed", "/tree")
        .map(drop)
        .expect("the mount resolves");
    let before = nodes_held(&mut control);
    let handle = client.open(ROOT, OFlags::RDONLY).expect("the root opens");
    let listed = client
        .readdirplus(ROOT, handle, DirCursor::START, 64 * 1024)
        .expect("the first request lists everything");
    assert_eq!(
        listed.last().map(DirEntry::name).as_deref(),
        Some("elsewhere")
    );
    assert_eq!(listed.len(), 3);

    // Lowered to zero for the rest of the life of the daemon so no new
    // descriptor can be allocated even after the descriptor budget evicts
    // every cached node descriptor. Everything below uses connections the
    // daemon already has.
    let _not_restored = prlimit(
        Some(pid),
        Resource::Nofile,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .expect("the limit of the daemon can be lowered");
    assert_eq!(
        client
            .readdirplus(ROOT, handle, DirCursor::START, 64 * 1024)
            .expect_err("the entry of another graft cannot be opened"),
        status::MFILE
    );

    // The client gave back each host entry the failed reply carried, so one
    // `forget` per entry of the first reply empties the table.
    for entry in &listed {
        client.forget(entry.entry.node_id, 1);
    }
    client.fence();
    assert_eq!(nodes_held(&mut control), before);
}

fn cached_descriptors(control: &mut ControlClient) -> usize {
    let Reply::ServerInfo {
        node_descriptors, ..
    } = control.expect_ok(&Request::ServerInfo {})
    else {
        panic!("expected server info");
    };
    node_descriptors
}

fn set_nofile(pid: Pid, limit: u64) {
    let _previous = prlimit(
        Some(pid),
        Resource::Nofile,
        Rlimit {
            current: Some(limit),
            maximum: Some(limit),
        },
    )
    .expect("set serving child RLIMIT_NOFILE");
}

#[test]
fn emfile_on_lookup_and_open_evicts_cached_pins_and_recovers_without_hanging() {
    let directory = TempDir::new("daemon-emfile-recover");
    let tree = directory.directory("tree");
    let total_files = 80usize;
    let primed_files = 60usize;
    for i in 0..total_files {
        fs::write(tree.join(format!("file-{i:03}")), format!("payload-{i:03}")).expect("writable");
    }
    let data = directory.join("data.sock");
    let state_file = directory.write(
        "state.toml",
        &format!(
            "[[server.listeners]]\ntransport = \"unix\"\npath = \"{data}\"\n\n\
             [[namespaces]]\nname = \"plain\"\n\n\
             [[namespaces.rules]]\npath = \"/tree\"\nmode = \"rw\"\ntarget = \"{tree}\"\n",
            data = data.display(),
            tree = tree.display(),
        ),
    );
    let socket = directory.join("control.sock");
    let readiness =
        ReadinessSocket::bind(directory.join("notify.sock")).expect("bind readiness socket");
    let mut daemon = spawn(&directory, &state_file, &socket, &readiness);
    assert!(
        ready(&daemon, &readiness),
        "the daemon must serve: {}",
        stderr_of(&mut daemon.child)
    );
    let serving_pid = only_child(Pid::from_child(&daemon.child))
        .unwrap_or_else(|found| panic!("expected one serving child, found {found}"))
        .pid();

    let mut control = ControlClient::connect(&socket).expect("connect control");
    let mut client = WireClient::unix(&data).expect("connect data");
    client.hello("plain", "/tree").map(drop).expect("mount");

    for i in 0..primed_files {
        client
            .lookup(ROOT, &format!("file-{i:03}"))
            .map(drop)
            .expect("prime cached pin");
    }
    let cached_before = cached_descriptors(&mut control);
    assert!(
        cached_before >= primed_files,
        "expected >= {primed_files} cached pins, got {cached_before}"
    );

    let open_fds = fs::read_dir(format!("/proc/{}/fd", serving_pid.as_raw_nonzero().get()))
        .expect("list serving child fds")
        .count();
    set_nofile(serving_pid, u64::try_from(open_fds + 2).expect("u64"));

    for i in primed_files..total_files {
        let name = format!("file-{i:03}");
        let entry = client
            .lookup(ROOT, &name)
            .unwrap_or_else(|err| panic!("lookup {name} under tight NOFILE failed: {err}"));
        let handle = client
            .open(entry.node_id, OFlags::RDONLY)
            .unwrap_or_else(|err| panic!("open {name} under tight NOFILE failed: {err}"));
        let bytes = client.read(handle, 0, 64).expect("read recovered file");
        assert_eq!(bytes, format!("payload-{i:03}").as_bytes());
        client.release(handle).expect("release handle");
    }

    let cached_after = cached_descriptors(&mut control);
    assert!(
        cached_after < cached_before,
        "cached pins should have been evicted ({cached_after} < {cached_before})"
    );

    set_nofile(serving_pid, 0);
    fs::write(tree.join("exhausted"), b"never-opened").expect("write exhausted file");
    assert_eq!(
        client
            .lookup(ROOT, "exhausted")
            .expect_err("lookup under zero NOFILE returns EMFILE"),
        status::MFILE
    );
    client.fence();
}
