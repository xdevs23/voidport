// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

use voidport_test_server as support;

use std::fs::{self, File};
use std::net::SocketAddr;
use std::os::fd::AsFd as _;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::OFlags;
use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, Signal, kill_process, pidfd_open};
use support::wire::{
    ROOT, ShareNotification, WireClient, recall_of, setattr_request, status, whole_file_lock,
};
use support::{ControlClient, TempDir};
use voidport_control::{NamespaceName, NamespaceSpec, Reply, Request, Rule, ShareMode};
use voidport_proto::ops::file::lock_type;
use voidport_proto::ops::node::setattr_valid;
use voidport_spawn::{Program, Stream};
use voidport_test_support::{
    KilledOnDrop, Pidfd, ReadinessSocket, Startup, children_of, only_child,
};
use zerocopy::byteorder::little_endian::{U32, U64};

const S_ISUID: u32 = 0o4000;
const EXIT_TIMEOUT: Duration = Duration::from_secs(10);

struct MeshCase {
    directory: TempDir,
    state_file: PathBuf,
    control: PathBuf,
    data: PathBuf,
    target: PathBuf,
    extra: PathBuf,
}

impl MeshCase {
    fn new(label: &str) -> Self {
        Self::with_listeners(label, false)
    }

    fn with_tcp(label: &str) -> Self {
        Self::with_listeners(label, true)
    }

    fn with_listeners(label: &str, include_tcp: bool) -> Self {
        let directory = TempDir::new(label);
        let data = directory.join("data.sock");
        let target = directory.directory("work");
        let extra = directory.directory("extra");
        fs::write(target.join("alpha.txt"), b"initial-content-12345").expect("alpha.txt");
        fs::write(target.join("beta.txt"), b"beta-data").expect("beta.txt");
        fs::write(extra.join("delta.txt"), b"from-extra-rule").expect("delta.txt");
        let tcp_block = if include_tcp {
            "\n[[server.listeners]]\ntransport = \"tcp\"\naddr = \"127.0.0.1:0\"\n"
        } else {
            ""
        };
        let state_file = directory.write(
            "state.toml",
            &format!(
                r#"
[server]
node_descriptor_budget = 2

[[server.listeners]]
transport = "unix"
path = "{data}"
{tcp_block}
[[namespaces]]
name = "work"
privileged_bits = true

[[namespaces.rules]]
path = "/work"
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
            target,
            extra,
        }
    }
}

struct RunningMesh {
    process: KilledOnDrop,
    log: PathBuf,
}

impl RunningMesh {
    fn start(case: &MeshCase) -> Self {
        let readiness = ReadinessSocket::bind(case.directory.join("notify.sock"))
            .expect("bind readiness socket");
        let log = case.directory.join("voidportd.log");
        let file = File::create(&log).expect("create log file");
        let child = Program::new(env!("CARGO_BIN_EXE_voidportd"))
            .arg("--state")
            .arg(&case.state_file)
            .arg("--control-socket")
            .arg(&case.control)
            .env("NOTIFY_SOCKET", readiness.path())
            .stderr(Stream::Descriptor(file.as_fd()))
            .spawn()
            .expect("spawn voidportd");
        let running = Self {
            process: KilledOnDrop::with_children(child, &case.directory),
            log,
        };
        assert_eq!(
            readiness
                .wait_for(&running.process.child)
                .expect("wait for readiness"),
            Startup::Ready,
            "{}",
            running.log()
        );
        running
    }

    fn serving(&self) -> Pidfd {
        only_child(Pid::from_child(&self.process.child))
            .unwrap_or_else(|found| panic!("expected 1 serving child, found {found}"))
    }

    fn log(&self) -> String {
        fs::read_to_string(&self.log).expect("read log")
    }

    fn stop(mut self) {
        let pid = Pid::from_child(&self.process.child);
        let pidfd = pidfd_open(pid, PidfdFlags::empty()).expect("open voidportd pidfd");
        kill_process(pid, Signal::TERM).expect("send SIGTERM");
        wait_fd_readable(pidfd.as_fd(), EXIT_TIMEOUT, "voidportd exit", &self.log);
        let status = self.process.child.wait().expect("wait voidportd");
        assert!(status.success(), "{status:?}:\n{}", self.log());
    }
}

fn wait_fd_readable(
    fd: rustix::fd::BorrowedFd<'_>,
    timeout: Duration,
    label: &str,
    log: &std::path::Path,
) {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let ts = Timespec {
            tv_sec: i64::try_from(remaining.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(remaining.subsec_nanos()),
        };
        let mut pfd = [PollFd::new(&fd, PollFlags::IN)];
        match poll(&mut pfd, Some(&ts)) {
            Ok(n) if n > 0 => return,
            Ok(_) => {
                let text = fs::read_to_string(log).unwrap_or_default();
                panic!("{label} timed out after {timeout:?}:\n{text}");
            }
            Err(Errno::INTR) => {}
            Err(err) => {
                let text = fs::read_to_string(log).unwrap_or_default();
                panic!("{label} poll failed: {err}:\n{text}");
            }
        }
    }
}

fn wait_pidfd_exit(pidfd: &Pidfd, timeout: Duration, label: &str, log: &std::path::Path) {
    wait_fd_readable(pidfd.as_fd(), timeout, label, log);
}

fn fill_primary_budget(client: &mut WireClient) -> (u64, u64, u64) {
    client
        .hello("work", "/work")
        .map(drop)
        .expect("primary hello");
    for name in [".spill-pin-1", ".spill-pin-2"] {
        let (entry, fh) = client
            .create(ROOT, name, OFlags::RDWR, 0o600)
            .expect("create spill pin");
        assert_ne!(entry.node_id, ROOT);
        assert_ne!(fh, 0);
        client
            .unlink(ROOT, name)
            .expect("unlink spill pin to hold unnamed descriptor");
    }
    let alpha = client.lookup(ROOT, "alpha.txt").expect("lookup alpha");
    let beta = client.lookup(ROOT, "beta.txt").expect("lookup beta");
    assert_ne!(beta.node_id, ROOT);
    (alpha.node_id, alpha.attr.ino.get(), beta.attr.ino.get())
}

fn assert_cross_worker_privileged_bits(
    daemon: &RunningMesh,
    control: &mut ControlClient,
    primary_client: &mut WireClient,
    primary_node: u64,
    worker_client: &mut WireClient,
    worker_node: u64,
) {
    let mut set_suid = setattr_request(setattr_valid::MODE);
    set_suid.mode = U32::new(0o4755);
    let updated = worker_client
        .setattr(worker_node, set_suid)
        .expect("worker sets S_ISUID");
    assert_ne!(updated.mode.get() & S_ISUID, 0);

    let seen_on_primary = primary_client
        .getattr(primary_node)
        .expect("primary getattr sees S_ISUID");
    assert_ne!(seen_on_primary.mode.get() & S_ISUID, 0);

    let mut clear_suid = setattr_request(setattr_valid::MODE);
    clear_suid.mode = U32::new(0o0755);
    let cleared = primary_client
        .setattr(primary_node, clear_suid)
        .expect("primary clears S_ISUID");
    assert_eq!(cleared.mode.get() & S_ISUID, 0);

    drop(control.expect_ok(&Request::SessionList {}));

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let seen_on_worker = worker_client.getattr(worker_node).expect("worker getattr");
        if seen_on_worker.mode.get() & S_ISUID == 0 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "worker never observed cleared S_ISUID:\n{}",
            daemon.log()
        );
        std::thread::yield_now();
    }
}

fn assert_cross_worker_rule_add(
    case: &MeshCase,
    control: &mut ControlClient,
    worker_client: &mut WireClient,
) {
    worker_client
        .subscribe()
        .expect("worker subscribes to share updates");
    drop(worker_client.share_snapshot());

    drop(control.expect_ok(&Request::RuleAdd {
        namespace: NamespaceName::new("work").expect("valid name"),
        rule: Rule::new("/work/extra", ShareMode::Ro).with_target(case.extra.display().to_string()),
    }));

    match worker_client.share_event() {
        ShareNotification::Added(line) => assert_eq!(line.path, "/extra"),
        other => panic!("expected Added share notification on worker, got {other:?}"),
    }

    let extra_dir = worker_client
        .lookup(ROOT, "extra")
        .expect("worker sees /work/extra rule immediately after share event");
    let delta = worker_client
        .lookup(extra_dir.node_id, "delta.txt")
        .expect("lookup delta.txt on worker");
    let delta_fh = worker_client
        .open(delta.node_id, OFlags::RDONLY)
        .expect("open delta.txt");
    assert_eq!(
        worker_client.read(delta_fh, 0, 64).expect("read delta.txt"),
        b"from-extra-rule"
    );
    worker_client.release(delta_fh).expect("release delta");
}

fn bound_tcp_addr(control: &mut ControlClient) -> SocketAddr {
    let Reply::ServerInfo { listeners, .. } = control.expect_ok(&Request::ServerInfo {}) else {
        panic!("expected ServerInfo");
    };
    listeners
        .into_iter()
        .find(|l| l.transport == "tcp")
        .expect("tcp listener in ServerInfo")
        .endpoint
        .parse()
        .expect("parse tcp endpoint")
}

#[test]
fn spillover_spawns_worker_preserves_inodes_joins_metadata_and_retires_cleanly() {
    let case = MeshCase::new("mesh-spillover");
    let daemon = RunningMesh::start(&case);
    let serving = daemon.serving();
    let mut control = ControlClient::connect(&case.control).expect("control connects");

    assert_eq!(only_child(serving.pid()).err(), Some(0));

    let mut primary_client = WireClient::unix(&case.data).expect("client 1 connects");
    let (alpha_p_id, alpha_p_ino, beta_p_ino) = fill_primary_budget(&mut primary_client);

    let mut worker_client = WireClient::unix(&case.data).expect("client 2 connects");
    worker_client
        .hello("work", "/work")
        .map(drop)
        .expect("worker hello");
    let worker = only_child(serving.pid()).unwrap_or_else(|found| {
        panic!(
            "expected 1 spillover worker after budget filled, found {found}:\n{}",
            daemon.log()
        )
    });

    let Reply::ServerInfo {
        node_descriptor_budget,
        ..
    } = control.expect_ok(&Request::ServerInfo {})
    else {
        panic!("expected ServerInfo");
    };
    assert_eq!(node_descriptor_budget, Some(4));

    let Reply::SessionList { sessions } = control.expect_ok(&Request::SessionList {}) else {
        panic!("expected SessionList");
    };
    assert_eq!(sessions.len(), 2);

    let alpha_w = worker_client
        .lookup(ROOT, "alpha.txt")
        .expect("worker lookup alpha");
    let beta_w = worker_client
        .lookup(ROOT, "beta.txt")
        .expect("worker lookup beta");
    assert_eq!(alpha_w.attr.ino.get(), alpha_p_ino);
    assert_eq!(beta_w.attr.ino.get(), beta_p_ino);

    let mut joined = WireClient::unix(&case.data).expect("join client connects");
    joined
        .join(worker_client.token())
        .map(drop)
        .expect("join routes to spillover worker");
    let joined_handle = joined
        .open(alpha_w.node_id, OFlags::RDONLY)
        .expect("open on joined worker connection");
    let content = joined
        .read(joined_handle, 0, 64)
        .expect("read on joined worker connection");
    assert_eq!(content, b"initial-content-12345");
    joined
        .release(joined_handle)
        .expect("release joined handle");

    let Reply::SessionList { sessions } = control.expect_ok(&Request::SessionList {}) else {
        panic!("expected SessionList");
    };
    assert_eq!(sessions.len(), 2);
    assert!(sessions.iter().any(|s| s.connections == 2));

    assert_cross_worker_privileged_bits(
        &daemon,
        &mut control,
        &mut primary_client,
        alpha_p_id,
        &mut worker_client,
        alpha_w.node_id,
    );
    assert_cross_worker_rule_add(&case, &mut control, &mut worker_client);

    drop(joined);
    drop(worker_client);
    wait_pidfd_exit(&worker, EXIT_TIMEOUT, "idle worker retirement", &daemon.log);

    let still_alive = primary_client
        .open(alpha_p_id, OFlags::RDONLY)
        .expect("primary session survives worker retirement");
    assert_eq!(
        primary_client
            .read(still_alive, 0, 64)
            .expect("primary read"),
        b"initial-content-12345"
    );
    primary_client
        .release(still_alive)
        .expect("release primary");

    drop(primary_client);
    drop(control);
    daemon.stop();
}

#[test]
fn cross_worker_lease_give_way_truncate_cut_and_active_shutdown() {
    let case = MeshCase::new("mesh-coherence");
    let daemon = RunningMesh::start(&case);
    let serving = daemon.serving();

    let mut primary_client = WireClient::unix(&case.data).expect("primary connects");
    let (alpha_p_id, _, _) = fill_primary_budget(&mut primary_client);
    primary_client.lease_files();
    let read_fh = primary_client
        .open(alpha_p_id, OFlags::RDONLY)
        .expect("primary opens alpha read-only");
    assert_eq!(
        primary_client
            .read(read_fh, 0, 64)
            .expect("primary reads alpha"),
        b"initial-content-12345"
    );

    let mut worker_client = WireClient::unix(&case.data).expect("worker client connects");
    worker_client
        .hello("work", "/work")
        .map(drop)
        .expect("worker hello");
    let worker = only_child(serving.pid()).unwrap_or_else(|found| {
        panic!(
            "expected 1 spillover worker, found {found}:\n{}",
            daemon.log()
        )
    });
    let alpha_w = worker_client
        .lookup(ROOT, "alpha.txt")
        .expect("worker lookup alpha");

    let writer_thread = std::thread::spawn(move || {
        let fh = worker_client
            .open(alpha_w.node_id, OFlags::RDWR | OFlags::TRUNC)
            .expect("worker opens alpha RDWR|TRUNC");
        let written = worker_client
            .write(fh, 0, b"updated-by-worker")
            .expect("worker writes alpha");
        assert_eq!(written, 17);
        worker_client.release(fh).expect("worker releases alpha");
        worker_client
    });

    let recall_id = recall_of(&mut primary_client, alpha_p_id);
    primary_client
        .recalled(alpha_p_id, recall_id)
        .expect("primary acknowledges recall");

    let mut worker_client = writer_thread.join().expect("writer thread succeeded");
    let stale_recall = recall_of(&mut primary_client, alpha_p_id);
    primary_client
        .recalled(alpha_p_id, stale_recall)
        .expect("primary acknowledges stale-pages recall after lease recovery");
    assert_eq!(
        primary_client
            .read(read_fh, 0, 64)
            .expect("primary reads updated content"),
        b"updated-by-worker"
    );

    let trunc_thread = std::thread::spawn(move || {
        let mut trunc_req = setattr_request(setattr_valid::SIZE);
        trunc_req.size = U64::new(7);
        let attr_after = worker_client
            .setattr(alpha_w.node_id, trunc_req)
            .expect("worker truncates via setattr");
        (worker_client, attr_after)
    });
    let trunc_recall = recall_of(&mut primary_client, alpha_p_id);
    primary_client
        .recalled(alpha_p_id, trunc_recall)
        .expect("primary acknowledges truncate lease break");
    let (mut worker_client, attr_after) = trunc_thread.join().expect("trunc thread succeeded");
    assert_eq!(attr_after.size.get(), 7);
    assert_eq!(
        fs::read(case.target.join("alpha.txt")).expect("host alpha"),
        b"updated"
    );

    let active_worker_fh = worker_client
        .open(alpha_w.node_id, OFlags::RDONLY)
        .expect("worker holds active handle across daemon stop");
    let log = daemon.log.clone();
    drop(primary_client);
    daemon.stop();
    wait_pidfd_exit(&worker, EXIT_TIMEOUT, "worker exit on daemon stop", &log);
    drop((active_worker_fh, worker_client));
}

#[test]
fn worker_sigkill_isolates_fault_and_releases_active_cut() {
    let case = MeshCase::new("mesh-worker-sigkill");
    let daemon = RunningMesh::start(&case);
    let serving = daemon.serving();
    let mut control = ControlClient::connect(&case.control).expect("control connects");

    let mut primary_client = WireClient::unix(&case.data).expect("primary connects");
    let (alpha_p_id, _, _) = fill_primary_budget(&mut primary_client);

    let mut worker_client = WireClient::unix(&case.data).expect("worker client connects");
    worker_client
        .hello("work", "/work")
        .map(drop)
        .expect("worker hello");
    let worker = only_child(serving.pid()).expect("one spillover worker");
    let worker_pid = worker.pid();
    let alpha_w = worker_client
        .lookup(ROOT, "alpha.txt")
        .expect("worker lookup alpha");
    worker_client.lease_files();
    let worker_fh = worker_client
        .open(alpha_w.node_id, OFlags::RDONLY)
        .expect("worker open alpha");
    assert_eq!(
        worker_client
            .read(worker_fh, 0, 64)
            .expect("worker reads alpha under lease"),
        b"initial-content-12345"
    );

    let trunc_thread = std::thread::spawn(move || {
        let mut trunc_req = setattr_request(setattr_valid::SIZE);
        trunc_req.size = U64::new(7);
        let outcome = primary_client.setattr(alpha_p_id, trunc_req);
        (primary_client, outcome)
    });

    let recall_id = recall_of(&mut worker_client, alpha_w.node_id);
    assert_ne!(recall_id, 0);

    worker.kill();
    wait_pidfd_exit(&worker, EXIT_TIMEOUT, "killed worker exit", &daemon.log);
    drop((worker_fh, worker_client));

    let (primary_client, trunc_res) = trunc_thread
        .join()
        .expect("primary truncate thread panicked");
    let truncated = trunc_res.expect("primary truncate unblocks and succeeds after worker SIGKILL");
    assert_eq!(truncated.size.get(), 7);

    let Reply::SessionList { sessions } = control.expect_ok(&Request::SessionList {}) else {
        panic!("expected SessionList");
    };
    assert_eq!(
        sessions.len(),
        1,
        "dead worker session should be cleared once cut unblocks:\n{}",
        daemon.log()
    );

    let mut fresh_worker_client = WireClient::unix(&case.data).expect("second worker connects");
    fresh_worker_client
        .hello("work", "/work")
        .map(drop)
        .expect("fresh worker hello");
    let fresh_worker = only_child(serving.pid()).expect("fresh spillover worker spawned");
    assert_ne!(fresh_worker.pid(), worker_pid);
    let fresh_alpha = fresh_worker_client
        .lookup(ROOT, "alpha.txt")
        .expect("fresh worker lookup alpha");
    let fresh_fh = fresh_worker_client
        .open(fresh_alpha.node_id, OFlags::RDONLY)
        .expect("fresh worker open alpha");
    assert_eq!(
        fresh_worker_client
            .read(fresh_fh, 0, 64)
            .expect("fresh worker read"),
        b"initial"
    );
    fresh_worker_client
        .release(fresh_fh)
        .expect("fresh worker release");

    drop(fresh_worker_client);
    wait_pidfd_exit(
        &fresh_worker,
        EXIT_TIMEOUT,
        "fresh worker idle retirement",
        &daemon.log,
    );
    drop(primary_client);
    drop(control);
    daemon.stop();
}

#[test]
fn primary_sigkill_causes_worker_to_exit_without_orphans() {
    let case = MeshCase::new("mesh-primary-sigkill");
    let daemon = RunningMesh::start(&case);
    let serving = daemon.serving();

    let mut primary_client = WireClient::unix(&case.data).expect("primary connects");
    let (alpha_p_id, _, _) = fill_primary_budget(&mut primary_client);
    assert_ne!(alpha_p_id, ROOT);

    let mut worker_client = WireClient::unix(&case.data).expect("worker client connects");
    worker_client
        .hello("work", "/work")
        .map(drop)
        .expect("worker hello");
    let worker = only_child(serving.pid()).expect("one spillover worker");
    let alpha_w = worker_client
        .lookup(ROOT, "alpha.txt")
        .expect("worker lookup alpha");
    let active_fh = worker_client
        .open(alpha_w.node_id, OFlags::RDONLY)
        .expect("worker open alpha");

    serving.kill();
    wait_pidfd_exit(
        &worker,
        EXIT_TIMEOUT,
        "worker exits promptly after primary SIGKILL",
        &daemon.log,
    );

    drop((active_fh, worker_client, primary_client));
    daemon.stop();
}

#[test]
fn graceful_shutdown_unblocks_worker_waiting_on_mesh_cut() {
    let case = MeshCase::new("mesh-stop-during-cut");
    let daemon = RunningMesh::start(&case);
    let serving = daemon.serving();

    let mut primary_client = WireClient::unix(&case.data).expect("primary connects");
    let (alpha_p_id, _, _) = fill_primary_budget(&mut primary_client);
    primary_client.lease_files();
    let read_fh = primary_client
        .open(alpha_p_id, OFlags::RDONLY)
        .expect("primary opens alpha read-only");
    assert_eq!(
        primary_client
            .read(read_fh, 0, 64)
            .expect("primary reads alpha"),
        b"initial-content-12345"
    );

    let mut worker_client = WireClient::unix(&case.data).expect("worker client connects");
    worker_client
        .hello("work", "/work")
        .map(drop)
        .expect("worker hello");
    let worker = only_child(serving.pid()).expect("one spillover worker");
    let alpha_w = worker_client
        .lookup(ROOT, "alpha.txt")
        .expect("worker lookup alpha");

    let trunc_thread = std::thread::spawn(move || {
        let mut trunc_req = setattr_request(setattr_valid::SIZE);
        trunc_req.size = U64::new(5);
        let outcome = worker_client.setattr(alpha_w.node_id, trunc_req);
        (worker_client, outcome)
    });

    let recall_id = recall_of(&mut primary_client, alpha_p_id);
    assert_ne!(recall_id, 0);

    let daemon_pid = Pid::from_child(&daemon.process.child);
    let daemon_pidfd = pidfd_open(daemon_pid, PidfdFlags::empty()).expect("open daemon pidfd");
    kill_process(daemon_pid, Signal::TERM).expect("send SIGTERM while cut is in flight");
    drop(primary_client);

    wait_pidfd_exit(
        &worker,
        EXIT_TIMEOUT,
        "worker exits cleanly during in-flight cut shutdown",
        &daemon.log,
    );
    wait_fd_readable(
        daemon_pidfd.as_fd(),
        EXIT_TIMEOUT,
        "voidportd exits cleanly during in-flight cut shutdown",
        &daemon.log,
    );
    let mut daemon = daemon;
    let exit_status = daemon.process.child.wait().expect("reap voidportd");
    assert!(exit_status.success(), "{exit_status:?}:\n{}", daemon.log());
    let (worker_client, trunc_res) = trunc_thread.join().expect("truncate thread panicked");
    match trunc_res {
        Ok(attr) => assert_eq!(attr.size.get(), 5),
        Err(err) => assert_ne!(err, 0),
    }
    drop(worker_client);
}

#[test]
fn namespace_deleted_propagates_to_worker_and_stays_deleted() {
    let case = MeshCase::new("mesh-ns-delete");
    let daemon = RunningMesh::start(&case);
    let serving = daemon.serving();
    let mut control = ControlClient::connect(&case.control).expect("control connects");

    let ephemeral_name = NamespaceName::new("ephemeral").expect("valid namespace name");
    let mut spec = NamespaceSpec::new(ephemeral_name.clone());
    spec.rules
        .push(Rule::new("/ephemeral", ShareMode::Rw).with_target(case.extra.display().to_string()));
    drop(control.expect_ok(&Request::NamespaceCreate { namespace: spec }));

    let mut primary_client = WireClient::unix(&case.data).expect("primary connects");
    let (alpha_p_id, _, _) = fill_primary_budget(&mut primary_client);

    let mut worker_client = WireClient::unix(&case.data).expect("worker client connects");
    worker_client
        .hello("ephemeral", "/ephemeral")
        .map(drop)
        .expect("worker mounts ephemeral namespace");
    let worker = only_child(serving.pid()).expect("one spillover worker");
    worker_client
        .subscribe()
        .expect("worker subscribes to ephemeral share updates");
    drop(worker_client.share_snapshot());

    let delta = worker_client
        .lookup(ROOT, "delta.txt")
        .expect("worker sees delta.txt before delete");
    let fh = worker_client
        .open(delta.node_id, OFlags::RDONLY)
        .expect("open delta.txt");
    assert_eq!(
        worker_client.read(fh, 0, 64).expect("read delta.txt"),
        b"from-extra-rule"
    );
    worker_client.release(fh).expect("release delta.txt");

    drop(control.expect_ok(&Request::NamespaceDelete {
        name: ephemeral_name,
    }));
    drop(control.expect_ok(&Request::RuleAdd {
        namespace: NamespaceName::new("work").expect("valid name"),
        rule: Rule::new("/work/extra", ShareMode::Ro).with_target(case.extra.display().to_string()),
    }));

    match worker_client.share_event() {
        ShareNotification::Ended(_) => {}
        other => panic!("expected Ended notification after NamespaceDelete, got {other:?}"),
    }

    let mut remount = WireClient::unix(&case.data).expect("remount client connects");
    assert_eq!(
        remount.hello("ephemeral", "/ephemeral").err(),
        Some(status::NOENT),
        "deleted namespace must stay deleted and never resurrect"
    );

    let primary_fh = primary_client
        .open(alpha_p_id, OFlags::RDONLY)
        .expect("primary work session remains unaffected");
    assert_eq!(
        primary_client.read(primary_fh, 0, 64).expect("read alpha"),
        b"initial-content-12345"
    );
    primary_client.release(primary_fh).expect("release alpha");

    drop(remount);
    drop(worker_client);
    wait_pidfd_exit(&worker, EXIT_TIMEOUT, "worker idle retirement", &daemon.log);
    drop(primary_client);
    drop(control);
    daemon.stop();
}

#[test]
fn cross_worker_tcp_join_and_posix_flock_record_lock_contention() {
    let case = MeshCase::with_tcp("mesh-tcp-locks");
    let daemon = RunningMesh::start(&case);
    let serving = daemon.serving();
    let mut control = ControlClient::connect(&case.control).expect("control connects");
    let tcp_addr = bound_tcp_addr(&mut control);

    let mut primary_client = WireClient::tcp(tcp_addr).expect("primary tcp connects");
    let (alpha_p_id, _, _) = fill_primary_budget(&mut primary_client);

    let mut worker_client = WireClient::tcp(tcp_addr).expect("worker tcp connects");
    worker_client
        .hello("work", "/work")
        .map(drop)
        .expect("worker tcp hello");
    let worker = only_child(serving.pid()).expect("one spillover worker over tcp");
    let alpha_w = worker_client
        .lookup(ROOT, "alpha.txt")
        .expect("worker lookup alpha");

    let mut joined_tcp = WireClient::tcp(tcp_addr).expect("join tcp connects");
    joined_tcp
        .join(worker_client.token())
        .map(drop)
        .expect("tcp join routes to spillover worker");
    let joined_fh = joined_tcp
        .open(alpha_w.node_id, OFlags::RDONLY)
        .expect("joined tcp open");
    assert_eq!(
        joined_tcp.read(joined_fh, 0, 64).expect("joined tcp read"),
        b"initial-content-12345"
    );
    joined_tcp.release(joined_fh).expect("joined tcp release");
    drop(joined_tcp);

    let primary_fh = primary_client
        .open(alpha_p_id, OFlags::RDWR)
        .expect("primary open alpha RDWR");
    let worker_fh = worker_client
        .open(alpha_w.node_id, OFlags::RDWR)
        .expect("worker open alpha RDWR");

    primary_client
        .flock(primary_fh, whole_file_lock(11, lock_type::WRITE), false)
        .expect("primary acquires exclusive flock");
    assert_eq!(
        worker_client.flock(worker_fh, whole_file_lock(22, lock_type::READ), false),
        Err(status::AGAIN),
        "worker flock must conflict with primary flock"
    );

    let (flock_ready_tx, flock_ready_rx) = std::sync::mpsc::channel();
    let worker_flock_thread = std::thread::spawn(move || {
        flock_ready_tx.send(()).expect("signal flock waiter");
        worker_client
            .flock(worker_fh, whole_file_lock(22, lock_type::WRITE), true)
            .expect("blocking worker flock wakes on primary unlock");
        worker_client
    });
    flock_ready_rx.recv().expect("waiter started");
    primary_client
        .flock(primary_fh, whole_file_lock(11, lock_type::UNLOCK), false)
        .expect("primary unlocks flock");
    let mut worker_client = worker_flock_thread.join().expect("worker flock thread");
    worker_client
        .flock(worker_fh, whole_file_lock(22, lock_type::UNLOCK), false)
        .expect("worker unlocks flock");

    worker_client
        .setlk(worker_fh, whole_file_lock(33, lock_type::WRITE), false)
        .expect("worker acquires exclusive POSIX record lock");
    assert_eq!(
        primary_client.setlk(primary_fh, whole_file_lock(44, lock_type::READ), false),
        Err(status::AGAIN),
        "primary POSIX F_SETLK must conflict with worker record lock"
    );

    let (posix_ready_tx, posix_ready_rx) = std::sync::mpsc::channel();
    let primary_posix_thread = std::thread::spawn(move || {
        posix_ready_tx.send(()).expect("signal posix waiter");
        primary_client
            .setlk(primary_fh, whole_file_lock(44, lock_type::WRITE), true)
            .expect("blocking primary F_SETLKW wakes on worker unlock");
        primary_client
    });
    posix_ready_rx.recv().expect("posix waiter started");
    worker_client
        .setlk(worker_fh, whole_file_lock(33, lock_type::UNLOCK), false)
        .expect("worker unlocks POSIX record lock");
    let mut primary_client = primary_posix_thread.join().expect("primary posix thread");
    primary_client
        .setlk(primary_fh, whole_file_lock(44, lock_type::UNLOCK), false)
        .expect("primary unlocks POSIX record lock");

    worker_client.release(worker_fh).expect("worker release");
    primary_client.release(primary_fh).expect("primary release");
    drop(worker_client);
    wait_pidfd_exit(
        &worker,
        EXIT_TIMEOUT,
        "tcp worker idle retirement",
        &daemon.log,
    );
    drop(primary_client);
    drop(control);
    daemon.stop();
}

fn assert_worker_to_worker_coherence(
    first_client: &mut WireClient,
    first_node: u64,
    mut second_client: WireClient,
    second_node: u64,
) -> WireClient {
    first_client.lease_files();
    let read_fh = first_client
        .open(first_node, OFlags::RDONLY)
        .expect("worker 1 opens alpha read-only");
    assert_eq!(
        first_client
            .read(read_fh, 0, 64)
            .expect("worker 1 reads alpha"),
        b"initial-content-12345"
    );

    let writer_thread = std::thread::spawn(move || {
        let fh = second_client
            .open(second_node, OFlags::RDWR | OFlags::TRUNC)
            .expect("worker 2 opens alpha RDWR|TRUNC");
        let written = second_client
            .write(fh, 0, b"written-by-worker-2")
            .expect("worker 2 writes alpha");
        assert_eq!(written, 19);
        second_client.release(fh).expect("worker 2 releases alpha");
        second_client
    });

    let recall_id = recall_of(first_client, first_node);
    first_client
        .recalled(first_node, recall_id)
        .expect("worker 1 acknowledges lease recall");

    let second_client = writer_thread.join().expect("worker 2 writer thread");
    let stale_recall = recall_of(first_client, first_node);
    first_client
        .recalled(first_node, stale_recall)
        .expect("worker 1 acknowledges stale-pages recall");
    assert_eq!(
        first_client
            .read(read_fh, 0, 64)
            .expect("worker 1 reads updated content from worker 2"),
        b"written-by-worker-2"
    );
    first_client
        .release(read_fh)
        .expect("worker 1 releases alpha");
    second_client
}

fn lookup_matching_inodes(client: &mut WireClient, alpha_ino: u64, beta_ino: u64) -> u64 {
    let alpha = client.lookup(ROOT, "alpha.txt").expect("lookup alpha");
    let beta = client.lookup(ROOT, "beta.txt").expect("lookup beta");
    assert_eq!(alpha.attr.ino.get(), alpha_ino);
    assert_eq!(beta.attr.ino.get(), beta_ino);
    alpha.node_id
}

fn assert_all_workers_retired(control: &mut ControlClient, serving: &Pidfd, daemon: &RunningMesh) {
    let Reply::SessionList { sessions } =
        control.expect_ok(&Request::SessionListOnceDisconnected {})
    else {
        panic!("expected SessionList");
    };
    assert!(
        sessions.is_empty(),
        "expected no active sessions after disconnect, found {sessions:?}"
    );
    let Reply::ServerInfo {
        node_descriptor_budget,
        ..
    } = control.expect_ok(&Request::ServerInfo {})
    else {
        panic!("expected ServerInfo");
    };
    assert_eq!(node_descriptor_budget, Some(2));
    assert!(
        children_of(serving.pid()).is_empty(),
        "all scaled workers must retire when idle:\n{}",
        daemon.log()
    );
}

#[test]
fn concurrent_spilled_sessions_scale_across_distinct_workers_with_coherence_and_retire() {
    let case = MeshCase::new("mesh-horizontal-scale");
    let daemon = RunningMesh::start(&case);
    let serving = daemon.serving();
    let mut control = ControlClient::connect(&case.control).expect("control connects");

    let mut primary_client = WireClient::unix(&case.data).expect("primary connects");
    let (alpha_p_id, alpha_p_ino, beta_p_ino) = fill_primary_budget(&mut primary_client);

    let mut first_client = WireClient::unix(&case.data).expect("worker 1 client connects");
    first_client
        .hello("work", "/work")
        .map(drop)
        .expect("worker 1 hello");
    let first_child = only_child(serving.pid()).unwrap_or_else(|found| {
        panic!(
            "expected 1 spillover worker after first spilled session, found {found}:\n{}",
            daemon.log()
        )
    });

    let mut second_client = WireClient::unix(&case.data).expect("worker 2 client connects");
    second_client
        .hello("work", "/work")
        .map(drop)
        .expect("worker 2 hello");
    let workers = children_of(serving.pid());
    let expected_workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(2);
    assert_eq!(
        workers.len(),
        expected_workers,
        "expected {expected_workers} worker(s) for 2 concurrent spilled sessions, found {}:\n{}",
        workers.len(),
        daemon.log()
    );
    if expected_workers == 2 {
        assert_ne!(
            workers[0].pid(),
            workers[1].pid(),
            "two spilled sessions must run on distinct worker processes"
        );
        assert!(
            workers.iter().any(|w| w.pid() == first_child.pid()),
            "first worker must remain live alongside second worker"
        );
    }

    let Reply::ServerInfo {
        node_descriptor_budget,
        ..
    } = control.expect_ok(&Request::ServerInfo {})
    else {
        panic!("expected ServerInfo");
    };
    assert_eq!(node_descriptor_budget, Some(2 * (1 + expected_workers)));

    let Reply::SessionList { sessions } = control.expect_ok(&Request::SessionList {}) else {
        panic!("expected SessionList");
    };
    assert_eq!(sessions.len(), 3);

    let alpha_first_id = lookup_matching_inodes(&mut first_client, alpha_p_ino, beta_p_ino);
    let alpha_second_id = lookup_matching_inodes(&mut second_client, alpha_p_ino, beta_p_ino);

    let second_client = assert_worker_to_worker_coherence(
        &mut first_client,
        alpha_first_id,
        second_client,
        alpha_second_id,
    );

    drop(first_client);
    drop(second_client);
    for worker in &workers {
        wait_pidfd_exit(
            worker,
            EXIT_TIMEOUT,
            "scaled worker idle retirement",
            &daemon.log,
        );
    }

    let primary_fh = primary_client
        .open(alpha_p_id, OFlags::RDONLY)
        .expect("primary survives multi-worker retirement");
    assert_eq!(
        primary_client
            .read(primary_fh, 0, 64)
            .expect("primary reads final content"),
        b"written-by-worker-2"
    );
    primary_client
        .release(primary_fh)
        .expect("primary releases alpha");

    drop(primary_client);
    assert_all_workers_retired(&mut control, &serving, &daemon);

    drop(control);
    daemon.stop();
}
