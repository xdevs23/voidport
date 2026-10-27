//! Every server here is a real `voidportd` process, killed with `SIGKILL` and
//! brought back on the same unix socket, because the subject is a server that
//! dies without warning, not one that shuts down politely.

use voidport_test_client as support;

use std::fs;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::net::UnixListener;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustix::io::Errno;
use rustix::process::Signal;
use support::daemon::{
    CONTENTS, Ground, PATIENCE, Restartable, accepts, eventually, reconnected_after, runtime,
    state_file, state_file_hiding_children, state_file_read_only, state_file_retargeted,
    state_file_without_the_namespace, state_file_without_the_tree, state_is,
};
use support::relay::{Cut, Latch, Relay};
use support::{TempDir, errno, preflight, temp_dir_for_mounts};
use voidport::client::{Caller, Client, MountState, Origin};
use voidport::mount::{MountOptions, Reach, TeardownError};
use voidport_proto::opcode::Opcode;
use voidport_spawn::{Program, Stream};

/// Shorter than the shipped default so a test that deliberately waits it out
/// takes two seconds.
const STALL: Duration = Duration::from_secs(2);

/// It covers scheduling and one backoff step, not a second window: an assertion
/// that passed at twice the deadline would not be testing the deadline.
const SLACK: Duration = Duration::from_millis(1500);

/// A degraded mount answers without touching the network, so this is scheduling
/// noise.
const IMMEDIATE: Duration = Duration::from_millis(500);

/// Walks, opens by path, creates and statfs are carried by the `ESTALE`-retry
/// healing of the kernel: the mount root is node id 1 in every session, so a
/// re-walk from the root rebuilds any depth of path. Reads and writes on a
/// descriptor opened before the restart cannot be: the server ids are
/// generation-disjoint, so the handle names nothing and says so.
#[test]
fn a_restart_inside_the_window_heals_paths_and_stales_open_descriptors() {
    preflight();
    let mut ground = Ground::start("heal");
    // The window spans as long as a server is given to come up, so the
    // restart below completes inside it on a machine of any speed.
    let guest = ground.mount("heal", PATIENCE);

    // It is opened for writing too, because a write cannot be answered from a
    // cache.
    let mut held = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(guest.path("tree/data.bin"))
        .expect("opens before the restart");
    let mut before = Vec::new();
    held.read_to_end(&mut before)
        .map(drop)
        .expect("reads before");
    assert_eq!(before, CONTENTS);

    let stop = Arc::new(AtomicBool::new(false));
    let failures: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let workers: Vec<_> = (0..4)
        .map(|index| {
            let stop = Arc::clone(&stop);
            let failures = Arc::clone(&failures);
            let root = guest.root().to_path_buf();
            std::thread::spawn(move || walk(&root, index, &stop, &failures))
        })
        .collect();
    std::thread::sleep(Duration::from_millis(200));

    ground.server.kill();
    // Waiting for the mount to notice makes the creates below provably queued:
    // a request issued into a connection the mount still believes in could be
    // written before the socket reports its death, and a written mutation is a
    // not sent again, unlike a request that was only queued.
    let client = guest.client();
    assert!(
        eventually(PATIENCE, || client.state() != MountState::Connected),
        "the mount never noticed its server had gone"
    );

    // Creates issued while the server is down are queued: they never reached a
    // socket, so they are sent as they are once the handshake is back.
    let created = {
        let root = guest.root().to_path_buf();
        std::thread::spawn(move || {
            (0..3)
                .map(|index| {
                    let path = root.join(format!("tree/created-{index}"));
                    fs::write(&path, b"queued").map_err(|error| format!("{path:?}: {error}"))
                })
                .collect::<Vec<_>>()
        })
    };
    std::thread::sleep(Duration::from_millis(150));
    ground.server.start_again();

    let created = created.join().expect("the create thread finishes");
    for outcome in created {
        outcome.expect("a create stalled across the gap must complete");
    }
    std::thread::sleep(Duration::from_millis(500));
    stop.store(true, Ordering::Relaxed);
    for worker in workers {
        worker.join().expect("a worker finishes");
    }
    let failures = failures.lock().expect("unpoisoned");
    assert!(
        failures.is_empty(),
        "path-based work must survive a restart inside the window: {failures:?}"
    );
    drop(failures);

    // The write is the deterministic one: the mount is writethrough, so every
    // write reaches the server, where the handle of the dead session names
    // nothing.
    let refused = held
        .write_all(b"!")
        .expect_err("a descriptor cannot survive its session");
    assert!(
        stale(&refused),
        "a write through the dead session's handle should report the loss: {refused}"
    );
    // The read is the same loss: the attributes revalidated before it belong
    // to a node that is gone.
    assert!(
        eventually(PATIENCE, || {
            let mut after = Vec::new();
            held.seek(SeekFrom::Start(0)).is_ok()
                && held
                    .read_to_end(&mut after)
                    .is_err_and(|error| stale(&error))
        }),
        "a read through the dead session's handle never reported the loss"
    );
    assert_eq!(
        fs::read(guest.path("tree/data.bin")).expect("reopening works"),
        CONTENTS
    );
}

/// `ESTALE` for a node, `EBADF` for a handle, and never `EIO`: that would be
/// the mount failing to serve, not the server answering honestly.
fn stale(error: &std::io::Error) -> bool {
    let code = errno(error);
    code == Errno::STALE.raw_os_error() || code == Errno::BADF.raw_os_error()
}

/// Path resolution (a stat, an open by path and a statfs) starts at the mount
/// root, which is node id 1 in every session, so the `ESTALE` retry of the
/// kernel re-walks it and none of these may ever surface an error. Content
/// through a descriptor the operation opened for itself (a read and a listing)
/// may fail when an open arrives just before the gap and its read after it, but
/// only with the plain stale errno, never with `EIO`.
///
/// Violations are collected instead of asserted so that the test can report all
/// of them at once.
fn walk(root: &Path, index: usize, stop: &AtomicBool, failures: &Mutex<Vec<String>>) {
    let mut round = 0usize;
    while !stop.load(Ordering::Relaxed) {
        round += 1;
        let record = |what: &str, error: &std::io::Error| {
            failures
                .lock()
                .expect("unpoisoned")
                .push(format!("worker {index} round {round}: {what}: {error}"));
        };
        let bound_to_a_handle = |what: &str, error: &std::io::Error| {
            if !stale(error) {
                record(what, error);
            }
        };

        if let Err(error) = fs::metadata(root.join("tree/alpha")) {
            record("stat", &error);
        }
        if let Err(error) = fs::File::open(root.join("tree/data.bin")) {
            record("open by path", &error);
        }
        if let Err(error) = rustix::fs::statvfs(root).map_err(std::io::Error::from) {
            record("statfs", &error);
        }
        if let Err(error) = fs::read(root.join("tree/data.bin")) {
            bound_to_a_handle("read by path", &error);
        }
        let listed =
            fs::read_dir(root.join("tree")).and_then(Iterator::collect::<std::io::Result<Vec<_>>>);
        if let Err(error) = listed {
            bound_to_a_handle("readdir", &error);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The measurement runs from the kill, not from the request, because the
/// deadline is the one of the mount: a request that arrives late in the window
/// inherits what is left of it.
#[test]
fn a_server_absent_past_the_window_fails_at_its_edge_and_then_immediately() {
    let mut ground = Ground::start("window");
    let runtime = runtime();
    let client = ground.connect(&runtime, STALL);
    let origin = Origin::default();
    let root = client.root_node_id();
    runtime
        .block_on(client.lookup(origin, root, b"tree"))
        .map(drop)
        .expect("the mount serves");

    let killed = Instant::now();
    ground.server.kill();
    let stalled = runtime
        .block_on(client.getattr(origin, root, None))
        .expect_err("the server is gone");
    let waited = killed.elapsed();
    assert_eq!(stalled, Errno::IO);
    assert!(
        waited >= STALL,
        "the request gave up after {waited:?}, before the {STALL:?} window closed"
    );
    assert!(
        waited <= STALL + SLACK,
        "the request waited {waited:?}, well past the {STALL:?} window"
    );
    assert_eq!(client.state(), MountState::Degraded);

    for round in 0..5 {
        let started = Instant::now();
        assert_eq!(
            runtime
                .block_on(client.getattr(origin, root, None))
                .expect_err("still gone"),
            Errno::IO
        );
        assert!(
            started.elapsed() < IMMEDIATE,
            "request {round} waited {:?} on a degraded mount",
            started.elapsed()
        );
    }
}

/// The relay ends the one connection of the session and forwards the hello of
/// the reconnect only once the stalled caller has its result, so that hello
/// provably completes after the deadline of the caller: the caller is owed its
/// `EIO` at the edge, and the mount is owed its return to Connected once the
/// hello goes through.
///
/// The remaining half, a hello and the timer coming ready in the same poll,
/// is a sub-millisecond scheduling race that cannot be constructed from
/// outside. It is held by the two clock reads in the client: the stalled caller
/// reads `Instant::now()` after its wait and before it looks at the phase, and
/// the probe records the crossing before it installs.
#[test]
fn a_handshake_completing_past_the_deadline_does_not_serve_the_window_it_missed() {
    let ground = Ground::start("late-hello");
    let runtime = runtime();
    let relay = Relay::start(&ground.socket());
    let client = ground.connect_to(&runtime, &relay.endpoint(), STALL);
    let origin = Origin::default();
    let root = client.root_node_id();
    runtime
        .block_on(client.lookup(origin, root, b"tree"))
        .map(drop)
        .expect("the mount serves");
    assert_eq!(
        client.connections().expect("a session").pooled,
        1,
        "the session has only the connection that sent its hello"
    );

    let latch = Latch::default();
    let held = relay.arm(Opcode::Hello, Cut::HoldRequest(latch.clone()));
    reconnected_after(&client, || {
        let lost = Instant::now();
        relay.end_carriers(Opcode::Hello);
        held.recv().map(drop).expect("the reconnect sends a hello");
        let stalled = runtime
            .block_on(client.getattr(origin, root, None))
            .expect_err("the window closed before the held hello went through");
        let waited = lost.elapsed();
        assert_eq!(stalled, Errno::IO);
        assert!(
            waited >= STALL,
            "the request gave up after {waited:?}, before the {STALL:?} window closed"
        );
        latch.release();
    });
    runtime
        .block_on(client.lookup(origin, root, b"tree"))
        .map(drop)
        .expect("the mount serves again");
}

/// Without a bound over the whole attempt (dial, hello write, hello read), a
/// wedged listener keeps the stalled callers waiting for as long as it likes.
#[test]
fn a_wedged_peer_does_not_hold_the_mount_past_the_deadline() {
    let mut ground = Ground::start("wedged");
    let runtime = runtime();
    let client = ground.connect(&runtime, STALL);
    let origin = Origin::default();
    let root = client.root_node_id();
    runtime
        .block_on(client.lookup(origin, root, b"tree"))
        .map(drop)
        .expect("the mount serves");

    let killed = Instant::now();
    ground.server.kill();
    let socket = ground.socket();
    fs::remove_file(&socket).expect("the killed server left its socket file behind");
    let listener = UnixListener::bind(&socket).expect("the socket path is free");
    let stopping = listener
        .try_clone()
        .expect("a second handle of the listener");
    let wedged = Arc::new(AtomicBool::new(false));
    let accepted = Arc::clone(&wedged);
    let wedging = std::thread::spawn(move || {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept() {
            accepted.store(true, Ordering::Relaxed);
            held.push(stream);
        }
    });
    assert!(
        eventually(PATIENCE, || accepts(&socket)),
        "the wedged listener never came up"
    );

    let stalled = runtime
        .block_on(client.getattr(origin, root, None))
        .expect_err("nothing is being served");
    let waited = killed.elapsed();
    assert_eq!(stalled, Errno::IO);
    assert!(
        waited <= STALL + SLACK,
        "a wedged peer held the mount for {waited:?}, past the {STALL:?} window"
    );
    assert!(
        wedged.load(Ordering::Relaxed),
        "the probe never reached the wedged peer, so nothing was proven"
    );
    assert_eq!(client.state(), MountState::Degraded);
    // A shutdown of a listening socket wakes the accept that waits on it.
    rustix::net::shutdown(&stopping, rustix::net::Shutdown::Read)
        .expect("the wedged listener stops");
    wedging.join().expect("the wedged listener returns");
}

#[test]
fn a_server_returning_after_degradation_resumes_without_a_remount() {
    preflight();
    let mut ground = Ground::start("returns");
    let guest = ground.mount("returns", STALL);
    assert_eq!(
        fs::read(guest.path("tree/data.bin")).expect("the mount serves"),
        CONTENTS
    );

    ground.server.kill();
    // Wait out the window, so the mount is degraded and not merely stalling.
    assert!(
        fs::metadata(guest.path("tree/never-seen")).is_err(),
        "a degraded mount answers nothing"
    );
    let started = Instant::now();
    assert!(fs::metadata(guest.path("tree/never-seen-either")).is_err());
    assert!(
        started.elapsed() < IMMEDIATE,
        "the mount is not degraded yet"
    );

    ground.server.start_again();
    assert!(
        eventually(PATIENCE, || fs::read_dir(guest.root()).is_ok()),
        "the mount never resumed"
    );
    assert_eq!(
        fs::read(guest.path("tree/data.bin")).expect("reads again"),
        CONTENTS
    );
    let mut fresh = fs::File::open(guest.path("tree/alpha")).expect("a new open works");
    let mut contents = Vec::new();
    fresh.read_to_end(&mut contents).map(drop).expect("reads");
    assert_eq!(contents, b"alpha");
    fs::write(guest.path("tree/after"), b"after").expect("writes again");
    assert_eq!(
        fs::read(ground.tree.join("after")).expect("host side"),
        b"after"
    );
}

fn restart_with_state(server: &mut Restartable, state: &str) {
    server.kill();
    server.rewrite_state(state);
    server.start_again();
}

fn assert_a_retargeted_graft_shows_its_new_target(
    ground: &mut Ground,
    runtime: &tokio::runtime::Runtime,
    client: &Client,
    socket: &Path,
) {
    // Re-targeted: the mount path is unchanged and what stands behind it is
    // not. A name that only existed in the old target is gone.
    let (caller, origin) = (Caller::default(), Origin::default());
    let root = client.root_node_id();
    let elsewhere = ground.directory.directory("elsewhere");
    fs::write(elsewhere.join("moved"), b"moved").expect("a writable tree");
    reconnected_after(client, || {
        restart_with_state(
            &mut ground.server,
            &state_file_retargeted(&elsewhere, socket),
        );
    });
    let tree = runtime
        .block_on(client.lookup(origin, root, b"tree"))
        .expect("the graft still resolves")
        .value;
    let moved = runtime
        .block_on(client.lookup(origin, tree.node_id, b"moved"))
        .expect("the new target's contents are what the graft shows now")
        .value;
    let handle = runtime
        .block_on(client.open(origin, moved.node_id, 0))
        .expect("opens through the re-targeted graft");
    assert_eq!(
        runtime
            .block_on(support::read(client, caller, moved.node_id, handle, 0, 16))
            .expect("reads through the re-targeted graft"),
        b"moved"
    );
    assert_eq!(
        runtime
            .block_on(client.lookup(origin, tree.node_id, b"data.bin"))
            .expect_err("the old target is not behind this graft any more"),
        Errno::NOENT
    );
}

#[test]
fn configuration_changed_across_the_gap_surfaces_per_request() {
    let mut ground = Ground::start("config");
    let socket = ground.socket();
    let runtime = runtime();
    let client = ground.connect(&runtime, STALL);
    let origin = Origin::default();
    let root = client.root_node_id();
    runtime
        .block_on(client.lookup(origin, root, b"tree"))
        .map(drop)
        .expect("the mount serves");

    reconnected_after(&client, || {
        restart_with_state(&mut ground.server, &state_file_without_the_tree(&socket));
    });
    assert_eq!(
        runtime
            .block_on(client.lookup(origin, root, b"tree"))
            .expect_err("the rule is gone"),
        Errno::NOENT
    );

    reconnected_after(&client, || {
        restart_with_state(
            &mut ground.server,
            &state_file_read_only(&ground.tree, &socket),
        );
    });
    let tree = runtime
        .block_on(client.lookup(origin, root, b"tree"))
        .expect("the graft is back")
        .value;
    let file = runtime
        .block_on(client.lookup(origin, tree.node_id, b"data.bin"))
        .expect("resolves")
        .value;
    assert_eq!(
        runtime
            .block_on(client.open(origin, file.node_id, rustix::fs::OFlags::WRONLY.bits()))
            .expect_err("the graft is read-only now"),
        Errno::ROFS
    );

    assert_a_retargeted_graft_shows_its_new_target(&mut ground, &runtime, &client, &socket);

    // A name the namespace hides cannot be created, because the guest would not
    // see what it made.
    reconnected_after(&client, || {
        restart_with_state(
            &mut ground.server,
            &state_file_hiding_children(&ground.tree, &socket),
        );
    });
    let tree = runtime
        .block_on(client.lookup(origin, root, b"tree"))
        .expect("the graft is still there")
        .value;
    assert_eq!(
        runtime
            .block_on(client.mkdir(origin, tree.node_id, b"made", 0o755, 0))
            .expect_err("the name is hidden now"),
        Errno::ACCESS
    );

    // The handshake is refused for configuration reasons, so the mount stays
    // degraded with the probe running instead of stalling for ever or giving
    // up.
    restart_with_state(
        &mut ground.server,
        &state_file_without_the_namespace(&socket),
    );
    assert!(
        eventually(PATIENCE, || client.state() == MountState::Degraded),
        "a refused handshake should degrade the mount, not hold it"
    );
    assert_eq!(
        runtime
            .block_on(client.getattr(origin, root, None))
            .expect_err("nothing serves this mount"),
        Errno::IO
    );

    restart_with_state(&mut ground.server, &state_file(&ground.tree, &socket));
    state_is(&client, |state| state == MountState::Connected);
    runtime
        .block_on(client.lookup(origin, root, b"tree"))
        .map(drop)
        .expect("the namespace is served again");
}

#[test]
fn a_zero_window_fails_outstanding_and_subsequent_operations_immediately() {
    let mut ground = Ground::start("failfast");
    let runtime = runtime();
    let client = ground.connect(&runtime, Duration::ZERO);
    let origin = Origin::default();
    let root = client.root_node_id();
    runtime
        .block_on(client.lookup(origin, root, b"tree"))
        .map(drop)
        .expect("the mount serves");

    ground.server.kill();
    let started = Instant::now();
    assert_eq!(
        runtime
            .block_on(client.getattr(origin, root, None))
            .expect_err("the server is gone"),
        Errno::IO
    );
    assert!(
        started.elapsed() < IMMEDIATE,
        "a zero window still waited {:?}",
        started.elapsed()
    );
    assert_eq!(client.state(), MountState::Degraded);

    for round in 0..5 {
        let started = Instant::now();
        assert_eq!(
            runtime
                .block_on(client.getattr(origin, root, None))
                .expect_err("still gone"),
            Errno::IO
        );
        assert!(
            started.elapsed() < IMMEDIATE,
            "request {round} waited {:?}",
            started.elapsed()
        );
    }
}

#[test]
fn a_degraded_mount_answers_at_once_and_unmounts_cleanly() {
    preflight();
    let mut ground = Ground::start("degraded");
    let mut guest = ground.mount("degraded", STALL);
    assert_eq!(
        fs::read(guest.path("tree/data.bin")).expect("the mount serves"),
        CONTENTS
    );

    ground.server.kill();
    assert!(fs::metadata(guest.path("tree/first")).is_err());
    let started = Instant::now();
    for round in 0..8 {
        assert!(
            fs::metadata(guest.path(&format!("tree/absent-{round}"))).is_err(),
            "a degraded mount cannot answer a lookup"
        );
    }
    let waited = started.elapsed();
    assert!(
        waited < STALL,
        "eight requests on a degraded mount took {waited:?}, which is a mount that is still waiting"
    );

    guest
        .unmount()
        .expect("a degraded mount still unmounts cleanly");
}

/// The window here is a minute, so a teardown that waited for its server would
/// be unmistakable. Nothing is left in flight on purpose: a syscall parked in
/// the mount holds a reference to it, and the kernel would answer the unmount
/// `EBUSY` for that reason.
#[test]
fn a_reconnecting_mount_unmounts_without_waiting_out_its_window() {
    preflight();
    let mut ground = Ground::start("reconnecting");
    let mut guest = ground.mount("reconnecting", Duration::from_secs(60));
    assert_eq!(
        fs::read(guest.path("tree/data.bin")).expect("the mount serves"),
        CONTENTS
    );

    let client = guest.client();
    ground.server.kill();
    assert!(
        eventually(PATIENCE, || client.state() == MountState::Reconnecting),
        "the mount never entered its stall window (it is {:?})",
        client.state()
    );

    let started = Instant::now();
    guest
        .unmount()
        .expect("a reconnecting mount unmounts without waiting for its server");
    let waited = started.elapsed();
    assert!(
        waited < Duration::from_secs(20),
        "the teardown waited {waited:?}, which means it waited out the window"
    );
    assert_eq!(client.state(), MountState::Closed);
}

/// A child started with a copy of the descriptor table of the process closes
/// its copy of the file in its `execve`, which sends a flush that the stalled
/// mount answers only once its window has passed: the new server and mounts
/// would come up only then, and the stalled mount would be busy until then.
/// The window here is a minute, so the stalled mount is still reconnecting
/// once the new ones are up.
#[test]
fn a_mount_comes_up_while_another_mount_of_the_process_stalls_with_a_file_open() {
    preflight();
    let mut stalled = Ground::start("stalled");
    let other = Ground::start("other");
    let guest = stalled.mount("stalled", Duration::from_secs(60));
    let held = fs::File::open(guest.path("tree/data.bin")).expect("opens while the server serves");

    let client = guest.client();
    stalled.server.kill();
    assert!(
        eventually(PATIENCE, || client.state() == MountState::Reconnecting),
        "the mount never entered its stall window (it is {:?})",
        client.state()
    );

    let _other = other.mount("other", STALL);
    let late = Ground::start("late");
    let _late = late.mount_with(
        "late",
        &MountOptions {
            reach: Reach::EveryUser,
            reconnect_stall: STALL,
            ..MountOptions::default()
        },
    );
    assert_eq!(
        client.state(),
        MountState::Reconnecting,
        "the other server and mounts came up only once the window of the stalled mount had passed"
    );

    stalled.server.start_again();
    state_is(&client, |state| state == MountState::Connected);
    drop(held);
}

/// The helper finds its end of the socket by number, so the end has to be open
/// in the helper without close-on-exec. Clearing that flag in the descriptor
/// table of the process hands the socket for good to every child started from
/// that table until the helper runs, and the `execve` of a helper started from
/// that table waits for the flush of the file held open on the stalled mount.
/// The window here is a minute, and the server comes back once both children
/// have started.
#[test]
fn a_child_started_while_the_fusermount_helper_starts_gets_no_copy_of_its_socket() {
    preflight();
    let helper = voidport_fuse::fusermount().expect("the fusermount3 helper is installed");
    let mut stalled = Ground::start("stalled-helper");
    let guest = stalled.mount("stalled", Duration::from_secs(60));
    let held = fs::File::open(guest.path("tree/data.bin")).expect("opens while the server serves");

    let client = guest.client();
    stalled.server.kill();
    assert!(
        eventually(PATIENCE, || client.state() == MountState::Reconnecting),
        "the mount never entered its stall window (it is {:?})",
        client.state()
    );

    let mountpoint = stalled.directory.directory("mnt-helper");
    let options = helper_mount_options(helper);
    let mounting = std::thread::spawn(move || {
        voidport_fuse::Session::mount(&mountpoint, &options, |_| Ok(()))
    });
    let bystander = std::thread::spawn(|| {
        Program::new("cat")
            .stdin(Stream::Piped)
            .spawn()
            .expect("cat starts")
    });
    let session = mounting
        .join()
        .expect("the mounting thread returns")
        .expect("mounts through the helper");
    let mut bystander = bystander.join().expect("the thread returns");
    assert_eq!(
        client.state(),
        MountState::Reconnecting,
        "the children started only once the window of the stalled mount had passed"
    );

    stalled.server.start_again();
    state_is(&client, |state| state == MountState::Connected);
    let sockets = sockets_of(bystander.id());
    drop(bystander.stdin.take());
    assert!(
        bystander.wait().expect("cat ends").success(),
        "cat ends cleanly once its input is closed"
    );
    drop(session);
    drop(held);
    assert!(
        sockets.is_empty(),
        "the child started meanwhile has the sockets {sockets:?}"
    );
}

fn sockets_of(pid: u32) -> Vec<PathBuf> {
    fs::read_dir(format!("/proc/{pid}/fd"))
        .expect("the descriptors of the process are listed")
        .map(|entry| fs::read_link(entry.expect("an entry").path()).expect("a descriptor"))
        .filter(|target| target.to_string_lossy().starts_with("socket:"))
        .collect()
}

fn helper_mount_options(helper: voidport_fuse::Fusermount) -> voidport_fuse::MountOptions {
    voidport_fuse::MountOptions {
        source: voidport_fuse::MountSource::new("voidport-helper").expect("a plain source"),
        default_permissions: false,
        allow_other: true,
        read_only: false,
        auto_unmount: Some(helper),
    }
}

/// A script that stands in for the fusermount3 helper. It reads the arguments
/// passed by [`voidport_fuse::Fusermount`] into `$options` and `$mountpoint`,
/// sets `$unmounting` for `-u`, and then runs `$body`.
macro_rules! helper_stand_in {
    ($body:literal) => {
        concat!(
            r#"#!/bin/sh
unmounting=
arguments() {
    while [ $# -gt 0 ]; do
        case $1 in
        -u) unmounting=1 ;;
        -o) options=$2; shift ;;
        --) mountpoint=$2; shift ;;
        esac
        shift
    done
}
arguments "$@"
"#,
            $body
        )
    };
}

/// It stands in for a helper that mounts and then kills itself with SIGPIPE,
/// so the connection ends with the descriptor of `/dev/fuse` that the helper
/// has open.
const HELPER_KILLED_AFTER_IT_MOUNTED: &str = helper_stand_in!(
    r#"if [ "$unmounting" ]; then exec umount --lazy --no-canonicalize -- "$mountpoint"; fi
exec 5<>/dev/fuse
mount -i --no-canonicalize -t fuse \
    -o "fd=5,rootmode=40000,user_id=$(id -u),group_id=$(id -g)" voidport-helper "$mountpoint" || exit
kill -s PIPE "$$"
"#
);

#[test]
fn a_mount_left_by_a_helper_that_is_killed_is_unmounted() {
    preflight();
    let directory = temp_dir_for_mounts("killed-helper");
    let helper = directory.executable("helper", HELPER_KILLED_AFTER_IT_MOUNTED);
    let mountpoint = directory.directory("mnt");
    let options = helper_mount_options(voidport_fuse::Fusermount::new(&helper));
    let refused = voidport_fuse::Session::mount(&mountpoint, &options, |_| Ok(()))
        .expect_err("the helper is killed");
    let voidport_fuse::StartError::Mount(voidport_fuse::MountError::Refused { status, .. }) =
        &refused
    else {
        panic!("the helper did not get past its mount: {refused:?}");
    };
    assert_eq!(status.signal(), Some(Signal::PIPE.as_raw()), "{refused:?}");
    fs::remove_dir(&mountpoint)
        .unwrap_or_else(|error| panic!("the mount is left after {refused:?}: {error}"));
}

/// It stands in for a helper whose check misses the mount it made: it mounts
/// through the helper named in the file `helper.real` next to it, without
/// `auto_unmount`, waits until the socket closes, and ends with success
/// without unmounting.
const HELPER_THAT_LEAVES_THE_MOUNT: &str = helper_stand_in!(
    r#"real=$(cat "$0.real")
if [ "$unmounting" ]; then exec "$real" "$@"; fi
kept=
IFS=,
for option in $options; do
    [ "$option" = auto_unmount ] || kept=${kept:+$kept,}$option
done
unset IFS
"$real" -o "$kept" -- "$mountpoint" || exit
exec cat <&"$_FUSE_COMMFD" >/dev/null
"#
);

/// The stand-in that leaves the mount, mounting through `real`.
fn helper_that_leaves_the_mount(directory: &TempDir, real: &voidport_fuse::Fusermount) -> PathBuf {
    let real = real
        .path()
        .to_str()
        .expect("the path of the helper is UTF-8");
    let _named = directory.write("helper.real", real);
    directory.executable("helper", HELPER_THAT_LEAVES_THE_MOUNT)
}

#[test]
fn the_drop_of_a_session_unmounts_the_mount_the_helper_left() {
    preflight();
    let real = voidport_fuse::fusermount().expect("the fusermount3 helper is installed");
    let directory = temp_dir_for_mounts("left-by-helper");
    let helper = helper_that_leaves_the_mount(&directory, &real);
    let mountpoint = directory.directory("mnt");
    let options = helper_mount_options(voidport_fuse::Fusermount::new(&helper));
    let session = voidport_fuse::Session::mount(&mountpoint, &options, |_| Ok(()))
        .expect("mounts through the stand-in");
    drop(session);
    fs::remove_dir(&mountpoint).unwrap_or_else(|error| panic!("the mount is left: {error}"));
}

/// A clone of the connection is still read when the session is dropped, so
/// the mount that the helper leaves is alive.
#[test]
fn the_drop_of_a_session_leaves_a_mount_whose_connection_is_still_open() {
    preflight();
    let real = voidport_fuse::fusermount().expect("the fusermount3 helper is installed");
    let directory = temp_dir_for_mounts("open-after-helper");
    let helper = helper_that_leaves_the_mount(&directory, &real);
    let mountpoint = directory.directory("mnt");
    let options = helper_mount_options(voidport_fuse::Fusermount::new(&helper));
    let session = voidport_fuse::Session::mount(&mountpoint, &options, |_| Ok(()))
        .expect("mounts through the stand-in");
    let clone = session
        .clone_connection()
        .expect("the connection is cloned");
    drop(clone.auto_unmount);
    let connection = voidport_fuse::Connection::new(clone.connection, session.negotiated())
        .expect("the clone reads requests");
    let (stop, stopper) = voidport_fuse::stop().expect("a stop");
    let removed = std::thread::scope(|scope| {
        let refusing = scope.spawn(|| connection.refuse_requests(Errno::IO, &stop));
        drop(session);
        let removed = fs::remove_dir(&mountpoint);
        drop(stopper);
        refusing
            .join()
            .expect("the refusing thread returns")
            .expect("the clone reads until the stop");
        removed
    });
    drop(connection);
    assert_eq!(
        removed.as_ref().map_err(errno),
        Err(Errno::BUSY.raw_os_error()),
        "the drop unmounted the mount whose connection is open"
    );
    real.unmount(&mountpoint)
        .expect("the mount is unmounted once the clone is closed");
}

/// `EBUSY` means nothing happened: the mountpoint is still there, the mount is
/// still ours, and the recovery cancelled by the teardown is owed back.
/// Cancelling a task is not synchronous, so the attempt aborted by the failed
/// teardown may still run when its replacement starts, and the mount must end
/// up with one recovery it can still cancel. The mount reconnects after the
/// failure, and the clean unmount that follows still ends it promptly.
#[test]
fn an_unmount_the_kernel_refuses_hands_the_recovery_back() {
    preflight();
    let mut ground = Ground::start("ebusy");
    let mut guest = ground.mount("ebusy", Duration::from_secs(60));
    // Opened while the server is still there, so that the descriptor makes the
    // mountpoint busy, and no syscall parked in a mount without a server does.
    let held = fs::File::open(guest.path("tree/data.bin")).expect("opens before the restart");

    let client = guest.client();
    ground.server.kill();
    assert!(
        eventually(PATIENCE, || client.state() == MountState::Reconnecting),
        "the mount never entered its stall window (it is {:?})",
        client.state()
    );

    let TeardownError::Unmount(refused) = guest
        .unmount()
        .expect_err("a mountpoint with an open descriptor cannot be unmounted")
    else {
        panic!("the kernel is what rejects the unmount");
    };
    assert_eq!(errno(&refused), Errno::BUSY.raw_os_error());
    assert_eq!(
        client.state(),
        MountState::Reconnecting,
        "a refused unmount tore something down after all"
    );

    ground.server.start_again();
    state_is(&client, |state| state == MountState::Connected);
    assert_eq!(
        fs::read(guest.path("tree/data.bin")).expect("the mount serves again"),
        CONTENTS
    );

    drop(held);
    let started = Instant::now();
    guest
        .unmount_patiently()
        .expect("the mountpoint comes down once it is idle");
    assert_eq!(client.state(), MountState::Closed);
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "the teardown took {:?}, which is a recovery nobody could cancel",
        started.elapsed()
    );
}
