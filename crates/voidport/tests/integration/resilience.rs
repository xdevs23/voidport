//! Every server here is a real `voidportd` process, killed with `SIGKILL` and
//! brought back on the same unix socket, because the subject is a server that
//! dies without warning, not one that shuts down politely.

use voidport_test_client as support;

use std::fs;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::net::UnixListener;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::thread::JoinHandle;

use procfs::ProcError;
use procfs::process::{Process, Syscall};
use rustix::io::Errno;
use rustix::process::{Pid, Signal};
use support::daemon::{
    CONTENTS, Ground, Restartable, reconnected_after, runtime, state_file,
    state_file_hiding_children, state_file_read_only, state_file_retargeted,
    state_file_without_the_namespace, state_file_without_the_tree, state_is,
};
use support::{TempDir, errno, preflight, temp_dir_for_mounts};
use voidport::client::{Caller, Client, Death, Interrupt, MountState, Origin};
use voidport::mount::{MountOptions, Reach, TeardownError};
use voidport_spawn::{Program, Stream};
use voidport_test_support::until;

/// How many reconnect attempts fail while a request waits for the server.
const ATTEMPTS: usize = 5;

/// Walks, opens by path, creates and statfs are carried by the `ESTALE`-retry
/// healing of the kernel: the mount root is node id 1 in every session, so a
/// re-walk from the root rebuilds any depth of path. Reads and writes on a
/// descriptor opened before the restart cannot be: the server ids are
/// generation-disjoint, so the handle names nothing and says so.
#[test]
fn a_restart_heals_paths_and_stales_open_descriptors() {
    preflight();
    let mut ground = Ground::start("heal");
    let guest = ground.mount("heal");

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
    let rounds: Vec<Arc<AtomicUsize>> = (0..4).map(|_| Arc::default()).collect();
    let workers: Vec<_> = rounds
        .iter()
        .enumerate()
        .map(|(index, rounds)| {
            let stop = Arc::clone(&stop);
            let failures = Arc::clone(&failures);
            let rounds = Arc::clone(rounds);
            let root = guest.root().to_path_buf();
            std::thread::spawn(move || walk(&root, index, &stop, &failures, &rounds))
        })
        .collect();
    let a_worker_ended = || workers.iter().any(JoinHandle::is_finished);
    let every_worker_reached = |reached: &[usize]| {
        rounds
            .iter()
            .zip(reached)
            .all(|(rounds, &reached)| rounds.load(Ordering::Acquire) >= reached)
    };
    let begun = vec![1; rounds.len()];
    until(
        || a_worker_ended() || ground.server.has_exited(),
        || every_worker_reached(&begun),
    );

    ground.server.kill();
    // Waiting for the mount to notice makes the creates below provably queued:
    // a request issued into a connection the mount still believes in could be
    // written before the socket reports its death, and a written mutation is a
    // not sent again, unlike a request that was only queued.
    let client = guest.client();
    state_is(&client, |state| state != MountState::Connected);

    // Creates issued while the server is down are queued: they never reached a
    // socket, so they are sent as they are once the handshake is back.
    let (started, creating) = mpsc::channel();
    let created = {
        let root = guest.root().to_path_buf();
        std::thread::spawn(move || {
            started
                .send(rustix::thread::gettid())
                .expect("the test waits for the creating thread");
            (0..3)
                .map(|index| {
                    let path = root.join(format!("tree/created-{index}"));
                    fs::write(&path, b"queued").map_err(|error| format!("{path:?}: {error}"))
                })
                .collect::<Vec<_>>()
        })
    };
    let creator = creating.recv().expect("the creating thread starts");
    wait_in_open(creator, || created.is_finished());
    ground.server.start_again();

    let created = created.join().expect("the create thread finishes");
    for outcome in created {
        outcome.expect("a create that waited across the gap completes");
    }
    // Two more rounds include one whole round that started after the restart.
    let restarted: Vec<usize> = rounds
        .iter()
        .map(|rounds| rounds.load(Ordering::Acquire) + 2)
        .collect();
    until(
        || a_worker_ended() || ground.server.has_exited(),
        || every_worker_reached(&restarted),
    );
    stop.store(true, Ordering::Relaxed);
    for worker in workers {
        worker.join().expect("a worker finishes");
    }
    let failures = failures.lock().expect("unpoisoned");
    assert!(
        failures.is_empty(),
        "path-based work must survive a restart: {failures:?}"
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
    ground.server.until(|| {
        let mut after = Vec::new();
        held.seek(SeekFrom::Start(0)).is_ok()
            && held
                .read_to_end(&mut after)
                .is_err_and(|error| stale(&error))
    });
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
/// of them at once. `rounds` counts the rounds completed.
fn walk(
    root: &Path,
    index: usize,
    stop: &AtomicBool,
    failures: &Mutex<Vec<String>>,
    rounds: &AtomicUsize,
) {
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
        rounds.store(round, Ordering::Release);
        std::thread::yield_now();
    }
}

/// Returns once the thread `thread` of this process sleeps in `openat`, as a
/// create does while it waits for the mount to answer. A thread that is running
/// does not count, and neither does one that sleeps in another system call.
///
/// Fails once `ended` reports that the thread has returned.
fn wait_in_open(thread: Pid, ended: impl Fn() -> bool) {
    let thread = Process::new(thread.as_raw_nonzero().get()).expect("the thread is in /proc");
    until(ended, || match thread.syscall() {
        Ok(Syscall::Blocked {
            syscall_number: libc::SYS_openat,
            ..
        }) => true,
        // `procfs` fails on the short line that `/proc/<pid>/syscall` shows
        // for a thread asleep outside of a system call.
        Ok(_) | Err(ProcError::InternalError(_)) => false,
        Err(error) => panic!("the system call of the thread cannot be listed: {error}"),
    });
}

/// Polls `request` once. A request that finds no session waits for one before
/// anything else, so `Pending` means it waits for the server.
pub(crate) async fn poll_once<F: Future>(request: Pin<&mut F>) -> Poll<F::Output> {
    let mut request = Some(request);
    std::future::poll_fn(|context| Poll::Ready(request.take().expect("polled once").poll(context)))
        .await
}

fn serves(runtime: &tokio::runtime::Runtime, client: &Client) {
    runtime
        .block_on(client.lookup(Origin::default(), client.root_node_id(), b"tree"))
        .map(drop)
        .expect("the mount serves");
}

/// A client whose server was killed, once it has noticed.
fn away(label: &str) -> (Ground, tokio::runtime::Runtime, Arc<Client>) {
    let mut ground = Ground::start(label);
    let runtime = runtime();
    let client = ground.connect(&runtime);
    serves(&runtime, &client);
    ground.server.kill();
    state_is(&client, |state| state == MountState::Reconnecting);
    (ground, runtime, client)
}

/// Stands in on the socket of a killed server and counts the reconnect
/// attempts that reach it. It ends each connection before the hello is
/// answered, as a server that is not there fails an attempt.
struct StandIn {
    socket: PathBuf,
    stopping: UnixListener,
    attempts: Receiver<()>,
    accepting: JoinHandle<()>,
}

impl StandIn {
    fn on(socket: &Path) -> Self {
        fs::remove_file(socket).expect("the killed server left its socket file behind");
        let listener = UnixListener::bind(socket).expect("the socket path is free");
        let stopping = listener
            .try_clone()
            .expect("a second handle of the listener");
        let (attempted, attempts) = std::sync::mpsc::channel();
        let accepting = std::thread::spawn(move || {
            while let Ok((stream, _)) = listener.accept() {
                drop(stream);
                if attempted.send(()).is_err() {
                    return;
                }
            }
        });
        Self {
            socket: socket.to_path_buf(),
            stopping,
            attempts,
            accepting,
        }
    }

    fn wait_for_attempts(&self, count: usize) {
        for _ in 0..count {
            self.attempts.recv().expect("the mount dials again");
        }
    }

    /// Frees the socket path for the server to come back on. A shutdown of a
    /// listening socket wakes the accept that waits on it.
    fn leave(self) {
        rustix::net::shutdown(&self.stopping, rustix::net::Shutdown::Read)
            .expect("the stand-in stops");
        self.accepting.join().expect("the stand-in returns");
        fs::remove_file(&self.socket).expect("the socket file of the stand-in is removed");
    }
}

#[test]
fn a_request_made_while_the_server_is_away_completes_once_it_is_back() {
    let (mut ground, runtime, client) = away("away");
    let stand_in = StandIn::on(&ground.socket());
    runtime.block_on(async {
        let mut request = pin!(client.getattr(Origin::default(), client.root_node_id(), None));
        assert!(
            poll_once(request.as_mut()).await.is_pending(),
            "the request waits for the server"
        );
        stand_in.wait_for_attempts(ATTEMPTS);
        stand_in.leave();
        ground.server.start_again();
        request
            .await
            .map(drop)
            .expect("the session that comes back answers the request");
    });
}

/// The interrupt is the one the FUSE adapter raises when the kernel interrupts
/// a request for a signal.
#[test]
fn an_interrupt_ends_a_waiting_request_and_the_mount_serves_on() {
    let (mut ground, runtime, client) = away("interrupted");
    let (raise, interrupt) = Interrupt::new();
    let origin = Origin {
        caller: Caller::default(),
        interrupt: &interrupt,
    };
    runtime.block_on(async {
        let mut request = pin!(client.getattr(origin, client.root_node_id(), None));
        assert!(
            poll_once(request.as_mut()).await.is_pending(),
            "the request waits for the server"
        );
        raise.raise();
        assert_eq!(request.await.err(), Some(Errno::INTR));
    });
    ground.server.start_again();
    state_is(&client, |state| state == MountState::Connected);
    serves(&runtime, &client);
}

/// The signalled teardown of a mount stops its recovery first.
#[test]
fn stopping_the_recovery_answers_a_waiting_request() {
    let (_ground, runtime, client) = away("stopped");
    runtime.block_on(async {
        let mut request = pin!(client.getattr(Origin::default(), client.root_node_id(), None));
        assert!(
            poll_once(request.as_mut()).await.is_pending(),
            "the request waits for the server"
        );
        client.stop_reconnecting();
        assert_eq!(request.await.err(), Some(Errno::IO));
    });
    assert_eq!(client.state(), MountState::Closed);
}

/// The close of a file sends a flush that no interrupt ends, so a flush that
/// waited for the server would block `close(2)` for as long as it is away.
#[test]
fn a_flush_while_the_server_is_away_is_answered_at_once() {
    let mut ground = Ground::start("flushed");
    let runtime = runtime();
    let client = ground.connect(&runtime);
    let root = client.root_node_id();
    let handle = runtime
        .block_on(client.open(Origin::default(), root, 0))
        .expect("the root opens while the server serves");
    ground.server.kill();
    state_is(&client, |state| state == MountState::Reconnecting);
    runtime.block_on(async {
        let mut flush = pin!(client.flush(Caller::default(), root, handle, 0));
        assert_eq!(poll_once(flush.as_mut()).await, Poll::Ready(Ok(())));
    });
}

#[test]
fn a_refusal_reaches_the_requests_waiting_for_the_server() {
    let (mut ground, runtime, client) = away("refused");
    let socket = ground.socket();
    ground
        .server
        .rewrite_state(&state_file_without_the_namespace(&socket));
    runtime.block_on(async {
        let mut request = pin!(client.getattr(Origin::default(), client.root_node_id(), None));
        assert!(
            poll_once(request.as_mut()).await.is_pending(),
            "the request waits for the server"
        );
        ground.server.start_again();
        assert_eq!(
            request.await.err(),
            Some(Errno::IO),
            "the server answered with its refusal"
        );
    });
    assert!(matches!(client.death(), Some(Death::Refused(_))));
    assert_eq!(
        client.state(),
        MountState::Reconnecting,
        "the namespace may come back, so the mount tries again"
    );

    restart_with_state(&mut ground.server, &state_file(&ground.tree, &socket));
    state_is(&client, |state| state == MountState::Connected);
    serves(&runtime, &client);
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
    let client = ground.connect(&runtime);
    let origin = Origin::default();
    let root = client.root_node_id();
    serves(&runtime, &client);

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
}

/// Nothing is left in flight on purpose: a syscall parked in the mount has a
/// reference to it, and the kernel would answer the unmount `EBUSY` for that
/// reason.
#[test]
fn a_reconnecting_mount_unmounts_without_waiting_for_its_server() {
    preflight();
    let mut ground = Ground::start("reconnecting");
    let mut guest = ground.mount("reconnecting");
    assert_eq!(
        fs::read(guest.path("tree/data.bin")).expect("the mount serves"),
        CONTENTS
    );

    let client = guest.client();
    ground.server.kill();
    state_is(&client, |state| state == MountState::Reconnecting);

    guest
        .unmount()
        .expect("a reconnecting mount unmounts without waiting for its server");
    assert_eq!(client.state(), MountState::Closed);
}

/// Starting a server and mounting start children, and none of them waits for
/// the mount whose server is away.
#[test]
fn a_mount_comes_up_while_another_mount_of_the_process_waits_with_a_file_open() {
    preflight();
    let mut waiting = Ground::start("waiting");
    let other = Ground::start("other");
    let guest = waiting.mount("waiting");
    let held = fs::File::open(guest.path("tree/data.bin")).expect("opens while the server serves");

    let client = guest.client();
    waiting.server.kill();
    state_is(&client, |state| state == MountState::Reconnecting);

    let _other = other.mount("other");
    let late = Ground::start("late");
    let _late = late.mount_with(
        "late",
        &MountOptions {
            reach: Reach::EveryUser,
            ..MountOptions::default()
        },
    );
    assert_eq!(
        client.state(),
        MountState::Reconnecting,
        "the other server and mounts came up while the first mount waited for its server"
    );

    waiting.server.start_again();
    state_is(&client, |state| state == MountState::Connected);
    drop(held);
}

/// The helper finds its end of the socket by number, so the end has to be open
/// in the helper without close-on-exec. Clearing that flag in the descriptor
/// table of the process hands the socket for good to every child started from
/// that table until the helper runs. The server comes back once both children
/// have started.
#[test]
fn a_child_started_while_the_fusermount_helper_starts_gets_no_copy_of_its_socket() {
    preflight();
    let helper = voidport_fuse::fusermount().expect("the fusermount3 helper is installed");
    let mut waiting = Ground::start("waiting-helper");
    let guest = waiting.mount("waiting");
    let held = fs::File::open(guest.path("tree/data.bin")).expect("opens while the server serves");

    let client = guest.client();
    waiting.server.kill();
    state_is(&client, |state| state == MountState::Reconnecting);

    let mountpoint = waiting.directory.directory("mnt-helper");
    let options = helper_mount_options(helper);
    let mounting = std::thread::spawn(move || {
        voidport_fuse::Session::mount(
            &mountpoint,
            &options,
            voidport_memory::Memory::host(),
            |_| Ok(()),
        )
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
        "the children started while the mount waited for its server"
    );

    waiting.server.start_again();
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
    let refused = voidport_fuse::Session::mount(
        &mountpoint,
        &options,
        voidport_memory::Memory::host(),
        |_| Ok(()),
    )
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
    let session = voidport_fuse::Session::mount(
        &mountpoint,
        &options,
        voidport_memory::Memory::host(),
        |_| Ok(()),
    )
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
    let session = voidport_fuse::Session::mount(
        &mountpoint,
        &options,
        voidport_memory::Memory::host(),
        |_| Ok(()),
    )
    .expect("mounts through the stand-in");
    let clone = session
        .clone_connection()
        .expect("the connection is cloned");
    drop(clone.auto_unmount);
    let connection = voidport_fuse::Connection::new(clone.connection, session.negotiated())
        .expect("the clone reads requests");
    let room = voidport_memory::Memory::host()
        .optional(|attempt| connection.read_room(attempt))
        .expect("room for the reads");
    let (stop, stopper) = voidport_fuse::stop().expect("a stop");
    let removed = std::thread::scope(|scope| {
        let refusing = scope.spawn(|| connection.refuse_requests(Errno::IO, &stop, room));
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
/// failure. It then loses its server again for good, and the unmount that
/// follows runs against a recovery that can never succeed: it returns only if
/// the teardown cancels the recovery it was handed back.
#[test]
fn an_unmount_the_kernel_refuses_hands_the_recovery_back() {
    preflight();
    let mut ground = Ground::start("ebusy");
    let mut guest = ground.mount("ebusy");
    // Opened while the server is still there, so that the descriptor makes the
    // mountpoint busy, and no syscall parked in a mount without a server does.
    let held = fs::File::open(guest.path("tree/data.bin")).expect("opens before the restart");

    let client = guest.client();
    ground.server.kill();
    state_is(&client, |state| state == MountState::Reconnecting);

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

    ground.server.kill();
    state_is(&client, |state| state == MountState::Reconnecting);
    drop(held);
    guest
        .unmount_once_unused()
        .expect("the mountpoint comes down while its server stays away");
    assert_eq!(client.state(), MountState::Closed);
    assert!(
        ground.server.has_exited(),
        "the server stayed away for the whole teardown"
    );
}
