// SPDX-License-Identifier: GPL-2.0

use super::server::WINDOW_NS;
use super::writable::{FIRST_FILE, Held, Peer, Received, mount, path, unmount};
use crate::supervision::{Supervision, fork_child};
use crate::{Result, load_module, unload_module};
use std::fs::{File, OpenOptions};
use std::os::fd::{AsRawFd, RawFd};
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::file::{LockDomain, lock_type};

const FLOCKED: u64 = FIRST_FILE;
const DESCRIBED: u64 = FIRST_FILE + 1;
const INHERITED: u64 = FIRST_FILE + 2;
const OUTLIVED: u64 = FIRST_FILE + 3;
const LOCKED: [u64; 4] = [FLOCKED, DESCRIBED, INHERITED, OUTLIVED];
const KILLED: u64 = FIRST_FILE + 5;

/// The kinds of lock that an open file description owns.
#[derive(Clone, Copy, Debug)]
enum DescriptionLock {
    Flock,
    /// A write lock over the whole file placed with `F_OFD_SETLK`.
    Record,
}

impl DescriptionLock {
    /// Places the lock through `file` without waiting. Returns the errno of
    /// a failed placement.
    fn try_place(self, file: RawFd) -> std::result::Result<(), i32> {
        let placed = match self {
            // SAFETY: flock takes a descriptor and flags only, and reports a
            // closed descriptor with the result.
            Self::Flock => unsafe { libc::flock(file, libc::LOCK_EX | libc::LOCK_NB) },
            Self::Record => {
                // SAFETY: every field of `struct flock` is an integer, for
                // which zero is valid. The fields differ between
                // architectures, so a struct literal cannot spell every field.
                let mut lock: libc::flock = unsafe { std::mem::zeroed() };
                lock.l_type = libc::F_WRLCK as libc::c_short;
                lock.l_whence = libc::SEEK_SET as libc::c_short;
                // SAFETY: F_OFD_SETLK reads the live `struct flock` it
                // receives.
                unsafe { libc::fcntl(file, libc::F_OFD_SETLK, &mut lock) }
            }
        };
        if placed == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or_default())
        }
    }

    fn domain(self) -> LockDomain {
        match self {
            Self::Flock => LockDomain::Flock,
            Self::Record => LockDomain::Record,
        }
    }
}

fn open(name: &str) -> Result<File> {
    Ok(OpenOptions::new().read(true).write(true).open(path(name))?)
}

fn lockable(name: &str) -> Held {
    Held::new(name, libc::S_IFREG | 0o644, vec![]).refusing_conflicts()
}

fn is_unlock(request: &Received, node: u64, kind: DescriptionLock) -> bool {
    matches!(
        request,
        Received::Setlk { node: target, lock, domain, .. }
            if *target == node
                && *domain == kind.domain()
                && lock.lock_type.get() == lock_type::UNLOCK
    )
}

/// Whether `received` has an unlock of `kind` on `node`.
fn unlocked(received: &[Received], node: u64, kind: DescriptionLock) -> bool {
    received
        .iter()
        .any(|request| is_unlock(request, node, kind))
}

fn is_setlk(request: &Received) -> bool {
    matches!(request, Received::Setlk { .. })
}

/// The handle of the latest `flock(2)` lock that `received` places on `node`.
fn flock_handle(received: &[Received], node: u64) -> Option<u64> {
    received.iter().rev().find_map(|request| match *request {
        Received::Setlk {
            node: target,
            handle,
            lock,
            domain: LockDomain::Flock,
            ..
        } if target == node && lock.lock_type.get() != lock_type::UNLOCK => Some(handle),
        _ => None,
    })
}

/// Writes one byte to the pipe `to`, and reports whether the byte went.
fn signal(to: RawFd) -> bool {
    // SAFETY: write reads one byte of the live array it receives.
    unsafe { libc::write(to, [1u8].as_ptr().cast(), 1) == 1 }
}

/// Reads one byte from the pipe `from`, and reports whether a byte came.
fn await_signal(from: RawFd) -> bool {
    let mut byte = 0u8;
    // SAFETY: read writes one byte to the live byte it receives.
    unsafe { libc::read(from, (&raw mut byte).cast(), 1) == 1 }
}

/// A pipe, read end first.
fn pipe() -> [RawFd; 2] {
    let mut ends = [0; 2];
    // SAFETY: pipe writes two descriptors to the live array it receives.
    assert_eq!(unsafe { libc::pipe(ends.as_mut_ptr()) }, 0);
    ends
}

fn close(file: RawFd) {
    // SAFETY: the caller owns `file` and stops using the descriptor here.
    assert_eq!(unsafe { libc::close(file) }, 0);
}

/// What a case checks about the close that ended a lock, besides the lock
/// that a second description places at the first attempt.
#[derive(Clone, Copy)]
enum Cleanup {
    /// The cleanup worker sends the Releases at once.
    Idle,
    /// The cleanup worker waits for a connection with a record taken
    /// ([`Peer::hold_cleanup_worker`]), and the peer recorded every request
    /// from index `since` on. The unlock arrived before the close returned,
    /// without a Release.
    Held { since: usize },
}

impl Cleanup {
    fn check_unlocked(self, peer: &Peer, node: u64, kind: DescriptionLock) {
        let Self::Held { since } = self else {
            return;
        };
        let received = peer.received();
        assert!(
            unlocked(&received[since..], node, kind),
            "the release of the description sent the {kind:?} unlock before the close returned"
        );
        assert!(
            !received[since..].contains(&Received::Release { node }),
            "the Release of the handle waits for the cleanup worker"
        );
    }
}

/// A second description of the file gets `EAGAIN` while the first owns the
/// lock, and places the lock at the first attempt once the first closed.
fn a_close_ends_the_lock(
    peer: &Peer,
    cleanup: Cleanup,
    name: &str,
    node: u64,
    kind: DescriptionLock,
) -> Result {
    let first = open(name)?;
    assert_eq!(kind.try_place(first.as_raw_fd()), Ok(()));
    let second = open(name)?;
    assert_eq!(
        kind.try_place(second.as_raw_fd()),
        Err(libc::EAGAIN),
        "the {kind:?} lock of the first description is in the way"
    );
    drop(first);
    cleanup.check_unlocked(peer, node, kind);
    assert_eq!(
        kind.try_place(second.as_raw_fd()),
        Ok(()),
        "the close of the first description ended the {kind:?} lock"
    );
    Ok(())
}

/// A child places the `flock(2)` lock through the inherited descriptor and
/// exits. The description, and with it the lock, lasts until the parent
/// closes the descriptor of the parent.
fn the_last_close_after_a_child_exits_ends_the_lock(
    peer: &Peer,
    cleanup: Cleanup,
    supervision: &Supervision,
) -> Result {
    let first = open("inherited")?;
    let inherited = first.as_raw_fd();
    let child = fork_child(|| {
        DescriptionLock::Flock
            .try_place(inherited)
            .map_or(1, |()| 0)
    });
    assert_eq!(supervision.reap(child)?, 0, "the child placed the lock");
    let second = open("inherited")?;
    assert_eq!(
        DescriptionLock::Flock.try_place(second.as_raw_fd()),
        Err(libc::EAGAIN),
        "the description open in the parent owns the lock"
    );
    drop(first);
    cleanup.check_unlocked(peer, INHERITED, DescriptionLock::Flock);
    assert_eq!(
        DescriptionLock::Flock.try_place(second.as_raw_fd()),
        Ok(()),
        "the last close of the description ended the lock"
    );
    Ok(())
}

/// Places the `flock(2)` lock through `file`, reports the lock on `ready`,
/// and returns once a byte arrives on `go`.
fn lock_and_wait(file: RawFd, ready: RawFd, go: RawFd) -> libc::c_int {
    let waited =
        DescriptionLock::Flock.try_place(file).is_ok() && signal(ready) && await_signal(go);
    if waited { 0 } else { 1 }
}

/// The parent closes the descriptor of the parent first, and a child places
/// the `flock(2)` lock through the inherited one. The exit of the child closes
/// the last descriptor of the description, which ends the lock before the
/// parent reaps the child.
fn the_exit_of_the_last_holder_ends_the_lock(
    peer: &Peer,
    cleanup: Cleanup,
    supervision: &Supervision,
) -> Result {
    let first = open("outlived")?;
    let (ready, go) = (pipe(), pipe());
    let inherited = first.as_raw_fd();
    let child = fork_child(|| lock_and_wait(inherited, ready[1], go[0]));
    close(ready[1]);
    close(go[0]);
    drop(first);
    let reported = await_signal(ready[0]);
    close(ready[0]);
    assert!(reported, "the child placed the lock");
    let second = open("outlived")?;
    assert_eq!(
        DescriptionLock::Flock.try_place(second.as_raw_fd()),
        Err(libc::EAGAIN),
        "the description open in the child owns the lock"
    );
    assert!(signal(go[1]));
    close(go[1]);
    assert_eq!(supervision.reap(child)?, 0, "the child exited");
    cleanup.check_unlocked(peer, OUTLIVED, DescriptionLock::Flock);
    assert_eq!(
        DescriptionLock::Flock.try_place(second.as_raw_fd()),
        Ok(()),
        "the exit of the child ended the lock of the description"
    );
    Ok(())
}

fn closes_end_the_locks(peer: &Peer, cleanup: Cleanup, supervision: &Supervision) -> Result {
    a_close_ends_the_lock(peer, cleanup, "flocked", FLOCKED, DescriptionLock::Flock)?;
    a_close_ends_the_lock(
        peer,
        cleanup,
        "described",
        DESCRIBED,
        DescriptionLock::Record,
    )?;
    the_last_close_after_a_child_exits_ends_the_lock(peer, cleanup, supervision)?;
    the_exit_of_the_last_holder_ends_the_lock(peer, cleanup, supervision)
}

/// Waits until the peer received the Release of every handle that each case
/// opened: two of each file.
fn wait_released(peer: &Peer) -> Result {
    peer.wait(|fresh| {
        LOCKED.iter().all(|&node| {
            fresh
                .iter()
                .filter(|request| **request == Received::Release { node })
                .count()
                == 2
        })
    })
}

/// A description that got `EAGAIN` for every lock sends nothing but the
/// Release at the release of the description.
fn a_refused_description_sends_no_unlock(
    peer: &Peer,
    name: &str,
    node: u64,
    kind: DescriptionLock,
) -> Result {
    let holder = open(name)?;
    assert_eq!(kind.try_place(holder.as_raw_fd()), Ok(()));
    let refused = open(name)?;
    assert_eq!(kind.try_place(refused.as_raw_fd()), Err(libc::EAGAIN));
    peer.take();
    let release = Received::Release { node };
    drop(refused);
    peer.wait_for(&release)?;
    assert!(
        !unlocked(&peer.take(), node, kind),
        "the description that got EAGAIN for the {kind:?} lock sent an unlock at release"
    );
    drop(holder);
    peer.wait_for(&release)
}

/// Closes `file` once a byte arrives on `go`.
fn close_on_signal(file: RawFd, go: RawFd) -> libc::c_int {
    if await_signal(go) {
        close(file);
        0
    } else {
        1
    }
}

/// A child closes the last descriptor of a description with the `flock(2)`
/// lock, and a kill ends the wait of the child for the reply to the unlock.
/// The cleanup worker sends the unlock again through the handle, and the
/// Release of the handle follows that unlock.
fn a_killed_release_leaves_the_unlock_to_the_cleanup_worker(
    peer: &Peer,
    supervision: &Supervision,
) -> Result {
    let first = open("killed")?;
    assert_eq!(DescriptionLock::Flock.try_place(first.as_raw_fd()), Ok(()));
    let go = pipe();
    let inherited = first.as_raw_fd();
    let child = fork_child(|| close_on_signal(inherited, go[0]));
    close(go[0]);
    drop(first);
    peer.take();
    peer.withhold(&[Opcode::Setlk]);
    assert!(signal(go[1]));
    close(go[1]);
    let unlocks = |received: &[Received]| {
        received
            .iter()
            .filter(|request| is_unlock(request, KILLED, DescriptionLock::Flock))
            .count()
    };
    peer.wait(|fresh| unlocks(fresh) == 1)?;
    supervision.kill_and_reap(child, "the release waiting for the reply to the unlock")?;
    peer.wait(|fresh| unlocks(fresh) == 2)?;
    peer.answer_withheld()?;
    let release = Received::Release { node: KILLED };
    peer.wait_for(&release)?;
    let received = peer.take();
    let released_at = received
        .iter()
        .position(|request| *request == release)
        .ok_or("the Release of the handle went missing")?;
    assert_eq!(
        unlocks(&received[..released_at]),
        2,
        "the unlock from the cleanup worker arrived before the Release"
    );
    Ok(())
}

/// The `flock(2)` lock and the `F_OFD_SETLK` locks of an open file
/// description end with the release of the description, before the close or
/// the exit of the last holder returns, so a lock that another description
/// tries at once succeeds. This is so while the cleanup worker, which sends
/// the Release of the handle, cannot send anything, and when a kill ends the
/// wait of the release for the reply to the unlock.
fn closes_in_a_lasting_session() -> Result {
    let peer = Peer::new(vec![
        lockable("flocked"),
        lockable("described"),
        lockable("inherited"),
        lockable("outlived"),
        Held::new("spare", libc::S_IFREG | 0o644, vec![]),
        lockable("killed"),
    ]);
    let session = mount(&peer, "")?;
    let supervision = Supervision::new();

    peer.take();
    closes_end_the_locks(&peer, Cleanup::Idle, &supervision)?;
    wait_released(&peer)?;
    a_refused_description_sends_no_unlock(&peer, "flocked", FLOCKED, DescriptionLock::Flock)?;
    a_refused_description_sends_no_unlock(&peer, "described", DESCRIBED, DescriptionLock::Record)?;

    let open_spares = peer.hold_cleanup_worker("spare")?;
    // The connections that the Releases of the spares left busy come back,
    // and the worker goes on waiting for the join of the dialed connection.
    peer.answer_withheld()?;
    let since = peer.received().len();
    closes_end_the_locks(&peer, Cleanup::Held { since }, &supervision)?;
    peer.release_held_join();
    drop(open_spares);
    wait_released(&peer)?;

    a_killed_release_leaves_the_unlock_to_the_cleanup_worker(&peer, &supervision)?;
    unmount(session)
}

/// The server ends the locks of a session with the session, so a description
/// that placed locks in an ended session sends nothing at release. While the
/// mount is between sessions, the close returns without waiting for the next
/// session. Once a later session serves the mount, the close sends nothing
/// there either, also when an open of the later session got the same handle
/// number: the lock placed through that open still conflicts with a third
/// description.
fn closes_after_the_session_ended() -> Result {
    let peer = Peer::restarting(vec![lockable("flocked"), lockable("described")], WINDOW_NS);
    let session = mount(&peer, "")?;
    peer.take();
    let stale = open("flocked")?;
    assert_eq!(DescriptionLock::Flock.try_place(stale.as_raw_fd()), Ok(()));
    let stale_handle = flock_handle(&peer.take(), FLOCKED).ok_or("the stale lock went missing")?;
    let described = open("described")?;
    assert_eq!(
        DescriptionLock::Record.try_place(described.as_raw_fd()),
        Ok(())
    );
    peer.hold_next_hello();
    peer.restart()?;
    peer.wait_for(&Received::HelloHeld)?;
    let since = peer.received().len();
    // The mount waits for the hello of the next session meanwhile.
    drop(described);
    peer.release_held_hello();
    // An open is answered only in the next session, which numbers handles
    // from the first again.
    let reused = open("flocked")?;
    assert!(
        !peer.received()[since..].iter().any(is_setlk),
        "the close while the mount had no session sent a Setlk"
    );
    assert_eq!(
        DescriptionLock::Flock.try_place(reused.as_raw_fd()),
        Ok(()),
        "the lock of the stale description ended with the session"
    );
    let received = peer.received();
    assert_eq!(
        flock_handle(&received[since..], FLOCKED),
        Some(stale_handle),
        "the open of the next session got the handle number of the stale description"
    );
    let since = received.len();
    drop(stale);
    assert!(
        !peer.received()[since..].iter().any(is_setlk),
        "the close of the stale description sent a Setlk into the next session"
    );
    let third = open("flocked")?;
    assert_eq!(
        DescriptionLock::Flock.try_place(third.as_raw_fd()),
        Err(libc::EAGAIN),
        "the lock placed through the reused handle number lasts"
    );
    drop(third);
    drop(reused);
    unmount(session)
}

/// The end of the session while the release of a description waits for the
/// reply to the unlock ends the wait. The close returns while the mount is
/// between sessions, and the next session receives nothing from the close.
fn a_session_lost_during_the_unlock_ends_the_close() -> Result {
    let peer = Peer::restarting(
        vec![
            lockable("flocked"),
            Held::new("spare", libc::S_IFREG | 0o644, vec![]),
        ],
        WINDOW_NS,
    );
    let session = mount(&peer, "")?;
    let file = open("flocked")?;
    assert_eq!(DescriptionLock::Flock.try_place(file.as_raw_fd()), Ok(()));
    peer.take();
    peer.withhold(&[Opcode::Setlk]);
    let closing = std::thread::spawn(move || drop(file));
    peer.wait(|fresh| unlocked(fresh, FLOCKED, DescriptionLock::Flock))?;
    peer.hold_next_hello();
    peer.restart()?;
    peer.wait_for(&Received::HelloHeld)?;
    closing
        .join()
        .map_err(|_| "the thread that closed the description panicked")?;
    // The connection owed the withheld reply ended with the session.
    let (connection, reply) = peer.take_oldest_withheld()?;
    drop((connection, reply));
    peer.withhold(&[]);
    let since = peer.received().len();
    peer.release_held_hello();
    // An open is answered only in the next session.
    drop(File::open(path("spare"))?);
    assert!(
        !peer.received()[since..].iter().any(is_setlk),
        "the unlock of the ended session went to the next session"
    );
    unmount(session)
}

pub(crate) fn run() -> Result {
    load_module()?;
    closes_in_a_lasting_session()?;
    closes_after_the_session_ended()?;
    a_session_lost_during_the_unlock_ends_the_close()?;
    println!(
        "closed lock acceptance: the release of an open file description ends the flock and OFD locks before the close or the exit of the last holder returns, also while the cleanup worker waits for a connection, and never sends an unlock into a later session"
    );
    unload_module()
}
