// SPDX-License-Identifier: GPL-2.0

use super::guest::errno;
use super::mapped_writes::NoPeriodicWriteback;
use super::server::page;
use super::writable::{FIRST_FILE, Held, Peer, Received, Released, mount, path, unmount};
use crate::supervision::{Supervision, fork_child};
use crate::{Result, load_module, unload_module};
use std::ffi::CString;
use std::sync::atomic::{AtomicUsize, Ordering};
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::file::{FileLock, LockDomain, lock_type};
use zerocopy::byteorder::little_endian::U32;

static SIGALRM_HANDLED: AtomicUsize = AtomicUsize::new(0);

extern "C" fn handle_sigalrm(_: libc::c_int) {
    SIGALRM_HANDLED.fetch_add(1, Ordering::Relaxed);
}

fn install_restarting_sigalrm() -> bool {
    SIGALRM_HANDLED.store(0, Ordering::Relaxed);
    // SAFETY: `sigaction` is zero-initialized before setting handler and flags.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = handle_sigalrm as *const () as usize;
    action.sa_flags = libc::SA_RESTART;
    // SAFETY: installs a signal handler for `SIGALRM` in this child process.
    unsafe { libc::sigaction(libc::SIGALRM, &action, std::ptr::null_mut()) == 0 }
}

fn read_byte(fd: libc::c_int) -> bool {
    let mut byte = 0u8;
    // SAFETY: `fd` is an open pipe read end and `byte` is writable stack storage.
    unsafe { libc::read(fd, (&raw mut byte).cast(), 1) == 1 }
}

fn write_byte(fd: libc::c_int) -> bool {
    // SAFETY: `fd` is an open pipe write end and the byte slice is readable.
    unsafe { libc::write(fd, [1u8].as_ptr().cast(), 1) == 1 }
}

const FILE: u64 = FIRST_FILE;
const FLOCKED: u64 = FIRST_FILE + 1;
const DIRECTORY: u64 = FIRST_FILE + 2;
const DIRTY: u64 = FIRST_FILE + 3;

fn wait_for_lock(path: &CString) -> libc::c_int {
    let file = unsafe { libc::open(path.as_ptr(), libc::O_RDWR) };
    let mut lock: libc::flock = unsafe { std::mem::zeroed() };
    lock.l_type = libc::F_WRLCK as libc::c_short;
    lock.l_whence = libc::SEEK_SET as libc::c_short;
    if file >= 0 && unsafe { libc::fcntl(file, libc::F_SETLKW, &mut lock) } == 0 {
        0
    } else {
        1
    }
}

fn waiting(received: &[Received]) -> Option<(u64, FileLock)> {
    received.iter().find_map(|request| match *request {
        Received::Setlk {
            node: FILE,
            handle,
            lock,
            wait: true,
            domain: LockDomain::Record,
        } if lock.lock_type.get() == lock_type::WRITE => Some((handle, lock)),
        _ => None,
    })
}

fn start_waiter(peer: &Peer, path: &CString) -> Result<(libc::pid_t, u64, FileLock)> {
    peer.withhold(&[Opcode::Setlk]);
    let waiter = fork_child(|| wait_for_lock(path));
    peer.wait(|fresh| waiting(fresh).is_some())?;
    let (handle, lock) = waiting(&peer.take()).ok_or("the Setlk went missing")?;
    Ok((waiter, handle, lock))
}

fn hold_lock(path: &CString, ready: libc::c_int) -> libc::c_int {
    let file = unsafe { libc::open(path.as_ptr(), libc::O_RDWR) };
    let mut lock: libc::flock = unsafe { std::mem::zeroed() };
    lock.l_type = libc::F_WRLCK as libc::c_short;
    lock.l_whence = libc::SEEK_SET as libc::c_short;
    if file < 0 || unsafe { libc::fcntl(file, libc::F_SETLK, &mut lock) } != 0 {
        return 1;
    }
    if unsafe { libc::write(ready, [1u8].as_ptr().cast(), 1) } != 1 {
        return 1;
    }
    loop {
        unsafe { libc::pause() };
    }
}

/// The Setlk that gives back the lock `placed` placed on `node`.
fn unlock_of(node: u64, placed: SentLock) -> Received {
    let mut unlock = placed.lock;
    unlock.lock_type = U32::new(lock_type::UNLOCK);
    Received::Setlk {
        node,
        handle: placed.handle,
        lock: unlock,
        wait: false,
        domain: placed.domain,
    }
}

fn kill_waiter(peer: &Peer, path: &CString, supervision: &Supervision) -> Result {
    let (killed, handle, lock) = start_waiter(peer, path)?;
    supervision.kill_and_reap(killed, "the waiter")?;
    peer.send_withheld_and_withhold(&[Opcode::Setlk]);
    let waited = SentLock {
        handle,
        lock,
        wait: true,
        domain: LockDomain::Record,
    };
    let sent = [
        unlock_of(FILE, waited),
        Received::Flush {
            node: FILE,
            owner: lock.owner.get(),
        },
        Received::Release { node: FILE },
    ];
    peer.wait(|fresh| sent.iter().all(|request| fresh.contains(request)))?;
    peer.take();
    Ok(())
}

/// A Setlk as the peer received it.
#[derive(Clone, Copy)]
struct SentLock {
    handle: u64,
    lock: FileLock,
    wait: bool,
    domain: LockDomain,
}

/// The one Setlk of `node` that a lock call of the test sent, whose reply
/// the call waited for.
fn sent_lock(peer: &Peer, node: u64) -> Result<SentLock> {
    let sent = peer.take();
    let mut setlks = sent.iter().filter_map(|request| match *request {
        Received::Setlk {
            node: target,
            handle,
            lock,
            wait,
            domain,
        } if target == node => Some(SentLock {
            handle,
            lock,
            wait,
            domain,
        }),
        _ => None,
    });
    let setlk = setlks.next().ok_or("the lock call sent no Setlk")?;
    assert!(setlks.next().is_none(), "one lock call, one Setlk");
    Ok(setlk)
}

/// Whether the peer received a Release of `node` that ends the locks of
/// `owner`.
fn released_locks_of(peer: &Peer, node: u64, owner: u64) -> bool {
    peer.releases().contains(&Released {
        node,
        unlocks_owner: Some(owner),
    })
}

/// `flock(2)` reaches the server as a flock lock through a descriptor opened
/// only for reading, with the open file description as owner. The copy of a
/// descriptor shares the description, and the last close of the description
/// ends the lock without a Flush: the release sends an unlock of the whole
/// file ahead of the Release. `F_OFD_SETLK` has the same owner and stays a
/// record lock.
fn flock_reaches_the_server(peer: &Peer) -> Result {
    let name = CString::new(path("flock"))?;
    let file = unsafe { libc::open(name.as_ptr(), libc::O_RDONLY) };
    assert!(file >= 0, "the file opens");
    peer.take();

    assert_eq!(
        unsafe { libc::flock(file, libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let exclusive = sent_lock(peer, FLOCKED)?;
    assert_eq!(
        exclusive.domain,
        LockDomain::Flock,
        "flock(2) sends a flock lock"
    );
    assert_eq!(exclusive.lock.lock_type.get(), lock_type::WRITE);
    assert_eq!(
        (exclusive.lock.start.get(), exclusive.lock.end.get()),
        (0, u64::MAX)
    );
    assert!(!exclusive.wait, "LOCK_NB does not wait");
    let owner = exclusive.lock.owner;

    assert_eq!(unsafe { libc::flock(file, libc::LOCK_SH) }, 0);
    let shared = sent_lock(peer, FLOCKED)?;
    assert_eq!(shared.domain, LockDomain::Flock);
    assert_eq!(shared.lock.lock_type.get(), lock_type::READ);
    assert!(shared.wait, "a flock without LOCK_NB waits");
    assert_eq!(shared.lock.owner, owner, "one open file description");

    let mut record: libc::flock = unsafe { std::mem::zeroed() };
    record.l_type = libc::F_RDLCK as libc::c_short;
    record.l_whence = libc::SEEK_SET as libc::c_short;
    assert_eq!(
        unsafe { libc::fcntl(file, libc::F_OFD_SETLK, &mut record) },
        0
    );
    let described = sent_lock(peer, FLOCKED)?;
    assert_eq!(
        described.domain,
        LockDomain::Record,
        "an F_OFD_SETLK lock is a record lock"
    );
    assert_eq!(
        described.lock.owner, owner,
        "the owner of a flock lock is the open file description"
    );

    let copy = unsafe { libc::dup(file) };
    assert!(copy >= 0);
    assert_eq!(unsafe { libc::close(copy) }, 0);
    assert_eq!(unsafe { libc::flock(file, libc::LOCK_UN) }, 0);
    let unlocked = sent_lock(peer, FLOCKED)?;
    assert_eq!(unlocked.domain, LockDomain::Flock);
    assert_eq!(unlocked.lock.lock_type.get(), lock_type::UNLOCK);
    assert!(!unlocked.wait);
    assert_eq!(unlocked.lock.owner, owner);

    assert_eq!(unsafe { libc::flock(file, libc::LOCK_EX) }, 0);
    assert_eq!(sent_lock(peer, FLOCKED)?.domain, LockDomain::Flock);
    assert_eq!(unsafe { libc::close(file) }, 0);
    peer.wait_for(&Received::Release { node: FLOCKED })?;
    assert!(
        released_locks_of(peer, FLOCKED, owner.get()),
        "the last close ends the flock lock that no LOCK_UN ended"
    );
    assert!(
        !peer
            .take()
            .iter()
            .any(|request| matches!(request, Received::Flush { node: FLOCKED, .. })),
        "neither a flock lock nor a lock of an open file description is flushed"
    );
    Ok(())
}

/// Waits for the byte on `go`, then turns the flock lock of `directory`
/// into a shared one. Returns 0 once the lock is shared.
fn share_after_go(directory: libc::c_int, go: libc::c_int) -> libc::c_int {
    let mut byte = 0u8;
    if unsafe { libc::read(go, (&raw mut byte).cast(), 1) } != 1 {
        return 1;
    }
    if unsafe { libc::flock(directory, libc::LOCK_SH) } != 0 {
        return 1;
    }
    0
}

/// `flock(2)` reaches the server as a flock lock through a directory too.
/// The lock lasts while a copy of the descriptor, in this process or in a
/// child it forked, keeps the open file description, and the last close of
/// the description ends it.
fn flock_on_a_directory(peer: &Peer, supervision: &Supervision) -> Result {
    let name = CString::new(path("flocked-directory"))?;
    let directory = unsafe { libc::open(name.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
    assert!(directory >= 0, "the directory opens");
    peer.take();

    assert_eq!(unsafe { libc::flock(directory, libc::LOCK_EX) }, 0);
    let placed = sent_lock(peer, DIRECTORY)?;
    assert_eq!(
        placed.domain,
        LockDomain::Flock,
        "flock(2) on a directory sends a flock lock"
    );
    assert_eq!(placed.lock.lock_type.get(), lock_type::WRITE);

    let copy = unsafe { libc::dup(directory) };
    assert!(copy >= 0);
    assert_eq!(unsafe { libc::close(directory) }, 0);
    let mut go = [0; 2];
    assert_eq!(unsafe { libc::pipe(go.as_mut_ptr()) }, 0);
    let child = fork_child(|| share_after_go(copy, go[0]));
    unsafe { libc::close(go[0]) };
    // The child has the last descriptor of the description from here on.
    assert_eq!(unsafe { libc::close(copy) }, 0);
    assert_eq!(unsafe { libc::write(go[1], [1u8].as_ptr().cast(), 1) }, 1);
    unsafe { libc::close(go[1]) };
    assert_eq!(
        supervision.reap(child)?,
        0,
        "the child shares the lock it inherited"
    );

    let release = Received::Release { node: DIRECTORY };
    peer.wait_for(&release)?;
    let fresh = peer.take();
    let shared = fresh
        .iter()
        .position(|request| {
            matches!(
                request,
                Received::Setlk { node: DIRECTORY, handle, lock, domain: LockDomain::Flock, .. }
                    if *handle == placed.handle
                        && lock.owner == placed.lock.owner
                        && lock.lock_type.get() == lock_type::READ
            )
        })
        .ok_or("the flock of the child went missing")?;
    let released = fresh
        .iter()
        .position(|request| *request == release)
        .ok_or("the Release went missing")?;
    assert!(
        shared < released,
        "the description lasted until its last descriptor closed"
    );
    assert!(
        released_locks_of(peer, DIRECTORY, placed.lock.owner.get()),
        "the last close ends the flock lock of the directory"
    );
    Ok(())
}

/// Takes an exclusive flock lock on `path`, dirties the first byte of the
/// file through a shared mapping of its first `len` bytes, which it unmaps,
/// and closes the file. The close returns once the peer answers its
/// writeback.
fn close_dirty_and_flocked(path: &CString, len: usize) -> libc::c_int {
    // SAFETY: `path` is a C string prepared before the fork, and `flock`
    // receives the descriptor only once `open` returned it.
    let file = unsafe { libc::open(path.as_ptr(), libc::O_RDWR) };
    if file < 0 || unsafe { libc::flock(file, libc::LOCK_EX) } != 0 {
        return 1;
    }
    // SAFETY: mmap receives the open descriptor and no fixed address. Its
    // result is checked before access.
    let mapped = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            file,
            0,
        )
    };
    if mapped == libc::MAP_FAILED {
        return 1;
    }
    // SAFETY: the mapping is live, writable and `len` bytes long, which is
    // more than the byte stored, and nothing uses it after the munmap.
    let unmapped = unsafe {
        mapped.cast::<u8>().write_volatile(1);
        libc::munmap(mapped, len)
    };
    // SAFETY: `file` is the descriptor `open` returned, closed once.
    if unmapped != 0 || unsafe { libc::close(file) } != 0 {
        return 1;
    }
    0
}

/// A close whose writeback a fatal signal ends leaves the pages of the file
/// dirty, and its handle stays for them until the eviction of the inode. The
/// flock lock of the open file description ends with the close all the same:
/// the cleanup worker sends the unlock reserved before the lock was placed,
/// through that handle. The closer is killed inside `close(2)`, because a
/// task that already exits waits for the writeback whatever signal it has.
/// Returns the lock the closer placed, which
/// [`unlocked_before_the_release`] checks once the unmount gave the handle
/// back.
fn dirty_close_unlocks_the_flock_lock(
    peer: &Peer,
    supervision: &Supervision,
    len: usize,
) -> Result<SentLock> {
    let name = CString::new(path("dirty-flock"))?;
    let periodic = NoPeriodicWriteback::new()?;
    peer.take();
    peer.withhold(&[Opcode::Write]);
    let closer = fork_child(|| close_dirty_and_flocked(&name, len));
    peer.wait(|fresh| {
        fresh
            .iter()
            .any(|request| matches!(request, Received::Write { node: DIRTY, .. }))
    })?;
    let placed = sent_lock(peer, DIRTY)?;
    assert_eq!(
        placed.domain,
        LockDomain::Flock,
        "flock(2) sends a flock lock"
    );
    assert_eq!(placed.lock.lock_type.get(), lock_type::WRITE);

    supervision.kill_and_reap(closer, "the closer")?;
    // The writeback that the kill ended has no caller left for its reply.
    peer.send_withheld();
    peer.wait_for(&unlock_of(DIRTY, placed))?;
    assert!(
        !peer.received().contains(&Received::Release { node: DIRTY }),
        "the handle stayed for its dirty page while the flock unlock went out"
    );
    drop(periodic);
    // Write back the dirty page through the kept handle and evict the clean
    // inode so its Release arrives while the session is still live.
    unsafe { libc::sync() };
    std::fs::write("/proc/sys/vm/drop_caches", "3\n")?;
    peer.wait_for(&Received::Release { node: DIRTY })?;
    Ok(placed)
}

/// The unlock of the flock lock `placed` placed on `node` reached the peer
/// before the Release of the handle of `node`, which ends the locks of the
/// owner of the lock too.
fn unlocked_before_the_release(peer: &Peer, node: u64, placed: SentLock) -> Result {
    let received = peer.received();
    let at = |request: &Received| received.iter().position(|seen| seen == request);
    let unlocked = at(&unlock_of(node, placed)).ok_or("the unlock went missing")?;
    let released = at(&Received::Release { node }).ok_or("the Release went missing")?;
    assert!(
        unlocked < released,
        "the flock lock ended with the close, before the Release of the handle that stayed"
    );
    assert!(
        released_locks_of(peer, node, placed.lock.owner.get()),
        "the Release of the handle that stayed ends the locks of its owner"
    );
    Ok(())
}

/// Holds a read lock on `[0, 100)` via `try_cmd`, then attempts a blocking
/// write upgrade via `wait_cmd` under a restarting `SIGALRM` handler.
/// Verifies that the upgrade ends with `expected_errno` (`None` for success)
/// and that `SIGALRM` ran once, then holds the descriptor open until the
/// parent signals exit so the parent can confirm no phantom unlock was sent.
fn upgrade_lock_under_sigalrm(
    path: &CString,
    try_cmd: libc::c_int,
    wait_cmd: libc::c_int,
    expected_errno: Option<libc::c_int>,
    ready_tx: libc::c_int,
    go_rx: libc::c_int,
    done_tx: libc::c_int,
    exit_rx: libc::c_int,
) -> libc::c_int {
    if !install_restarting_sigalrm() {
        return 1;
    }
    // SAFETY: `path` is a live NUL-terminated C string.
    let file = unsafe { libc::open(path.as_ptr(), libc::O_RDWR) };
    if file < 0 {
        return 1;
    }
    // SAFETY: `libc::flock` is a plain C struct valid when zeroed.
    let mut lock: libc::flock = unsafe { std::mem::zeroed() };
    lock.l_type = libc::F_RDLCK as libc::c_short;
    lock.l_whence = libc::SEEK_SET as libc::c_short;
    lock.l_start = 0;
    lock.l_len = 100;
    // SAFETY: `file` is open and `lock` is initialized.
    if unsafe { libc::fcntl(file, try_cmd, &mut lock) } != 0 {
        return 1;
    }
    if !write_byte(ready_tx) || !read_byte(go_rx) {
        return 1;
    }
    lock.l_type = libc::F_WRLCK as libc::c_short;
    // SAFETY: `file` is open and `lock` is initialized.
    let outcome = unsafe { libc::fcntl(file, wait_cmd, &mut lock) };
    let matched = match expected_errno {
        Some(expected) => outcome == -1 && errno() == expected,
        None => outcome == 0,
    };
    if !matched || SIGALRM_HANDLED.load(Ordering::Relaxed) != 1 {
        return 1;
    }
    if !write_byte(done_tx) || !read_byte(exit_rx) {
        return 1;
    }
    // SAFETY: `file` was returned by `open` and is closed once.
    if unsafe { libc::close(file) } != 0 {
        return 1;
    }
    0
}

fn run_sigalrm_lock_case(
    peer: &Peer,
    file: &CString,
    supervision: &Supervision,
    try_cmd: libc::c_int,
    wait_cmd: libc::c_int,
    cancel_in_server: bool,
) -> Result {
    let mut ready = [0; 2];
    let mut go = [0; 2];
    let mut done = [0; 2];
    let mut exit = [0; 2];
    for pipe in [&mut ready, &mut go, &mut done, &mut exit] {
        // SAFETY: `pipe` points to two writable `c_int` slots.
        assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0);
    }
    peer.take();
    peer.withhold(&[]);
    peer.cancel_withheld_locks(false);

    let expected_errno = cancel_in_server.then_some(libc::EINTR);
    let child = fork_child(|| {
        // SAFETY: closes parent-side pipe ends in the forked child.
        unsafe {
            libc::close(ready[0]);
            libc::close(go[1]);
            libc::close(done[0]);
            libc::close(exit[1]);
        }
        upgrade_lock_under_sigalrm(
            file,
            try_cmd,
            wait_cmd,
            expected_errno,
            ready[1],
            go[0],
            done[1],
            exit[0],
        )
    });
    // SAFETY: closes child-side pipe ends in the parent.
    unsafe {
        libc::close(ready[1]);
        libc::close(go[0]);
        libc::close(done[1]);
        libc::close(exit[0]);
    }

    assert!(
        read_byte(ready[0]),
        "child failed to acquire initial read lock"
    );
    let initial = peer.take();
    assert!(
        initial.iter().any(|request| matches!(
            request,
            Received::Setlk { node: FILE, lock, wait: false, .. }
                if lock.lock_type.get() == lock_type::READ
        )),
        "initial read lock did not reach peer: {initial:?}"
    );

    peer.cancel_withheld_locks(cancel_in_server);
    peer.withhold(&[Opcode::Setlk]);
    assert!(write_byte(go[1]), "failed to release child for upgrade");
    peer.wait(|fresh| waiting(fresh).is_some())?;

    // SAFETY: `child` is a live child process pid.
    assert_eq!(unsafe { libc::kill(child, libc::SIGALRM) }, 0);
    peer.wait_for(&Received::Cancel { node: FILE })?;
    if !cancel_in_server {
        // Simulate a server grant that won the race against Cancel.
        peer.send_withheld();
    }
    assert!(
        read_byte(done[0]),
        "child did not finish signalled lock wait as expected"
    );

    let after = peer.take();
    assert!(
        !after.iter().any(|request| matches!(
            request,
            Received::Setlk { node: FILE, lock, .. } if lock.lock_type.get() == lock_type::UNLOCK
        )),
        "signalled Setlk must not send a phantom unlock: {after:?}"
    );

    peer.cancel_withheld_locks(false);
    peer.withhold(&[]);
    assert!(write_byte(exit[1]), "failed to release child to close");
    assert_eq!(
        supervision.reap(child)?,
        0,
        "child failed SIGALRM CancelAndWait lock check"
    );
    peer.wait_for(&Received::Release { node: FILE })?;
    peer.take();
    // SAFETY: closes remaining parent pipe ends once.
    unsafe {
        libc::close(ready[0]);
        libc::close(go[1]);
        libc::close(done[0]);
        libc::close(exit[1]);
    }
    Ok(())
}

/// Blocking `F_SETLKW` and `F_OFD_SETLKW` upgrades interrupted by a restarting
/// `SIGALRM` send `Cancel`, wait for the server's verdict, return `EINTR` when
/// cancelled without losing the previously held read lock, and return success
/// without a phantom unlock when the server grant beats `Cancel`.
fn sigalrm_cancels_or_grants_waiting_locks(
    peer: &Peer,
    file: &CString,
    supervision: &Supervision,
) -> Result {
    run_sigalrm_lock_case(peer, file, supervision, libc::F_SETLK, libc::F_SETLKW, true)?;
    run_sigalrm_lock_case(
        peer,
        file,
        supervision,
        libc::F_OFD_SETLK,
        libc::F_OFD_SETLKW,
        true,
    )?;
    run_sigalrm_lock_case(
        peer,
        file,
        supervision,
        libc::F_SETLK,
        libc::F_SETLKW,
        false,
    )
}

pub(crate) fn run() -> Result {
    load_module()?;
    let page_len = usize::try_from(page()?)?;
    let peer = Peer::new(vec![
        Held::new("lock", libc::S_IFREG | 0o644, vec![]),
        Held::new("flock", libc::S_IFREG | 0o644, vec![]),
        Held::new("flocked-directory", libc::S_IFDIR | 0o755, vec![]),
        Held::new("dirty-flock", libc::S_IFREG | 0o644, vec![0; page_len]),
    ]);
    let session = mount(&peer, "")?;
    let file = CString::new(path("lock"))?;
    let supervision = Supervision::new();

    let (waiter, _, lock) = start_waiter(&peer, &file)?;
    let exited = unsafe { libc::waitpid(waiter, std::ptr::null_mut(), libc::WNOHANG) };
    assert_eq!(exited, 0, "F_SETLKW returned before the grant");
    peer.send_withheld();
    assert_eq!(supervision.reap(waiter)?, 0, "the granted waiter");
    let closed = [
        Received::Flush {
            node: FILE,
            owner: lock.owner.get(),
        },
        Received::Release { node: FILE },
    ];
    peer.wait(|fresh| closed.iter().all(|request| fresh.contains(request)))?;
    peer.take();

    // A connection that its unlock kept busy would have no retire.
    kill_waiter(&peer, &file, &supervision)?;
    peer.send_withheld_and_cut()?;
    peer.wait_retired(1)?;
    kill_waiter(&peer, &file, &supervision)?;
    peer.cut_withheld()?;
    peer.withhold(&[]);
    peer.wait_retired(2)?;

    let mut ready = [0; 2];
    assert_eq!(unsafe { libc::pipe(ready.as_mut_ptr()) }, 0);
    let holder = fork_child(|| hold_lock(&file, ready[1]));
    unsafe { libc::close(ready[1]) };
    let mut placed = 0u8;
    let read = unsafe { libc::read(ready[0], (&raw mut placed).cast(), 1) };
    unsafe { libc::close(ready[0]) };
    assert_eq!(read, 1, "the holder did not place its lock");
    // The second handle opens after the fork, so the holder has one descriptor
    // of the file. A descriptor it inherited would close first at its death
    // and carry the Flush, which the release of its own handle does not wait
    // for.
    let other = std::fs::File::open(path("lock"))?;
    let held = peer.take();
    let owner = held
        .iter()
        .find_map(|request| match request {
            Received::Setlk { lock, .. } if lock.lock_type.get() == lock_type::WRITE => {
                Some(lock.owner.get())
            }
            _ => None,
        })
        .ok_or("the Setlk of the holder went missing")?;
    supervision.kill_and_reap(holder, "the holder")?;
    let flush = Received::Flush { node: FILE, owner };
    let release = Received::Release { node: FILE };
    peer.wait(|fresh| fresh.contains(&flush) && fresh.contains(&release))?;
    let fresh = peer.take();
    let at = |request: &Received| fresh.iter().position(|seen| seen == request);
    assert!(
        at(&flush) < at(&release),
        "the holder's handle went back before its Flush"
    );
    drop(other);

    sigalrm_cancels_or_grants_waiting_locks(&peer, &file, &supervision)?;

    flock_reaches_the_server(&peer)?;
    flock_on_a_directory(&peer, &supervision)?;
    let dirty = dirty_close_unlocks_the_flock_lock(&peer, &supervision, page_len)?;

    unmount(session)?;
    unlocked_before_the_release(&peer, DIRTY, dirty)?;
    let unlocks = peer
        .received()
        .iter()
        .filter(|request| matches!(request, Received::Setlk { node: FILE, lock, .. } if lock.lock_type.get() == lock_type::UNLOCK))
        .count();
    assert_eq!(
        unlocks, 3,
        "the lock of each killed waiter and the closed OFD holder went back once"
    );
    println!(
        "record lock acceptance: F_SETLKW returns at the grant, the close releases the locks, a lock granted after a kill goes back once on a connection that comes back, and a killed holder's locks are flushed"
    );
    println!(
        "flock acceptance: flock(2) reaches the server as a flock lock, through a directory too, with the open file description as owner, LOCK_NB alone does not wait, the last close of the description, after a copy or a fork kept the description open, sends an unlock ahead of the Release and no Flush, and a close that leaves the handle for dirty pages unlocks before the Release of that handle"
    );
    unload_module()
}
