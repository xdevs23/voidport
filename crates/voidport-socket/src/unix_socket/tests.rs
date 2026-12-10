use std::os::unix::fs::FileTypeExt as _;

use voidport_inotify::SocketWatch;
use voidport_test_host::TempDir;

use super::*;

/// The longest path `sun_path` holds, as the terminating zero byte takes
/// the last of its 108 bytes.
const LONGEST_ADDRESS: usize = 107;

/// The longest file name Linux filesystems hold.
const NAME_MAX: usize = 255;

/// The bytes the sidecar adds to the file name: the dot and the extension.
const LOCK_EXTENSION_BYTES: usize = 1 + lockfile::LOCK_EXTENSION.len();

fn is_socket(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_socket())
}

/// A socket file nothing listens on, as a process that crashed leaves it.
fn abandoned_socket(path: &Path) {
    drop(UnixListener::bind(path).expect("a socket"));
}

fn directory_of(path: &Path) -> OwnedFd {
    open_directory(path).expect("the directory of the path opens")
}

fn connects(path: &Path, socket: &UnixSocket) {
    let connected = UnixStream::connect(path).expect("the socket listens");
    let accepted = socket.accept().expect("the connection");
    drop((connected, accepted));
}

/// The name of `path` in its directory under which [`UnixSocket::bind`]
/// binds the socket before it publishes it.
fn hidden_path(path: &Path) -> PathBuf {
    let claim = claim(path).expect("the path is claimable");
    path.with_file_name(hidden_name(&claim).expect("the sidecar has an inode"))
}

/// A path in `directory` of exactly `len` bytes.
fn path_of_len(directory: &TempDir, len: usize) -> PathBuf {
    let prefix = directory.path().as_os_str().len() + 1;
    let path = directory.join(&"s".repeat(len - prefix));
    assert_eq!(path.as_os_str().len(), len);
    path
}

#[test]
fn a_regular_file_at_the_path_is_left_in_place() {
    let directory = TempDir::new("socket-regular");
    let path = directory.write("data.sock", "not a socket");
    let error = UnixSocket::bind(&path).expect_err("a regular file is no socket");
    assert!(matches!(error, BindError::NotASocket { .. }), "{error}");
    assert_eq!(
        fs::read_to_string(&path).expect("the file is still there"),
        "not a socket"
    );
}

#[test]
fn a_symlink_to_an_abandoned_socket_is_left_in_place() {
    let directory = TempDir::new("socket-symlink");
    let target = directory.join("abandoned.sock");
    abandoned_socket(&target);
    let path = directory.join("data.sock");
    std::os::unix::fs::symlink(&target, &path).expect("a symlink");
    let error = UnixSocket::bind(&path).expect_err("a symlink is no socket");
    assert!(matches!(error, BindError::NotASocket { .. }), "{error}");
    assert!(
        fs::symlink_metadata(&path)
            .expect("the symlink is still there")
            .file_type()
            .is_symlink()
    );
    assert!(is_socket(&target), "the target is still there");
}

#[test]
fn a_socket_another_process_listens_on_is_left_in_place() {
    let directory = TempDir::new("socket-live");
    let path = directory.join("data.sock");
    let listening = UnixListener::bind(&path).expect("a listener");
    let error = UnixSocket::bind(&path).expect_err("the listener is live");
    assert!(matches!(error, BindError::InUse { .. }), "{error}");
    let connected = UnixStream::connect(&path).expect("the listener still listens");
    let (accepted, _unnamed_peer) = listening.accept().expect("the connection");
    drop((connected, accepted));
}

#[test]
fn a_second_bind_of_a_claimed_path_is_in_use_without_connecting_to_the_first() {
    let directory = TempDir::new("socket-second");
    let path = directory.join("data.sock");
    let first = UnixSocket::bind(&path).expect("the first bind");

    let error =
        UnixSocket::bind_accepting(&path, AcceptMode::Blocking).expect_err("the path is claimed");
    assert!(matches!(error, BindError::InUse { .. }), "{error}");
    let waiting = first.accept().expect_err("no connection is queued");
    assert_eq!(
        waiting.kind(),
        io::ErrorKind::WouldBlock,
        "the second bind did not connect to the first socket"
    );
    connects(&path, &first);
}

#[test]
fn a_socket_dropped_frees_its_path_for_the_next_bind() {
    let directory = TempDir::new("socket-rebind");
    let path = directory.join("data.sock");
    drop(UnixSocket::bind(&path).expect("the first bind"));
    assert!(!is_socket(&path), "the socket is unlinked as it is dropped");
    let socket = UnixSocket::bind(&path).expect("the claim is released");
    connects(&path, &socket);
}

#[test]
fn an_abandoned_socket_is_replaced_by_one_that_listens() {
    let directory = TempDir::new("socket-abandoned");
    let path = directory.join("data.sock");
    let hidden = hidden_path(&path);
    abandoned_socket(&path);
    let socket = UnixSocket::bind(&path).expect("the abandoned socket is replaced");
    connects(&path, &socket);
    assert!(!is_socket(&hidden), "only the path names the socket");
}

#[test]
fn a_hidden_name_a_crash_left_behind_is_reclaimed() {
    let directory = TempDir::new("socket-hidden-leftover");
    let path = directory.join("data.sock");
    let hidden = hidden_path(&path);
    abandoned_socket(&hidden);
    let socket = UnixSocket::bind(&path).expect("the hidden name is reclaimed");
    assert!(is_socket(&path));
    assert!(!is_socket(&hidden));
    drop(socket);
    assert!(!is_socket(&path), "the socket is unlinked as it is dropped");
}

#[test]
fn a_path_that_fills_sun_path_binds_and_accepts() {
    let directory = TempDir::new("socket-longest");
    let path = path_of_len(&directory, LONGEST_ADDRESS);
    let socket = UnixSocket::bind_accepting(&path, AcceptMode::Blocking)
        .expect("a path of the longest address binds");
    assert_eq!(socket.path(), path);
    connects(&path, &socket);
}

#[test]
fn an_abandoned_socket_at_a_path_that_fills_sun_path_is_replaced() {
    let directory = TempDir::new("socket-longest-abandoned");
    let path = path_of_len(&directory, LONGEST_ADDRESS);
    abandoned_socket(&path);
    let socket = UnixSocket::bind(&path).expect("the abandoned socket is replaced");
    connects(&path, &socket);
}

#[test]
fn a_path_longer_than_sun_path_is_refused_before_it_is_claimed() {
    let directory = TempDir::new("socket-too-long");
    let path = path_of_len(&directory, LONGEST_ADDRESS + 1);
    let error = UnixSocket::bind(&path).expect_err("no client could connect to the path");
    let BindError::Io {
        path: failed,
        source,
    } = &error
    else {
        panic!("{error}");
    };
    assert_eq!(failed, &path, "the error names the path as configured");
    assert_eq!(
        source.raw_os_error(),
        Some(Errno::NAMETOOLONG.raw_os_error())
    );
    let created = fs::read_dir(directory.path())
        .expect("the directory lists")
        .count();
    assert_eq!(created, 0, "neither the sidecar nor a socket was created");
}

/// The sidecar lock adds `.lock` to the file name, so a file name within
/// five bytes of the limit of a file name cannot be claimed directly.
#[test]
fn a_file_name_too_long_for_its_sidecar_is_refused_at_the_claim() {
    let directory = TempDir::new("socket-name-max");
    let name = "s".repeat(NAME_MAX - LOCK_EXTENSION_BYTES + 1);
    let path = directory.join(&name);
    let error = claim(&path).expect_err("the sidecar name is too long");
    match error {
        BindError::Io {
            path: failed,
            source,
        } => {
            assert_eq!(failed, lockfile::sidecar_path(&path));
            assert_eq!(
                source.raw_os_error(),
                Some(Errno::NAMETOOLONG.raw_os_error())
            );
        }
        other => panic!("{other}"),
    }
}

#[test]
fn the_accept_mode_sets_whether_accept_waits() {
    let directory = TempDir::new("socket-accept-mode");
    for (accept, nonblocking) in [
        (AcceptMode::Blocking, false),
        (AcceptMode::NonBlocking, true),
    ] {
        let path = directory.join("data.sock");
        let socket = UnixSocket::bind_accepting(&path, accept).expect("the socket binds");
        let flags = rustix::fs::fcntl_getfl(&socket).expect("the flags of the socket");
        assert_eq!(flags.contains(OFlags::NONBLOCK), nonblocking, "{accept:?}");
    }
}

#[test]
fn a_socket_dropped_before_it_is_published_leaves_no_name() {
    let directory = TempDir::new("socket-unpublished");
    let path = directory.join("data.sock");
    let hidden = hidden_path(&path);
    let file_name = path.file_name().expect("a file name");
    let socket = UnixSocket::bind_hidden(&path, file_name).expect("the socket binds");
    assert!(is_socket(&hidden));
    drop(socket);
    assert!(!is_socket(&hidden), "the hidden name is unlinked");
    assert!(!is_socket(&path), "the socket was never published");
}

#[test]
fn a_file_that_appears_at_the_path_before_the_publish_is_left_in_place() {
    let directory = TempDir::new("socket-appeared");
    let path = directory.join("data.sock");
    let hidden = hidden_path(&path);
    let file_name = path.file_name().expect("a file name");
    let mut socket = UnixSocket::bind_hidden(&path, file_name).expect("the socket binds");
    fs::write(&path, "appeared").expect("a file appears at the path");

    let error = socket.publish(file_name).expect_err("the path is taken");
    let BindError::Io {
        path: failed,
        source,
    } = &error
    else {
        panic!("{error}");
    };
    assert_eq!(failed, &path, "the error names the path as configured");
    assert_eq!(source.raw_os_error(), Some(Errno::EXIST.raw_os_error()));
    drop(socket);
    assert!(!is_socket(&hidden), "the hidden name is unlinked");
    assert_eq!(
        fs::read_to_string(&path).expect("the file is still there"),
        "appeared"
    );
}

#[test]
fn a_listener_with_a_full_backlog_is_in_use_without_waiting() {
    let directory = TempDir::new("socket-full-backlog");
    let path = directory.join("full-backlog.sock");
    let listener = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .expect("a socket");
    rustix::net::bind(
        &listener,
        &SocketAddrUnix::new(&path).expect("a short path"),
    )
    .expect("the socket binds");
    // The queue of a unix listener holds one connection more than its
    // backlog.
    rustix::net::listen(&listener, 0).expect("the socket listens");
    let queued = UnixStream::connect(&path).expect("the one queued connection");

    let file_name = path.file_name().expect("a file name");
    let error = reclaim(&directory_of(&path), file_name, &path).expect_err("the listener is live");
    assert!(matches!(error, BindError::InUse { .. }), "{error}");
    drop((queued, listener));
}

#[test]
fn a_vanished_abandoned_socket_is_already_reclaimed() {
    let directory = TempDir::new("socket-vanished");
    let path = directory.join("vanished.sock");
    abandoned_socket(&path);
    fs::remove_file(&path).expect("the socket vanishes");
    let file_name = path.file_name().expect("a file name");
    reclaim(&directory_of(&path), file_name, &path).expect("a vanished path is free");
}

#[test]
fn a_client_watching_for_the_socket_file_sees_it_appear_and_connects() {
    let directory = TempDir::new("socket-publish");
    let path = directory.join("data.sock");
    let watch = SocketWatch::new(&path).expect("the directory is watched");
    let socket = UnixSocket::bind(&path).expect("the socket binds");
    assert_eq!(socket.path(), path);
    assert!(watch.may_have_appeared().expect("the events are read"));
    connects(&path, &socket);
}

#[test]
fn a_path_without_a_file_name_is_refused() {
    let error = UnixSocket::bind(Path::new("/")).expect_err("no file name");
    assert!(matches!(error, BindError::NoFileName { .. }), "{error}");
}

#[test]
fn handed_unix_socket_exposes_path_fd_clone_and_listener() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = TempDir::new("socket-handed");
    let path = directory.join("handed.sock");
    let listener = UnixListener::bind(&path)?;
    let handed = HandedUnixSocket::new(path.clone(), listener);
    assert_eq!(handed.path(), path);
    assert_eq!(handed.as_ref(), path.as_path());
    assert!(handed.as_fd().as_raw_fd() >= 0);

    let cloned = handed.try_clone()?;
    assert_eq!(cloned.path(), path);
    assert_ne!(handed.as_fd().as_raw_fd(), cloned.as_fd().as_raw_fd());

    let raw_listener = cloned.into_listener();
    let client = UnixStream::connect(&path)?;
    let (accepted, _peer) = raw_listener.accept()?;
    drop((client, accepted, handed));
    Ok(())
}
