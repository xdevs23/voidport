// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

use voidport_test_server as support;

use std::fs;
use std::io::Read as _;
use std::os::unix::fs::{PermissionsExt as _, chown};
use std::path::{Path, PathBuf};

use rustix::fs::OFlags;
use rustix::process::{Pid, Signal};
use support::fixture::supports_user_xattrs;
use support::wire::{ROOT, WireClient, setattr_request};
use support::{TempDir, host_permissions};
use voidport_proto::ops::node::{SetattrRequest, setattr_valid};
use voidport_spawn::{Program, Stream};
use voidport_test_support::{KilledOnDrop, ReadinessSocket, Startup};
use zerocopy::byteorder::little_endian::U32;

const NOBODY: u32 = 65_534;

fn stage_binary_for_nobody(directory: &TempDir) -> PathBuf {
    let source = Path::new(env!("CARGO_BIN_EXE_voidportd"));
    let staged = directory.join("voidportd");
    if fs::hard_link(source, &staged).is_err() {
        let copied = fs::copy(source, &staged).expect("copy voidportd for unprivileged run");
        assert!(copied > 0);
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o755))
            .expect("chmod staged voidportd");
    }
    staged
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod path");
}

fn spawn_nobody_daemon(directory: &TempDir, tree: &Path, data: &Path) -> KilledOnDrop {
    let control = directory.join("control.sock");
    let state_file = directory.write(
        "state.toml",
        &format!(
            "[[server.listeners]]\ntransport = \"unix\"\npath = \"{data}\"\n\n\
             [[namespaces]]\nname = \"plain\"\n\n\
             [namespaces.ownership]\nmode = \"map\"\nunmapped = \"squash\"\n\
             uid_map = [{{ host = \"uid\", guest = 0 }}]\n\
             gid_map = [{{ host = \"gid\", guest = 0 }}]\n\n\
             [[namespaces.rules]]\npath = \"/tree\"\nmode = \"rw\"\ntarget = \"{tree}\"\n",
            data = data.display(),
            tree = tree.display(),
        ),
    );
    let readiness =
        ReadinessSocket::bind(directory.join("notify.sock")).expect("bind readiness socket");
    chmod(readiness.path(), 0o666);

    let binary = stage_binary_for_nobody(directory);
    for path in [directory.path(), tree, state_file.as_path()] {
        chown(path, Some(NOBODY), Some(NOBODY)).expect("chown scratch path to nobody");
    }

    let child = Program::new(&binary)
        .uid(NOBODY)
        .arg("--state")
        .arg(&state_file)
        .arg("--control-socket")
        .arg(&control)
        .env("NOTIFY_SOCKET", readiness.path())
        .stderr(Stream::Piped)
        .spawn()
        .expect("spawn unprivileged voidportd");
    let mut daemon = KilledOnDrop::with_children(child, directory);
    let startup = readiness
        .wait_for(&daemon.child)
        .expect("wait for readiness");
    if startup != Startup::Ready {
        let mut stderr = String::new();
        if let Some(mut pipe) = daemon.child.stderr.take() {
            drop(pipe.read_to_string(&mut stderr));
        }
        panic!("unprivileged voidportd failed to start ({startup:?}): {stderr}");
    }
    daemon
}

#[test]
fn unprivileged_nobody_allows_root_to_rename_unlink_and_rmdir_0555_dir_and_stats_0555() {
    if !rustix::process::geteuid().is_root() {
        return;
    }
    let directory = TempDir::new("virtual-mode-nobody");
    if !supports_user_xattrs(directory.path()) {
        return;
    }

    chmod(directory.path(), 0o755);
    let tree = directory.directory("tree");
    let data = directory.join("data.sock");
    let mut daemon = spawn_nobody_daemon(&directory, &tree, &data);

    let mut client = WireClient::unix(&data).expect("connect to unix data listener");
    client
        .hello("plain", "/tree")
        .map(drop)
        .expect("mount /tree");

    let dir = client.mkdir(ROOT, "locked", 0o755).expect("mkdir");
    let (_, handle) = client
        .create(dir.node_id, "child.txt", OFlags::RDWR, 0o644)
        .expect("create child");
    assert_eq!(client.write(handle, 0, b"payload").expect("write child"), 7);
    client.release(handle).expect("release child");

    let chmod_0555 = SetattrRequest {
        mode: U32::new(0o555),
        ..setattr_request(setattr_valid::MODE)
    };
    let after_chmod = client
        .setattr(dir.node_id, chmod_0555)
        .expect("setattr 0555");
    assert_eq!(after_chmod.mode.get() & 0o7777, 0o555);
    assert_eq!(after_chmod.uid.get(), 0);

    let stated = client.getattr(dir.node_id).expect("getattr 0555 dir");
    assert_eq!(stated.mode.get() & 0o7777, 0o555);
    assert_eq!(
        host_permissions(&tree.join("locked")) & 0o700,
        0o700,
        "host directory keeps owner rwx floor while guest sees 0555"
    );

    client
        .rename(dir.node_id, "child.txt", dir.node_id, "moved.txt")
        .expect("rename inside 0555 dir");
    assert_eq!(
        fs::read(tree.join("locked/moved.txt")).expect("renamed child on host"),
        b"payload"
    );
    client
        .unlink(dir.node_id, "moved.txt")
        .expect("unlink inside 0555 dir");
    client
        .rmdir(ROOT, "locked")
        .expect("rmdir emptied 0555 dir");
    assert!(!tree.join("locked").exists());

    drop(client);
    let pid = Pid::from_raw(i32::try_from(daemon.child.id()).expect("pid")).expect("live pid");
    rustix::process::kill_process(pid, Signal::TERM).expect("send SIGTERM");
    let status = daemon.child.wait().expect("wait for daemon exit");
    assert!(status.success(), "clean shutdown: {status:?}");
}
