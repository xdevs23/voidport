// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

use voidport_test_server as support;

use std::fs;
use std::io::Read as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, chown};
use std::path::{Path, PathBuf};

use rustix::fs::OFlags;
use rustix::process::{Pid, Signal};
use support::Dial as _;
use support::TempDir;
use support::fixture::supports_user_xattrs;
use support::wire::{ROOT, WireClient, setattr_request, status};
use voidport_proto::ops::node::{SetattrRequest, setattr_valid};
use voidport_proto::ops::xattr::setxattr_flags;
use voidport_spawn::{Program, Stream};
use voidport_test_support::{KilledOnDrop, ReadinessSocket, RunningServer, Startup, daemon_config};
use zerocopy::byteorder::little_endian::{U32, U64};

const NOBODY: u32 = 65_534;
const PERMISSIONS: u32 = 0o7777;

fn chmod_req(mode: u32) -> SetattrRequest {
    SetattrRequest {
        mode: U32::new(mode),
        ..setattr_request(setattr_valid::MODE)
    }
}

fn chown_req(uid: Option<u32>, gid: Option<u32>) -> SetattrRequest {
    let mut valid = 0u32;
    let mut req = setattr_request(0);
    if let Some(uid) = uid {
        valid |= setattr_valid::UID;
        req.uid = U32::new(uid);
    }
    if let Some(gid) = gid {
        valid |= setattr_valid::GID;
        req.gid = U32::new(gid);
    }
    req.valid = U32::new(valid);
    req
}

fn truncate_req(size: u64) -> SetattrRequest {
    SetattrRequest {
        size: U64::new(size),
        ..setattr_request(setattr_valid::SIZE)
    }
}

fn sqlite_object_count(db_path: &Path) -> i64 {
    let conn = rusqlite::Connection::open(db_path).expect("open metadata sqlite db");
    conn.query_row("SELECT COUNT(*) FROM objects", [], |row| row.get(0))
        .expect("count objects rows")
}

fn start_server(
    label: &str,
    metadata_toml: &str,
    privileged_bits: bool,
    extra_xattr_toml: &str,
) -> (TempDir, RunningServer) {
    let dir = TempDir::new(label);
    let tree = dir.directory("tree");
    fs::write(tree.join("alpha.bin"), b"0123456789").expect("write alpha");
    let data_sock = dir.join("data.sock");
    let state_toml = format!(
        r#"
[[server.listeners]]
transport = "tcp"
addr = "127.0.0.1:0"

[[server.listeners]]
transport = "unix"
path = "{data_sock}"

[[namespaces]]
name = "work"
privileged_bits = {privileged_bits}

{metadata_toml}

{extra_xattr_toml}

[[namespaces.rules]]
path = "/tree"
mode = "rw"
target = "{tree}"
"#,
        data_sock = data_sock.display(),
        tree = tree.display(),
    );
    let state_file = dir.write("state.toml", &state_toml);
    let config = daemon_config(&state_file);
    let server = RunningServer::start(&config, &dir).expect("server starts");
    (dir, server)
}

fn restart_in(dir: &TempDir, mut server: RunningServer) -> RunningServer {
    server.stop();
    drop(server);
    let config = daemon_config(&dir.join("state.toml"));
    RunningServer::start(&config, dir).expect("server restarts")
}

fn assert_xattr_not_on_host(path: &Path, name: &str) {
    assert_eq!(
        rustix::fs::getxattr(path, name, &mut [0u8; 64][..]).err(),
        Some(rustix::io::Errno::NODATA),
        "{name} must never be written to host filesystem"
    );
}

fn verify_capability_clearing(client: &mut WireClient, node: u64, host_file: &Path) {
    let handle = client.open(node, OFlags::RDWR).expect("open alpha");
    assert_eq!(client.write(handle, 0, b"WRITE").expect("write"), 5);
    client.release(handle).expect("release");
    assert_eq!(
        client.getxattr(node, "security.capability", 16),
        Err(status::NODATA),
        "write clears security.capability even when privileged_bits = false"
    );
    assert_eq!(
        client.getxattr(node, "security.selinux", 64),
        Ok((23, b"system_u:object_r:bin_t".to_vec())),
        "write preserves non-capability spilled xattrs"
    );

    client
        .setxattr(node, "security.capability", b"cap-trunc")
        .expect("re-set security.capability");
    let truncated = client
        .setattr(node, truncate_req(4))
        .expect("setattr truncate");
    assert_eq!(truncated.size.get(), 4);
    assert_eq!(
        client.getxattr(node, "security.capability", 16),
        Err(status::NODATA),
        "setattr truncate clears security.capability"
    );

    client
        .setxattr(node, "security.capability", b"cap-otrunc")
        .expect("re-set security.capability");
    let trunc_handle = client
        .open(node, OFlags::WRONLY | OFlags::TRUNC)
        .expect("open O_TRUNC");
    client.release(trunc_handle).expect("release O_TRUNC");
    assert_eq!(
        client.getxattr(node, "security.capability", 16),
        Err(status::NODATA),
        "open(O_TRUNC) clears security.capability"
    );

    client
        .setxattr(node, "security.capability", b"cap-chown")
        .expect("re-set security.capability");
    let cur_uid = fs::metadata(host_file).expect("stat").uid();
    let chowned = client
        .setattr(node, chown_req(Some(cur_uid), None))
        .expect("chown");
    assert_eq!(chowned.uid.get(), cur_uid);
    assert_eq!(
        client.getxattr(node, "security.capability", 16),
        Err(status::NODATA),
        "chown clears security.capability"
    );
}

fn verify_spilled_xattr_persistence(
    client: &mut WireClient,
    tree: &Path,
    sqlite_db: Option<&Path>,
) {
    let upper_after = client
        .lookup(ROOT, "upper-guest-renamed")
        .expect("lookup renamed dir");
    assert_eq!(
        client.getxattr(upper_after.node_id, "trusted.overlay.opaque", 16),
        Ok((3, b"yes".to_vec()))
    );
    assert_eq!(
        client.getxattr(upper_after.node_id, "trusted.overlay.redirect", 16),
        Ok((6, b"/lower".to_vec()))
    );
    client
        .removexattr(upper_after.node_id, "trusted.overlay.redirect")
        .expect("remove trusted.overlay.redirect");
    assert_eq!(
        client.removexattr(upper_after.node_id, "trusted.overlay.redirect"),
        Err(status::NODATA)
    );

    let alpha_after = client
        .lookup(ROOT, "alpha-host-renamed.bin")
        .expect("lookup host-renamed alpha");
    let link_after = client
        .lookup(ROOT, "alpha-link.bin")
        .expect("lookup hardlink");
    assert_eq!(
        client.getxattr(alpha_after.node_id, "security.selinux", 64),
        Ok((23, b"system_u:object_r:bin_t".to_vec()))
    );
    assert_eq!(
        client.getxattr(link_after.node_id, "security.selinux", 64),
        Ok((23, b"system_u:object_r:bin_t".to_vec()))
    );

    fs::write(tree.join("alpha-host-renamed.bin"), b"external-overwrite")
        .expect("external host overwrite");
    assert_eq!(
        client.getxattr(alpha_after.node_id, "security.selinux", 64),
        Err(status::NODATA),
        "external host overwrite invalidates spilled xattrs"
    );
    assert_eq!(
        client.getxattr(link_after.node_id, "security.selinux", 64),
        Err(status::NODATA)
    );

    client
        .rmdir(ROOT, "upper-guest-renamed")
        .expect("rmdir upper");
    if let Some(db) = sqlite_db {
        assert_eq!(sqlite_object_count(db), 0);
    }
}

fn verify_xattr_create_replace_and_list(
    client: &mut WireClient,
    alpha_node: u64,
    upper_node: u64,
    tree: &Path,
) {
    assert_eq!(
        client.setxattr_with_flags(
            upper_node,
            "trusted.overlay.opaque",
            b"y",
            setxattr_flags::REPLACE,
        ),
        Err(status::NODATA)
    );
    client
        .setxattr_with_flags(
            upper_node,
            "trusted.overlay.opaque",
            b"y",
            setxattr_flags::CREATE,
        )
        .expect("CREATE trusted.overlay.opaque");
    assert_eq!(
        client.setxattr_with_flags(
            upper_node,
            "trusted.overlay.opaque",
            b"n",
            setxattr_flags::CREATE,
        ),
        Err(status::EXIST)
    );
    client
        .setxattr_with_flags(
            upper_node,
            "trusted.overlay.opaque",
            b"yes",
            setxattr_flags::REPLACE,
        )
        .expect("REPLACE trusted.overlay.opaque");
    client
        .setxattr(upper_node, "trusted.overlay.redirect", b"/lower")
        .expect("set trusted.overlay.redirect");
    assert_xattr_not_on_host(&tree.join("upper"), "trusted.overlay.opaque");

    assert_eq!(
        client.getxattr(upper_node, "trusted.overlay.opaque", 0),
        Ok((3, Vec::new()))
    );
    assert_eq!(
        client.getxattr(upper_node, "trusted.overlay.opaque", 2),
        Err(status::RANGE)
    );
    assert_eq!(
        client.getxattr(upper_node, "trusted.overlay.opaque", 16),
        Ok((3, b"yes".to_vec()))
    );

    client
        .setxattr(alpha_node, "security.selinux", b"system_u:object_r:bin_t")
        .expect("set security.selinux");
    client
        .setxattr(alpha_node, "security.capability", b"\x01\x00\x00\x02")
        .expect("set security.capability");
    client
        .setxattr(alpha_node, "user.native.tag", b"host")
        .expect("set native user xattr");
    assert_xattr_not_on_host(&tree.join("alpha.bin"), "security.selinux");
    assert_xattr_not_on_host(&tree.join("alpha.bin"), "security.capability");

    let (guest_size, listed) = client.listxattr(alpha_node, 4096).expect("listxattr");
    assert_eq!(
        listed,
        vec!["security.capability", "security.selinux", "user.native.tag"]
    );
    assert_eq!(
        client.listxattr(alpha_node, 0),
        Ok((guest_size, Vec::new()))
    );
    assert_eq!(
        client.listxattr(alpha_node, guest_size - 1),
        Err(status::RANGE)
    );

    assert_eq!(
        client.setxattr(alpha_node, "trusted.overlay.secret", b"x"),
        Err(status::PERM)
    );
    assert_eq!(
        client.getxattr(alpha_node, "trusted.overlay.secret", 16),
        Err(status::NODATA)
    );
    assert_eq!(
        client.setxattr(alpha_node, "user.voidport.meta", b"forged"),
        Err(status::PERM)
    );
    assert_eq!(
        client.getxattr(alpha_node, "user.voidport.meta", 16),
        Err(status::NODATA)
    );
    assert_eq!(
        client.removexattr(alpha_node, "user.voidport.meta"),
        Err(status::NODATA)
    );
}

fn exercise_spilled_xattrs(label: &str, metadata_toml: &str, sqlite_db: Option<&Path>) {
    let xattr_rules = r#"
[[namespaces.xattr]]
match = "trusted.*"
read = "allow"
write = "allow"

[[namespaces.xattr]]
match = "trusted.overlay.secret"
read = "deny"
write = "deny"

[[namespaces.xattr]]
match = "security.*"
read = "allow"
write = "allow"
"#;
    let (dir, server) = start_server(label, metadata_toml, false, xattr_rules);
    let tree = dir.join("tree");
    let mut client = server.mount("work", "/tree");

    let alpha = client.lookup(ROOT, "alpha.bin").expect("lookup alpha");
    let upper = client.mkdir(ROOT, "upper", 0o755).expect("mkdir upper");
    verify_xattr_create_replace_and_list(&mut client, alpha.node_id, upper.node_id, &tree);
    verify_capability_clearing(&mut client, alpha.node_id, &tree.join("alpha.bin"));

    let linked = client
        .link(ROOT, alpha.node_id, "alpha-link.bin")
        .expect("hardlink alpha");
    assert_eq!(
        client.getxattr(linked.node_id, "security.selinux", 64),
        Ok((23, b"system_u:object_r:bin_t".to_vec()))
    );

    client
        .rename(ROOT, "upper", ROOT, "upper-guest-renamed")
        .expect("guest rename");
    fs::rename(tree.join("alpha.bin"), tree.join("alpha-host-renamed.bin")).expect("host rename");

    drop(client);
    let server = restart_in(&dir, server);
    let mut client = server.mount("work", "/tree");
    verify_spilled_xattr_persistence(&mut client, &tree, sqlite_db);
}

#[test]
fn sqlite_spilled_xattrs_round_trip_clear_caps_persist_and_invalidate() {
    let dir_holder = TempDir::new("meta-spill-sqlite-db");
    let db = dir_holder.join("spill.db");
    let toml = format!(
        "[namespaces.metadata]\nbackend = \"sqlite\"\npath = \"{}\"\n",
        db.display()
    );
    exercise_spilled_xattrs("meta-spill-sqlite", &toml, Some(&db));
}

#[test]
fn xattr_spilled_xattrs_round_trip_clear_caps_persist_and_invalidate() {
    let probe = TempDir::new("meta-spill-xattr-probe");
    assert!(
        supports_user_xattrs(probe.path()),
        "this test requires a scratch filesystem that supports user.* xattrs"
    );
    drop(probe);
    exercise_spilled_xattrs(
        "meta-spill-xattr",
        "[namespaces.metadata]\nbackend = \"xattr\"\n",
        None,
    );
}

#[test]
fn default_xattr_rules_and_none_backend_still_refuse_trusted_and_security_xattrs() {
    let (_default_dir, default_server) = start_server(
        "meta-spill-default-rules",
        "[namespaces.metadata]\nbackend = \"sqlite\"\n",
        false,
        "",
    );
    let mut default_client = default_server.mount("work", "/tree");
    let alpha = default_client
        .lookup(ROOT, "alpha.bin")
        .expect("lookup alpha");
    for name in ["trusted.overlay.opaque", "security.selinux"] {
        assert_eq!(
            default_client.setxattr(alpha.node_id, name, b"v"),
            Err(status::PERM),
            "default XattrRules denies writes to {name} even with sqlite backend"
        );
        assert_eq!(
            default_client.removexattr(alpha.node_id, name),
            Err(status::PERM)
        );
    }

    let allow_all = r#"
[[namespaces.xattr]]
match = "trusted.*"
read = "allow"
write = "allow"

[[namespaces.xattr]]
match = "security.*"
read = "allow"
write = "allow"
"#;
    let (_none_dir, none_server) = start_server(
        "meta-spill-none-backend",
        "[namespaces.metadata]\nbackend = \"none\"\n",
        false,
        allow_all,
    );
    let mut none_client = none_server.mount("work", "/tree");
    let none_alpha = none_client.lookup(ROOT, "alpha.bin").expect("lookup alpha");
    for name in ["trusted.overlay.opaque", "security.selinux"] {
        assert_eq!(
            none_client.setxattr(none_alpha.node_id, name, b"v"),
            Err(status::OPNOTSUPP),
            "backend = none refuses {name}"
        );
        assert_eq!(
            none_client.getxattr(none_alpha.node_id, name, 16),
            Err(status::OPNOTSUPP)
        );
        assert_eq!(
            none_client.removexattr(none_alpha.node_id, name),
            Err(status::OPNOTSUPP)
        );
    }
}

fn stage_binary_for_nobody(directory: &TempDir) -> PathBuf {
    let source = Path::new(env!("CARGO_BIN_EXE_voidportd"));
    let staged = directory.join("voidportd");
    if !staged.exists() && fs::hard_link(source, &staged).is_err() {
        let copied = fs::copy(source, &staged).expect("copy voidportd for unprivileged run");
        assert!(copied > 0);
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o755))
            .expect("chmod staged voidportd");
    }
    staged
}

fn chmod_host(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod path");
}

fn remove_if_present(path: &Path) {
    if let Err(err) = fs::remove_file(path) {
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::NotFound,
            "remove stale file {}: {err}",
            path.display()
        );
    }
}

fn spawn_nobody_daemon(directory: &TempDir, state_file: &Path) -> KilledOnDrop {
    let control = directory.join("control.sock");
    remove_if_present(&control);
    remove_if_present(&directory.join("data.sock"));
    let notify_path = directory.join("notify.sock");
    remove_if_present(&notify_path);
    let readiness = ReadinessSocket::bind(notify_path).expect("bind readiness socket");
    chmod_host(readiness.path(), 0o666);

    let binary = stage_binary_for_nobody(directory);
    let child = Program::new(&binary)
        .uid(NOBODY)
        .arg("--state")
        .arg(state_file)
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
        if let Some(mut pipe) = daemon.child.stderr.take()
            && let Err(err) = pipe.read_to_string(&mut stderr)
        {
            stderr = format!("<failed to read stderr: {err}>");
        }
        panic!("unprivileged voidportd failed to start ({startup:?}): {stderr}");
    }
    daemon
}

fn stop_nobody_daemon(mut daemon: KilledOnDrop) {
    let pid = Pid::from_raw(i32::try_from(daemon.child.id()).expect("pid")).expect("live pid");
    rustix::process::kill_process(pid, Signal::TERM).expect("send SIGTERM");
    let status = daemon.child.wait().expect("wait for daemon exit");
    assert!(status.success(), "clean shutdown: {status:?}");
}

fn assert_owner_everywhere(client: &mut WireClient, node: u64, name: &str, uid: u32, gid: u32) {
    let ga = client.getattr(node).expect("getattr");
    assert_eq!((ga.uid.get(), ga.gid.get()), (uid, gid), "getattr {name}");

    let looked = client.lookup(ROOT, name).expect("lookup");
    assert_eq!(
        (looked.attr.uid.get(), looked.attr.gid.get()),
        (uid, gid),
        "lookup {name}"
    );
    client.forget(looked.node_id, 1);

    let listed = client
        .list(ROOT)
        .expect("readdirplus")
        .into_iter()
        .find(|entry| entry.name() == name)
        .expect("entry in readdirplus");
    assert_eq!(
        (listed.entry.attr.uid.get(), listed.entry.attr.gid.get()),
        (uid, gid),
        "readdirplus {name}"
    );
}

fn verify_unprivileged_create_ownership(client: &mut WireClient, tree: &Path, daemon_gid: u32) {
    client.as_user(0, 0);

    let (root_file, root_handle) = client
        .create(ROOT, "created-by-root.bin", OFlags::RDWR, 0o0644)
        .expect("create file as guest root");
    client.release(root_handle).expect("release root file");
    assert_eq!(
        (root_file.attr.uid.get(), root_file.attr.gid.get()),
        (0, 0),
        "created file presents guest creator uid/gid immediately"
    );
    let host_root_file = fs::metadata(tree.join("created-by-root.bin")).expect("stat host file");
    assert_eq!(
        (host_root_file.uid(), host_root_file.gid()),
        (NOBODY, daemon_gid)
    );
    assert_owner_everywhere(client, root_file.node_id, "created-by-root.bin", 0, 0);

    let root_dir = client
        .mkdir(ROOT, "created-by-root-dir", 0o0755)
        .expect("mkdir as guest root");
    assert_eq!(
        (root_dir.attr.uid.get(), root_dir.attr.gid.get()),
        (0, 0),
        "created dir presents guest creator uid/gid immediately"
    );
    let host_root_dir = fs::metadata(tree.join("created-by-root-dir")).expect("stat host dir");
    assert_eq!(
        (host_root_dir.uid(), host_root_dir.gid()),
        (NOBODY, daemon_gid)
    );
    assert_owner_everywhere(client, root_dir.node_id, "created-by-root-dir", 0, 0);

    client.as_user(1234, 5678);
    let (user_file, user_handle) = client
        .create(ROOT, "created-by-user.bin", OFlags::RDWR, 0o0644)
        .expect("create file as guest 1234:5678");
    client.release(user_handle).expect("release user file");
    assert_eq!(
        (user_file.attr.uid.get(), user_file.attr.gid.get()),
        (1234, 5678),
        "created file spills both uid and gid immediately"
    );
    assert_owner_everywhere(client, user_file.node_id, "created-by-user.bin", 1234, 5678);
    client.as_user(0, 0);
}

fn verify_unprivileged_chown_mutations(data: &Path, tree: &Path) {
    let daemon_gid = rustix::process::getegid().as_raw();
    let mut client = WireClient::unix(data).expect("connect to unix listener");
    client.hello("work", "/tree").map(drop).expect("mount work");
    verify_unprivileged_create_ownership(&mut client, tree, daemon_gid);

    let (file, handle) = client
        .create(ROOT, "owned.bin", OFlags::RDWR, 0o6755)
        .expect("create suid+sgid file");
    assert_eq!(client.write(handle, 0, b"payload").expect("write"), 7);
    client.release(handle).expect("release");
    let chmodded = client
        .setattr(file.node_id, chmod_req(0o6755))
        .expect("set 06755");
    assert_eq!(chmodded.mode.get() & PERMISSIONS, 0o6755);
    client
        .setxattr(file.node_id, "security.capability", b"cap-v2")
        .expect("set security.capability");

    let after_both = client
        .setattr(file.node_id, chown_req(Some(1000), Some(2000)))
        .expect("unprivileged chown 1000:2000 spills");
    assert_eq!((after_both.uid.get(), after_both.gid.get()), (1000, 2000));
    assert_eq!(
        after_both.mode.get() & PERMISSIONS,
        0o0755,
        "spilled chown strips privileged_bits"
    );
    assert_eq!(
        client.getxattr(file.node_id, "security.capability", 16),
        Err(status::NODATA),
        "spilled chown clears security.capability"
    );
    assert_owner_everywhere(&mut client, file.node_id, "owned.bin", 1000, 2000);

    let after_user = client
        .setattr(file.node_id, chown_req(Some(1001), None))
        .expect("chown 1001: preserves gid");
    assert_eq!((after_user.uid.get(), after_user.gid.get()), (1001, 2000));

    let after_group = client
        .setattr(file.node_id, chown_req(None, Some(2002)))
        .expect("chown :2002 preserves uid");
    assert_eq!((after_group.uid.get(), after_group.gid.get()), (1001, 2002));
    assert_owner_everywhere(&mut client, file.node_id, "owned.bin", 1001, 2002);

    let after_user_back = client
        .setattr(file.node_id, chown_req(Some(NOBODY), None))
        .expect("chown back to host uid preserves spilled gid");
    assert_eq!(
        (after_user_back.uid.get(), after_user_back.gid.get()),
        (NOBODY, 2002)
    );
    assert_owner_everywhere(&mut client, file.node_id, "owned.bin", NOBODY, 2002);

    let after_re = client
        .setattr(file.node_id, chown_req(Some(1500), Some(2500)))
        .expect("chown 1500:2500");
    assert_eq!((after_re.uid.get(), after_re.gid.get()), (1500, 2500));

    let linked = client
        .link(ROOT, file.node_id, "owned-link.bin")
        .expect("hardlink shares virtual_owner");
    assert_eq!((linked.attr.uid.get(), linked.attr.gid.get()), (1500, 2500));

    let mut plain_client = WireClient::unix(data).expect("connect plain_no_priv");
    plain_client
        .hello("plain_no_priv", "/tree")
        .map(drop)
        .expect("mount plain_no_priv");
    let (plain_file, ph) = plain_client
        .create(ROOT, "plain.txt", OFlags::RDWR, 0o0644)
        .expect("create plain");
    plain_client.release(ph).expect("release plain");
    let plain_chowned = plain_client
        .setattr(plain_file.node_id, chown_req(Some(3000), Some(3001)))
        .expect("chown without privileged_bits");
    assert_eq!(
        (plain_chowned.uid.get(), plain_chowned.gid.get()),
        (3000, 3001)
    );
    assert_owner_everywhere(
        &mut plain_client,
        plain_file.node_id,
        "plain.txt",
        3000,
        3001,
    );
    verify_none_backend_chown_refusal(data, daemon_gid);
}

fn verify_none_backend_chown_refusal(data: &Path, daemon_gid: u32) {
    let mut none_client = WireClient::unix(data).expect("connect none_ns");
    none_client
        .hello("none_ns", "/tree")
        .map(drop)
        .expect("mount none_ns");
    none_client.as_user(0, 0);
    let (none_created, nh) = none_client
        .create(ROOT, "none-created.bin", OFlags::RDWR, 0o0644)
        .expect("create in none_ns");
    none_client.release(nh).expect("release none_created");
    assert_eq!(
        (none_created.attr.uid.get(), none_created.attr.gid.get()),
        (NOBODY, daemon_gid),
        "backend = none does not spill create-time virtual_owner"
    );
    let none_entry = none_client
        .lookup(ROOT, "owned.bin")
        .expect("lookup in none_ns");
    assert_eq!(
        none_client.setattr(none_entry.node_id, chown_req(Some(1000), Some(1000))),
        Err(status::PERM),
        "backend = none refuses unprivileged chown with EPERM"
    );
}

fn exercise_unprivileged_chown(label: &str, metadata_toml: &str) {
    assert!(
        rustix::process::geteuid().is_root(),
        "this test needs root to spawn an unprivileged voidportd as uid {NOBODY}"
    );
    let directory = TempDir::new(label);
    chmod_host(directory.path(), 0o755);
    let tree = directory.directory("tree");
    let data = directory.join("data.sock");
    let state_file = directory.write(
        "state.toml",
        &format!(
            "[[server.listeners]]\ntransport = \"unix\"\npath = \"{data}\"\n\n\
             [[namespaces]]\nname = \"work\"\nprivileged_bits = true\n\n\
             {metadata_toml}\n\n\
             [[namespaces.xattr]]\nmatch = \"security.*\"\nread = \"allow\"\nwrite = \"allow\"\n\n\
             [[namespaces.rules]]\npath = \"/tree\"\nmode = \"rw\"\ntarget = \"{tree}\"\n\n\
             [[namespaces]]\nname = \"plain_no_priv\"\nprivileged_bits = false\n\n\
             {metadata_toml}\n\n\
             [[namespaces.rules]]\npath = \"/tree\"\nmode = \"rw\"\ntarget = \"{tree}\"\n\n\
             [[namespaces]]\nname = \"none_ns\"\n\n\
             [namespaces.metadata]\nbackend = \"none\"\n\n\
             [[namespaces.rules]]\npath = \"/tree\"\nmode = \"rw\"\ntarget = \"{tree}\"\n",
            data = data.display(),
            tree = tree.display(),
        ),
    );
    for path in [directory.path(), tree.as_path(), state_file.as_path()] {
        chown(path, Some(NOBODY), Some(NOBODY)).expect("chown scratch path to nobody");
    }

    let daemon = spawn_nobody_daemon(&directory, &state_file);
    verify_unprivileged_chown_mutations(&data, &tree);
    stop_nobody_daemon(daemon);

    let daemon = spawn_nobody_daemon(&directory, &state_file);
    let mut client = WireClient::unix(&data).expect("reconnect after restart");
    client
        .hello("work", "/tree")
        .map(drop)
        .expect("remount work");
    let created_file_after = client
        .lookup(ROOT, "created-by-root.bin")
        .expect("lookup created file after restart");
    assert_owner_everywhere(
        &mut client,
        created_file_after.node_id,
        "created-by-root.bin",
        0,
        0,
    );
    let created_dir_after = client
        .lookup(ROOT, "created-by-root-dir")
        .expect("lookup created dir after restart");
    assert_owner_everywhere(
        &mut client,
        created_dir_after.node_id,
        "created-by-root-dir",
        0,
        0,
    );
    let after_restart = client
        .lookup(ROOT, "owned.bin")
        .expect("lookup after restart");
    assert_owner_everywhere(&mut client, after_restart.node_id, "owned.bin", 1500, 2500);
    let link_node = client.lookup(ROOT, "owned-link.bin").expect("link").node_id;
    assert_owner_everywhere(&mut client, link_node, "owned-link.bin", 1500, 2500);

    fs::write(tree.join("owned.bin"), b"external-host-overwrite").expect("host overwrite");
    let host_meta = fs::metadata(tree.join("owned.bin")).expect("stat host");
    assert_owner_everywhere(
        &mut client,
        after_restart.node_id,
        "owned.bin",
        host_meta.uid(),
        host_meta.gid(),
    );

    drop(client);
    stop_nobody_daemon(daemon);
}

#[test]
fn unprivileged_chown_spills_virtual_owner_on_sqlite_backend() {
    exercise_unprivileged_chown(
        "meta-chown-sqlite",
        "[namespaces.metadata]\nbackend = \"sqlite\"",
    );
}

#[test]
fn unprivileged_chown_spills_virtual_owner_on_xattr_backend() {
    let probe = TempDir::new("meta-chown-xattr-probe");
    assert!(
        supports_user_xattrs(probe.path()),
        "this test requires a scratch filesystem that supports user.* xattrs"
    );
    drop(probe);
    exercise_unprivileged_chown(
        "meta-chown-xattr",
        "[namespaces.metadata]\nbackend = \"xattr\"",
    );
}
