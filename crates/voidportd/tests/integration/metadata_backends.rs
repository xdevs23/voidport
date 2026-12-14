// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

use voidport_test_server as support;

use std::fs;
use std::os::fd::AsFd as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use rustix::fs::{OFlags, fgetxattr};
use support::Dial as _;
use support::TempDir;
use support::fixture::supports_user_xattrs;
use support::wire::{ROOT, WireClient, setattr_request, status};
use voidport_control::{
    MetadataSpec, NamespaceName, NamespaceSpec, Reply, Request, Rule, ShareMode,
};
use voidport_proto::ops::node::{SetattrRequest, setattr_valid};
use voidport_state::{Environment, StateDocument, load};
use voidport_test_support::{RunningServer, daemon_config};
use zerocopy::byteorder::little_endian::U32;

const PERMISSIONS: u32 = 0o7777;

fn chmod(mode: u32) -> SetattrRequest {
    SetattrRequest {
        mode: U32::new(mode),
        ..setattr_request(setattr_valid::MODE)
    }
}

fn presented(client: &mut WireClient, name: &str) -> u32 {
    client
        .lookup(ROOT, name)
        .expect("entry resolves")
        .attr
        .mode
        .get()
        & PERMISSIONS
}

fn host_mode(path: &Path) -> u32 {
    fs::metadata(path).expect("host path exists").mode() & PERMISSIONS
}

fn sqlite_object_count(db_path: &Path) -> i64 {
    let conn = rusqlite::Connection::open(db_path).expect("open metadata sqlite db");
    conn.query_row("SELECT COUNT(*) FROM objects", [], |row| row.get(0))
        .expect("count objects rows")
}

fn start_with_metadata(label: &str, metadata_toml: &str) -> (TempDir, RunningServer) {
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
privileged_bits = true

{metadata_toml}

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

#[test]
fn sqlite_backend_persists_invalidates_shares_hardlinks_survives_renames_and_cleans_unlink() {
    let dir_holder = TempDir::new("meta-sqlite-external");
    let custom_db = dir_holder.join("custom-work.db");
    let metadata_toml = format!(
        "[namespaces.metadata]\nbackend = \"sqlite\"\npath = \"{}\"\n",
        custom_db.display()
    );
    let (dir, server) = start_with_metadata("meta-sqlite-e2e", &metadata_toml);
    let tree = dir.join("tree");

    let mut client = server.mount("work", "/tree");

    let alpha = client.lookup(ROOT, "alpha.bin").expect("lookup alpha");
    let settled = client
        .setattr(alpha.node_id, chmod(0o6755))
        .expect("chmod setuid+setgid");
    assert_eq!(settled.mode.get() & PERMISSIONS, 0o6755);
    assert_eq!(host_mode(&tree.join("alpha.bin")), 0o0755);

    let (ro_file, ro_handle) = client
        .create(ROOT, "readonly.txt", OFlags::RDWR, 0o0444)
        .expect("create 0444");
    assert_eq!(client.write(ro_handle, 0, b"hello").expect("write 0444"), 5);
    client.release(ro_handle).expect("release");
    assert_eq!(ro_file.attr.mode.get() & PERMISSIONS, 0o0444);
    assert_eq!(host_mode(&tree.join("readonly.txt")), 0o0644);

    let locked_dir = client.mkdir(ROOT, "locked", 0o0555).expect("mkdir 0555");
    assert_eq!(locked_dir.attr.mode.get() & PERMISSIONS, 0o0555);
    assert_eq!(host_mode(&tree.join("locked")), 0o0755);

    let linked = client
        .link(ROOT, alpha.node_id, "alpha-link.bin")
        .expect("hardlink alpha");
    assert_eq!(linked.attr.mode.get() & PERMISSIONS, 0o6755);
    assert_eq!(presented(&mut client, "alpha-link.bin"), 0o6755);

    client
        .rename(ROOT, "readonly.txt", ROOT, "readonly-moved.txt")
        .expect("guest rename");
    fs::rename(tree.join("alpha.bin"), tree.join("alpha-host-moved.bin")).expect("host rename");

    drop(client);
    let server = restart_in(&dir, server);
    let mut client = server.mount("work", "/tree");

    assert_eq!(presented(&mut client, "alpha-host-moved.bin"), 0o6755);
    assert_eq!(presented(&mut client, "alpha-link.bin"), 0o6755);
    assert_eq!(presented(&mut client, "readonly-moved.txt"), 0o0444);
    assert_eq!(presented(&mut client, "locked"), 0o0555);
    assert_eq!(sqlite_object_count(&custom_db), 3);

    fs::write(
        tree.join("alpha-host-moved.bin"),
        b"external-overwrite-longer",
    )
    .expect("external host overwrite");
    assert_eq!(presented(&mut client, "alpha-host-moved.bin"), 0o0755);
    assert_eq!(presented(&mut client, "alpha-link.bin"), 0o0755);
    assert_eq!(sqlite_object_count(&custom_db), 2);

    let (victim, vh) = client
        .create(ROOT, "victim.bin", OFlags::RDWR, 0o4755)
        .expect("create victim");
    client.release(vh).expect("release victim");
    assert_eq!(victim.attr.mode.get() & PERMISSIONS, 0o4755);
    assert_eq!(sqlite_object_count(&custom_db), 3);

    let (repl, rh) = client
        .create(ROOT, "repl.bin", OFlags::RDWR, 0o0644)
        .expect("create repl");
    client.release(rh).expect("release repl");
    assert_eq!(repl.attr.mode.get() & PERMISSIONS, 0o0644);
    client
        .rename(ROOT, "repl.bin", ROOT, "victim.bin")
        .expect("overwrite rename removes victim row");
    assert_eq!(sqlite_object_count(&custom_db), 2);

    client
        .unlink(ROOT, "readonly-moved.txt")
        .expect("unlink readonly");
    client.rmdir(ROOT, "locked").expect("rmdir locked");
    assert_eq!(sqlite_object_count(&custom_db), 0);

    let mut control = server.connect();
    control.apply(&Request::NamespaceDelete {
        name: NamespaceName::new("work").expect("valid name"),
    });
    assert!(
        custom_db.exists(),
        "user-specified explicit sqlite path is not deleted on namespace deletion"
    );
}

#[test]
fn xattr_backend_stores_hides_and_survives_host_rename() {
    let probe = TempDir::new("meta-xattr-probe");
    if !supports_user_xattrs(probe.path()) {
        return;
    }
    drop(probe);

    let (dir, server) = start_with_metadata(
        "meta-xattr-e2e",
        "[namespaces.metadata]\nbackend = \"xattr\"\n",
    );
    let tree = dir.join("tree");
    let mut client = server.mount("work", "/tree");

    let alpha = client.lookup(ROOT, "alpha.bin").expect("lookup alpha");
    let settled = client
        .setattr(alpha.node_id, chmod(0o4755))
        .expect("chmod 04755 on xattr backend");
    assert_eq!(settled.mode.get() & PERMISSIONS, 0o4755);
    assert_eq!(host_mode(&tree.join("alpha.bin")), 0o0755);

    let host_fd = fs::File::open(tree.join("alpha.bin")).expect("open host file");
    let mut xattr_buf = [0u8; 256];
    let xattr_len = fgetxattr(host_fd.as_fd(), c"user.voidport.meta", &mut xattr_buf)
        .expect("xattr backend stores metadata in user.voidport.meta");
    assert!(xattr_len > 0);

    client
        .setxattr(alpha.node_id, "user.app.tag", b"ok")
        .expect("normal user xattr works");
    let (_, listed) = client.listxattr(alpha.node_id, 4096).expect("listxattr");
    assert!(listed.iter().any(|n| n == "user.app.tag"));
    assert!(
        !listed.iter().any(|n| n.starts_with("user.voidport.")),
        "user.voidport.meta is hidden from guest listxattr: {listed:?}"
    );
    assert_eq!(
        client.getxattr(alpha.node_id, "user.voidport.meta", 1024),
        Err(-libc::ENODATA)
    );
    assert_eq!(
        client.setxattr(alpha.node_id, "user.voidport.meta", b"forged"),
        Err(-libc::EPERM)
    );
    assert_eq!(
        client.removexattr(alpha.node_id, "user.voidport.meta"),
        Err(-libc::ENODATA)
    );

    let (ro_file, ro_h) = client
        .create(ROOT, "ro.bin", OFlags::RDWR, 0o0444)
        .expect("create 0444");
    client.release(ro_h).expect("release");
    assert_eq!(ro_file.attr.mode.get() & PERMISSIONS, 0o0444);
    assert_eq!(host_mode(&tree.join("ro.bin")), 0o0644);

    assert_eq!(
        client.mknod(ROOT, "bad.fifo", 0o010_000 | 0o4644),
        Err(status::PERM)
    );
    assert!(
        !tree.join("bad.fifo").exists(),
        "refused setuid fifo is not created on host"
    );

    fs::rename(tree.join("alpha.bin"), tree.join("alpha-renamed.bin")).expect("host rename");
    fs::rename(tree.join("ro.bin"), tree.join("ro-renamed.bin")).expect("host rename");

    drop(client);
    let server = restart_in(&dir, server);
    let mut client = server.mount("work", "/tree");
    assert_eq!(presented(&mut client, "alpha-renamed.bin"), 0o4755);
    assert_eq!(presented(&mut client, "ro-renamed.bin"), 0o0444);

    fs::write(tree.join("alpha-renamed.bin"), b"host-changed-content").expect("host overwrite");
    assert_eq!(presented(&mut client, "alpha-renamed.bin"), 0o0755);
}

#[test]
fn none_backend_rejects_privileged_bits_and_serves_normal_io() {
    let (dir, server) = start_with_metadata(
        "meta-none-e2e",
        "[namespaces.metadata]\nbackend = \"none\"\n",
    );
    let tree = dir.join("tree");
    assert!(
        !dir.join("meta").exists(),
        "none backend creates no metadata directory"
    );

    let mut client = server.mount("work", "/tree");
    let alpha = client.lookup(ROOT, "alpha.bin").expect("lookup alpha");

    assert_eq!(
        client.setattr(alpha.node_id, chmod(0o4755)),
        Err(-libc::EOPNOTSUPP)
    );
    assert_eq!(
        client.create(ROOT, "suid.bin", OFlags::RDWR, 0o4755),
        Err(-libc::EOPNOTSUPP)
    );
    assert!(!tree.join("suid.bin").exists());
    assert_eq!(
        client.mkdir(ROOT, "sgid.dir", 0o2755),
        Err(-libc::EOPNOTSUPP)
    );
    assert!(!tree.join("sgid.dir").exists());

    let (created, handle) = client
        .create(ROOT, "plain.txt", OFlags::RDWR, 0o0644)
        .expect("plain create succeeds");
    assert_eq!(client.write(handle, 0, b"payload").expect("write"), 7);
    assert_eq!(client.read(handle, 0, 16).expect("read"), b"payload");
    client.release(handle).expect("release");

    let settled = client
        .setattr(created.node_id, chmod(0o0750))
        .expect("plain chmod succeeds");
    assert_eq!(settled.mode.get() & PERMISSIONS, 0o0750);
    assert_eq!(host_mode(&tree.join("plain.txt")), 0o0750);
    assert!(!dir.join("meta").exists());
}

#[test]
fn invalid_metadata_configs_are_rejected_at_load_and_control_mutation() {
    assert!(
        StateDocument::from_toml(
            "[[namespaces]]\nname = \"a\"\n[namespaces.metadata]\nbackend = \"xattr\"\npath = \"/tmp/x.db\"\n"
        )
        .is_err(),
        "xattr backend rejects path"
    );
    assert!(
        StateDocument::from_toml(
            "[[namespaces]]\nname = \"a\"\n[namespaces.metadata]\nbackend = \"none\"\npath = \"/tmp/x.db\"\n"
        )
        .is_err(),
        "none backend rejects path"
    );
    assert!(
        StateDocument::from_toml(
            "[[namespaces]]\nname = \"a\"\n[namespaces.metadata]\nbackend = \"bogus\"\n"
        )
        .is_err(),
        "unknown backend name is rejected"
    );

    let dir = TempDir::new("meta-invalid-load");
    let empty_path_file = dir.write(
        "empty.toml",
        "[[namespaces]]\nname = \"a\"\n[namespaces.metadata]\nbackend = \"sqlite\"\npath = \"\"\n",
    );
    assert!(
        load(
            &empty_path_file,
            &Environment::for_state_file(&empty_path_file)
        )
        .is_err(),
        "empty sqlite path is rejected at load"
    );

    let shared_db = dir.join("shared.db");
    let shared_file = dir.write(
        "shared.toml",
        &format!(
            "[[namespaces]]\nname = \"a\"\n[namespaces.metadata]\nbackend = \"sqlite\"\npath = \"{db}\"\n\
             [[namespaces]]\nname = \"b\"\n[namespaces.metadata]\nbackend = \"sqlite\"\npath = \"{db}\"\n",
            db = shared_db.display()
        ),
    );
    assert!(
        load(&shared_file, &Environment::for_state_file(&shared_file)).is_err(),
        "two namespaces sharing one sqlite path are rejected at load"
    );

    let (srv_dir, server) = start_with_metadata(
        "meta-control-validation",
        "[namespaces.metadata]\nbackend = \"sqlite\"\n",
    );
    let mut control = server.connect();
    let existing_default = srv_dir.join("meta/work.db");

    let make_ns = |name: &str, metadata: MetadataSpec| NamespaceSpec {
        name: NamespaceName::new(name).expect("name"),
        metadata,
        ..NamespaceSpec::new(NamespaceName::new(name).expect("name"))
    };

    drop(control.expect_error(&Request::NamespaceCreate {
        namespace: make_ns(
            "bad-empty",
            MetadataSpec::Sqlite {
                path: Some(String::new()),
            },
        ),
    }));

    drop(control.expect_error(&Request::NamespaceCreate {
        namespace: make_ns(
            "bad-dup",
            MetadataSpec::Sqlite {
                path: Some(existing_default.to_string_lossy().into_owned()),
            },
        ),
    }));

    let extra_tree = srv_dir.directory("extra");
    control.apply(&Request::NamespaceCreate {
        namespace: make_ns("ephemeral", MetadataSpec::None {}),
    });
    let shown = control.expect_ok(&Request::NamespaceShow {
        name: NamespaceName::new("ephemeral").expect("name"),
    });
    assert!(matches!(
        shown,
        Reply::Namespace { namespace } if namespace.metadata == MetadataSpec::None {}
    ));
    control.apply(&Request::RuleAdd {
        namespace: NamespaceName::new("ephemeral").expect("name"),
        rule: Rule::new("/tree", ShareMode::Rw).with_target(extra_tree.to_string_lossy()),
    });

    let mut eph_client = server.mount("ephemeral", "/tree");
    assert_eq!(
        eph_client.create(ROOT, "suid.bin", OFlags::RDWR, 0o4755),
        Err(-libc::EOPNOTSUPP)
    );
}

#[test]
fn startup_orphan_scrub_removes_dead_rows_and_keeps_live_rows() {
    let (dir, server) = start_with_metadata(
        "meta-startup-scrub",
        "[namespaces.metadata]\nbackend = \"sqlite\"\n",
    );
    let tree = dir.join("tree");
    let db_path = dir.join("meta/work.db");
    let mut client = server.mount("work", "/tree");

    let (live, lh) = client
        .create(ROOT, "live.bin", OFlags::RDWR, 0o4755)
        .expect("create live.bin");
    client.release(lh).expect("release live");
    assert_eq!(live.attr.mode.get() & PERMISSIONS, 0o4755);

    let (dead, dh) = client
        .create(ROOT, "dead.bin", OFlags::RDWR, 0o4755)
        .expect("create dead.bin");
    client.release(dh).expect("release dead");
    assert_eq!(dead.attr.mode.get() & PERMISSIONS, 0o4755);
    assert_eq!(sqlite_object_count(&db_path), 2);

    drop(client);
    let mut server = server;
    server.stop();
    drop(server);

    fs::remove_file(tree.join("dead.bin")).expect("externally delete dead.bin");
    assert_eq!(sqlite_object_count(&db_path), 2);

    let config = daemon_config(&dir.join("state.toml"));
    let server = RunningServer::start(&config, &dir).expect("server restarts");
    server.until(&mut || sqlite_object_count(&db_path) == 1);

    let mut client = server.mount("work", "/tree");
    assert_eq!(presented(&mut client, "live.bin"), 0o4755);
    assert_eq!(sqlite_object_count(&db_path), 1);
}

#[test]
fn legacy_user_voidport_mode_xattr_fallback_works_on_sqlite_and_clears_on_chmod() {
    let probe = TempDir::new("meta-legacy-mode-probe");
    if !supports_user_xattrs(probe.path()) {
        return;
    }
    drop(probe);

    let (dir, server) = start_with_metadata(
        "meta-legacy-mode-sqlite",
        "[namespaces.metadata]\nbackend = \"sqlite\"\n",
    );
    let legacy_file = dir.join("tree/legacy-ro.txt");
    fs::write(&legacy_file, b"legacy").expect("write legacy file");
    let host_fd = fs::File::open(&legacy_file).expect("open legacy file");
    rustix::fs::fchmod(host_fd.as_fd(), rustix::fs::Mode::from_bits_truncate(0o644))
        .expect("chmod 0644");
    rustix::fs::fsetxattr(
        host_fd.as_fd(),
        c"user.voidport.mode",
        b"0444",
        rustix::fs::XattrFlags::empty(),
    )
    .expect("set legacy user.voidport.mode");
    drop(host_fd);

    let mut client = server.mount("work", "/tree");
    assert_eq!(presented(&mut client, "legacy-ro.txt"), 0o0444);
    let entry = client.lookup(ROOT, "legacy-ro.txt").expect("lookup legacy");
    assert_eq!(
        client.getattr(entry.node_id).expect("getattr").mode.get() & PERMISSIONS,
        0o0444
    );

    let updated = client
        .setattr(entry.node_id, chmod(0o0644))
        .expect("chmod 0644 clears legacy mode");
    assert_eq!(updated.mode.get() & PERMISSIONS, 0o0644);
    assert_eq!(presented(&mut client, "legacy-ro.txt"), 0o0644);
}
