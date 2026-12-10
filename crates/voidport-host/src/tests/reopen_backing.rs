// SPDX-License-Identifier: AGPL-3.0-only

use std::fs;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use rustix::fs::{
    AtFlags, CWD, FileType, Mode, OFlags, Timespec as RustixTimespec, Timestamps, mknodat, openat,
    utimensat,
};
use rustix::io::Errno;
use tempfile::TempDir;
use voidport_rules::{EffectiveMode, NamespacePath, RuleSpec, RuleTable, ShareMode};

use super::TestResult;
use crate::attr::HostAttr;
use crate::direct::{FileOffset, pread};
use crate::open::{Grafts, ImmutableFingerprint, PIN_FLAGS, ReopenPolicy, reopen_backing};

fn pin(path: &Path) -> Result<OwnedFd, Errno> {
    openat(CWD, path, PIN_FLAGS, Mode::empty())
}

fn nspath(raw: &str) -> Result<NamespacePath, Box<dyn std::error::Error>> {
    Ok(NamespacePath::parse(raw)?)
}

fn path_str(path: &Path) -> Result<&str, Box<dyn std::error::Error>> {
    path.to_str().ok_or_else(|| "non-UTF-8 test path".into())
}

fn set_mtime(path: &Path, sec: i64, nsec: u32) -> Result<(), Errno> {
    let ts = RustixTimespec {
        tv_sec: sec,
        tv_nsec: i64::from(nsec),
    };
    utimensat(
        CWD,
        path,
        &Timestamps {
            last_access: ts,
            last_modification: ts,
        },
        AtFlags::SYMLINK_NOFOLLOW,
    )
}

#[test]
fn reopen_backing_immutable_rebind_accepts_identical_fingerprint() -> TestResult {
    let dir = TempDir::new()?;
    let store = dir.path().join("store");
    fs::create_dir(&store)?;
    let file = store.join("pkg.so");
    fs::write(&file, b"immutable-payload-1234")?;
    set_mtime(&file, 1_700_000_000, 123_456)?;

    let table = RuleTable::build([
        RuleSpec::new("/store", ShareMode::Immutable).with_target(path_str(&store)?)
    ])?;
    let grafts = Grafts::pin(&table)?;
    let path = nspath("/store/pkg.so")?;

    let initial_attr = HostAttr::of_host_path(&file)?;
    let initial_id = initial_attr.node_identity();
    let fp = ImmutableFingerprint::from_attr(&initial_attr);

    let dedup = store.join(".links-target");
    fs::write(&dedup, b"immutable-payload-1234")?;
    fs::set_permissions(&dedup, fs::Permissions::from_mode(fp.perm_mode))?;
    set_mtime(&dedup, fp.mtime_sec, fp.mtime_nsec)?;
    let staged = store.join("pkg.so.tmp");
    fs::hard_link(&dedup, &staged)?;
    fs::rename(&staged, &file)?;

    let replaced_id = HostAttr::of_host_path(&file)?.node_identity();
    assert_ne!(initial_id.inode, replaced_id.inode);
    assert_eq!(
        reopen_backing(
            &table,
            &grafts,
            &path,
            OFlags::RDONLY,
            &initial_id,
            ReopenPolicy::Strict
        )
        .err(),
        Some(Errno::STALE)
    );

    let rebound = reopen_backing(
        &table,
        &grafts,
        &path,
        OFlags::RDONLY,
        &initial_id,
        ReopenPolicy::ImmutableRebind(fp),
    )?;
    assert!(rebound.rebound);
    assert_eq!(rebound.identity, replaced_id);
    assert_eq!(rebound.mode, EffectiveMode::Immutable);
    let mut buf = [0u8; 32];
    let n = pread(rebound.fd.as_fd(), &mut buf, FileOffset::ZERO)?;
    assert_eq!(&buf[..n], b"immutable-payload-1234");
    Ok(())
}

#[test]
fn reopen_backing_immutable_rebind_rejects_mtime_size_and_kind_mismatch() -> TestResult {
    let dir = TempDir::new()?;
    let store = dir.path().join("store");
    fs::create_dir(&store)?;
    let file = store.join("pkg.so");
    fs::write(&file, b"immutable-payload-1234")?;
    set_mtime(&file, 1_700_000_000, 123_456)?;

    let table = RuleTable::build([
        RuleSpec::new("/store", ShareMode::Immutable).with_target(path_str(&store)?)
    ])?;
    let grafts = Grafts::pin(&table)?;
    let path = nspath("/store/pkg.so")?;
    let initial_attr = HostAttr::of_host_path(&file)?;
    let initial_id = initial_attr.node_identity();
    let fp = ImmutableFingerprint::from_attr(&initial_attr);
    let policy = ReopenPolicy::ImmutableRebind(fp);

    let diff_mtime = store.join("diff-mtime");
    fs::write(&diff_mtime, b"immutable-payload-1234")?;
    fs::set_permissions(&diff_mtime, fs::Permissions::from_mode(fp.perm_mode))?;
    set_mtime(&diff_mtime, fp.mtime_sec + 1, fp.mtime_nsec)?;
    fs::rename(&diff_mtime, &file)?;
    assert_eq!(
        reopen_backing(&table, &grafts, &path, OFlags::RDONLY, &initial_id, policy).err(),
        Some(Errno::STALE)
    );

    let diff_size = store.join("diff-size");
    fs::write(&diff_size, b"short")?;
    set_mtime(&diff_size, fp.mtime_sec, fp.mtime_nsec)?;
    fs::rename(&diff_size, &file)?;
    assert_eq!(
        reopen_backing(&table, &grafts, &path, OFlags::RDONLY, &initial_id, policy).err(),
        Some(Errno::STALE)
    );

    fs::remove_file(&file)?;
    fs::create_dir(&file)?;
    assert_eq!(
        reopen_backing(&table, &grafts, &path, OFlags::RDONLY, &initial_id, policy).err(),
        Some(Errno::STALE)
    );
    Ok(())
}

#[test]
fn reopen_backing_enforces_live_rule_transitions() -> TestResult {
    let dir = TempDir::new()?;
    let store = dir.path().join("store");
    fs::create_dir(&store)?;
    let file = store.join("pkg.so");
    fs::write(&file, b"immutable-payload-1234")?;
    let initial_attr = HostAttr::of_host_path(&file)?;
    let initial_id = initial_attr.node_identity();
    let fp = ImmutableFingerprint::from_attr(&initial_attr);

    let store_str = path_str(&store)?;
    let ro_table =
        RuleTable::build([RuleSpec::new("/store", ShareMode::Ro).with_target(store_str)])?;
    let grafts = Grafts::pin(&ro_table)?;
    let path = nspath("/store/pkg.so")?;

    assert_eq!(
        reopen_backing(
            &ro_table,
            &grafts,
            &path,
            OFlags::RDWR,
            &initial_id,
            ReopenPolicy::Strict
        )
        .err(),
        Some(Errno::ROFS)
    );
    assert!(
        reopen_backing(
            &ro_table,
            &grafts,
            &path,
            OFlags::RDONLY,
            &initial_id,
            ReopenPolicy::Strict
        )
        .is_ok()
    );

    let replacement = store.join("replacement");
    fs::write(&replacement, b"immutable-payload-1234")?;
    set_mtime(&replacement, fp.mtime_sec, fp.mtime_nsec)?;
    fs::rename(&replacement, &file)?;
    let live_id = HostAttr::of_host_path(&file)?.node_identity();
    assert_eq!(
        reopen_backing(
            &ro_table,
            &grafts,
            &path,
            OFlags::RDONLY,
            &initial_id,
            ReopenPolicy::ImmutableRebind(fp),
        )
        .err(),
        Some(Errno::STALE)
    );

    let hidden_table = RuleTable::build([
        RuleSpec::new("/store", ShareMode::Rw).with_target(store_str),
        RuleSpec::new("/store/pkg.so", ShareMode::Hidden),
    ])?;
    assert_eq!(
        reopen_backing(
            &hidden_table,
            &grafts,
            &path,
            OFlags::RDONLY,
            &live_id,
            ReopenPolicy::Strict
        )
        .err(),
        Some(Errno::STALE)
    );
    Ok(())
}

#[test]
fn reopen_backing_rejects_special_host_nodes_unless_o_path() -> TestResult {
    let dir = TempDir::new()?;
    let store = dir.path().join("store");
    fs::create_dir(&store)?;
    let store_fd = pin(&store)?;
    mknodat(
        store_fd.as_fd(),
        "pipe",
        FileType::Fifo,
        Mode::from_bits_truncate(0o600),
        0,
    )?;
    let table =
        RuleTable::build([RuleSpec::new("/store", ShareMode::Ro).with_target(path_str(&store)?)])?;
    let grafts = Grafts::pin(&table)?;
    let fifo_id = HostAttr::of_host_path(&store.join("pipe"))?.node_identity();
    let fifo_path = nspath("/store/pipe")?;
    assert_eq!(
        reopen_backing(
            &table,
            &grafts,
            &fifo_path,
            OFlags::RDONLY,
            &fifo_id,
            ReopenPolicy::Strict
        )
        .err(),
        Some(Errno::NXIO)
    );
    assert!(
        reopen_backing(
            &table,
            &grafts,
            &fifo_path,
            OFlags::PATH,
            &fifo_id,
            ReopenPolicy::Strict
        )
        .is_ok()
    );
    Ok(())
}
