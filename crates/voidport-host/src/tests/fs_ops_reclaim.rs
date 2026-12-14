// SPDX-License-Identifier: AGPL-3.0-only

use std::fs;
use std::io;
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;

use rustix::fs::{AtFlags, CWD, FileType, Mode, RenameFlags, Timespec, Timestamps, openat};
use tempfile::TempDir;

use super::TestResult;
use crate::attr::HostAttr;
use crate::fs_ops::{
    AtomicWriteError, chmod_fd, chown_fd, fstatfs, fstatvfs, getrandom_bytes,
    is_immutable_or_append_only, linkat_fd, mkdirat, mknodat, readlink_fd, renameat_with,
    symlinkat, unlinkat, utimens_fd, write_and_rename,
};
use crate::open::PIN_FLAGS;
use crate::reclaim::trim_heap;

#[test]
fn fs_ops_mutations_stat_random_and_reclaim() -> TestResult {
    let dir = TempDir::new()?;
    let dir_fd = openat(CWD, dir.path(), PIN_FLAGS, Mode::empty())?;

    mkdirat(dir_fd.as_fd(), "sub", Mode::from_bits_truncate(0o755))?;
    assert!(dir.path().join("sub").is_dir());

    mknodat(
        dir_fd.as_fd(),
        "pipe",
        FileType::Fifo,
        Mode::from_bits_truncate(0o600),
        0,
    )?;
    symlinkat(b"target-value".as_slice(), dir_fd.as_fd(), "sym")?;
    let sym_fd = openat(dir_fd.as_fd(), "sym", PIN_FLAGS, Mode::empty())?;
    assert_eq!(readlink_fd(sym_fd.as_fd())?, b"target-value");

    let file_path = dir.path().join("origin");
    fs::write(&file_path, b"hello")?;
    let file_fd = openat(CWD, &file_path, PIN_FLAGS, Mode::empty())?;

    linkat_fd(file_fd.as_fd(), dir_fd.as_fd(), "hard")?;
    assert_eq!(HostAttr::of(file_fd.as_fd())?.link_count(), 2);

    chmod_fd(file_fd.as_fd(), Mode::from_bits_truncate(0o640))?;
    assert_eq!(HostAttr::of(file_fd.as_fd())?.host_mode() & 0o777, 0o640);

    let owner = HostAttr::of(file_fd.as_fd())?.owner();
    chown_fd(file_fd.as_fd(), Some(owner.uid), Some(owner.gid))?;
    assert!(!is_immutable_or_append_only(file_fd.as_fd())?);
    assert!(!is_immutable_or_append_only(dir_fd.as_fd())?);
    assert!(!is_immutable_or_append_only(sym_fd.as_fd())?);

    let stamp = Timespec {
        tv_sec: 1_700_000_123,
        tv_nsec: 456_789,
    };
    utimens_fd(
        file_fd.as_fd(),
        &Timestamps {
            last_access: stamp,
            last_modification: stamp,
        },
    )?;
    assert_eq!(
        HostAttr::of(file_fd.as_fd())?.mtime(),
        (1_700_000_123, 456_789)
    );

    renameat_with(
        dir_fd.as_fd(),
        "hard",
        dir_fd.as_fd(),
        "moved",
        RenameFlags::NOREPLACE,
    )?;
    assert!(dir.path().join("moved").exists());
    unlinkat(dir_fd.as_fd(), "moved", AtFlags::empty())?;
    unlinkat(dir_fd.as_fd(), "pipe", AtFlags::empty())?;
    unlinkat(dir_fd.as_fd(), "sym", AtFlags::empty())?;
    unlinkat(dir_fd.as_fd(), "sub", AtFlags::REMOVEDIR)?;

    let fs_stat = fstatfs(dir_fd.as_fd())?;
    assert!(fs_stat.f_bsize > 0);
    let vfs_stat = fstatvfs(dir_fd.as_fd())?;
    assert!(vfs_stat.f_bsize > 0);

    let mut rand_a = [0u8; 32];
    let mut rand_b = [0u8; 32];
    getrandom_bytes(&mut rand_a)?;
    getrandom_bytes(&mut rand_b)?;
    assert_ne!(rand_a, rand_b);

    tracing::debug!(trimmed = trim_heap(), "exercised trim_heap");
    Ok(())
}

#[test]
fn write_and_rename_preserves_mode_honors_noreplace_and_distinguishes_committed() -> TestResult {
    let dir = TempDir::new()?;
    let target = dir.path().join("state.toml");
    let temp = dir.path().join(".state.tmp");

    write_and_rename(&temp, &target, dir.path(), b"v1", 0o640, true)?;
    assert_eq!(fs::read_to_string(&target)?, "v1");
    assert_eq!(fs::metadata(&target)?.permissions().mode() & 0o777, 0o640);
    assert!(!temp.exists());

    let noreplace_err = write_and_rename(&temp, &target, dir.path(), b"v2", 0o600, true);
    assert!(matches!(
        noreplace_err,
        Err(AtomicWriteError::NotCommitted { source, .. })
            if source.kind() == io::ErrorKind::AlreadyExists
    ));
    assert!(!temp.exists());
    assert_eq!(fs::read_to_string(&target)?, "v1");

    write_and_rename(&temp, &target, dir.path(), b"v2", 0o600, false)?;
    assert_eq!(fs::read_to_string(&target)?, "v2");
    assert_eq!(fs::metadata(&target)?.permissions().mode() & 0o777, 0o600);

    let committed_dst = dir.path().join("committed.toml");
    let missing_dir = dir.path().join("missing-dir");
    let committed_err = write_and_rename(&temp, &committed_dst, &missing_dir, b"v3", 0o600, false);
    assert!(matches!(
        committed_err,
        Err(AtomicWriteError::Committed { .. })
    ));
    assert_eq!(fs::read_to_string(&committed_dst)?, "v3");
    Ok(())
}
