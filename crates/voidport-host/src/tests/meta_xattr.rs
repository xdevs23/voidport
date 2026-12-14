// SPDX-License-Identifier: AGPL-3.0-only

use std::fs;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;

use rustix::fs::{CWD, Mode, openat};
use rustix::io::Errno;
use tempfile::TempDir;
use voidport_meta::{
    FileKind as MetaFileKind, Privileged, PrivilegedBits, StripReason, XattrIo, host_mode,
};
use voidport_rules::{Name, Ownership, OwnershipMode, ServerIdentity, SquashIds};

use super::TestResult;
use crate::attr::{HostAttr, present_backend_attr};
use crate::fs_ops::fstatvfs;
use crate::metadata::{
    FdXattrIo, VolumeIds, host_mode_with_owner_floor, needs_virtual_mode, resolve_child_volume_id,
    resolve_volume_id,
};
use crate::open::PIN_FLAGS;
use crate::xattr::{self, ChildXattrProbe};

fn pin(path: &Path) -> Result<OwnedFd, Errno> {
    openat(CWD, path, PIN_FLAGS, Mode::empty())
}

fn passthrough() -> Result<Ownership, Box<dyn std::error::Error>> {
    Ok(Ownership::new(
        OwnershipMode::Passthrough,
        ServerIdentity::new(1000, 100),
        SquashIds::default(),
    )?)
}

#[test]
fn owner_floor_needs_virtual_mode_and_presentation() -> TestResult {
    assert_eq!(
        host_mode_with_owner_floor(MetaFileKind::Directory, 0o555),
        (0o755, Some(0o555))
    );
    assert_eq!(
        host_mode_with_owner_floor(MetaFileKind::Directory, 0o755),
        (0o755, None)
    );
    assert_eq!(
        host_mode_with_owner_floor(MetaFileKind::Regular, 0o444),
        (0o644, Some(0o444))
    );
    assert_eq!(
        host_mode_with_owner_floor(MetaFileKind::Regular, 0o644),
        (0o644, None)
    );
    assert_eq!(
        host_mode_with_owner_floor(MetaFileKind::Regular, 0o4444),
        (0o644, Some(0o444))
    );

    let dir = TempDir::new()?;
    let ro_dir = dir.path().join("mode555");
    fs::create_dir(&ro_dir)?;
    let (actual_host_mode, virtual_mode) =
        host_mode_with_owner_floor(MetaFileKind::Directory, 0o555);
    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(actual_host_mode))?;

    let pinned = pin(&ro_dir)?;
    let attr = HostAttr::of(pinned.as_fd())?;
    let owner = passthrough()?;
    assert!(needs_virtual_mode(attr.kind().into(), attr.host_mode()));

    let presented = present_backend_attr(
        &attr.to_backend_attr(),
        10,
        &owner,
        Privileged::Masked,
        virtual_mode,
        None,
    )
    .into_attr()
    .ok_or("expected visible attr")?;
    assert_eq!(presented.mode.get() & 0o777, 0o555);

    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o700))?;
    let after_chmod = HostAttr::of(pinned.as_fd())?;
    let presented_after_chmod = present_backend_attr(
        &after_chmod.to_backend_attr(),
        10,
        &owner,
        Privileged::Masked,
        virtual_mode,
        None,
    )
    .into_attr()
    .ok_or("expected visible attr after chmod")?;
    assert_eq!(presented_after_chmod.mode.get() & 0o777, 0o700);

    let file = dir.path().join("file");
    fs::write(&file, b"x")?;
    fs::set_permissions(&file, fs::Permissions::from_mode(0o444))?;
    let file_fd = pin(&file)?;
    let file_attr = HostAttr::of(file_fd.as_fd())?;
    assert!(!needs_virtual_mode(
        file_attr.kind().into(),
        file_attr.host_mode()
    ));

    let link = dir.path().join("link");
    symlink("file", &link)?;
    let link_fd = pin(&link)?;
    let link_attr = HostAttr::of(link_fd.as_fd())?;
    assert!(!needs_virtual_mode(
        link_attr.kind().into(),
        link_attr.host_mode()
    ));
    Ok(())
}

#[test]
fn fd_xattr_io_child_probe_and_volume_fingerprint_helpers() -> TestResult {
    let dir = TempDir::new()?;
    let file = dir.path().join("target");
    fs::write(&file, b"hello")?;
    let parent_fd = pin(dir.path())?;
    let fd = pin(&file)?;
    let attr = HostAttr::of(fd.as_fd())?.to_backend_attr();

    let io = FdXattrIo::new(fd.as_fd());
    assert_eq!(io.get_xattr(c"user.voidport.meta")?, None);
    io.set_xattr(c"user.voidport.meta", b"payload-123")?;
    assert_eq!(
        io.get_xattr(c"user.voidport.meta")?,
        Some(b"payload-123".to_vec())
    );

    for probe in [ChildXattrProbe::detect(), ChildXattrProbe::fallback()] {
        assert_eq!(
            xattr::get_child_alloc(parent_fd.as_fd(), b"target", b"user.voidport.meta", probe)?,
            Some(b"payload-123".to_vec())
        );
    }

    io.remove_xattr(c"user.voidport.meta")?;
    assert_eq!(io.get_xattr(c"user.voidport.meta")?, None);
    io.remove_xattr(c"user.voidport.meta")?;

    let mut volumes = VolumeIds::default();
    let device = fs::metadata(&file)?.dev();
    let fsid = fstatvfs(fd.as_fd())?.f_fsid;
    let expected_vol = if fsid == 0 { device } else { fsid };
    assert_eq!(volumes.record(device, fd.as_fd(), None)?, expected_vol);
    assert_eq!(volumes.get(device), Some(expected_vol));
    assert_eq!(resolve_volume_id(device, fd.as_fd(), None)?, expected_vol);
    assert_eq!(
        resolve_child_volume_id(device, parent_fd.as_fd(), &Name::new(b"target")?)?,
        expected_vol
    );

    let id = attr.object_id(expected_vol);
    assert_eq!(id.volume_id, expected_vol);
    assert_eq!(id.file_id, attr.inode());

    let fp = attr.fingerprint();
    assert_eq!(fp.kind(), voidport_meta::FileKind::Regular);
    assert_eq!(fp.size(), 5);

    let sub = dir.path().join("sub");
    fs::create_dir(&sub)?;
    let sub_fd = pin(&sub)?;
    let sub_fp_before = HostAttr::of(sub_fd.as_fd())?
        .to_backend_attr()
        .fingerprint();
    fs::write(sub.join("child"), b"x")?;
    let sub_fp_after = HostAttr::of(sub_fd.as_fd())?
        .to_backend_attr()
        .fingerprint();
    assert!(sub_fp_before.matches(&sub_fp_after));
    Ok(())
}

#[test]
fn privileged_bits_strip_on_write_truncate_open_trunc_and_chown() {
    assert_eq!(host_mode(0o6755), 0o0755);
    assert_eq!(host_mode(0o4644), 0o0644);
    assert_eq!(host_mode(0o2755), 0o0755);

    let both = PrivilegedBits::new(true, true);
    for reason in [
        StripReason::Write,
        StripReason::Truncate,
        StripReason::OpenTrunc,
    ] {
        assert_eq!(both.stripped_for(reason, 0o6755), PrivilegedBits::NONE);
        assert_eq!(
            both.stripped_for(reason, 0o6744),
            PrivilegedBits::new(false, true)
        );
    }
    assert_eq!(
        both.stripped_for(StripReason::Chown { is_dir: false }, 0o6744),
        PrivilegedBits::NONE
    );
    assert_eq!(
        both.stripped_for(StripReason::Chown { is_dir: true }, 0o6755),
        both
    );
}
