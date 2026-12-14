// SPDX-License-Identifier: AGPL-3.0-only

use std::fs;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;

use rustix::fs::{CWD, Mode, XattrFlags, openat};
use rustix::io::Errno;
use tempfile::TempDir;
use voidport_meta::{MetadataError, Privileged, PrivilegedBits, StripReason, XattrIo, host_mode};
use voidport_rules::{
    Name, Ownership, OwnershipMode, ServerIdentity, SquashIds, XattrRules, XattrSpec, XattrVerdict,
};

use super::TestResult;
use crate::attr::{FileKind, HostAttr};
use crate::fs_ops::fstatvfs;
use crate::metadata::{
    ChildXattrIo, FdXattrIo, VolumeIds, errno_of_metadata_error, fingerprint_of,
    host_mode_with_owner_floor, needs_virtual_mode, object_id_of,
};
use crate::open::PIN_FLAGS;
use crate::xattr::{
    self, ChildXattrProbe, POSIX_ACL_ACCESS, POSIX_ACL_DEFAULT, USER_VOIDPORT_META,
    USER_VOIDPORT_MODE, get_xattr_checked, list_xattr_checked, remove_xattr_checked,
    set_xattr_checked, size_xattr_checked,
};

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
fn absent_posix_acl_remove_returns_enodata_on_write_denied_target() -> TestResult {
    let dir = TempDir::new()?;
    let file = dir.path().join("acl-target");
    fs::write(&file, b"x")?;
    let pinned = pin(&file)?;

    let rules = XattrRules::build([
        XattrSpec::new("system.posix_acl_*")
            .with_read(XattrVerdict::Allow)
            .with_write(XattrVerdict::Deny),
        XattrSpec::new("user.*")
            .with_read(XattrVerdict::Allow)
            .with_write(XattrVerdict::Deny),
    ])?;

    assert_eq!(
        remove_xattr_checked(pinned.as_fd(), &rules, POSIX_ACL_ACCESS),
        Err(Errno::NODATA)
    );
    assert_eq!(
        remove_xattr_checked(pinned.as_fd(), &rules, POSIX_ACL_DEFAULT),
        Err(Errno::NODATA)
    );
    assert_eq!(
        remove_xattr_checked(pinned.as_fd(), &rules, b"user.absent"),
        Err(Errno::PERM)
    );
    Ok(())
}

#[test]
fn owner_floor_needs_virtual_mode_and_presentation() -> TestResult {
    assert_eq!(
        host_mode_with_owner_floor(FileKind::Directory, 0o555),
        (0o755, Some(0o555))
    );
    assert_eq!(
        host_mode_with_owner_floor(FileKind::Directory, 0o755),
        (0o755, None)
    );
    assert_eq!(
        host_mode_with_owner_floor(FileKind::Regular, 0o444),
        (0o644, Some(0o444))
    );
    assert_eq!(
        host_mode_with_owner_floor(FileKind::Regular, 0o644),
        (0o644, None)
    );
    assert_eq!(
        host_mode_with_owner_floor(FileKind::Regular, 0o4444),
        (0o644, Some(0o444))
    );

    let dir = TempDir::new()?;
    let ro_dir = dir.path().join("mode555");
    fs::create_dir(&ro_dir)?;
    let (actual_host_mode, virtual_mode) = host_mode_with_owner_floor(FileKind::Directory, 0o555);
    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(actual_host_mode))?;

    let pinned = pin(&ro_dir)?;
    let attr = HostAttr::of(pinned.as_fd())?;
    let owner = passthrough()?;
    assert!(needs_virtual_mode(&attr));

    let presented = attr
        .present(10, &owner, Privileged::Masked, virtual_mode, None)
        .into_attr()
        .ok_or("expected visible attr")?;
    assert_eq!(presented.mode.get() & 0o777, 0o555);

    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o700))?;
    let after_chmod = HostAttr::of(pinned.as_fd())?;
    let presented_after_chmod = after_chmod
        .present(10, &owner, Privileged::Masked, virtual_mode, None)
        .into_attr()
        .ok_or("expected visible attr after chmod")?;
    assert_eq!(presented_after_chmod.mode.get() & 0o777, 0o700);

    let file = dir.path().join("file");
    fs::write(&file, b"x")?;
    fs::set_permissions(&file, fs::Permissions::from_mode(0o444))?;
    let file_fd = pin(&file)?;
    assert!(!needs_virtual_mode(&HostAttr::of(file_fd.as_fd())?));

    let link = dir.path().join("link");
    symlink("file", &link)?;
    let link_fd = pin(&link)?;
    assert!(!needs_virtual_mode(&HostAttr::of(link_fd.as_fd())?));
    Ok(())
}

#[test]
fn internal_voidport_xattrs_stay_hidden_for_meta_and_mode() -> TestResult {
    let dir = TempDir::new()?;
    let file = dir.path().join("xattr-file");
    fs::write(&file, b"x")?;
    let pinned = pin(&file)?;
    let allow_all = XattrRules::build([XattrSpec::new("user.*")
        .with_read(XattrVerdict::Allow)
        .with_write(XattrVerdict::Allow)])?;
    xattr::set(
        pinned.as_fd(),
        USER_VOIDPORT_MODE,
        b"0444",
        XattrFlags::empty(),
    )?;
    xattr::set(
        pinned.as_fd(),
        USER_VOIDPORT_META,
        b"blob",
        XattrFlags::empty(),
    )?;
    xattr::set(pinned.as_fd(), b"user.visible", b"yes", XattrFlags::empty())?;

    let mut val = [0u8; 16];
    for internal in [USER_VOIDPORT_MODE, USER_VOIDPORT_META] {
        assert_eq!(
            get_xattr_checked(pinned.as_fd(), &allow_all, internal, &mut val),
            Err(Errno::NODATA)
        );
        assert_eq!(
            size_xattr_checked(pinned.as_fd(), &allow_all, internal),
            Err(Errno::NODATA)
        );
        assert_eq!(
            set_xattr_checked(
                pinned.as_fd(),
                &allow_all,
                internal,
                b"0777",
                XattrFlags::empty()
            ),
            Err(Errno::PERM)
        );
        assert_eq!(
            remove_xattr_checked(pinned.as_fd(), &allow_all, internal),
            Err(Errno::NODATA)
        );
    }
    let listed = list_xattr_checked(pinned.as_fd(), &allow_all)?;
    assert!(listed.contains(&b"user.visible".to_vec()));
    assert!(!listed.iter().any(|n| n.starts_with(b"user.voidport.")));
    Ok(())
}

#[test]
fn fd_and_child_xattr_io_round_trip_and_volume_fingerprint_helpers() -> TestResult {
    let dir = TempDir::new()?;
    let file = dir.path().join("target");
    fs::write(&file, b"hello")?;
    let parent_fd = pin(dir.path())?;
    let fd = pin(&file)?;
    let attr = HostAttr::of(fd.as_fd())?;

    let io = FdXattrIo::new(fd.as_fd());
    assert_eq!(io.get_xattr(c"user.voidport.meta")?, None);
    io.set_xattr(c"user.voidport.meta", b"payload-123")?;
    assert_eq!(
        io.get_xattr(c"user.voidport.meta")?,
        Some(b"payload-123".to_vec())
    );

    for probe in [ChildXattrProbe::detect(), ChildXattrProbe::fallback()] {
        let child_io = ChildXattrIo::new(parent_fd.as_fd(), b"target", probe);
        assert_eq!(
            child_io.get_xattr(c"user.voidport.meta")?,
            Some(b"payload-123".to_vec())
        );
        assert!(matches!(
            child_io.set_xattr(c"user.voidport.meta", b"x"),
            Err(MetadataError::Unsupported)
        ));
        assert!(matches!(
            child_io.remove_xattr(c"user.voidport.meta"),
            Err(MetadataError::Unsupported)
        ));
    }

    io.remove_xattr(c"user.voidport.meta")?;
    assert_eq!(io.get_xattr(c"user.voidport.meta")?, None);
    io.remove_xattr(c"user.voidport.meta")?;

    let volumes = VolumeIds::default();
    let device = fs::metadata(&file)?.dev();
    let fsid = fstatvfs(fd.as_fd())?.f_fsid;
    let expected_vol = if fsid == 0 { device } else { fsid };
    assert_eq!(volumes.of(device, fd.as_fd())?, expected_vol);
    assert_eq!(
        volumes.of_child(device, parent_fd.as_fd(), &Name::new(b"target")?)?,
        expected_vol
    );

    let id = object_id_of(&attr, expected_vol);
    assert_eq!(id.volume_id, expected_vol);
    assert_eq!(id.file_id, attr.host_identity().inode);

    let fp = fingerprint_of(&attr)?;
    assert_eq!(fp.kind(), voidport_meta::FileKind::Regular);
    assert_eq!(fp.size(), 5);

    let sub = dir.path().join("sub");
    fs::create_dir(&sub)?;
    let sub_fd = pin(&sub)?;
    let sub_fp_before = fingerprint_of(&HostAttr::of(sub_fd.as_fd())?)?;
    fs::write(sub.join("child"), b"x")?;
    let sub_fp_after = fingerprint_of(&HostAttr::of(sub_fd.as_fd())?)?;
    assert!(sub_fp_before.matches(&sub_fp_after));

    assert_eq!(
        errno_of_metadata_error(&MetadataError::Unsupported),
        Errno::OPNOTSUPP
    );
    assert_eq!(
        errno_of_metadata_error(&MetadataError::PermissionDenied),
        Errno::PERM
    );
    assert_eq!(
        errno_of_metadata_error(&MetadataError::NoSpace),
        Errno::NOSPC
    );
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
