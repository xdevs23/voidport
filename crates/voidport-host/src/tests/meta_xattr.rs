// SPDX-License-Identifier: AGPL-3.0-only

use std::ffi::OsString;
use std::fs;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use rustix::fs::{CWD, Mode, XattrFlags, openat};
use rustix::io::Errno;
use tempfile::TempDir;
use voidport_rules::{
    Ownership, OwnershipMode, ServerIdentity, SquashIds, XattrRules, XattrSpec, XattrVerdict,
};

use super::TestResult;
use crate::attr::{Birth, FileKind, HostAttr, NodeIdentity};
use crate::metadata::{
    MetadataError, MetadataStore, Privileged, PrivilegedBits, StripReason, XattrMetadataStore,
    host_mode, host_mode_with_owner_floor,
};
use crate::open::PIN_FLAGS;
use crate::sidecar::{
    HostLocator, RecordHome, RecordMove, RecordedKind, SIDECAR_FILE_MODE, SidecarDocument,
    SidecarMetadataStore, SidecarRow,
};
use crate::xattr::{
    self, POSIX_ACL_ACCESS, POSIX_ACL_DEFAULT, USER_VOIDPORT_MODE, get_xattr_checked,
    list_xattr_checked, remove_xattr_checked, set_xattr_checked, size_xattr_checked,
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
fn sparse_virtual_mode_owner_floor_allows_ops_and_ignores_stale_mode() -> TestResult {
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
    let child = ro_dir.join("child");
    fs::write(&child, b"data")?;

    let (actual_host_mode, virtual_mode) = host_mode_with_owner_floor(FileKind::Directory, 0o555);
    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(actual_host_mode))?;

    let pinned = pin(&ro_dir)?;
    let mut store = XattrMetadataStore;
    let attr = HostAttr::of(pinned.as_fd())?;
    let id = attr.node_identity();
    let owner = passthrough()?;

    store.set_virtual_mode(pinned.as_fd(), id, virtual_mode)?;
    let meta = store.read(pinned.as_fd(), &id)?;
    assert_eq!(meta.virtual_mode, Some(0o555));
    assert_eq!(meta.privileged, PrivilegedBits::NONE);

    let presented = attr
        .present(10, &owner, Privileged::Masked, meta.virtual_mode)
        .into_attr()
        .ok_or("expected visible attr")?;
    assert_eq!(presented.mode.get() & 0o777, 0o555);

    let renamed = ro_dir.join("renamed");
    fs::rename(&child, &renamed)?;
    fs::remove_file(&renamed)?;

    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o700))?;
    let after_chmod = HostAttr::of(pinned.as_fd())?;
    let presented_after_chmod = after_chmod
        .present(10, &owner, Privileged::Masked, meta.virtual_mode)
        .into_attr()
        .ok_or("expected visible attr after chmod")?;
    assert_eq!(presented_after_chmod.mode.get() & 0o777, 0o700);
    Ok(())
}

#[test]
fn internal_voidport_xattrs_stay_hidden_and_corrupt_values_parse_as_none() -> TestResult {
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
    xattr::set(pinned.as_fd(), b"user.visible", b"yes", XattrFlags::empty())?;

    let mut val = [0u8; 16];
    assert_eq!(
        get_xattr_checked(pinned.as_fd(), &allow_all, USER_VOIDPORT_MODE, &mut val),
        Err(Errno::NODATA)
    );
    assert_eq!(
        size_xattr_checked(pinned.as_fd(), &allow_all, USER_VOIDPORT_MODE),
        Err(Errno::NODATA)
    );
    assert_eq!(
        set_xattr_checked(
            pinned.as_fd(),
            &allow_all,
            USER_VOIDPORT_MODE,
            b"0777",
            XattrFlags::empty()
        ),
        Err(Errno::PERM)
    );
    assert_eq!(
        remove_xattr_checked(pinned.as_fd(), &allow_all, USER_VOIDPORT_MODE),
        Err(Errno::NODATA)
    );
    let listed = list_xattr_checked(pinned.as_fd(), &allow_all)?;
    assert!(listed.contains(&b"user.visible".to_vec()));
    assert!(!listed.iter().any(|n| n.starts_with(b"user.voidport.")));

    for bad in [b"0555-oversized".as_slice(), b"+555", b" 555", b"0999"] {
        xattr::set(pinned.as_fd(), USER_VOIDPORT_MODE, bad, XattrFlags::empty())?;
        assert_eq!(
            XattrMetadataStore::read_virtual_mode(pinned.as_fd()),
            Ok(None)
        );
    }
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

#[test]
fn sidecar_store_persists_revalidates_relocates_and_roundtrips_non_utf8() -> TestResult {
    let dir = TempDir::new()?;
    assert!(matches!(
        RecordHome::for_state_file(Path::new("/")),
        Err(MetadataError::InvalidStatePath)
    ));
    let home = RecordHome::for_state_file(&dir.path().join("state.toml"))?;
    let sidecar_path = home.sidecar("project");
    let fname = sidecar_path
        .file_name()
        .ok_or("missing sidecar file name")?
        .to_string_lossy();
    assert!(fname.starts_with(".state.toml.") && fname.ends_with(".records.toml"));
    assert_eq!(
        fname.len(),
        ".state.toml.".len() + 64 + ".records.toml".len()
    );

    let tool = dir.path().join("tool");
    let link = dir.path().join("tool-link");
    let sub = dir.path().join("sub");
    fs::create_dir(&sub)?;
    let nested = sub.join(OsString::from_vec(b"nested-\xff-bin".to_vec()));
    fs::write(&tool, b"bin")?;
    fs::hard_link(&tool, &link)?;
    fs::write(&nested, b"nested")?;

    let tool_fd = pin(&tool)?;
    let tool_identity = HostAttr::of(tool_fd.as_fd())?.node_identity();
    assert!(tool_identity.birth.is_some());
    let nested_fd = pin(&nested)?;
    let nested_identity = HostAttr::of(nested_fd.as_fd())?.node_identity();

    let mut store = SidecarMetadataStore::open("project", &home)?;
    let loc_nested = HostLocator::from_path(nested)?;
    assert!(store.set_privileged(
        tool_fd.as_fd(),
        tool_identity,
        &[HostLocator::from_path(tool)?, HostLocator::from_path(link)?],
        PrivilegedBits::new(true, true),
    )?);
    assert!(store.set_privileged(
        nested_fd.as_fd(),
        nested_identity,
        std::slice::from_ref(&loc_nested),
        PrivilegedBits::new(true, false),
    )?);
    store.flush()?;
    let mode = fs::metadata(&sidecar_path)?.permissions().mode() & 0o777;
    assert_eq!(mode, SIDECAR_FILE_MODE);

    let reloaded = SidecarMetadataStore::open("project", &home)?;
    assert_eq!(
        reloaded.bits(&tool_identity),
        PrivilegedBits::new(true, true)
    );
    assert_eq!(
        reloaded.bits(&nested_identity),
        PrivilegedBits::new(true, false)
    );
    let reloaded_nested = reloaded
        .records()
        .get(&nested_identity)
        .ok_or("missing reloaded nested record")?;
    assert_eq!(reloaded_nested.locators, vec![loc_nested]);

    let sub2 = dir.path().join("sub2");
    fs::rename(&sub, &sub2)?;
    store.relocate(&[RecordMove {
        entry: HostAttr::of_host_path(&sub2)?.host_identity(),
        from: Some(HostLocator::from_path(sub)?),
        to: HostLocator::from_path(sub2.clone())?,
    }])?;
    store.flush()?;

    let after_move = SidecarMetadataStore::open("project", &home)?;
    assert_eq!(
        after_move.bits(&nested_identity),
        PrivilegedBits::new(true, false)
    );
    let moved_nested = after_move
        .records()
        .get(&nested_identity)
        .ok_or("missing moved nested record")?;
    assert_eq!(
        moved_nested.locators,
        vec![HostLocator::from_path(
            sub2.join(OsString::from_vec(b"nested-\xff-bin".to_vec()))
        )?]
    );
    Ok(())
}

#[test]
fn sidecar_store_rejects_conflicts_invalid_rows_and_writes_after_retire() -> TestResult {
    let dir = TempDir::new()?;
    let home = RecordHome::for_state_file(&dir.path().join("state.toml"))?;
    let sidecar_path = home.sidecar("project");

    let tool = dir.path().join("tool");
    fs::write(&tool, b"bin")?;
    let tool_fd = pin(&tool)?;
    let tool_identity = HostAttr::of(tool_fd.as_fd())?.node_identity();
    let birth = tool_identity.birth.ok_or("missing birth time")?;
    let loc_tool = HostLocator::from_path(tool.clone())?;

    let mut store = SidecarMetadataStore::open("project", &home)?;
    assert!(matches!(
        store.set_privileged(
            tool_fd.as_fd(),
            tool_identity,
            &[],
            PrivilegedBits::new(true, false)
        ),
        Err(MetadataError::InvalidLocator)
    ));
    assert!(store.set_privileged(
        tool_fd.as_fd(),
        tool_identity,
        std::slice::from_ref(&loc_tool),
        PrivilegedBits::new(true, true),
    )?);
    store.flush()?;
    assert!(store.strip_privileged(
        tool_fd.as_fd(),
        tool_identity,
        std::slice::from_ref(&loc_tool),
        StripReason::OpenTrunc,
        0o6755,
    )?);
    assert_eq!(store.bits(&tool_identity), PrivilegedBits::NONE);

    let row = |setuid, setgid| SidecarRow {
        inode: tool_identity.inode,
        kind: RecordedKind::Regular,
        birth_sec: Some(birth.seconds()),
        birth_nsec: Some(birth.nanoseconds()),
        locator: Some(tool.to_string_lossy().into_owned()),
        locator_hex: None,
        setuid,
        setgid,
    };
    let conflicting = SidecarDocument {
        records: vec![row(true, false), row(false, true)],
    };
    assert!(matches!(
        conflicting.revalidate(),
        Err(MetadataError::ConflictingRecord { inode }) if inode == tool_identity.inode
    ));

    let bogus = SidecarRow {
        birth_sec: Some(0),
        birth_nsec: Some(1_000_000_000),
        ..row(true, false)
    };
    assert_eq!(bogus.birth(), None);
    assert!(!bogus.describes(&NodeIdentity {
        device: 1,
        inode: tool_identity.inode,
        kind: FileKind::Regular,
        birth: Birth::new(0, 1),
    }));

    store.retire()?;
    assert!(store.is_retired());
    assert!(!sidecar_path.exists());
    assert!(matches!(
        store.set_privileged(
            tool_fd.as_fd(),
            tool_identity,
            std::slice::from_ref(&loc_tool),
            PrivilegedBits::new(true, false),
        ),
        Err(MetadataError::Retired)
    ));
    assert!(matches!(store.flush(), Err(MetadataError::Retired)));
    Ok(())
}
