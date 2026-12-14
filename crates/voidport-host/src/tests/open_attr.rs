// SPDX-License-Identifier: AGPL-3.0-only

use std::fs;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::time::{Duration, SystemTime};

use rustix::fs::{CWD, Mode, OFlags, StatxFlags, openat};
use rustix::io::Errno;
use rustix::process::geteuid;
use tempfile::TempDir;
use voidport_meta::{PRIVILEGED_BITS, Privileged};
use voidport_proto::attr::{Timespec, file_type};
use voidport_rules::{
    HostTarget, IdMap, IdMapping, Name, Ownership, OwnershipMode, RuleSpec, RuleTable,
    ServerIdentity, ShareMode, SquashIds, UnmappedPolicy,
};

use super::TestResult;
use crate::attr::{
    Birth, FileKind, HostAttr, IdentityMatch, NodeIdentity, PresentOutcome, SynthesizedTimes,
    synthesized_attr,
};
use crate::direct::{FileOffset, pread};
use crate::open::{
    Grafts, IfExists, MadeEntry, PIN_FLAGS, create_or_pin, open_without_waiting,
    out_of_descriptors, pin_child, pin_relative, pin_relative_no_symlinks, reopen,
};

fn pin(path: &Path) -> Result<OwnedFd, Errno> {
    openat(CWD, path, PIN_FLAGS, Mode::empty())
}

fn name(raw: &str) -> Result<Name, Box<dyn std::error::Error>> {
    Ok(Name::new(raw)?)
}

fn path_str(path: &Path) -> Result<&str, Box<dyn std::error::Error>> {
    path.to_str().ok_or_else(|| "non-UTF-8 test path".into())
}

fn passthrough() -> Result<Ownership, Box<dyn std::error::Error>> {
    Ok(Ownership::new(
        OwnershipMode::Passthrough,
        ServerIdentity::new(1000, 100),
        SquashIds::default(),
    )?)
}

#[test]
fn containment_refuses_symlink_escapes_and_pins_single_file_grafts() -> TestResult {
    let dir = TempDir::new()?;
    let inside = dir.path().join("inside");
    fs::create_dir(&inside)?;
    symlink("/etc", inside.join("abs"))?;
    symlink("../..", inside.join("dotdot"))?;
    symlink("/etc/hostname", dir.path().join("outside"))?;

    let graft = pin(&inside)?;
    assert_eq!(
        pin_relative(graft.as_fd(), &[name("abs")?, name("hostname")?]).err(),
        Some(Errno::XDEV)
    );
    assert_eq!(
        pin_relative(graft.as_fd(), &[name("dotdot")?, name("outside")?]).err(),
        Some(Errno::XDEV)
    );

    let solo = dir.path().join("solo.txt");
    fs::write(&solo, b"solo-data")?;
    let solo_graft = pin(&solo)?;
    let pinned = pin_relative(solo_graft.as_fd(), &[])?;
    let fd = reopen(pinned.as_fd(), OFlags::RDONLY)?;
    let mut buf = [0u8; 16];
    let n = pread(fd.as_fd(), &mut buf, FileOffset::ZERO)?;
    assert_eq!(&buf[..n], b"solo-data");

    fs::create_dir(inside.join("real"))?;
    fs::write(inside.join("real/file"), b"ok")?;
    symlink("real", inside.join("link"))?;
    assert!(pin_relative(graft.as_fd(), &[name("link")?, name("file")?]).is_ok());
    assert_eq!(
        pin_relative_no_symlinks(graft.as_fd(), &[name("link")?, name("file")?]).err(),
        Some(Errno::LOOP)
    );
    assert!(pin_relative_no_symlinks(graft.as_fd(), &[name("real")?, name("file")?]).is_ok());
    Ok(())
}

#[test]
fn grafts_pin_unique_targets_and_symlinks() -> TestResult {
    let dir = TempDir::new()?;
    let a = dir.path().join("a");
    let b = dir.path().join("b");
    let link = dir.path().join("dangling");
    fs::create_dir(&a)?;
    fs::write(&b, b"hi")?;
    symlink("nowhere", &link)?;

    let a_str = path_str(&a)?;
    let b_str = path_str(&b)?;
    let link_str = path_str(&link)?;
    let table = RuleTable::build([
        RuleSpec::new("/a", ShareMode::Rw).with_target(a_str),
        RuleSpec::new("/a/sub", ShareMode::Ro),
        RuleSpec::new("/b", ShareMode::Ro).with_target(b_str),
        RuleSpec::new("/l", ShareMode::Ro).with_target(link_str),
    ])?;

    let grafts = Grafts::pin(&table)?;
    assert_eq!(grafts.len(), 3);
    assert_eq!(
        grafts.kind(&HostTarget::new(a_str)),
        Some(FileKind::Directory)
    );
    assert_eq!(
        grafts.kind(&HostTarget::new(b_str)),
        Some(FileKind::Regular)
    );
    assert_eq!(
        grafts.kind(&HostTarget::new(link_str)),
        Some(FileKind::Symlink)
    );

    let missing_table =
        RuleTable::build([RuleSpec::new("/missing", ShareMode::Ro)
            .with_target("/nonexistent/voidport-host-target")])?;
    let Err(err) = Grafts::pin(&missing_table) else {
        return Err("expected Grafts::pin failure".into());
    };
    assert_eq!(err.source, Errno::NOENT);
    Ok(())
}

#[test]
fn create_or_pin_strips_privileged_bits_and_verifies_made_entries() -> TestResult {
    let dir = TempDir::new()?;
    let parent = pin(dir.path())?;
    let privileged_mode = Mode::from_bits_truncate(0o6755);

    let fresh = create_or_pin(
        parent.as_fd(),
        &name("new")?,
        privileged_mode,
        IfExists::Refuse,
    )?;
    assert!(fresh.created.is_some());
    let created_attr = HostAttr::of(fresh.pinned.as_fd())?;
    assert_eq!(created_attr.host_mode() & PRIVILEGED_BITS, 0);

    assert_eq!(
        create_or_pin(
            parent.as_fd(),
            &name("new")?,
            privileged_mode,
            IfExists::Refuse
        )
        .err(),
        Some(Errno::EXIST)
    );
    let existing = create_or_pin(
        parent.as_fd(),
        &name("new")?,
        privileged_mode,
        IfExists::Open,
    )?;
    assert!(existing.created.is_none());

    fs::create_dir(dir.path().join("sub"))?;
    symlink("dest", dir.path().join("sym"))?;
    let uid = geteuid().as_raw();
    let sub_fd = pin_child(parent.as_fd(), &name("sub")?)?;
    let sub_attr = HostAttr::of(sub_fd.as_fd())?;
    assert!(MadeEntry::Directory.matches(sub_fd.as_fd(), &sub_attr, uid)?);
    assert!(!MadeEntry::Fifo.matches(sub_fd.as_fd(), &sub_attr, uid)?);

    let sym_fd = pin_child(parent.as_fd(), &name("sym")?)?;
    let sym_attr = HostAttr::of(sym_fd.as_fd())?;
    assert!(MadeEntry::Symlink(b"dest").matches(sym_fd.as_fd(), &sym_attr, uid)?);
    assert!(!MadeEntry::Symlink(b"other").matches(sym_fd.as_fd(), &sym_attr, uid)?);

    assert!(out_of_descriptors(Errno::MFILE));
    assert!(out_of_descriptors(Errno::NFILE));
    assert!(!out_of_descriptors(Errno::NOMEM));

    let opened = open_without_waiting(fresh.pinned.as_fd(), OFlags::RDWR)?;
    let fl = rustix::fs::fcntl_getfl(&opened)?;
    assert!(!fl.contains(OFlags::NONBLOCK));
    Ok(())
}

#[test]
fn attr_statx_birth_validation_and_typed_presentation_outcomes() -> TestResult {
    assert_eq!(size_of::<Option<Birth>>(), size_of::<Birth>());
    assert_eq!(Birth::new(0, 1_000_000_000), None);
    let b1 = Birth::new(10, 5).ok_or("invalid b1")?;
    let b2 = Birth::new(10, 6).ok_or("invalid b2")?;
    assert!(b1 < b2);

    let id_a = NodeIdentity {
        device: 1,
        inode: 42,
        kind: FileKind::Regular,
        birth: Some(b1),
    };
    let id_b = NodeIdentity {
        birth: Some(b2),
        ..id_a
    };
    let id_no_birth = NodeIdentity {
        birth: None,
        ..id_a
    };
    assert_eq!(id_a.matching(&id_a), IdentityMatch::ProvenByBirth);
    assert_eq!(id_a.matching(&id_b), IdentityMatch::Different);
    assert_eq!(id_a.matching(&id_no_birth), IdentityMatch::ByNumbers);

    let dir = TempDir::new()?;
    let file = dir.path().join("rw.txt");
    fs::write(&file, b"hello")?;
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644))?;
    let pinned = pin(&file)?;
    let host = HostAttr::of(pinned.as_fd())?;
    let owner = passthrough()?;

    let presented = host
        .present(7, &owner, Privileged::Masked, None, None)
        .into_attr()
        .ok_or("expected visible attr")?;
    assert_eq!(presented.mode.get() & 0o777, 0o644);
    assert_eq!(host.kind().dirent_type(host.host_mode()), file_type::REG);

    let virtual_owner = voidport_meta::VirtualOwner {
        uid: 1234,
        gid: 5678,
    };
    let virtual_presented = host
        .present(7, &owner, Privileged::Masked, None, Some(virtual_owner))
        .into_attr()
        .ok_or("expected visible virtual owner attr")?;
    assert_eq!(virtual_presented.uid.get(), 1234);
    assert_eq!(virtual_presented.gid.get(), 5678);

    let static_owner = Ownership::new(
        OwnershipMode::Static { uid: 42, gid: 43 },
        ServerIdentity::new(1000, 100),
        SquashIds::new(65534, 65534),
    )?;
    let static_presented = host
        .present(
            7,
            &static_owner,
            Privileged::Masked,
            None,
            Some(virtual_owner),
        )
        .into_attr()
        .ok_or("expected visible static owner attr")?;
    assert_eq!(static_presented.uid.get(), 42);
    assert_eq!(static_presented.gid.get(), 43);

    let mut bad_stat = *host.raw();
    bad_stat.stx_mask |= StatxFlags::BTIME.bits();
    bad_stat.stx_btime.tv_nsec = 1_000_000_000;
    assert_eq!(HostAttr::from_statx(bad_stat).err(), Some(Errno::IO));
    bad_stat.stx_mask &= !StatxFlags::BTIME.bits();
    bad_stat.stx_btime.tv_nsec = u32::MAX;
    assert_eq!(HostAttr::from_statx(bad_stat)?.birth(), None);

    let mut wide_rdev = *host.raw();
    wide_rdev.stx_rdev_major = 1 << 12;
    let wide_attr = HostAttr::from_statx(wide_rdev)?;
    assert_eq!(
        wide_attr.present(1, &owner, Privileged::Masked, None, None),
        PresentOutcome::DeviceNumberTooWide
    );

    let hiding = Ownership::new(
        OwnershipMode::Map {
            uid: IdMap::new([IdMapping::new(4_000_000_000, 0)])?,
            gid: IdMap::new([IdMapping::new(4_000_000_001, 0)])?,
            unmapped: UnmappedPolicy::Hide,
        },
        ServerIdentity::new(1000, 100),
        SquashIds::new(65534, 65534),
    )?;
    assert_eq!(
        host.present(1, &hiding, Privileged::Masked, None, Some(virtual_owner)),
        PresentOutcome::HiddenOwner
    );

    let times = SynthesizedTimes::at(SystemTime::UNIX_EPOCH + Duration::new(1_700_000_000, 42));
    let synth = synthesized_attr(9, &hiding, times);
    assert_eq!(synth.mode.get(), libc::S_IFDIR | 0o555);
    assert_eq!(synth.nlink.get(), 2);
    assert_eq!(
        synth.blksize.get(),
        u32::try_from(rustix::param::page_size())?
    );
    assert_eq!((synth.uid.get(), synth.gid.get()), (65534, 65534));
    assert_eq!(synth.mtime, Timespec::new(1_700_000_000, 42));
    Ok(())
}
