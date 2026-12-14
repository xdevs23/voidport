// SPDX-License-Identifier: AGPL-3.0-only

use std::any::Any;
use std::fs::{self, OpenOptions};
use std::os::fd::OwnedFd;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::Arc;

use rustix::fs::{CWD, Mode, openat};
use tempfile::TempDir;
use voidport_backend::{
    BackendCapabilities, BackendObject, RenameFlags, SetTimestamps, StorageBackend, StorageError,
    TimeUpdate, XattrFlags, mode_bits,
};
use voidport_host::PIN_FLAGS;
use voidport_meta::{FileKind, XattrIo};

use crate::{PosixBackend, PosixObject, PosixOwnedObject};

#[derive(Debug)]
struct ForeignObject;

impl BackendObject for ForeignObject {
    fn xattr_io(&self) -> Option<&dyn XattrIo> {
        None
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

fn pin_object(path: &Path) -> Result<PosixObject, Box<dyn std::error::Error>> {
    let fd = openat(CWD, path, PIN_FLAGS, Mode::empty())?;
    Ok(PosixObject::new(Arc::new(fd)))
}

fn open_rw_object(path: &Path) -> Result<PosixObject, Box<dyn std::error::Error>> {
    let file = OpenOptions::new().read(true).write(true).open(path)?;
    Ok(PosixObject::new(Arc::new(OwnedFd::from(file))))
}

#[test]
fn stat_chmod_chown_utimens_truncate_and_statfs_work() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let backend = PosixBackend::new();
    assert_eq!(backend.capabilities(), BackendCapabilities::posix_linux());

    let dir_obj = pin_object(dir.path())?;
    let statfs = backend.statfs(&dir_obj)?;
    assert!(statfs.bsize > 0);
    assert!(statfs.namelen > 0);

    let file_path = dir.path().join("sample.txt");
    fs::write(&file_path, b"hello world")?;
    let file_obj = open_rw_object(&file_path)?;

    let attr = backend.stat(&file_obj)?;
    assert_eq!(attr.kind(), FileKind::Regular);
    assert_eq!(attr.size(), 11);
    assert_eq!(attr.link_count(), 1);
    assert_eq!(backend.is_immutable_or_append_only(&file_obj), Ok(false));

    let child_attr = backend.stat_child(&dir_obj, b"sample.txt")?;
    assert_eq!(child_attr.device(), attr.device());
    assert_eq!(child_attr.inode(), attr.inode());
    assert_eq!(child_attr.fingerprint(), attr.fingerprint());

    let vol = backend.volume_id(&file_obj, attr.device())?;
    assert_eq!(
        backend.volume_id_child(&dir_obj, b"sample.txt", attr.device())?,
        vol
    );

    backend.chmod(&file_obj, 0o640)?;
    assert_eq!(backend.stat(&file_obj)?.mode() & 0o777, 0o640);

    backend.chown(&file_obj, Some(attr.uid), Some(attr.gid))?;
    let same_owner = backend.stat(&file_obj)?;
    assert_eq!((same_owner.uid, same_owner.gid), (attr.uid, attr.gid));

    let next_owner = attr.uid.wrapping_add(1234).max(1);
    let next_group = attr.gid.wrapping_add(1234).max(1);
    if rustix::process::geteuid().is_root() {
        backend.chown(&file_obj, Some(next_owner), Some(next_group))?;
        let changed = backend.stat(&file_obj)?;
        assert_eq!((changed.uid, changed.gid), (next_owner, next_group));
        backend.chown(&file_obj, Some(attr.uid), Some(attr.gid))?;
    } else {
        assert_eq!(
            backend.chown(&file_obj, Some(next_owner), Some(next_group)),
            Err(StorageError::PERM)
        );
    }

    backend.utimens(
        &file_obj,
        SetTimestamps {
            atime: TimeUpdate::Set {
                sec: 1_700_000_000,
                nsec: 500,
            },
            mtime: TimeUpdate::Set {
                sec: 1_700_000_123,
                nsec: 999,
            },
        },
    )?;
    let timed = backend.stat(&file_obj)?;
    assert_eq!(timed.mtime().sec(), 1_700_000_123);
    assert_eq!(timed.mtime().nsec(), 999);

    assert_eq!(
        backend.utimens(
            &file_obj,
            SetTimestamps {
                atime: TimeUpdate::Set {
                    sec: 1,
                    nsec: 1_000_000_000,
                },
                mtime: TimeUpdate::Omit,
            },
        ),
        Err(StorageError::INVAL)
    );

    backend.truncate(&file_obj, 5)?;
    assert_eq!(backend.stat(&file_obj)?.size(), 5);
    assert_eq!(fs::read(&file_path)?, b"hello");

    let owned = PosixOwnedObject::new(openat(CWD, &file_path, PIN_FLAGS, Mode::empty())?);
    assert_eq!(backend.stat(&owned)?.inode(), attr.inode());
    drop(owned.into_fd());
    Ok(())
}

#[test]
fn directory_entries_symlinks_hardlinks_and_renames_work() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = TempDir::new()?;
    let backend = PosixBackend::new();
    let dir_obj = pin_object(dir.path())?;

    backend.mkdir(&dir_obj, b"sub", 0o755)?;
    let sub_attr = backend.stat_child(&dir_obj, b"sub")?;
    assert_eq!(sub_attr.kind(), FileKind::Directory);

    backend.mknod(&dir_obj, b"pipe", mode_bits::S_IFIFO | 0o600, 0)?;
    let pipe_attr = backend.stat_child(&dir_obj, b"pipe")?;
    assert_eq!(pipe_attr.kind(), FileKind::Other);
    backend.unlink(&dir_obj, b"pipe", false)?;

    backend.symlink(&dir_obj, b"sym", b"target/path")?;
    let sym_obj = pin_object(&dir.path().join("sym"))?;
    assert_eq!(backend.readlink(&sym_obj)?, b"target/path");

    let a_path = dir.path().join("a.txt");
    fs::write(&a_path, b"alpha")?;
    let a_obj = pin_object(&a_path)?;
    backend.link(&a_obj, &dir_obj, b"a-link.txt")?;
    assert_eq!(backend.stat(&a_obj)?.link_count(), 2);

    let b_path = dir.path().join("b.txt");
    fs::write(&b_path, b"beta")?;

    assert_eq!(
        backend.rename(
            &dir_obj,
            b"a.txt",
            &dir_obj,
            b"b.txt",
            RenameFlags::NOREPLACE
        ),
        Err(StorageError::EXIST)
    );

    backend.rename(
        &dir_obj,
        b"a.txt",
        &dir_obj,
        b"b.txt",
        RenameFlags::EXCHANGE,
    )?;
    assert_eq!(fs::read(&a_path)?, b"beta");
    assert_eq!(fs::read(&b_path)?, b"alpha");

    backend.rename(&dir_obj, b"b.txt", &dir_obj, b"c.txt", RenameFlags::empty())?;
    assert_eq!(
        backend.stat_child(&dir_obj, b"b.txt"),
        Err(StorageError::NOENT)
    );
    assert!(backend.stat_child(&dir_obj, b"c.txt").is_ok());

    backend.unlink(&dir_obj, b"sub", true)?;
    assert_eq!(
        backend.stat_child(&dir_obj, b"sub"),
        Err(StorageError::NOENT)
    );
    Ok(())
}

#[test]
fn xattr_operations_and_child_xattr_work() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let backend = PosixBackend::new();
    let file_path = dir.path().join("xfile");
    fs::write(&file_path, b"payload")?;

    let dir_obj = pin_object(dir.path())?;
    let file_obj = pin_object(&file_path)?;

    backend.set_xattr(&file_obj, b"user.test", b"val1", XattrFlags::CREATE)?;
    assert_eq!(
        backend.set_xattr(&file_obj, b"user.test", b"dup", XattrFlags::CREATE),
        Err(StorageError::EXIST)
    );
    backend.set_xattr(&file_obj, b"user.test", b"val2", XattrFlags::REPLACE)?;
    assert_eq!(backend.size_xattr(&file_obj, b"user.test")?, 4);

    let mut buf = [0u8; 8];
    let read = backend.get_xattr(&file_obj, b"user.test", &mut buf)?;
    assert_eq!(&buf[..read], b"val2");

    let listed = backend.list_xattr(&file_obj)?;
    assert!(listed.contains(&b"user.test".to_vec()));

    let child_val = backend.read_child_xattr(&dir_obj, b"xfile", c"user.test")?;
    assert_eq!(child_val, Some(b"val2".to_vec()));

    backend.remove_xattr(&file_obj, b"user.test")?;
    assert_eq!(
        backend.size_xattr(&file_obj, b"user.test"),
        Err(StorageError::NODATA)
    );
    assert!(file_obj.xattr_io().is_some());
    Ok(())
}

#[test]
fn scrub_directory_descent_refuses_symlinks_and_lists_children()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let outside = TempDir::new()?;
    let backend = PosixBackend::new();

    let sub_dir = dir.path().join("nested");
    fs::create_dir(&sub_dir)?;
    fs::write(dir.path().join("top"), b"top")?;
    fs::write(sub_dir.join("inner"), b"inner")?;
    symlink(outside.path(), dir.path().join("escape"))?;

    let root_obj = pin_object(dir.path())?;
    let children = backend.list_dir_children(&root_obj)?;
    assert!(children.iter().any(|c| c.name == b"top"));
    assert!(children.iter().any(|c| c.name == b"nested"));
    assert!(children.iter().any(|c| c.name == b"escape"));

    let sub_obj = backend.open_child_dir(&root_obj, b"nested")?;
    let sub_children = backend.list_dir_children(sub_obj.as_ref())?;
    assert_eq!(sub_children.len(), 1);
    assert_eq!(sub_children[0].name, b"inner");

    let Err(sym_err) = backend.open_child_dir(&root_obj, b"escape") else {
        panic!("expected error when descending into symlink");
    };
    assert!(
        matches!(sym_err, StorageError::LOOP | StorageError::NOTDIR),
        "expected ELOOP or ENOTDIR when descending into symlink, got {sym_err}"
    );
    assert!(matches!(
        backend.open_child_dir(&root_obj, b"../escape"),
        Err(StorageError::INVAL)
    ));
    assert!(matches!(
        backend.open_child_dir(&root_obj, b"top"),
        Err(StorageError::NOTDIR)
    ));
    Ok(())
}

#[test]
fn foreign_objects_fail_with_inval_on_every_method() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let backend = PosixBackend::new();
    let real = pin_object(dir.path())?;
    let foreign = ForeignObject;

    assert_eq!(backend.stat(&foreign), Err(StorageError::INVAL));
    assert_eq!(backend.stat_child(&foreign, b"a"), Err(StorageError::INVAL));
    assert_eq!(backend.statfs(&foreign), Err(StorageError::INVAL));
    assert_eq!(backend.volume_id(&foreign, 1), Err(StorageError::INVAL));
    assert_eq!(
        backend.volume_id_child(&foreign, b"a", 1),
        Err(StorageError::INVAL)
    );
    assert_eq!(
        backend.is_immutable_or_append_only(&foreign),
        Err(StorageError::INVAL)
    );
    assert_eq!(backend.readlink(&foreign), Err(StorageError::INVAL));
    assert_eq!(backend.chmod(&foreign, 0o600), Err(StorageError::INVAL));
    assert_eq!(
        backend.chown(&foreign, Some(0), None),
        Err(StorageError::INVAL)
    );
    assert_eq!(
        backend.utimens(&foreign, SetTimestamps::default()),
        Err(StorageError::INVAL)
    );
    assert_eq!(backend.truncate(&foreign, 0), Err(StorageError::INVAL));
    assert_eq!(
        backend.mkdir(&foreign, b"d", 0o755),
        Err(StorageError::INVAL)
    );
    assert_eq!(
        backend.mknod(&foreign, b"p", mode_bits::S_IFIFO | 0o600, 0),
        Err(StorageError::INVAL)
    );
    assert_eq!(
        backend.symlink(&foreign, b"s", b"t"),
        Err(StorageError::INVAL)
    );
    assert_eq!(
        backend.link(&foreign, &real, b"l"),
        Err(StorageError::INVAL)
    );
    assert_eq!(
        backend.link(&real, &foreign, b"l"),
        Err(StorageError::INVAL)
    );
    assert_eq!(
        backend.unlink(&foreign, b"a", false),
        Err(StorageError::INVAL)
    );
    assert_eq!(
        backend.rename(&foreign, b"a", &real, b"b", RenameFlags::empty()),
        Err(StorageError::INVAL)
    );
    assert_eq!(
        backend.size_xattr(&foreign, b"user.a"),
        Err(StorageError::INVAL)
    );
    let mut buf = [0u8; 4];
    assert_eq!(
        backend.get_xattr(&foreign, b"user.a", &mut buf),
        Err(StorageError::INVAL)
    );
    assert_eq!(
        backend.set_xattr(&foreign, b"user.a", b"v", XattrFlags::empty()),
        Err(StorageError::INVAL)
    );
    assert_eq!(
        backend.remove_xattr(&foreign, b"user.a"),
        Err(StorageError::INVAL)
    );
    assert_eq!(backend.list_xattr(&foreign), Err(StorageError::INVAL));
    assert_eq!(
        backend.read_child_xattr(&foreign, b"a", c"user.a"),
        Err(StorageError::INVAL)
    );
    assert_eq!(
        backend.list_dir_children(&foreign),
        Err(StorageError::INVAL)
    );
    assert!(matches!(
        backend.open_child_dir(&foreign, b"sub"),
        Err(StorageError::INVAL)
    ));
    Ok(())
}
