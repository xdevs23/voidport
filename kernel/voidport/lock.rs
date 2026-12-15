// SPDX-License-Identifier: GPL-2.0

pub(crate) mod owed;

use kernel::bindings;
use kernel::prelude::*;
use voidport_proto::ops::file::{lock_type, FileLock, LockDomain, SetlkRequest};
use voidport_session::owed as session_owed;
use voidport_transport::task::NoFsScope;
use voidport_transport::wire::Caller;
use zerocopy::byteorder::little_endian::{U32, U64};

use crate::handle::{file_handle, Handle};
use crate::node::VoidportInode;
use crate::ops::{LockWait, Through};
use crate::session::{CallError, Session};
use crate::vfs::{status, RecordLock};

const TYPES: [(u32, u32); 3] = [
    (bindings::F_RDLCK, lock_type::READ),
    (bindings::F_WRLCK, lock_type::WRITE),
    (bindings::F_UNLCK, lock_type::UNLOCK),
];

const END_OF_FILE: bindings::loff_t = bindings::loff_t::MAX;

const REMOTE_HOLDER: bindings::pid_t = -1;

pub(crate) unsafe extern "C" fn lock(
    file: *mut bindings::file,
    cmd: c_int,
    fl: *mut bindings::file_lock,
) -> c_int {
    let _scope = NoFsScope::enter();
    // SAFETY: the VFS passes a live file this filesystem opened and the lock
    // of the call.
    status(unsafe { record_lock(file, cmd, fl) })
}

/// # Safety
///
/// `file` is a live file this filesystem opened, and `fl` is the lock of the
/// call.
unsafe fn record_lock(
    file: *mut bindings::file,
    cmd: c_int,
    fl: *mut bindings::file_lock,
) -> Result {
    if u32::try_from(cmd) == Ok(bindings::F_CANCELLK) {
        return Ok(());
    }
    // SAFETY: the promises of the caller hold. The inode of a live file is
    // live, and the handle of the file lasts while the call uses the file.
    let (inode, handle, asked) = unsafe {
        (
            VoidportInode::from_file(file),
            file_handle(file).ok_or(EIO)?,
            RecordLock::read(fl),
        )
    };
    let session = inode.session();
    let description = (asked.owner == file.cast()).then_some(handle);
    let owner = match description {
        Some(handle) => handle.lock_owner(),
        None => inode.mount().lock_owner(asked.owner),
    };
    let request = wire_lock(&asked, owner)?;
    // SAFETY: `file` is a live voidport file of `inode`.
    let binding = unsafe { handle.ensure_live(inode, file, false)? };
    let through = binding.through(Caller::current());
    if RecordLock::is_conflict_query(cmd) {
        let conflict = conflict(&asked, session.getlk(through, request)?)?;
        // SAFETY: `fl` is the lock of the call, which tests for a conflict.
        unsafe { conflict.report_conflict(fl) };
        return Ok(());
    }
    if asked.deferred_grant {
        return Err(voidport_transport::errno::enolck());
    }
    let body = through.setlk(request, wait_of(&asked), LockDomain::Record);
    if let Some(handle) = description {
        return set_description_lock(session, handle, binding.generation, through, body);
    }
    if session_owed::setlk_leaves_lock(body.lock.lock_type.get()) {
        inode.reserve_flush(through.caller, body.lock.owner.get())?;
    }
    session.setlk(through, body)
}

fn set_description_lock(
    session: &Session,
    handle: &Handle,
    generation: u64,
    through: Through,
    body: SetlkRequest,
) -> Result {
    if !session_owed::setlk_leaves_lock(body.lock.lock_type.get()) {
        return session.setlk(through, body);
    }
    handle.reserve_description_unlock(generation, through, &body)?;
    let placed = session.setlk_telling(through, body);
    if !matches!(placed, Err(CallError::Unchanged(_))) {
        handle.mark_description_lock_placed(body.domain(), generation);
    }
    placed.map_err(Error::from)
}

pub(crate) unsafe extern "C" fn flock(
    file: *mut bindings::file,
    _: c_int,
    fl: *mut bindings::file_lock,
) -> c_int {
    let _scope = NoFsScope::enter();
    // SAFETY: the VFS passes a live file this filesystem opened and the lock
    // of the call.
    status(unsafe { flock_lock(file, fl) })
}

/// # Safety
///
/// `file` is a live file this filesystem opened, and `fl` is the lock of the
/// call.
unsafe fn flock_lock(file: *mut bindings::file, fl: *mut bindings::file_lock) -> Result {
    // SAFETY: the promises of the caller hold. The inode of a live file is
    // live, and the handle of the file lasts while the call uses the file.
    let (inode, handle, asked) = unsafe {
        (
            VoidportInode::from_file(file),
            file_handle(file).ok_or(EIO)?,
            RecordLock::read(fl),
        )
    };
    // SAFETY: `file` is a live voidport file of `inode`.
    let binding = unsafe { handle.ensure_live(inode, file, false)? };
    let through = binding.through(Caller::current());
    let body = through.setlk(
        wire_lock(&asked, handle.lock_owner())?,
        wait_of(&asked),
        LockDomain::Flock,
    );
    set_description_lock(inode.session(), handle, binding.generation, through, body)
}

fn wait_of(asked: &RecordLock) -> LockWait {
    if asked.sleep && u32::from(asked.kind) != bindings::F_UNLCK {
        LockWait::Block
    } else {
        LockWait::Try
    }
}

fn wire_lock(asked: &RecordLock, owner: u64) -> Result<FileLock> {
    let kind = TYPES
        .iter()
        .find(|(kernel, _)| *kernel == u32::from(asked.kind))
        .map(|&(_, wire)| wire)
        .ok_or(EINVAL)?;
    let end = match asked.end {
        END_OF_FILE => u64::MAX,
        end => u64::try_from(end).map_err(|_| EINVAL)?,
    };
    Ok(FileLock {
        start: U64::new(u64::try_from(asked.start).map_err(|_| EINVAL)?),
        end: U64::new(end),
        owner: U64::new(owner),
        pid: U32::new(u32::try_from(asked.pid).map_err(|_| EINVAL)?),
        lock_type: U32::new(kind),
    })
}

fn conflict(asked: &RecordLock, found: FileLock) -> Result<RecordLock> {
    let kind = TYPES
        .iter()
        .find(|(_, wire)| *wire == found.lock_type.get())
        .and_then(|&(kernel, _)| u8::try_from(kernel).ok())
        .ok_or(EIO)?;
    let (start, end) = if u32::from(kind) == bindings::F_UNLCK {
        (asked.start, asked.end)
    } else {
        let start = bindings::loff_t::try_from(found.start.get()).map_err(|_| EIO)?;
        let end = match found.end.get() {
            u64::MAX => END_OF_FILE,
            end => bindings::loff_t::try_from(end).map_err(|_| EIO)?,
        };
        if end < start {
            return Err(EIO);
        }
        (start, end)
    };
    Ok(RecordLock {
        start,
        end,
        pid: REMOTE_HOLDER,
        kind,
        ..*asked
    })
}
