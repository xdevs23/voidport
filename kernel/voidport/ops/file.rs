// SPDX-License-Identifier: GPL-2.0

use kernel::prelude::*;
use voidport_proto::message::WireMessage;
use voidport_proto::ops::file::{
    fsync_flags, lock_type, setlk_flags, write_flags, FileLock, FlushRequest, FlushResponse,
    FsyncRequest, FsyncResponse, GetlkRequest, GetlkResponse, LockDomain, SetlkRequest,
    SetlkResponse, WriteRequest, WriteResponse,
};
use voidport_session::interrupt::{self, InterruptClass};
use voidport_session::owed;
use voidport_session::replay::OpenFlags;
use zerocopy::byteorder::little_endian::{U32, U64};

use super::{acknowledged_operations, Operation, Paged, Request, Unserved};
use crate::cleanup::Cleanup;
use crate::connection::{Data, Landing};
use crate::session::{CallError, ExtractError, Session};
use crate::wire::Caller;

#[derive(Clone, Copy)]
pub(crate) struct Through {
    pub(crate) caller: Caller,
    pub(crate) node_id: u64,
    pub(crate) handle: u64,
}

impl Through {
    /// The Setlk that places or ends `lock` in `domain` through the handle.
    pub(crate) fn setlk(self, lock: FileLock, wait: LockWait, domain: LockDomain) -> SetlkRequest {
        let waits = match wait {
            LockWait::Try => 0,
            LockWait::Block => setlk_flags::WAIT,
        };
        SetlkRequest {
            handle: U64::new(self.handle),
            lock,
            flags: U32::new(waits | domain.flags()),
            reserved: U32::ZERO,
        }
    }
}

/// The Setlk that gives back the lock `placing` places: one of the same
/// owner, range, handle and lock domain that does not wait.
pub(crate) fn unlock_of(placing: &SetlkRequest) -> SetlkRequest {
    SetlkRequest {
        lock: FileLock {
            lock_type: U32::new(lock_type::UNLOCK),
            ..placing.lock
        },
        flags: U32::new(placing.domain().flags()),
        ..*placing
    }
}

/// The Setlk that gives back every lock of the owner of `placing` in the lock
/// domain of `placing`: an unlock of the whole file through the same handle.
pub(crate) fn whole_file_unlock_of(placing: &SetlkRequest) -> SetlkRequest {
    unlock_of(&SetlkRequest {
        lock: FileLock {
            start: U64::ZERO,
            end: U64::new(u64::MAX),
            ..placing.lock
        },
        ..*placing
    })
}

/// What became of an unlock sent in one session.
#[derive(Clone, Copy)]
pub(crate) enum UnlockSent {
    /// The server answered the unlock, with a success or with an error.
    Answered,
    /// The session ended, and the server ended the locks with it.
    SessionEnded,
    /// No answer arrived while the session lasted: a fatal signal ended the
    /// wait, the connection was lost, or the request failed locally.
    Unanswered,
}

/// Whether a write keeps the setuid and setgid bits of its file, or has the
/// server clear them.
#[derive(Clone, Copy)]
pub(crate) enum Privileged {
    Keep,
    Strip,
}

/// What an fsync puts on stable storage: everything of the file, or its data
/// and what reading the data needs.
#[derive(Clone, Copy)]
pub(crate) enum SyncScope {
    Full,
    DataOnly,
}

/// Whether a Setlk waits while a lock of another owner is in the way.
#[derive(Clone, Copy)]
pub(crate) enum LockWait {
    /// It fails at once.
    Try,
    /// Its reply comes once no such lock is in the way.
    Block,
}

acknowledged_operations!(
    FlushRequest => FlushResponse,
    FsyncRequest => FsyncResponse,
);

impl Paged for WriteRequest {
    fn cut(mut self, len: usize) -> Self {
        let len = u32::try_from(len).unwrap_or(u32::MAX);
        self.data_len = U32::new(self.data_len.get().min(len));
        self
    }
}

impl Operation for WriteRequest {
    type Response = WriteResponse;
    type Output = u32;

    fn extract(
        &self,
        response: &WriteResponse,
        _: &[u8],
        _: &Landing,
    ) -> core::result::Result<u32, ExtractError> {
        Ok(response.written.get())
    }
}

impl Operation for GetlkRequest {
    type Response = GetlkResponse;
    /// The lock of another owner in the way, or the lock asked about marked
    /// unlocked.
    type Output = FileLock;

    fn extract(
        &self,
        response: &GetlkResponse,
        _: &[u8],
        _: &Landing,
    ) -> core::result::Result<FileLock, ExtractError> {
        Ok(response.lock)
    }
}

impl Operation for SetlkRequest {
    type Response = SetlkResponse;
    type Output = ();

    fn interrupt_class(&self) -> InterruptClass {
        if self.flags.get() & setlk_flags::WAIT != 0
            && interrupt::setlk_cut_short(self.lock.lock_type.get())
        {
            interrupt::of(Self::OPCODE, OpenFlags::NONE)
        } else {
            InterruptClass::NeverCutShort
        }
    }

    /// Reserves the record of the lock the reply places, as
    /// `owed::setlk_leaves_lock` returns: an unlock of the same owner, range,
    /// handle and lock domain gives it back when the caller left before the
    /// reply.
    fn cleanup(&self, caller: Caller, node_id: u64) -> Result<Option<KBox<Cleanup>>> {
        if !owed::setlk_leaves_lock(self.lock.lock_type.get()) {
            return Ok(None);
        }
        Cleanup::lock(caller, node_id, unlock_of(self)).map(Some)
    }

    fn extract(
        &self,
        _: &SetlkResponse,
        _: &[u8],
        _: &Landing,
    ) -> core::result::Result<(), ExtractError> {
        Ok(())
    }
}

impl Session {
    pub(crate) fn write(
        &self,
        through: Through,
        offset: u64,
        data: &dyn Data,
        privileged: Privileged,
        unserved: Unserved,
    ) -> Result<u32> {
        let body = WriteRequest {
            handle: U64::new(through.handle),
            offset: U64::new(offset),
            data_len: U32::new(u32::try_from(data.len()).map_err(|_| EINVAL)?),
            flags: U32::ZERO,
            write_flags: U32::new(match privileged {
                Privileged::Keep => 0,
                Privileged::Strip => write_flags::PRIVILEGED_STRIP,
            }),
            reserved: U32::ZERO,
        };
        self.call(
            Request::new(through.caller, through.node_id, body)
                .data(data)
                .unserved(unserved),
        )
    }

    /// Sends the server a notice that a descriptor of a handle closed, which
    /// releases the record locks of `lock_owner`.
    pub(crate) fn flush(&self, through: Through, lock_owner: u64) -> Result {
        let body = FlushRequest {
            handle: U64::new(through.handle),
            lock_owner: U64::new(lock_owner),
        };
        self.call(Request::new(through.caller, through.node_id, body))
    }

    pub(crate) fn fsync(&self, through: Through, scope: SyncScope) -> Result {
        let body = FsyncRequest {
            handle: U64::new(through.handle),
            flags: U32::new(match scope {
                SyncScope::Full => 0,
                SyncScope::DataOnly => fsync_flags::DATASYNC,
            }),
            reserved: U32::ZERO,
        };
        self.call(Request::new(through.caller, through.node_id, body))
    }

    pub(crate) fn getlk(&self, through: Through, lock: FileLock) -> Result<FileLock> {
        let body = GetlkRequest {
            handle: U64::new(through.handle),
            lock,
        };
        self.call(Request::new(through.caller, through.node_id, body))
    }

    /// Sends `body`, which [`Through::setlk`] made for `through`.
    pub(crate) fn setlk(&self, through: Through, body: SetlkRequest) -> Result {
        self.call(Request::new(through.caller, through.node_id, body))
    }

    /// As [`Self::setlk`], telling a Setlk that the server answered with an
    /// error, which placed nothing, apart from one that may have placed a
    /// lock.
    pub(crate) fn setlk_telling(
        &self,
        through: Through,
        body: SetlkRequest,
    ) -> core::result::Result<(), CallError> {
        self.call_telling(Request::new(through.caller, through.node_id, body))
            .map(|(output, _)| output)
    }

    /// Sends `unlock`, an unlock of locks placed through `through`, in the
    /// session of `generation` only.
    pub(crate) fn unlock_in(
        &self,
        generation: u64,
        through: Through,
        unlock: SetlkRequest,
    ) -> UnlockSent {
        let request = Request::new(through.caller, through.node_id, unlock);
        match self.call_in(generation, request) {
            Ok(Some(())) | Err(CallError::Unchanged(_)) => UnlockSent::Answered,
            Ok(None) => UnlockSent::SessionEnded,
            Err(CallError::Unknown(_)) => UnlockSent::Unanswered,
        }
    }
}
