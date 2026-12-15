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
use voidport_transport::wire::Caller;
use zerocopy::byteorder::little_endian::{U32, U64};

use super::{acknowledged_operations, Operation, Paged, Request, Unserved};
use crate::cleanup::Cleanup;
use crate::connection::{Data, ReplyTail};
use crate::session::{CallError, ExtractError, PipelineSubmit, Session};

#[derive(Clone, Copy)]
pub(crate) struct Through {
    pub(crate) caller: Caller,
    pub(crate) node_id: u64,
    pub(crate) handle: u64,
}

impl Through {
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

#[derive(Clone, Copy)]
pub(crate) enum UnlockSent {
    Answered,
    SessionEnded,
    Unanswered,
}

#[derive(Clone, Copy)]
pub(crate) enum Privileged {
    Keep,
    Strip,
}

#[derive(Clone, Copy)]
pub(crate) enum SyncScope {
    Full,
    DataOnly,
}

#[derive(Clone, Copy)]
pub(crate) enum LockWait {
    Try,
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
        _: ReplyTail<'_>,
    ) -> core::result::Result<u32, ExtractError> {
        Ok(response.written.get())
    }
}

impl Operation for GetlkRequest {
    type Response = GetlkResponse;
    type Output = FileLock;

    fn extract(
        &self,
        response: &GetlkResponse,
        _: &[u8],
        _: ReplyTail<'_>,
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

    fn cleanup(&self, caller: Caller, node_id: u64) -> Result<Option<KBox<Cleanup>>> {
        if !owed::setlk_leaves_lock(self.lock.lock_type.get()) {
            return Ok(None);
        }
        Cleanup::lock(caller, node_id, unlock_of(self), None).map(Some)
    }

    fn extract(
        &self,
        _: &SetlkResponse,
        _: &[u8],
        _: ReplyTail<'_>,
    ) -> core::result::Result<(), ExtractError> {
        Ok(())
    }
}

fn write_request(
    through: Through,
    offset: u64,
    data_len: usize,
    privileged: Privileged,
) -> Result<WriteRequest> {
    Ok(WriteRequest {
        handle: U64::new(through.handle),
        offset: U64::new(offset),
        data_len: U32::new(u32::try_from(data_len).map_err(|_| EINVAL)?),
        flags: U32::ZERO,
        write_flags: U32::new(match privileged {
            Privileged::Keep => 0,
            Privileged::Strip => write_flags::PRIVILEGED_STRIP,
        }),
        reserved: U32::ZERO,
    })
}

impl Session {
    pub(crate) fn write(
        &self,
        through: Through,
        offset: u64,
        data: &dyn Data,
        privileged: Privileged,
        unserved: Unserved,
        fatal_only: bool,
    ) -> Result<u32> {
        let body = write_request(through, offset, data.len(), privileged)?;
        let mut request = Request::new(through.caller, through.node_id, body)
            .data(data)
            .unserved(unserved);
        if fatal_only {
            request = request.fatal_interrupt();
        }
        self.call(request)
    }

    pub(crate) fn try_submit_write(
        &self,
        through: Through,
        offset: u64,
        data: &dyn Data,
        has_in_flight: bool,
    ) -> PipelineSubmit<WriteRequest> {
        let body = match write_request(through, offset, data.len(), Privileged::Keep) {
            Ok(body) => body,
            Err(error) => return PipelineSubmit::Failed(error),
        };
        let request = Request::new(through.caller, through.node_id, body)
            .data(data)
            .fatal_interrupt();
        self.try_submit_pipeline(&request, has_in_flight)
    }

    pub(crate) fn flush(&self, through: Through, lock_owner: u64) -> Result {
        let body = FlushRequest {
            handle: U64::new(through.handle),
            lock_owner: U64::new(lock_owner),
        };
        self.call(Request::new(through.caller, through.node_id, body).fatal_interrupt())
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

    pub(crate) fn setlk(&self, through: Through, body: SetlkRequest) -> Result {
        self.call(Request::new(through.caller, through.node_id, body))
    }

    pub(crate) fn setlk_telling(
        &self,
        through: Through,
        body: SetlkRequest,
    ) -> core::result::Result<(), CallError> {
        self.call_telling(Request::new(through.caller, through.node_id, body))
            .map(|(output, _)| output)
    }

    pub(crate) fn unlock_in(
        &self,
        generation: u64,
        through: Through,
        unlock: SetlkRequest,
    ) -> UnlockSent {
        let request = Request::new(through.caller, through.node_id, unlock).fatal_interrupt();
        match self.call_in(generation, request) {
            Ok(Some(())) | Err(CallError::Unchanged(_)) => UnlockSent::Answered,
            Ok(None) => UnlockSent::SessionEnded,
            Err(CallError::Unknown(_)) => UnlockSent::Unanswered,
        }
    }
}
