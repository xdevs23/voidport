// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::{BorrowedFd, OwnedFd};
use std::sync::Arc;

use rustix::fs::OFlags;
use rustix::io::{Errno, ReadWriteFlags};
use voidport_actor::{FairKey, with_fair_key};
use voidport_backend::{StorageBackend, StorageError};
use voidport_coherence::{CoherenceError, DirectMode, IoGuard};
use voidport_host::{FileOffset, HostIo, errno_of_storage};
use voidport_locks::LockKind;
use voidport_meta::StripReason;
use voidport_proto::frame::Frame;
use voidport_proto::ops::file::{
    FsyncRequest, FsyncResponse, ReadInto, ReadRequest, WriteRequest, fsync_flags, read_flags,
    write_flags,
};
use voidport_proto::ops::recall::{
    RecalledRequest, RecalledResponse, RelinquishRequest, RelinquishResponse,
};
use voidport_transport::{
    DeferredWrite, FrameOutcome, ReadPlan, SharedFd, TransferFd, WriteCommit, WritePlan,
    WriteTarget,
};
use zerocopy::byteorder::little_endian::U32;

use super::lock::reopen_pin;
use super::{OpCtx, expect_request};
use crate::data::ResultTraceExt as _;
use crate::data::metadata::{self, PrivilegeStrip};
use crate::data::plane::DataPlane;
use crate::data::session::{CancelTarget, FileHandleData, OpenHandle, SessionHandle};

pub async fn recalled(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame
        .request::<RecalledRequest>()
        .map_err(|_| Errno::INVAL)?;
    ctx.plane
        .coherence
        .recalled(ctx.session.coherence_session(), req.body().recall.get())
        .await
        .or_trace("coherence stopped before recalled");
    ctx.reply(&RecalledResponse {
        reserved: U32::ZERO,
    })
}

pub async fn relinquish(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    expect_request::<RelinquishRequest>(frame)?;
    ctx.plane
        .coherence
        .relinquish(ctx.session.coherence_session())
        .await
        .map_err(CoherenceError::to_errno)?;
    ctx.reply(&RelinquishResponse {
        reserved: U32::ZERO,
    })
}

pub async fn prepare_read(ctx: &OpCtx<'_>, req: ReadRequest) -> ReadPlan {
    prepare_read_inner(ctx, req)
        .await
        .unwrap_or_else(ReadPlan::Error)
}

struct CancelGuard {
    session: SessionHandle,
    conn_id: u64,
    request_id: u64,
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        self.session
            .unregister_cancel(self.conn_id, self.request_id);
    }
}

async fn prepare_read_inner(ctx: &OpCtx<'_>, req: ReadRequest) -> Result<ReadPlan, Errno> {
    let file = ctx.session.file_handle(req.handle.get()).await?;
    let offset = FileOffset::try_from(req.offset.get())?;
    let for_page_fill = req.read_into() == ReadInto::PageCache;
    let direct = DirectMode::of(file.transfer.is_direct());
    let fd = acquire_active_fd(ctx, &file, for_page_fill, direct)
        .await?
        .into_shared();
    let mut flags = req.flags.get();
    if !file.cached {
        flags &= !read_flags::AHEAD;
    }
    let stop_ahead = if file.cached && flags & read_flags::AHEAD != 0 {
        let (target, rx) = CancelTarget::for_readahead(file.node_id);
        ctx.session
            .register_cancel(ctx.session_conn_id, ctx.request_id, target);
        Some(rx)
    } else {
        None
    };
    Ok(ReadPlan::Ready {
        fd,
        transfer: file.transfer,
        offset,
        size: u64::from(req.size.get()),
        flags,
        stop_ahead,
    })
}

pub async fn prepare_write(ctx: &OpCtx<'_>, req: WriteRequest) -> WritePlan {
    prepare_write_inner(ctx, req)
        .await
        .unwrap_or_else(WritePlan::Error)
}

async fn prepare_write_metadata(
    host_io: &HostIo,
    backend: &Arc<dyn StorageBackend>,
    session: &SessionHandle,
    strip_priv: bool,
    fd: &SharedFd,
) -> Result<Option<WriteCommit>, Errno> {
    let namespace = session.namespace();
    if namespace.metadata().is_noop() {
        return Ok(None);
    }
    let obj = DataPlane::backend_object(Arc::clone(fd));
    let ns_before = Arc::clone(&namespace);
    let backend_before = Arc::clone(backend);
    let obj_before = Arc::clone(&obj);
    let before_fp = host_io
        .pool()
        .spawn(move || {
            let attr = backend_before.stat(obj_before.as_ref())?;
            let before_fp = attr.fingerprint();
            if strip_priv {
                drop(metadata::strip_privileged_in_place(
                    &ns_before,
                    backend_before.as_ref(),
                    obj_before.as_ref(),
                    &attr,
                    StripReason::Write,
                    attr.mode(),
                )?);
            }
            Ok::<_, StorageError>(before_fp)
        })
        .await
        .map_err(|_| Errno::IO)?
        .map_err(errno_of_storage)?;
    let backend_after = Arc::clone(backend);
    Ok(Some(Box::new(move || {
        let strip =
            if strip_priv {
                backend_after.stat(obj.as_ref()).ok().map_or(
                    PrivilegeStrip::CapabilitiesOnly,
                    |attr| PrivilegeStrip::All {
                        reason: StripReason::Write,
                        mode_before: attr.mode(),
                    },
                )
            } else {
                PrivilegeStrip::CapabilitiesOnly
            };
        if let Err(err) = metadata::rekey_after_mutation(
            &namespace,
            backend_after.as_ref(),
            obj.as_ref(),
            before_fp,
            strip,
        ) {
            tracing::debug!(?err, "failed to refresh metadata fingerprint after write");
        }
    })))
}

#[derive(Debug)]
pub(super) struct LeaseFd(pub(super) IoGuard);

impl TransferFd for LeaseFd {
    fn borrow_fd(&self) -> Option<BorrowedFd<'_>> {
        self.0.as_fd()
    }
}

enum ActiveFd {
    Lease(IoGuard),
    Owned(Arc<OwnedFd>),
}

impl ActiveFd {
    fn into_shared(self) -> SharedFd {
        match self {
            Self::Lease(guard) => Arc::new(LeaseFd(guard)),
            Self::Owned(fd) => fd,
        }
    }
}

fn write_rw_flags(open: OFlags) -> ReadWriteFlags {
    let mut rw_flags = ReadWriteFlags::empty();
    if open.contains(OFlags::APPEND) {
        rw_flags |= ReadWriteFlags::APPEND;
    }
    if open.contains(OFlags::DSYNC) {
        rw_flags |= ReadWriteFlags::DSYNC;
    }
    if open.contains(OFlags::SYNC) {
        rw_flags |= ReadWriteFlags::SYNC;
    }
    rw_flags
}

fn defer_write_fd(ctx: &OpCtx<'_>, file: &FileHandleData, strip_priv: bool) -> DeferredWrite {
    let coherence = ctx.plane.coherence.clone();
    let host_io = ctx.plane.host_io.clone();
    let backend = Arc::clone(&ctx.plane.backend);
    let session = ctx.session.clone();
    let (session_conn_id, request_id) = (ctx.session_conn_id, ctx.request_id);
    let (identity, cached, direct) = (
        file.identity.host_identity(),
        file.cached,
        DirectMode::of(file.transfer.is_direct()),
    );
    let (target, mut cancel_rx, _) = CancelTarget::new(None);
    session.register_cancel(session_conn_id, request_id, target);
    let fair_key = FairKey::Session(session.id());
    Box::pin(with_fair_key(fair_key, async move {
        let cancel_guard = CancelGuard {
            session: session.clone(),
            conn_id: session_conn_id,
            request_id,
        };
        let guard = tokio::select! {
            biased;
            _ = cancel_rx.wait_for(|&c| c) => return Err(Errno::INTR),
            res = coherence.acquire_io(session.coherence_session(), identity, cached, false, direct) => {
                res.map_err(CoherenceError::to_errno)?
            }
        };
        drop(cancel_guard);
        let fd: SharedFd = Arc::new(LeaseFd(guard));
        let on_written =
            prepare_write_metadata(&host_io, &backend, &session, strip_priv, &fd).await?;
        Ok(WriteTarget { fd, on_written })
    }))
}

async fn prepare_write_inner(ctx: &OpCtx<'_>, req: WriteRequest) -> Result<WritePlan, Errno> {
    let file = ctx.session.file_handle(req.handle.get()).await?;
    if !file.access.permits(LockKind::Write) {
        return Err(Errno::BADF);
    }
    let offset = FileOffset::try_from(req.offset.get())?;
    let strip_priv = req.write_flags.get() & write_flags::PRIVILEGED_STRIP != 0;
    let rw_flags = write_rw_flags(file.flags);
    let transfer = file.transfer;

    let Some(fd) = try_immediate_fd(ctx, &file, false, DirectMode::of(transfer.is_direct()))
        .await?
        .map(ActiveFd::into_shared)
    else {
        return Ok(WritePlan::Deferred {
            ready: defer_write_fd(ctx, &file, strip_priv),
            transfer,
            flags: rw_flags,
            offset,
        });
    };

    let on_written = prepare_write_metadata(
        &ctx.plane.host_io,
        &ctx.plane.backend,
        ctx.session,
        strip_priv,
        &fd,
    )
    .await?;
    let target = WriteTarget { fd, on_written };
    if rw_flags.contains(ReadWriteFlags::APPEND) {
        Ok(WritePlan::Collected {
            target,
            transfer,
            flags: rw_flags,
            offset,
        })
    } else {
        Ok(WritePlan::Streamed {
            target,
            transfer,
            flags: rw_flags,
            offset,
        })
    }
}

async fn try_immediate_fd(
    ctx: &OpCtx<'_>,
    file: &FileHandleData,
    for_page_fill: bool,
    direct: DirectMode,
) -> Result<Option<ActiveFd>, Errno> {
    if let Some(own) = &file.own_fd {
        return Ok(Some(ActiveFd::Owned(Arc::clone(own))));
    }
    ctx.plane.coherence.mark_open_used(
        ctx.session.coherence_session(),
        file.identity.host_identity(),
        file.epoch,
    );
    Ok(ctx
        .plane
        .coherence
        .try_acquire_io(
            ctx.session.coherence_session(),
            file.identity.host_identity(),
            file.cached,
            for_page_fill,
            direct,
        )
        .await
        .map_err(CoherenceError::to_errno)?
        .map(ActiveFd::Lease))
}

async fn acquire_active_fd(
    ctx: &OpCtx<'_>,
    file: &FileHandleData,
    for_page_fill: bool,
    direct: DirectMode,
) -> Result<ActiveFd, Errno> {
    if let Some(active) = try_immediate_fd(ctx, file, for_page_fill, direct).await? {
        return Ok(active);
    }
    let (target, mut cancel_rx, _) = CancelTarget::new(None);
    ctx.session
        .register_cancel(ctx.session_conn_id, ctx.request_id, target);
    let cancel_guard = CancelGuard {
        session: ctx.session.clone(),
        conn_id: ctx.session_conn_id,
        request_id: ctx.request_id,
    };
    let guard = tokio::select! {
        biased;
        _ = cancel_rx.wait_for(|&c| c) => return Err(Errno::INTR),
        res = ctx.plane.coherence.acquire_io(
            ctx.session.coherence_session(),
            file.identity.host_identity(),
            file.cached,
            for_page_fill,
            direct,
        ) => res.map_err(CoherenceError::to_errno)?,
    };
    drop(cancel_guard);
    Ok(ActiveFd::Lease(guard))
}

pub async fn fsync(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame.request::<FsyncRequest>().map_err(|_| Errno::INVAL)?;
    let body = req.body();
    let datasync = body.flags.get() & fsync_flags::DATASYNC != 0;
    let (active, synced_file) = match ctx.session.handle(body.handle.get()).await? {
        OpenHandle::File(file) => {
            let host_id = file.identity.host_identity();
            (
                Some(acquire_active_fd(ctx, &file, false, DirectMode::Any).await?),
                Some(host_id),
            )
        }
        OpenHandle::Directory(dir) => {
            let active = if let Some(list_fd) = dir.list_fd {
                Some(ActiveFd::Owned(list_fd))
            } else if let Some(pin) = dir.pin {
                Some(ActiveFd::Owned(
                    reopen_pin(ctx, pin, OFlags::RDONLY | OFlags::DIRECTORY).await?,
                ))
            } else {
                None
            };
            (active, None)
        }
    };
    if let Some(active) = active {
        ctx.plane
            .host_io
            .fsync(active.into_shared(), datasync)
            .await?;
    }
    if let Some(host_id) = synced_file {
        ctx.plane.dax.refresh_file_metadata(host_id).await;
    }
    ctx.reply(&FsyncResponse {})
}
