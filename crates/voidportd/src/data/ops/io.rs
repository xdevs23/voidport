// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::sync::Arc;

use rustix::fs::OFlags;
use rustix::io::{Errno, ReadWriteFlags};
use voidport_coherence::{CoherenceError, DirectMode, IoGuard};
use voidport_host::metadata::StripReason;
use voidport_host::open::reopen;
use voidport_host::{FileOffset, HostAttr, direct};
use voidport_locks::LockKind;
use voidport_proto::frame::Frame;
use voidport_proto::ops::file::{
    FsyncRequest, FsyncResponse, ReadInto, ReadRequest, WriteRequest, fsync_flags, read_flags,
    write_flags,
};
use voidport_proto::ops::recall::{
    RecalledRequest, RecalledResponse, RelinquishRequest, RelinquishResponse,
};
use voidport_transport::{FrameOutcome, ReadPlan, SharedFd, TransferFd, WritePlan};
use zerocopy::byteorder::little_endian::U32;

use super::{OpCtx, expect_request, strip_privileged_with};
use crate::data::ResultTraceExt as _;
use crate::data::descriptor_budget::DescriptorBudget;
use crate::data::metadata::MetadataHandle;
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
    match prepare_read_inner(ctx, req).await {
        Ok(plan) => plan,
        Err(errno) => ReadPlan::Error(errno),
    }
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

pub async fn prepare_write(ctx: &OpCtx<'_>, node_id: u64, req: WriteRequest) -> WritePlan {
    match prepare_write_inner(ctx, node_id, req).await {
        Ok(plan) => plan,
        Err(errno) => WritePlan::Error(errno),
    }
}

async fn strip_privileged_on_write(
    io_pool: &voidport_actor::IoPool,
    budget: &DescriptorBudget,
    metadata: &MetadataHandle,
    session: &SessionHandle,
    node_id: u64,
    fd: &SharedFd,
) -> Result<(), Errno> {
    let namespace = session.namespace();
    if session.privileged(&namespace).is_masked() {
        return Ok(());
    }
    let node = session.node(node_id).await?;
    let pin = node.pin.ok_or(Errno::STALE)?;
    let identity = node.identity.ok_or(Errno::STALE)?;
    let fd_stat = Arc::clone(fd);
    let mode_before = io_pool
        .spawn(move || {
            let raw = fd_stat.borrow_fd().ok_or(Errno::BADF)?;
            HostAttr::of(raw).map(|a| a.host_mode())
        })
        .await
        .map_err(|_| Errno::IO)??;
    strip_privileged_with(
        budget,
        metadata,
        session,
        pin,
        identity,
        StripReason::Write,
        mode_before,
    )
    .await
}

#[derive(Debug)]
struct LeaseFd(IoGuard);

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
    fn as_fd(&self) -> Result<BorrowedFd<'_>, Errno> {
        match self {
            Self::Lease(guard) => guard.as_fd().ok_or(Errno::BADF),
            Self::Owned(fd) => Ok(fd.as_fd()),
        }
    }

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

fn defer_write_fd(
    ctx: &OpCtx<'_>,
    file: &FileHandleData,
    node_id: u64,
    strip_priv: bool,
) -> voidport_transport::callback::DeferredFd {
    let coherence = ctx.plane.coherence.clone();
    let io_pool = ctx.plane.io_pool.clone();
    let budget = ctx.plane.budget.clone();
    let metadata = ctx.plane.metadata.clone();
    let session = ctx.session.clone();
    let (conn_id, request_id) = (ctx.session_conn_id, ctx.request_id);
    let (identity, cached, direct) = (
        file.identity.host_identity(),
        file.cached,
        DirectMode::of(file.transfer.is_direct()),
    );
    let (target, mut cancel_rx, _) = CancelTarget::new(None);
    session.register_cancel(conn_id, request_id, target);
    Box::pin(async move {
        let _cancel_guard = CancelGuard {
            session: session.clone(),
            conn_id,
            request_id,
        };
        let guard = tokio::select! {
            biased;
            _ = cancel_rx.wait_for(|&c| c) => return Err(Errno::INTR),
            res = coherence.acquire_io(session.coherence_session(), identity, cached, false, direct) => {
                res.map_err(CoherenceError::to_errno)?
            }
        };
        let fd: SharedFd = Arc::new(LeaseFd(guard));
        if strip_priv {
            strip_privileged_on_write(&io_pool, &budget, &metadata, &session, node_id, &fd).await?;
        }
        Ok(fd)
    })
}

async fn prepare_write_inner(
    ctx: &OpCtx<'_>,
    node_id: u64,
    req: WriteRequest,
) -> Result<WritePlan, Errno> {
    let file = ctx.session.file_handle(req.handle.get()).await?;
    if !file.access.permits(LockKind::Write) {
        return Err(Errno::BADF);
    }
    let offset = FileOffset::try_from(req.offset.get())?;
    let strip_priv = req.write_flags.get() & write_flags::PRIVILEGED_STRIP != 0;
    let rw_flags = write_rw_flags(file.flags);
    let transfer = file.transfer;

    let immediate_fd: Option<SharedFd> = if let Some(own) = &file.own_fd {
        Some(Arc::clone(own) as SharedFd)
    } else {
        ctx.plane
            .coherence
            .mark_open_used(
                ctx.session.coherence_session(),
                file.identity.host_identity(),
                file.epoch,
            )
            .await
            .or_trace("mark_open_used on write");
        ctx.plane
            .coherence
            .try_acquire_io(
                ctx.session.coherence_session(),
                file.identity.host_identity(),
                file.cached,
                false,
                DirectMode::of(transfer.is_direct()),
            )
            .await
            .map_err(CoherenceError::to_errno)?
            .map(|guard| Arc::new(LeaseFd(guard)) as SharedFd)
    };

    let Some(fd) = immediate_fd else {
        return Ok(WritePlan::Deferred {
            ready: defer_write_fd(ctx, &file, node_id, strip_priv),
            transfer,
            flags: rw_flags,
            offset,
        });
    };

    if strip_priv {
        strip_privileged_on_write(
            &ctx.plane.io_pool,
            &ctx.plane.budget,
            &ctx.plane.metadata,
            ctx.session,
            node_id,
            &fd,
        )
        .await?;
    }
    if rw_flags.contains(ReadWriteFlags::APPEND) {
        Ok(WritePlan::Collected {
            fd,
            transfer,
            flags: rw_flags,
            offset,
        })
    } else {
        Ok(WritePlan::Streamed {
            fd,
            transfer,
            flags: rw_flags,
            offset,
        })
    }
}

async fn acquire_active_fd(
    ctx: &OpCtx<'_>,
    file: &FileHandleData,
    for_page_fill: bool,
    direct: DirectMode,
) -> Result<ActiveFd, Errno> {
    if let Some(own) = &file.own_fd {
        return Ok(ActiveFd::Owned(Arc::clone(own)));
    }
    ctx.plane
        .coherence
        .mark_open_used(
            ctx.session.coherence_session(),
            file.identity.host_identity(),
            file.epoch,
        )
        .await
        .or_trace("mark_open_used on read");
    if let Some(guard) = ctx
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
    {
        return Ok(ActiveFd::Lease(guard));
    }
    let (target, mut cancel_rx, _) = CancelTarget::new(None);
    ctx.session
        .register_cancel(ctx.session_conn_id, ctx.request_id, target);
    let _cancel_guard = CancelGuard {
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
    Ok(ActiveFd::Lease(guard))
}

pub async fn fsync(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame.request::<FsyncRequest>().map_err(|_| Errno::INVAL)?;
    let body = req.body();
    let datasync = body.flags.get() & fsync_flags::DATASYNC != 0;
    let active = match ctx.session.handle(body.handle.get()).await? {
        OpenHandle::File(file) => {
            Some(acquire_active_fd(ctx, &file, false, DirectMode::Any).await?)
        }
        OpenHandle::Directory(dir) => {
            if let Some(list_fd) = dir.list_fd {
                Some(ActiveFd::Owned(list_fd))
            } else if let Some(pin) = dir.pin {
                let pinned = ctx
                    .plane
                    .budget
                    .descriptor(pin, ctx.session.namespace())
                    .await?;
                let fd = ctx
                    .plane
                    .budget
                    .open_making_room(|| {
                        let p = Arc::clone(&pinned);
                        move || reopen(p.as_fd(), OFlags::RDONLY | OFlags::DIRECTORY)
                    })
                    .await?;
                Some(ActiveFd::Owned(Arc::new(fd)))
            } else {
                None
            }
        }
    };
    if let Some(active) = active {
        ctx.plane
            .io_pool
            .spawn(move || {
                let fd = active.as_fd()?;
                if datasync {
                    direct::fdatasync(fd)
                } else {
                    direct::fsync(fd)
                }
            })
            .await
            .map_err(|_| Errno::IO)??;
    }
    ctx.reply(&FsyncResponse {})
}
