// SPDX-License-Identifier: AGPL-3.0-only

use rustix::io::Errno;
use voidport_coherence::{CoherenceError, DaxMapRequest};
use voidport_locks::LockKind;
use voidport_proto::frame::Frame;
use voidport_proto::ops::dax::{
    MapWindowRequest, MapWindowResponse, UnmapWindowRequest, UnmapWindowResponse, WindowAccess,
};
use voidport_transport::FrameOutcome;

use super::OpCtx;
use crate::data::ResultTraceExt as _;

pub async fn map_window(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let channel = ctx.dax_window.ok_or(Errno::NODEV)?;
    let req = frame
        .request::<MapWindowRequest>()
        .map_err(|_| Errno::INVAL)?;
    let body = req.body();
    let access = body.access();
    let handle = ctx.session.file_handle(body.handle.get()).await?;
    let readable = handle.access.permits(LockKind::Read);
    let writable = handle.access.permits(LockKind::Write);
    if !readable || (access == WindowAccess::ReadWrite && !writable) {
        return Err(Errno::ACCESS);
    }
    ctx.plane
        .coherence
        .mark_open_used(
            ctx.session.coherence_session(),
            handle.identity.host_identity(),
            handle.epoch,
        )
        .await
        .or_trace("coherence stopped before mark_open_used");
    let fallback_fd = handle.own_fd;
    ctx.plane
        .coherence
        .map_window(DaxMapRequest {
            session: ctx.session.coherence_session(),
            channel,
            identity: handle.identity.host_identity(),
            node_id: handle.node_id,
            file_offset: body.file_offset.get(),
            window_offset: body.window_offset.get(),
            len: body.len.get(),
            access,
            handle_cached: handle.cached,
            handle_readable: readable,
            handle_writable: writable,
            fallback_fd,
        })
        .await
        .map_err(CoherenceError::to_errno)?;
    ctx.reply(&MapWindowResponse)
}

pub async fn unmap_window(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let channel = ctx.dax_window.ok_or(Errno::NODEV)?;
    let req = frame
        .request::<UnmapWindowRequest>()
        .map_err(|_| Errno::INVAL)?;
    let body = req.body();
    ctx.plane
        .coherence
        .unmap_window(
            ctx.session.coherence_session(),
            channel,
            body.window_offset.get(),
            body.len.get(),
        )
        .await
        .map_err(CoherenceError::to_errno)?;
    ctx.reply(&UnmapWindowResponse)
}
