// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::OwnedFd;
use std::sync::Arc;

use rustix::io::Errno;
use voidport_coherence::{CoherenceError, DaxMapRequest};
use voidport_host::{HostIdentity, errno_of_storage};
use voidport_locks::LockKind;
use voidport_meta::StripReason;
use voidport_proto::frame::Frame;
use voidport_proto::ops::dax::{
    MapWindowRequest, MapWindowResponse, UnmapWindowRequest, UnmapWindowResponse, WindowAccess,
};
use voidport_transport::FrameOutcome;

use super::OpCtx;
use crate::data::dax::RwDaxMapping;
use crate::data::descriptor_budget::PinId;
use crate::data::metadata;
use crate::data::plane::DataPlane;

async fn prepare_rw_mapping(
    ctx: &OpCtx<'_>,
    own_fd: Option<&Arc<OwnedFd>>,
    pin: PinId,
    host_id: HostIdentity,
) -> Result<Option<RwDaxMapping>, Errno> {
    let namespace = ctx.session.namespace();
    if namespace.metadata().is_noop() {
        return Ok(None);
    }
    let meta_fd = match own_fd {
        Some(fd) => Arc::clone(fd),
        None => {
            ctx.plane
                .budget
                .descriptor(pin, Arc::clone(&namespace))
                .await?
        }
    };
    let backend = Arc::clone(&ctx.plane.backend);
    let obj = DataPlane::backend_object(meta_fd);
    let ns_prep = Arc::clone(&namespace);
    let backend_prep = Arc::clone(&backend);
    let obj_prep = Arc::clone(&obj);
    let fingerprint = ctx
        .plane
        .host_io
        .pool()
        .spawn(move || {
            let attr = backend_prep.stat(obj_prep.as_ref())?;
            let fp = attr.fingerprint();
            drop(metadata::strip_privileged_in_place(
                &ns_prep,
                backend_prep.as_ref(),
                obj_prep.as_ref(),
                &attr,
                StripReason::Write,
                attr.mode(),
            )?);
            Ok::<_, voidport_backend::StorageError>(fp)
        })
        .await
        .map_err(|_| Errno::IO)?
        .map_err(errno_of_storage)?;
    Ok(Some(RwDaxMapping {
        host_id,
        namespace,
        backend,
        obj,
        fingerprint,
    }))
}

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

    let host_id = handle.identity.host_identity();
    let rw_mapping = if access == WindowAccess::ReadWrite {
        prepare_rw_mapping(ctx, handle.own_fd.as_ref(), handle.pin, host_id).await?
    } else {
        None
    };

    ctx.plane
        .coherence
        .mark_open_used(ctx.session.coherence_session(), host_id, handle.epoch);
    let fallback_fd = handle.own_fd;
    let window_offset = body.window_offset.get();
    let len = body.len.get();
    let rw_token = match rw_mapping {
        Some(mapping) => {
            ctx.plane
                .dax
                .record_rw_mapping(channel, window_offset, len, mapping)
                .await
        }
        None => None,
    };
    if let Err(err) = ctx
        .plane
        .coherence
        .map_window(DaxMapRequest {
            session: ctx.session.coherence_session(),
            channel,
            identity: host_id,
            node_id: handle.node_id,
            file_offset: body.file_offset.get(),
            window_offset,
            len,
            access,
            handle_cached: handle.cached,
            handle_readable: readable,
            handle_writable: writable,
            fallback_fd,
        })
        .await
    {
        if let Some(token) = rw_token {
            ctx.plane
                .dax
                .discard_rw_mapping(channel, window_offset, len, token)
                .await;
        }
        return Err(err.to_errno());
    }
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
