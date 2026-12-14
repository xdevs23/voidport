// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;

use rustix::io::Errno;
use voidport_actor::try_vec_with_capacity;
use voidport_backend::{BackendObject, StorageBackend, StorageError, XattrFlags};
use voidport_backend_posix::PosixObject;
use voidport_host::errno_of_storage;
use voidport_linux_limits::LIMITS;
use voidport_proto::frame::Frame;
use voidport_proto::length::wire_len;
use voidport_proto::ops::xattr::{
    GetxattrRequest, GetxattrResponse, ListxattrRequest, ListxattrResponse, RemovexattrRequest,
    RemovexattrResponse, SetxattrRequest, SetxattrResponse, XattrNameHeader, XattrNameWriter,
    setxattr_flags,
};
use voidport_state::Namespace;
use voidport_transport::FrameOutcome;
use zerocopy::byteorder::little_endian::U32;

use super::OpCtx;
use crate::data::metadata::xattr as meta_xattr;

const fn xattr_flags_of(raw: u32) -> XattrFlags {
    let mut bits = 0u32;
    if raw & setxattr_flags::CREATE != 0 {
        bits |= XattrFlags::CREATE.bits();
    }
    if raw & setxattr_flags::REPLACE != 0 {
        bits |= XattrFlags::REPLACE.bits();
    }
    XattrFlags::from_bits_truncate(bits)
}

pub async fn getxattr(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame
        .request::<GetxattrRequest>()
        .map_err(|_| Errno::INVAL)?;
    let node = ctx.session.node(req.head().node_id.get()).await?;
    let namespace = ctx.session.namespace();
    let pin = node.pin.ok_or(Errno::OPNOTSUPP)?;
    let fd = ctx
        .plane
        .budget
        .descriptor(pin, Arc::clone(&namespace))
        .await?;
    let backend = Arc::clone(&ctx.plane.backend);
    let obj = PosixObject::new(fd);
    let name = req.name().to_vec();
    let size = req.body().size.get();
    if size == 0 {
        let len = ctx
            .plane
            .host_io
            .pool()
            .spawn(move || meta_xattr::size_xattr(&namespace, backend.as_ref(), &obj, &name))
            .await
            .map_err(|_| Errno::IO)?
            .map_err(errno_of_storage)?;
        let len = u32::try_from(len).map_err(|_| Errno::OVERFLOW)?;
        return ctx.reply(&GetxattrResponse {
            size: U32::new(len),
            value_len: U32::ZERO,
        });
    }
    let want = usize::try_from(size).map_err(|_| Errno::OVERFLOW)?;
    let max_xattr = usize::try_from(LIMITS.xattr_size_max).unwrap_or(usize::MAX);
    let cap = want.min(max_xattr);
    let value = ctx
        .plane
        .host_io
        .pool()
        .spawn(move || meta_xattr::get_xattr(&namespace, backend.as_ref(), &obj, &name, want, cap))
        .await
        .map_err(|_| Errno::IO)?
        .map_err(errno_of_storage)?;
    let read_len = u32::try_from(value.len()).map_err(|_| Errno::OVERFLOW)?;
    ctx.reply_with_payload(
        &GetxattrResponse {
            size: U32::new(read_len),
            value_len: U32::new(read_len),
        },
        &value,
    )
}

async fn mutate_xattr(
    ctx: &OpCtx<'_>,
    node_id: u64,
    run: impl FnOnce(&Namespace, &dyn StorageBackend, &dyn BackendObject) -> Result<(), StorageError>
    + Send
    + 'static,
) -> Result<(), Errno> {
    let node = ctx.session.node(node_id).await?;
    node.require_writable()?;
    let namespace = ctx.session.namespace();
    let pin = node.pin.ok_or(Errno::OPNOTSUPP)?;
    let fd = ctx
        .plane
        .budget
        .descriptor(pin, Arc::clone(&namespace))
        .await?;
    let backend = Arc::clone(&ctx.plane.backend);
    let obj = PosixObject::new(fd);
    let own_change = match node.identity {
        Some(id) => Some(
            ctx.plane
                .coherence
                .give_way_to_own_change(ctx.session.coherence_session(), id.host_identity())
                .await
                .map_err(voidport_coherence::CoherenceError::to_errno)?,
        ),
        None => None,
    };
    ctx.plane
        .host_io
        .pool()
        .spawn(move || run(&namespace, backend.as_ref(), &obj))
        .await
        .map_err(|_| Errno::IO)?
        .map_err(errno_of_storage)?;
    if let Some(guard) = own_change {
        guard.commit();
    }
    Ok(())
}

pub async fn setxattr(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame
        .request::<SetxattrRequest>()
        .map_err(|_| Errno::INVAL)?;
    let (name, value, flags) = (
        req.name().to_vec(),
        req.value().to_vec(),
        xattr_flags_of(req.body().flags.get()),
    );
    mutate_xattr(ctx, req.head().node_id.get(), move |ns, backend, obj| {
        meta_xattr::set_xattr(ns, backend, obj, &name, &value, flags)
    })
    .await?;
    ctx.reply(&SetxattrResponse {})
}

pub async fn removexattr(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame
        .request::<RemovexattrRequest>()
        .map_err(|_| Errno::INVAL)?;
    let name = req.name().to_vec();
    mutate_xattr(ctx, req.head().node_id.get(), move |ns, backend, obj| {
        meta_xattr::remove_xattr(ns, backend, obj, &name)
    })
    .await?;
    ctx.reply(&RemovexattrResponse {})
}

pub async fn listxattr(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame
        .request::<ListxattrRequest>()
        .map_err(|_| Errno::INVAL)?;
    let node = ctx.session.node(req.head().node_id.get()).await?;
    let namespace = ctx.session.namespace();
    let pin = node.pin.ok_or(Errno::OPNOTSUPP)?;
    let fd = ctx
        .plane
        .budget
        .descriptor(pin, Arc::clone(&namespace))
        .await?;
    let backend = Arc::clone(&ctx.plane.backend);
    let obj = PosixObject::new(fd);
    let names = ctx
        .plane
        .host_io
        .pool()
        .spawn(move || meta_xattr::list_xattr(&namespace, backend.as_ref(), &obj))
        .await
        .map_err(|_| Errno::IO)?
        .map_err(errno_of_storage)?;

    let mut guest_size: u32 = 0;
    let mut stream_len = 0usize;
    for name in &names {
        let len = wire_len(name.len()).map_err(|_| Errno::OVERFLOW)?;
        guest_size = guest_size
            .checked_add(len)
            .and_then(|s| s.checked_add(1))
            .ok_or(Errno::OVERFLOW)?;
        stream_len = stream_len
            .checked_add(size_of::<XattrNameHeader>() + name.len())
            .ok_or(Errno::OVERFLOW)?;
    }

    let budget = req.body().size.get();
    if budget == 0 {
        return ctx.reply(&ListxattrResponse {
            size: U32::new(guest_size),
            list_len: U32::ZERO,
        });
    }
    if guest_size > budget {
        return Err(Errno::RANGE);
    }

    let mut payload = try_vec_with_capacity::<u8>(stream_len).map_err(|_| Errno::NOMEM)?;
    payload.resize(stream_len, 0);
    let written = {
        let mut writer = XattrNameWriter::new(&mut payload);
        for name in &names {
            let header = XattrNameHeader::new(wire_len(name.len()).map_err(|_| Errno::OVERFLOW)?);
            writer.push(&header, name).map_err(|_| Errno::OVERFLOW)?;
        }
        writer.written()
    };
    payload.truncate(written);
    ctx.reply_with_payload(
        &ListxattrResponse {
            size: U32::new(guest_size),
            list_len: U32::new(u32::try_from(written).map_err(|_| Errno::OVERFLOW)?),
        },
        &payload,
    )
}
