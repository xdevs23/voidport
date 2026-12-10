// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::AsFd as _;
use std::sync::Arc;

use rustix::fs::XattrFlags;
use rustix::io::Errno;
use voidport_actor::try_vec_with_capacity;
use voidport_host::xattr::{
    get_xattr_checked, list_xattr_checked, remove_xattr_checked, set_xattr_checked,
    size_xattr_checked,
};
use voidport_linux_limits::LIMITS;
use voidport_proto::frame::Frame;
use voidport_proto::length::wire_len;
use voidport_proto::ops::xattr::{
    GetxattrRequest, GetxattrResponse, ListxattrRequest, ListxattrResponse, RemovexattrRequest,
    RemovexattrResponse, SetxattrRequest, SetxattrResponse, XattrNameHeader, XattrNameWriter,
    setxattr_flags,
};
use voidport_transport::FrameOutcome;
use zerocopy::byteorder::little_endian::U32;

use super::OpCtx;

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
    let name = req.name().to_vec();
    let size = req.body().size.get();
    if size == 0 {
        let len = ctx
            .plane
            .io_pool
            .spawn(move || size_xattr_checked(fd.as_fd(), namespace.xattr(), &name))
            .await
            .map_err(|_| Errno::IO)??;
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
        .io_pool
        .spawn(move || {
            let actual = size_xattr_checked(fd.as_fd(), namespace.xattr(), &name)?;
            if actual > want {
                return Err(Errno::RANGE);
            }
            let alloc = actual.min(cap);
            let mut buf = try_vec_with_capacity::<u8>(alloc).map_err(|_| Errno::NOMEM)?;
            buf.resize(alloc, 0);
            let read = get_xattr_checked(fd.as_fd(), namespace.xattr(), &name, &mut buf)?;
            buf.truncate(read);
            Ok::<Vec<u8>, Errno>(buf)
        })
        .await
        .map_err(|_| Errno::IO)??;
    let read_len = u32::try_from(value.len()).map_err(|_| Errno::OVERFLOW)?;
    ctx.reply_with_payload(
        &GetxattrResponse {
            size: U32::new(read_len),
            value_len: U32::new(read_len),
        },
        &value,
    )
}

pub async fn setxattr(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame
        .request::<SetxattrRequest>()
        .map_err(|_| Errno::INVAL)?;
    let node = ctx.session.node(req.head().node_id.get()).await?;
    node.require_writable()?;
    let namespace = ctx.session.namespace();
    let pin = node.pin.ok_or(Errno::OPNOTSUPP)?;
    let fd = ctx
        .plane
        .budget
        .descriptor(pin, Arc::clone(&namespace))
        .await?;
    let name = req.name().to_vec();
    let value = req.value().to_vec();
    let flags = xattr_flags(req.body().flags.get());
    let _own_change = if let Some(id) = node.identity {
        Some(
            ctx.plane
                .coherence
                .give_way_to_own_change(ctx.session.coherence_session(), id.host_identity())
                .await
                .map_err(voidport_coherence::CoherenceError::to_errno)?,
        )
    } else {
        None
    };
    ctx.plane
        .io_pool
        .spawn(move || set_xattr_checked(fd.as_fd(), namespace.xattr(), &name, &value, flags))
        .await
        .map_err(|_| Errno::IO)??;
    ctx.reply(&SetxattrResponse {})
}

pub async fn removexattr(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame
        .request::<RemovexattrRequest>()
        .map_err(|_| Errno::INVAL)?;
    let node = ctx.session.node(req.head().node_id.get()).await?;
    node.require_writable()?;
    let namespace = ctx.session.namespace();
    let pin = node.pin.ok_or(Errno::OPNOTSUPP)?;
    let fd = ctx
        .plane
        .budget
        .descriptor(pin, Arc::clone(&namespace))
        .await?;
    let name = req.name().to_vec();
    let _own_change = if let Some(id) = node.identity {
        Some(
            ctx.plane
                .coherence
                .give_way_to_own_change(ctx.session.coherence_session(), id.host_identity())
                .await
                .map_err(voidport_coherence::CoherenceError::to_errno)?,
        )
    } else {
        None
    };
    ctx.plane
        .io_pool
        .spawn(move || remove_xattr_checked(fd.as_fd(), namespace.xattr(), &name))
        .await
        .map_err(|_| Errno::IO)??;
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
    let names = ctx
        .plane
        .io_pool
        .spawn(move || list_xattr_checked(fd.as_fd(), namespace.xattr()))
        .await
        .map_err(|_| Errno::IO)??;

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

fn xattr_flags(raw: u32) -> XattrFlags {
    let mut flags = XattrFlags::empty();
    if raw & setxattr_flags::CREATE != 0 {
        flags |= XattrFlags::CREATE;
    }
    if raw & setxattr_flags::REPLACE != 0 {
        flags |= XattrFlags::REPLACE;
    }
    flags
}
