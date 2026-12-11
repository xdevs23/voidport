// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::sync::Arc;

use rustix::fs::{
    OFlags, StatVfsMountFlags, Timespec as HostTimespec, Timestamps, UTIME_NOW, UTIME_OMIT,
};
use rustix::io::Errno;
use voidport_coherence::{
    CoherenceError, Coverage, DelegationGrant, DirectMode, IoGuard, OpenFileRequest,
};
use voidport_host::metadata::{MetadataError, PrivilegedBits, StripReason, XattrMetadataStore};
use voidport_host::open::reopen;
use voidport_host::{
    FileKind, FileOffset, HostAttr, NodeIdentity, PresentOutcome, chown_fd, fstatvfs, ftruncate,
    synthesized_attr, utimens_fd,
};
use voidport_proto::attr::Attr;
use voidport_proto::frame::Frame;
use voidport_proto::ops::node::{
    ForgetRequest, GetattrRequest, GetattrResponse, SetattrRequest, SetattrResponse, getattr_flags,
    setattr_valid,
};
use voidport_proto::ops::recall::Grants;
use voidport_rules::EffectiveMode;
use voidport_state::Namespace;
use voidport_transport::FrameOutcome;
use zerocopy::byteorder::little_endian::U32;

use super::dir::record_locators_for;
use super::node::try_delegation;
use super::{OpCtx, apply_mode_with_floor, strip_privileged_bits};
use crate::data::ResultTraceExt as _;
use crate::data::descriptor_budget::PinId;
use crate::data::metadata::PrivilegedView;
use crate::data::node::NodeSnapshot;

fn present_host_attr(
    attr: &HostAttr,
    fd: Option<BorrowedFd<'_>>,
    ino: u64,
    namespace: &Namespace,
    privileged: &PrivilegedView,
) -> Result<Attr, Errno> {
    let vmode = match fd {
        Some(f) => XattrMetadataStore::read_virtual_mode_for(f, attr)?,
        None => None,
    };
    let identity = attr.node_identity();
    match attr.present(ino, namespace.ownership(), privileged.of(&identity), vmode) {
        PresentOutcome::Visible(out) => Ok(out),
        PresentOutcome::HiddenOwner => Err(Errno::NOENT),
        PresentOutcome::DeviceNumberTooWide => Err(Errno::OVERFLOW),
    }
}

pub fn forget(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<(), Errno> {
    let req = frame.request::<ForgetRequest>().map_err(|_| Errno::INVAL)?;
    ctx.session
        .forget(req.head().node_id.get(), req.body().nlookup.get());
    Ok(())
}

async fn stat_attr_on_pool(
    ctx: &OpCtx<'_>,
    fd: Arc<OwnedFd>,
    ino: u64,
    namespace: Arc<Namespace>,
    privileged: PrivilegedView,
    check_no_atime: bool,
) -> Result<(Attr, bool), Errno> {
    ctx.plane
        .io_pool
        .spawn(move || {
            let host = HostAttr::of(fd.as_fd())?;
            let attr = present_host_attr(&host, Some(fd.as_fd()), ino, &namespace, &privileged)?;
            let no_atime = check_no_atime
                && fstatvfs(fd.as_fd()).is_ok_and(|vfs| {
                    vfs.f_flag
                        .intersects(StatVfsMountFlags::NOATIME | StatVfsMountFlags::RDONLY)
                });
            Ok::<(Attr, bool), Errno>((attr, no_atime))
        })
        .await
        .map_err(|_| Errno::IO)?
}

async fn record_attr_grant(
    ctx: &OpCtx<'_>,
    node: &NodeSnapshot,
    holding: voidport_coherence::Holding,
    namespace: &Arc<Namespace>,
) -> Grants {
    let Some(id) = node.identity else {
        return Grants::NONE;
    };
    if ctx
        .plane
        .coherence
        .record_delegation_grant(
            ctx.session.coherence_session(),
            id.host_identity(),
            holding,
            DelegationGrant::Attributes,
        )
        .await
        .unwrap_or(false)
        && Arc::ptr_eq(&ctx.session.namespace(), namespace)
    {
        Grants::ATTRIBUTES
    } else {
        Grants::NONE
    }
}

pub async fn getattr(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame
        .request::<GetattrRequest>()
        .map_err(|_| Errno::INVAL)?;
    let node_id = req.head().node_id.get();
    let node = if req.body().flags.get() & getattr_flags::HANDLE != 0 {
        let (node, handle) = tokio::try_join!(
            ctx.session.node(node_id),
            ctx.session.handle(req.body().handle.get()),
        )?;
        if handle.node_id() != node.id {
            return Err(Errno::BADF);
        }
        node
    } else {
        ctx.session.node(node_id).await?
    };
    let namespace = ctx.session.namespace();
    let privileged = ctx.session.privileged(&namespace);
    let Some(pin) = node.pin else {
        let attr = synthesized_attr(node.ino, namespace.ownership(), ctx.plane.synthesized_times);
        return ctx.reply(&GetattrResponse {
            attr,
            grants: Grants::NONE.to_wire(),
            reserved: U32::ZERO,
        });
    };
    let fd = ctx
        .plane
        .budget
        .descriptor(pin, Arc::clone(&namespace))
        .await?;
    let can_delegate = matches!(node.kind, FileKind::Regular | FileKind::Directory);
    let is_immutable = node.mode.is_some_and(EffectiveMode::is_immutable);

    let (attr, grants) = if is_immutable && can_delegate {
        let holding = try_delegation(ctx, &node, Some(Arc::clone(&fd)), None).await;
        let (attr, _) =
            stat_attr_on_pool(ctx, fd, node.ino, Arc::clone(&namespace), privileged, false).await?;
        let grants = match holding {
            Some(h) => record_attr_grant(ctx, &node, h, &namespace).await,
            None => Grants::NONE,
        };
        (attr, grants)
    } else if can_delegate {
        let (attr, no_atime) = stat_attr_on_pool(
            ctx,
            Arc::clone(&fd),
            node.ino,
            Arc::clone(&namespace),
            privileged.clone(),
            true,
        )
        .await?;
        if !no_atime {
            (attr, Grants::NONE)
        } else if let Some(h) = try_delegation(ctx, &node, Some(Arc::clone(&fd)), None).await {
            let (fresh_attr, still_no_atime) =
                stat_attr_on_pool(ctx, fd, node.ino, Arc::clone(&namespace), privileged, true)
                    .await?;
            let grants = if still_no_atime {
                record_attr_grant(ctx, &node, h, &namespace).await
            } else {
                Grants::NONE
            };
            (fresh_attr, grants)
        } else {
            (attr, Grants::NONE)
        }
    } else {
        let (attr, _) = stat_attr_on_pool(ctx, fd, node.ino, namespace, privileged, false).await?;
        (attr, Grants::NONE)
    };

    ctx.reply(&GetattrResponse {
        attr,
        grants: grants.to_wire(),
        reserved: U32::ZERO,
    })
}

type ChownIds = (Option<u32>, Option<u32>);

struct SetattrTarget<'a> {
    node: &'a NodeSnapshot,
    pin: PinId,
    fd: &'a Arc<OwnedFd>,
    identity: NodeIdentity,
    privileged: &'a PrivilegedView,
}

enum TruncateFd {
    Lease(IoGuard),
    Owned(Arc<OwnedFd>),
}

impl TruncateFd {
    fn as_fd(&self) -> Result<BorrowedFd<'_>, Errno> {
        match self {
            Self::Lease(guard) => guard.as_fd().ok_or(Errno::BADF),
            Self::Owned(fd) => Ok(fd.as_fd()),
        }
    }
}

async fn open_truncate_fd(
    ctx: &OpCtx<'_>,
    target: &SetattrTarget<'_>,
    valid: u32,
    handle_id: u64,
) -> Result<(TruncateFd, Option<bool>), Errno> {
    if valid & setattr_valid::HANDLE != 0 {
        let handle = ctx.session.file_handle(handle_id).await?;
        if handle.node_id != target.node.id {
            return Err(Errno::BADF);
        }
        if !handle.access.permits(voidport_locks::LockKind::Write) {
            return Err(Errno::INVAL);
        }
        if let Some(own) = handle.own_fd {
            return Ok((TruncateFd::Owned(own), None));
        }
        if let Ok(guard) = ctx
            .plane
            .coherence
            .acquire_io(
                ctx.session.coherence_session(),
                target.identity.host_identity(),
                handle.cached,
                false,
                DirectMode::Any,
            )
            .await
            && guard.as_fd().is_some()
        {
            return Ok((TruncateFd::Lease(guard), None));
        }
        let f = Arc::clone(target.fd);
        let fd = ctx
            .plane
            .budget
            .open_making_room(move || {
                let f = Arc::clone(&f);
                move || reopen(f.as_fd(), OFlags::WRONLY)
            })
            .await?;
        return Ok((TruncateFd::Owned(Arc::new(fd)), None));
    }
    let (sid, host_id) = (
        ctx.session.coherence_session(),
        target.identity.host_identity(),
    );
    let opened = ctx
        .plane
        .coherence
        .open_file(OpenFileRequest {
            session: sid,
            identity: host_id,
            node_id: target.node.id,
            coverage: Coverage::HostLease,
            pinned: Arc::clone(target.fd),
            flags: OFlags::WRONLY,
            created: None,
        })
        .await
        .map_err(CoherenceError::to_errno)?;
    let cached = !matches!(opened.pages, voidport_coherence::Pages::Uncached);
    match ctx
        .plane
        .coherence
        .acquire_io(sid, host_id, cached, false, DirectMode::Any)
        .await
        .map_err(CoherenceError::to_errno)
    {
        Ok(guard) if guard.as_fd().is_some() => Ok((TruncateFd::Lease(guard), Some(cached))),
        res => {
            ctx.plane
                .coherence
                .close_handle(sid, host_id, cached)
                .await
                .or_trace("coherence stopped before close_handle after truncate");
            Err(res.err().unwrap_or(Errno::BADF))
        }
    }
}

async fn apply_truncate(
    ctx: &OpCtx<'_>,
    target: &SetattrTarget<'_>,
    valid: u32,
    handle_id: u64,
    new_size: FileOffset,
) -> Result<(), Errno> {
    let (trunc_fd, temp_cached) = open_truncate_fd(ctx, target, valid, handle_id).await?;
    let cut = match ctx
        .plane
        .begin_cut(target.identity.host_identity(), new_size.get())
        .await
    {
        Ok(cut) => cut,
        Err(err) => {
            if let Some(cached) = temp_cached {
                ctx.plane
                    .coherence
                    .close_handle(
                        ctx.session.coherence_session(),
                        target.identity.host_identity(),
                        cached,
                    )
                    .await
                    .or_trace("coherence stopped before close_handle after begin_cut failure");
            }
            return Err(err);
        }
    };
    let trunc_res = ctx
        .plane
        .io_pool
        .spawn(move || {
            let fd = trunc_fd.as_fd()?;
            let before = HostAttr::of(fd)?.host_mode();
            ftruncate(fd, new_size)?;
            Ok::<u32, Errno>(before)
        })
        .await
        .map_err(|_| Errno::IO)
        .and_then(|res| res);
    drop(cut);
    if let Some(cached) = temp_cached {
        ctx.plane
            .coherence
            .close_handle(
                ctx.session.coherence_session(),
                target.identity.host_identity(),
                cached,
            )
            .await
            .or_trace("coherence stopped before close_handle after truncate");
    }
    let host_mode_before = trunc_res?;
    if !target.privileged.is_masked() {
        strip_privileged_bits(
            ctx,
            target.pin,
            target.identity,
            StripReason::Truncate,
            host_mode_before,
        )
        .await?;
    }
    Ok(())
}

async fn apply_mode(
    ctx: &OpCtx<'_>,
    target: &SetattrTarget<'_>,
    delivered: u32,
) -> Result<(), Errno> {
    let (fd_mode, kind) = (Arc::clone(target.fd), target.node.kind);
    ctx.plane
        .io_pool
        .spawn(move || apply_mode_with_floor(fd_mode.as_fd(), kind, delivered))
        .await
        .map_err(|_| Errno::IO)??;
    if !target.privileged.is_masked() {
        let locators = record_locators_for(ctx, target.pin, None).await;
        match ctx
            .plane
            .metadata
            .set_privileged(
                ctx.session.name().clone(),
                target.identity,
                locators,
                PrivilegedBits::of(delivered),
            )
            .await
        {
            Ok(_) | Err(MetadataError::Retired) => {}
            Err(MetadataError::Oom(_)) => return Err(Errno::NOMEM),
            Err(_) => return Err(Errno::IO),
        }
    }
    Ok(())
}

async fn apply_chown(
    ctx: &OpCtx<'_>,
    target: &SetattrTarget<'_>,
    (uid, gid): ChownIds,
) -> Result<(), Errno> {
    let fd_chown = Arc::clone(target.fd);
    let mode_before = ctx
        .plane
        .io_pool
        .spawn(move || {
            let before = HostAttr::of(fd_chown.as_fd())?.host_mode();
            chown_fd(fd_chown.as_fd(), uid, gid)?;
            Ok::<u32, Errno>(before)
        })
        .await
        .map_err(|_| Errno::IO)??;
    if !target.privileged.is_masked() {
        strip_privileged_bits(
            ctx,
            target.pin,
            target.identity,
            StripReason::Chown {
                is_dir: target.node.is_directory(),
            },
            mode_before,
        )
        .await?;
    }
    Ok(())
}

async fn apply_times(
    ctx: &OpCtx<'_>,
    fd: &Arc<OwnedFd>,
    valid: u32,
    body: &SetattrRequest,
) -> Result<(), Errno> {
    if valid
        & (setattr_valid::ATIME
            | setattr_valid::MTIME
            | setattr_valid::ATIME_NOW
            | setattr_valid::MTIME_NOW)
        == 0
    {
        return Ok(());
    }
    let times = Timestamps {
        last_access: timestamp(
            valid,
            setattr_valid::ATIME,
            setattr_valid::ATIME_NOW,
            body.atime.sec.get(),
            body.atime.nsec.get(),
        ),
        last_modification: timestamp(
            valid,
            setattr_valid::MTIME,
            setattr_valid::MTIME_NOW,
            body.mtime.sec.get(),
            body.mtime.nsec.get(),
        ),
    };
    let fd_time = Arc::clone(fd);
    ctx.plane
        .io_pool
        .spawn(move || utimens_fd(fd_time.as_fd(), &times))
        .await
        .map_err(|_| Errno::IO)??;
    Ok(())
}

fn parse_owner(
    namespace: &Namespace,
    valid: u32,
    user_id: u32,
    group_id: u32,
) -> Result<Option<ChownIds>, Errno> {
    if valid & (setattr_valid::UID | setattr_valid::GID) == 0 {
        return Ok(None);
    }
    let ownership = namespace.ownership();
    let uid = (valid & setattr_valid::UID != 0)
        .then(|| ownership.reverse_uid_for_chown(user_id))
        .transpose()
        .map_err(|_| Errno::PERM)?;
    let gid = (valid & setattr_valid::GID != 0)
        .then(|| ownership.reverse_gid_for_chown(group_id))
        .transpose()
        .map_err(|_| Errno::PERM)?;
    Ok(Some((uid, gid)))
}

pub async fn setattr(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame
        .request::<SetattrRequest>()
        .map_err(|_| Errno::INVAL)?;
    let node = ctx.session.node(req.head().node_id.get()).await?;
    node.require_writable()?;
    let body = req.body();
    let valid = body.valid.get();
    let size = (valid & setattr_valid::SIZE != 0)
        .then(|| FileOffset::try_from(body.size.get()))
        .transpose()?;
    let namespace = ctx.session.namespace();
    let pin = node.pin.ok_or(Errno::ROFS)?;
    let fd = ctx
        .plane
        .budget
        .descriptor(pin, Arc::clone(&namespace))
        .await?;
    let privileged = ctx.session.privileged(&namespace);
    let mode = if valid & setattr_valid::MODE != 0 {
        let delivered = body.mode.get();
        if privileged.is_masked() && !PrivilegedBits::of(delivered).is_empty() {
            return Err(Errno::PERM);
        }
        Some(delivered)
    } else {
        None
    };
    let owner = parse_owner(&namespace, valid, body.uid.get(), body.gid.get())?;
    let identity = node.identity.ok_or(Errno::STALE)?;
    let _own_change = ctx
        .plane
        .coherence
        .give_way_to_own_change(ctx.session.coherence_session(), identity.host_identity())
        .await
        .map_err(CoherenceError::to_errno)?;
    let target = SetattrTarget {
        node: &node,
        pin,
        fd: &fd,
        identity,
        privileged: &privileged,
    };
    if let Some(new_size) = size {
        apply_truncate(ctx, &target, valid, body.handle.get(), new_size).await?;
    }
    if let Some(delivered) = mode {
        apply_mode(ctx, &target, delivered).await?;
    }
    if let Some(ids) = owner {
        apply_chown(ctx, &target, ids).await?;
    }
    apply_times(ctx, &fd, valid, body).await?;
    let (priv_after, ns_after, ino) = (
        ctx.session.privileged(&namespace),
        Arc::clone(&namespace),
        node.ino,
    );
    let attr = ctx
        .plane
        .io_pool
        .spawn(move || {
            let host = HostAttr::of(fd.as_fd())?;
            present_host_attr(&host, Some(fd.as_fd()), ino, &ns_after, &priv_after)
        })
        .await
        .map_err(|_| Errno::IO)??;
    ctx.reply(&SetattrResponse { attr })
}

fn timestamp(valid: u32, explicit: u32, now: u32, sec: i64, nsec: u32) -> HostTimespec {
    let (seconds, nanos) = if valid & now != 0 {
        (0, UTIME_NOW)
    } else if valid & explicit != 0 {
        (sec, i64::from(nsec))
    } else {
        (0, UTIME_OMIT)
    };
    HostTimespec {
        tv_sec: seconds,
        tv_nsec: nanos,
    }
}
