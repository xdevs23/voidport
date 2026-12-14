// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::OwnedFd;
use std::sync::Arc;

use rustix::fs::OFlags;
use rustix::io::Errno;
use voidport_backend::{SetTimestamps, StorageError, TimeUpdate};
use voidport_backend_posix::PosixObject;
use voidport_coherence::{
    CoherenceError, Coverage, DelegationGrant, DelegationGrantRequest, DirectMode, IoGuard,
    OpenFileRequest,
};
use voidport_host::{
    FileKind, FileOffset, NodeIdentity, SharedFd, errno_of_storage, synthesized_attr,
};
use voidport_meta::StripReason;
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

use super::OpCtx;
use super::io::LeaseFd;
use super::node::session_can_deliver;
use crate::data::ResultTraceExt as _;
use crate::data::metadata::{self, PrivilegeStrip, RequestedOwner};
use crate::data::node::NodeSnapshot;

pub async fn forget(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<(), Errno> {
    let req = frame.request::<ForgetRequest>().map_err(|_| Errno::INVAL)?;
    ctx.session
        .forget(req.head().node_id.get(), req.body().nlookup.get())
        .await;
    Ok(())
}

async fn stat_and_present(
    ctx: &OpCtx<'_>,
    fd: Arc<OwnedFd>,
    ino: u64,
    namespace: &Arc<Namespace>,
    is_immutable: bool,
) -> Result<Attr, Errno> {
    let ns = Arc::clone(namespace);
    let backend = Arc::clone(&ctx.plane.backend);
    let obj = PosixObject::new(fd);
    let (attr, stored) = ctx
        .plane
        .host_io
        .pool()
        .spawn(move || {
            let attr = backend.stat(&obj)?;
            let stored =
                metadata::read_for_object(&ns, backend.as_ref(), &obj, &attr, is_immutable)?;
            Ok::<_, StorageError>((attr, stored))
        })
        .await
        .map_err(|_| Errno::IO)?
        .map_err(errno_of_storage)?;
    metadata::present_attr(&attr, ino, namespace, stored.as_ref()).map_err(errno_of_storage)
}

async fn acquire_attr_grant(
    ctx: &OpCtx<'_>,
    node: &NodeSnapshot,
    fd: Arc<OwnedFd>,
    coverage: Coverage,
    namespace: &Arc<Namespace>,
) -> Grants {
    let Some(id) = node.identity else {
        return Grants::NONE;
    };
    let ok = ctx
        .plane
        .coherence
        .acquire_and_record_delegation(DelegationGrantRequest {
            session: ctx.session.coherence_session(),
            identity: id.host_identity(),
            node_id: node.id,
            coverage,
            pinned: fd,
            parent: None,
            grant: DelegationGrant::Attributes,
            require_no_atime: true,
        })
        .await
        .unwrap_or(false);
    if ok && Arc::ptr_eq(&ctx.session.namespace(), namespace) {
        Grants::ATTRIBUTES
    } else {
        Grants::NONE
    }
}

async fn stat_host_with_grants(
    ctx: &OpCtx<'_>,
    node: &NodeSnapshot,
    fd: Arc<OwnedFd>,
    namespace: Arc<Namespace>,
) -> Result<(Attr, Grants), Errno> {
    if !matches!(node.kind, FileKind::Regular | FileKind::Directory) {
        let is_immutable = node.mode.is_some_and(EffectiveMode::is_immutable);
        return Ok((
            stat_and_present(ctx, fd, node.ino, &namespace, is_immutable).await?,
            Grants::NONE,
        ));
    }
    if node.mode.is_some_and(EffectiveMode::is_immutable) {
        let (attr, grants) = tokio::join!(
            stat_and_present(ctx, Arc::clone(&fd), node.ino, &namespace, true),
            acquire_attr_grant(ctx, node, fd, Coverage::Immutable, &namespace),
        );
        return Ok((attr?, grants));
    }
    let grants =
        acquire_attr_grant(ctx, node, Arc::clone(&fd), Coverage::HostLease, &namespace).await;
    let attr = stat_and_present(ctx, fd, node.ino, &namespace, false).await?;
    Ok((attr, grants))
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
    let (attr, grants) = match node.pin {
        None => {
            let attr =
                synthesized_attr(node.ino, namespace.ownership(), ctx.plane.synthesized_times);
            let grants = if session_can_deliver(ctx).await
                && Arc::ptr_eq(&ctx.session.namespace(), &namespace)
            {
                Grants::ATTRIBUTES
            } else {
                Grants::NONE
            };
            (attr, grants)
        }
        Some(pin) => {
            let fd = ctx
                .plane
                .budget
                .descriptor(pin, Arc::clone(&namespace))
                .await?;
            stat_host_with_grants(ctx, &node, fd, namespace).await?
        }
    };
    ctx.reply(&GetattrResponse {
        attr,
        grants: grants.to_wire(),
        reserved: U32::ZERO,
    })
}

struct SetattrTarget<'a> {
    namespace: &'a Arc<Namespace>,
    node: &'a NodeSnapshot,
    fd: &'a Arc<OwnedFd>,
    identity: NodeIdentity,
}

enum TruncateFd {
    Lease(IoGuard),
    Owned(Arc<OwnedFd>),
}

impl TruncateFd {
    fn into_shared(self) -> SharedFd {
        match self {
            Self::Lease(guard) => Arc::new(LeaseFd(guard)),
            Self::Owned(fd) => fd,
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
        let fd = ctx
            .plane
            .budget
            .retry_emfile(|| {
                let f = Arc::clone(target.fd);
                let host_io = ctx.plane.host_io.clone();
                async move { host_io.reopen(f, OFlags::WRONLY).await }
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
            transfer: None,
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
    let ns = Arc::clone(target.namespace);
    let backend = Arc::clone(&ctx.plane.backend);
    let obj = PosixObject::new(trunc_fd.into_shared());
    let trunc_res = match ctx
        .plane
        .begin_cut(target.identity.host_identity(), new_size.get())
        .await
    {
        Ok(cut) => {
            let res = ctx
                .plane
                .host_io
                .pool()
                .spawn(move || {
                    let before_attr = backend.stat(&obj)?;
                    let before_mode = before_attr.mode();
                    let before_fp = metadata::fingerprint_before_mutation(&ns, &before_attr);
                    backend.truncate(&obj, new_size.get())?;
                    if let Some(previous) = before_fp {
                        metadata::rekey_after_mutation(
                            &ns,
                            backend.as_ref(),
                            &obj,
                            previous,
                            PrivilegeStrip::All {
                                reason: StripReason::Truncate,
                                mode_before: before_mode,
                            },
                        )?;
                    }
                    Ok::<(), StorageError>(())
                })
                .await
                .map_err(|_| Errno::IO)
                .and_then(|res| res.map_err(errno_of_storage));
            drop(cut);
            res
        }
        Err(err) => Err(err),
    };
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
    trunc_res
}

async fn apply_mode(
    ctx: &OpCtx<'_>,
    target: &SetattrTarget<'_>,
    delivered: u32,
) -> Result<(), Errno> {
    let ns = Arc::clone(target.namespace);
    let backend = Arc::clone(&ctx.plane.backend);
    let obj = PosixObject::new(Arc::clone(target.fd));
    let kind = target.node.kind.into();
    ctx.plane
        .host_io
        .pool()
        .spawn(move || {
            metadata::apply_mode_and_metadata(&ns, backend.as_ref(), &obj, kind, delivered)
                .map(|_| ())
        })
        .await
        .map_err(|_| Errno::IO)?
        .map_err(errno_of_storage)?;
    Ok(())
}

async fn apply_chown(
    ctx: &OpCtx<'_>,
    target: &SetattrTarget<'_>,
    owner: RequestedOwner,
) -> Result<(), Errno> {
    let ns = Arc::clone(target.namespace);
    let backend = Arc::clone(&ctx.plane.backend);
    let obj = PosixObject::new(Arc::clone(target.fd));
    let is_dir = target.node.is_directory();
    ctx.plane
        .host_io
        .pool()
        .spawn(move || {
            metadata::apply_chown_and_metadata(&ns, backend.as_ref(), &obj, owner, is_dir)
        })
        .await
        .map_err(|_| Errno::IO)?
        .map_err(errno_of_storage)?;
    Ok(())
}

async fn apply_times(
    ctx: &OpCtx<'_>,
    namespace: &Arc<Namespace>,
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
    let times = SetTimestamps {
        atime: time_update(
            valid,
            setattr_valid::ATIME,
            setattr_valid::ATIME_NOW,
            body.atime.sec.get(),
            body.atime.nsec.get(),
        ),
        mtime: time_update(
            valid,
            setattr_valid::MTIME,
            setattr_valid::MTIME_NOW,
            body.mtime.sec.get(),
            body.mtime.nsec.get(),
        ),
    };
    let ns = Arc::clone(namespace);
    let backend = Arc::clone(&ctx.plane.backend);
    let obj = PosixObject::new(Arc::clone(fd));
    ctx.plane
        .host_io
        .pool()
        .spawn(move || {
            let before_attr = backend.stat(&obj)?;
            let before_fp = metadata::fingerprint_before_mutation(&ns, &before_attr);
            backend.utimens(&obj, times)?;
            if let Some(previous) = before_fp {
                metadata::rekey_after_mutation(
                    &ns,
                    backend.as_ref(),
                    &obj,
                    previous,
                    PrivilegeStrip::None,
                )?;
            }
            Ok::<(), StorageError>(())
        })
        .await
        .map_err(|_| Errno::IO)?
        .map_err(errno_of_storage)?;
    Ok(())
}

fn parse_owner(
    namespace: &Namespace,
    valid: u32,
    user_id: u32,
    group_id: u32,
) -> Result<Option<RequestedOwner>, Errno> {
    if valid & (setattr_valid::UID | setattr_valid::GID) == 0 {
        return Ok(None);
    }
    let ownership = namespace.ownership();
    let guest_user = (valid & setattr_valid::UID != 0).then_some(user_id);
    let guest_group = (valid & setattr_valid::GID != 0).then_some(group_id);
    let host_user = guest_user
        .map(|uid| ownership.reverse_uid_for_chown(uid))
        .transpose()
        .map_err(|_| Errno::PERM)?;
    let host_group = guest_group
        .map(|gid| ownership.reverse_gid_for_chown(gid))
        .transpose()
        .map_err(|_| Errno::PERM)?;
    Ok(Some(RequestedOwner {
        host_uid: host_user,
        host_gid: host_group,
        guest_uid: guest_user,
        guest_gid: guest_group,
    }))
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
    let mode = if valid & setattr_valid::MODE != 0 {
        let delivered = body.mode.get();
        metadata::check_privileged_writable(&namespace, node.kind.into(), delivered, false)
            .map_err(errno_of_storage)?;
        Some(delivered)
    } else {
        None
    };
    let owner = parse_owner(&namespace, valid, body.uid.get(), body.gid.get())?;
    let identity = node.identity.ok_or(Errno::STALE)?;
    let own_change = ctx
        .plane
        .coherence
        .give_way_to_own_change_self_invalidated(
            ctx.session.coherence_session(),
            identity.host_identity(),
        )
        .await
        .map_err(CoherenceError::to_errno)?;
    let target = SetattrTarget {
        namespace: &namespace,
        node: &node,
        fd: &fd,
        identity,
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
    apply_times(ctx, &namespace, &fd, valid, body).await?;
    let attr = stat_and_present(ctx, fd, node.ino, &namespace, false).await?;
    let reply = ctx.reply(&SetattrResponse { attr })?;
    own_change.commit();
    Ok(reply)
}

const fn time_update(valid: u32, explicit: u32, now: u32, sec: i64, nsec: u32) -> TimeUpdate {
    if valid & now != 0 {
        TimeUpdate::Now
    } else if valid & explicit != 0 {
        TimeUpdate::Set { sec, nsec }
    } else {
        TimeUpdate::Omit
    }
}
