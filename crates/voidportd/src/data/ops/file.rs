// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::{AsFd as _, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::OFlags;
use rustix::io::Errno;
use voidport_coherence::{CoherenceError, Coverage, DirectMode, OpenFileRequest, Pages};
use voidport_control::HostDirectIo;
use voidport_host::metadata::{MetadataError, PrivilegedBits, StripReason, XattrMetadataStore};
use voidport_host::open::{IfExists, Opened, create_or_pin, out_of_descriptors, reopen};
use voidport_host::{
    FileKind, FileOffset, HostAttr, HostLocator, NodeIdentity, Transfer, ftruncate,
};
use voidport_locks::{HandleRelease, LockAccess, LockError};
use voidport_proto::frame::Frame;
use voidport_proto::ops::file::{
    CreateRequest, CreateResponse, OpenRequest, OpenResponse, open_flags,
};
use voidport_rules::{EffectiveMode, GuestIds};
use voidport_state::Namespace;
use voidport_transport::FrameOutcome;
use zerocopy::byteorder::little_endian::{U32, U64};

use super::dir::{
    apply_create_ownership, host_create_permissions, permissions, resolve_write_site,
};
use super::node::{ParentDir, PinnedChild, admit_pinned, entry_of};
use super::{OpCtx, apply_mode_with_floor, name_of, strip_privileged_bits};
use crate::data::ResultTraceExt as _;
use crate::data::descriptor_budget::PinId;
use crate::data::session::{DirHandleData, FileHandleData, OpenHandle, SessionHandle};

static NEXT_LOCK_TOKEN: AtomicU64 = AtomicU64::new(1);

pub(super) fn next_lock_token() -> u64 {
    NEXT_LOCK_TOKEN.fetch_add(1, Ordering::Relaxed)
}

fn sanitize_open_flags(raw: u32, posture: HostDirectIo) -> OFlags {
    let requested = OFlags::from_bits_truncate(raw);
    let allowed = OFlags::RDONLY
        | OFlags::WRONLY
        | OFlags::RDWR
        | OFlags::APPEND
        | OFlags::TRUNC
        | OFlags::NONBLOCK
        | OFlags::DSYNC
        | OFlags::SYNC
        | OFlags::NOATIME;
    let direct_flag = match posture {
        HostDirectIo::Cached => OFlags::empty(),
        HostDirectIo::Passthrough => requested & OFlags::DIRECT,
        HostDirectIo::Always => OFlags::DIRECT,
    };
    (requested & allowed) | direct_flag
}

fn wants_write(flags: OFlags) -> bool {
    flags.intersects(OFlags::WRONLY | OFlags::RDWR | OFlags::TRUNC)
}

fn page_reply_flags(pages: Pages) -> u32 {
    match pages {
        Pages::Kept => open_flags::KEEP_CACHE,
        Pages::Uncached => open_flags::UNCACHED,
        Pages::Taken => 0,
    }
}

pub async fn open(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame.request::<OpenRequest>().map_err(|_| Errno::INVAL)?;
    let node = ctx.session.node(req.head().node_id.get()).await?;
    let namespace = ctx.session.namespace();
    let flags = sanitize_open_flags(req.body().flags.get(), namespace.direct_io());
    if wants_write(flags) {
        node.require_writable()?;
    }

    if node.is_directory() {
        let parent = ParentDir::of(ctx, &namespace, &node).await?;
        let listed_host = parent.context.backing().is_some();
        if let Some(identity) = node.identity {
            ctx.plane
                .locks
                .join_file(
                    ctx.session.lock_session(),
                    SessionHandle::file_key(identity),
                )
                .await
                .map_err(LockError::errno)?;
        }
        let handle_id = match ctx
            .session
            .insert_handle(OpenHandle::Directory(DirHandleData {
                node_id: node.id,
                pin: node.pin,
                pin_fd: parent.fd,
                list_fd: None,
                identity: node.identity,
                ino: node.ino,
                listed_host,
                release: Arc::new(HandleRelease::new()),
            }))
            .await
        {
            Ok(id) => id,
            Err(err) => {
                if let Some(identity) = node.identity {
                    ctx.plane
                        .locks
                        .leave_file(
                            ctx.session.lock_session(),
                            SessionHandle::file_key(identity),
                        )
                        .await
                        .or_trace("locks actor stopped before dir leave_file rollback");
                }
                return Err(err);
            }
        };
        return ctx.reply(&OpenResponse {
            handle: U64::new(handle_id),
            flags: U32::ZERO,
            reserved: U32::ZERO,
        });
    }

    let pin = node.pin.ok_or(Errno::STALE)?;
    let identity = node.identity.ok_or(Errno::STALE)?;
    let mode = node.mode.ok_or(Errno::STALE)?;
    let pinned = ctx
        .plane
        .budget
        .descriptor(pin, Arc::clone(&namespace))
        .await?;
    let (handle_id, reply_flags) = open_and_install_file(
        ctx,
        OpenFileArgs {
            namespace: &namespace,
            node_id: node.id,
            pin,
            identity,
            mode,
            pinned,
            flags,
            created: None,
        },
    )
    .await?;
    ctx.reply(&OpenResponse {
        handle: U64::new(handle_id),
        flags: U32::new(reply_flags),
        reserved: U32::ZERO,
    })
}

struct OpenFileArgs<'a> {
    namespace: &'a Arc<Namespace>,
    node_id: u64,
    pin: PinId,
    identity: NodeIdentity,
    mode: EffectiveMode,
    pinned: Arc<OwnedFd>,
    flags: OFlags,
    created: Option<OwnedFd>,
}

async fn rollback_file_open(
    ctx: &OpCtx<'_>,
    identity: NodeIdentity,
    close_coherence: Option<bool>,
) {
    if let Some(cached) = close_coherence {
        ctx.plane
            .coherence
            .close_handle(
                ctx.session.coherence_session(),
                identity.host_identity(),
                cached,
            )
            .await
            .or_trace("coherence stopped before close_handle rollback");
    }
    ctx.plane
        .locks
        .leave_file(
            ctx.session.lock_session(),
            SessionHandle::file_key(identity),
        )
        .await
        .or_trace("locks actor stopped before leave_file rollback");
}

async fn open_file_backing(
    ctx: &OpCtx<'_>,
    args: &OpenFileArgs<'_>,
    created: Option<OwnedFd>,
) -> Result<(Pages, u64, Transfer, Option<Arc<OwnedFd>>), Errno> {
    let coverage = if args.mode.is_immutable() {
        Coverage::Immutable
    } else {
        Coverage::HostLease
    };
    if args.identity.kind == FileKind::Regular {
        let mut created = created;
        for attempt in 0..4 {
            let res = ctx
                .plane
                .coherence
                .open_file(OpenFileRequest {
                    session: ctx.session.coherence_session(),
                    identity: args.identity.host_identity(),
                    node_id: args.node_id,
                    coverage,
                    pinned: Arc::clone(&args.pinned),
                    flags: args.flags,
                    created: created.take(),
                })
                .await
                .map(|o| (o.pages, o.epoch, o.transfer, None))
                .map_err(CoherenceError::to_errno);
            match res {
                Ok(opened) => return Ok(opened),
                Err(err) if out_of_descriptors(err) && attempt < 3 => {
                    if ctx.plane.budget.evict_for_room(None).await == 0 {
                        return Err(err);
                    }
                }
                Err(err) => return Err(err),
            }
        }
        Err(Errno::MFILE)
    } else {
        let (direct_req, flags, pfd) = (
            args.flags.contains(OFlags::DIRECT),
            args.flags,
            Arc::clone(&args.pinned),
        );
        ctx.plane
            .budget
            .open_making_room(|| {
                let pfd = Arc::clone(&pfd);
                move || {
                    let fd = reopen(pfd.as_fd(), flags)?;
                    let transfer = Transfer::of(fd.as_fd(), direct_req)
                        .map_err(voidport_host::TransferError::as_errno)?;
                    Ok((fd, transfer))
                }
            })
            .await
            .map(|(fd, transfer)| (Pages::Uncached, 0, transfer, Some(Arc::new(fd))))
    }
}

async fn truncate_opened_regular(
    ctx: &OpCtx<'_>,
    host_id: voidport_host::HostIdentity,
    cached: bool,
) -> Result<(), Errno> {
    let sid = ctx.session.coherence_session();
    let guard = ctx
        .plane
        .coherence
        .acquire_io(sid, host_id, cached, false, DirectMode::Any)
        .await
        .map_err(CoherenceError::to_errno)?;
    ctx.plane
        .io_pool
        .spawn(move || {
            let fd = guard.as_fd().ok_or(Errno::BADF)?;
            ftruncate(fd, FileOffset::ZERO)
        })
        .await
        .map_err(|_| Errno::IO)?
}

async fn open_and_install_file(
    ctx: &OpCtx<'_>,
    mut args: OpenFileArgs<'_>,
) -> Result<(u64, u32), Errno> {
    let host_id = args.identity.host_identity();
    let created = args.created.take();
    let will_trunc = args.identity.kind == FileKind::Regular
        && args.flags.contains(OFlags::TRUNC)
        && created.is_none();
    let cut = if will_trunc {
        Some(
            ctx.plane
                .coherence
                .begin_cut(host_id, 0)
                .await
                .map_err(CoherenceError::to_errno)?,
        )
    } else {
        None
    };
    let mode_before = if will_trunc && !ctx.session.privileged(args.namespace).is_masked() {
        let pfd = Arc::clone(&args.pinned);
        Some(
            ctx.plane
                .io_pool
                .spawn(move || HostAttr::of(pfd.as_fd()).map(|a| a.host_mode()))
                .await
                .map_err(|_| Errno::IO)??,
        )
    } else {
        None
    };

    ctx.plane
        .locks
        .join_file(
            ctx.session.lock_session(),
            SessionHandle::file_key(args.identity),
        )
        .await
        .map_err(LockError::errno)?;

    let (pages, epoch, transfer, own_fd) = match open_file_backing(ctx, &args, created).await {
        Ok(tuple) => tuple,
        Err(err) => {
            rollback_file_open(ctx, args.identity, None).await;
            return Err(err);
        }
    };
    let cached = !matches!(pages, Pages::Uncached);
    let close_coh = (args.identity.kind == FileKind::Regular).then_some(cached);

    if will_trunc && let Err(err) = truncate_opened_regular(ctx, host_id, cached).await {
        rollback_file_open(ctx, args.identity, close_coh).await;
        return Err(err);
    }

    if let Some(before) = mode_before
        && let Err(err) =
            strip_privileged_bits(ctx, args.pin, args.identity, StripReason::OpenTrunc, before)
                .await
    {
        rollback_file_open(ctx, args.identity, close_coh).await;
        return Err(err);
    }
    drop(cut);

    let pin_fd = own_fd.is_some().then_some(args.pinned);
    let data = FileHandleData {
        node_id: args.node_id,
        pin: args.pin,
        identity: args.identity,
        flags: args.flags,
        access: LockAccess::of(args.flags),
        cached,
        epoch,
        transfer,
        own_fd,
        pin_fd,
        release: Arc::new(HandleRelease::new()),
        lock_token: next_lock_token(),
    };
    match ctx.session.insert_handle(OpenHandle::File(data)).await {
        Ok(handle_id) => Ok((handle_id, page_reply_flags(pages))),
        Err(err) => {
            rollback_file_open(ctx, args.identity, close_coh).await;
            Err(err)
        }
    }
}

async fn finish_create_open(
    ctx: &OpCtx<'_>,
    site: &super::dir::WriteSite,
    resolved: &super::node::Resolved,
    was_created: bool,
    flags: OFlags,
    created_fd: Option<OwnedFd>,
) -> Result<(u64, u32), Errno> {
    if !was_created && wants_write(flags) && resolved.node.require_writable().is_err() {
        return Err(Errno::ROFS);
    }
    let pin = resolved.node.pin.ok_or(Errno::STALE)?;
    let identity = resolved.node.identity.ok_or(Errno::STALE)?;
    let pin_fd = ctx
        .plane
        .budget
        .descriptor(pin, Arc::clone(&site.namespace))
        .await?;
    open_and_install_file(
        ctx,
        OpenFileArgs {
            namespace: &site.namespace,
            node_id: resolved.node.id,
            pin,
            identity,
            mode: site.mode,
            pinned: pin_fd,
            flags,
            created: created_fd,
        },
    )
    .await
}

pub async fn create(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame.request::<CreateRequest>().map_err(|_| Errno::INVAL)?;
    let name = name_of(req.name())?;
    let site = resolve_write_site(ctx, req.head().node_id.get(), &name).await?;
    let body = req.body();
    let flags = sanitize_open_flags(body.flags.get(), site.namespace.direct_io());
    let mode = permissions(body.mode.get(), body.umask.get());
    let if_exists = if OFlags::from_bits_truncate(body.flags.get()).contains(OFlags::EXCL) {
        IfExists::Refuse
    } else {
        IfExists::Open
    };
    let caller = GuestIds::new(req.head().uid.get(), req.head().gid.get());
    let host_perm = host_create_permissions(FileKind::Regular, mode);
    let (dir_fd, nm, ns_create) = (
        Arc::clone(&site.dir_fd),
        site.name.clone(),
        Arc::clone(&site.namespace),
    );
    let (pinned_fd, created_fd, attr, vmode) = ctx
        .plane
        .budget
        .open_making_room(|| {
            let (dfd, nm, ns) = (Arc::clone(&dir_fd), nm.clone(), Arc::clone(&ns_create));
            move || {
                let Opened { pinned, created } =
                    create_or_pin(dfd.as_fd(), &nm, host_perm, if_exists)?;
                if let Some(fd) = &created {
                    apply_create_ownership(&ns, fd.as_fd(), caller);
                    apply_mode_with_floor(fd.as_fd(), FileKind::Regular, mode)?;
                }
                let attr = HostAttr::of(pinned.as_fd())?;
                let vmode = XattrMetadataStore::read_virtual_mode_for(pinned.as_fd(), &attr)?;
                Ok((pinned, created, attr, vmode))
            }
        })
        .await?;

    let was_created = created_fd.is_some();
    if was_created && !ctx.session.privileged(&site.namespace).is_masked() {
        let bits = PrivilegedBits::of(mode);
        if !bits.is_empty() {
            let loc = vec![HostLocator::of(&site.host_path)];
            match ctx
                .plane
                .metadata
                .set_privileged(ctx.session.name().clone(), attr.node_identity(), loc, bits)
                .await
            {
                Ok(_) | Err(MetadataError::Retired) => {}
                Err(MetadataError::Oom(_)) => return Err(Errno::NOMEM),
                Err(_) => return Err(Errno::IO),
            }
        }
    }

    let priv_after = ctx.session.privileged(&site.namespace);
    let resolved = admit_pinned(
        ctx,
        &site.namespace,
        &priv_after,
        PinnedChild {
            parent: &site.parent,
            name: &site.name,
            path: site.path.clone(),
            backing: site.backing.clone(),
            host_path: site.host_path.clone(),
            mode: site.mode,
            fd: pinned_fd,
            host_attr: attr,
            vmode,
        },
    )
    .await?;

    let (handle_id, reply_flags) =
        match finish_create_open(ctx, &site, &resolved, was_created, flags, created_fd).await {
            Ok(pair) => pair,
            Err(err) => {
                ctx.session.forget(resolved.node.id, 1);
                return Err(err);
            }
        };
    ctx.reply(&CreateResponse {
        entry: entry_of(&resolved),
        handle: U64::new(handle_id),
        flags: U32::new(reply_flags),
        reserved: U32::ZERO,
    })
}
