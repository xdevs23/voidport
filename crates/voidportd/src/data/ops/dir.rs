// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::sync::Arc;

use rustix::fs::{AtFlags, FileType, Mode};
use rustix::io::Errno;
use voidport_coherence::{CoherenceError, OwnChangeGuard, ServerWriteGuard};
use voidport_host::metadata::{
    MetadataError, PrivilegedBits, XattrMetadataStore, host_mode, host_mode_with_owner_floor,
};
use voidport_host::open::{MadeEntry, pin_child};
use voidport_host::{
    FileKind, HostAttr, HostLocator, NodeIdentity, chown_fd, mkdirat, mknodat, symlinkat, unlinkat,
};
use voidport_proto::frame::Frame;
use voidport_proto::ops::dir::{
    MkdirRequest, MkdirResponse, MknodRequest, MknodResponse, RmdirRequest, RmdirResponse,
    SymlinkRequest, SymlinkResponse, UnlinkRequest, UnlinkResponse,
};
use voidport_rules::{EffectiveMode, GuestIds, HostBacking, Name, NamespacePath, Resolution};
use voidport_state::Namespace;
use voidport_transport::FrameOutcome;

use super::node::{ParentDir, PinnedChild, Resolved, admit_pinned, entry_of};
use super::{OpCtx, apply_mode_with_floor, name_of};
use crate::data::descriptor_budget::{PinId, Placement};

pub fn apply_create_ownership(namespace: &Namespace, fd: BorrowedFd<'_>, caller: GuestIds) {
    let host_ids = namespace.ownership().reverse_for_create(caller);
    if let Err(err) = chown_fd(fd, Some(host_ids.uid), Some(host_ids.gid))
        && err != Errno::PERM
    {
        tracing::debug!(%err, "apply_create_ownership chown failed");
    }
}

pub async fn record_locators_for(
    ctx: &OpCtx<'_>,
    pin: PinId,
    fallback: Option<&HostBacking>,
) -> Vec<HostLocator> {
    if let Some((_, paths)) = ctx.plane.budget.snapshot_paths(pin).await
        && !paths.is_empty()
    {
        return paths.iter().map(HostLocator::of).collect();
    }
    fallback
        .map(|b| vec![HostLocator::of(b)])
        .unwrap_or_default()
}

pub struct WriteSite {
    pub namespace: Arc<Namespace>,
    pub parent: ParentDir,
    pub dir_fd: Arc<OwnedFd>,
    pub name: Name,
    pub path: NamespacePath,
    pub backing: HostBacking,
    pub host_path: HostBacking,
    pub mode: EffectiveMode,
    _own_change: Option<OwnChangeGuard>,
    _server_write: Option<ServerWriteGuard>,
}

impl WriteSite {
    #[must_use]
    pub fn placement(&self) -> Placement {
        Placement {
            path: self.path.clone(),
            backing: self.backing.clone(),
        }
    }
}

pub async fn resolve_write_site(
    ctx: &OpCtx<'_>,
    parent_id: u64,
    name: &Name,
) -> Result<WriteSite, Errno> {
    let parent_node = ctx.session.directory(parent_id).await?;
    let namespace = ctx.session.namespace();
    let parent = ParentDir::of(ctx, &namespace, &parent_node).await?;
    let dir_fd = parent.fd.clone().ok_or(Errno::ROFS)?;
    let (backing, mode) = match namespace.rules().resolve(&parent.context, name) {
        Resolution::HostBacked { backing, mode } => (backing, mode),
        Resolution::Nonexistent => return Err(Errno::ACCESS),
        Resolution::SynthesizedDir => return Err(Errno::ROFS),
    };
    if !mode.is_writable() {
        return Err(Errno::ROFS);
    }
    let direct_child = parent.context.backing().is_some_and(|pb| {
        backing.graft() == pb.graft()
            && backing.relative().len() == pb.relative().len() + 1
            && backing.relative().starts_with(pb.relative())
            && backing.relative().last() == Some(name)
    });
    if !direct_child {
        return Err(Errno::XDEV);
    }
    let host_path = parent
        .host_path
        .as_ref()
        .map_or_else(|| backing.clone(), |hp| hp.child(name));
    let (own_change, server_write) = if let Some(pid) = parent_node.identity {
        let host_id = pid.host_identity();
        let own = ctx
            .plane
            .coherence
            .give_way_to_own_change(ctx.session.coherence_session(), host_id)
            .await
            .map_err(CoherenceError::to_errno)?;
        let sw = ctx
            .plane
            .coherence
            .begin_server_write(host_id)
            .await
            .map_err(CoherenceError::to_errno)?;
        (Some(own), Some(sw))
    } else {
        (None, None)
    };
    Ok(WriteSite {
        namespace,
        path: parent.context.path().child(name),
        parent,
        dir_fd,
        name: name.clone(),
        backing,
        host_path,
        mode,
        _own_change: own_change,
        _server_write: server_write,
    })
}

#[must_use]
pub const fn permissions(mode: u32, umask: u32) -> u32 {
    (mode & 0o7777) & !umask
}

#[must_use]
pub fn host_create_permissions(kind: FileKind, mode: u32) -> Mode {
    let (actual, _) = host_mode_with_owner_floor(kind, mode);
    Mode::from_bits_truncate(actual)
}

async fn adopt_created(
    ctx: &OpCtx<'_>,
    site: &WriteSite,
    entry_kind: MadeEntry<'_>,
    caller: GuestIds,
    requested_mode: Option<u32>,
) -> Result<Resolved, Errno> {
    let (dir_fd, name, ns) = (
        Arc::clone(&site.dir_fd),
        site.name.clone(),
        Arc::clone(&site.namespace),
    );
    let symlink_target = match entry_kind {
        MadeEntry::Symlink(t) => Some(t.to_vec()),
        _ => None,
    };
    let made_kind = match entry_kind {
        MadeEntry::Directory => FileKind::Directory,
        MadeEntry::Fifo | MadeEntry::Socket => FileKind::Other,
        MadeEntry::Symlink(_) => FileKind::Symlink,
    };
    let made_type = entry_kind.file_type();
    let server_uid = ns.ownership().identity().uid;

    let (fd, attr, vmode, matched) = ctx
        .plane
        .budget
        .open_making_room(|| {
            let (dfd, nm, ns, target) = (
                Arc::clone(&dir_fd),
                name.clone(),
                Arc::clone(&ns),
                symlink_target.clone(),
            );
            move || {
                let fd = pin_child(dfd.as_fd(), &nm)?;
                let found = HostAttr::of(fd.as_fd())?;
                let check = match made_type {
                    FileType::Directory => MadeEntry::Directory,
                    FileType::Socket => MadeEntry::Socket,
                    FileType::Symlink => MadeEntry::Symlink(target.as_deref().unwrap_or(&[])),
                    _ => MadeEntry::Fifo,
                };
                let matched = check.matches(fd.as_fd(), &found, server_uid)?;
                if matched {
                    apply_create_ownership(&ns, fd.as_fd(), caller);
                    if let Some(m) = requested_mode {
                        apply_mode_with_floor(fd.as_fd(), made_kind, m)?;
                    }
                }
                let attr = HostAttr::of(fd.as_fd())?;
                let vmode = XattrMetadataStore::read_virtual_mode_for(fd.as_fd(), &attr)?;
                Ok((fd, attr, vmode, matched))
            }
        })
        .await?;

    let privileged = ctx.session.privileged(&site.namespace);
    if matched
        && let Some(m) = requested_mode
        && !privileged.is_masked()
    {
        let bits = PrivilegedBits::of(m);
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
    admit_pinned(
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
            fd,
            host_attr: attr,
            vmode,
        },
    )
    .await
}

pub async fn mkdir(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame.request::<MkdirRequest>().map_err(|_| Errno::INVAL)?;
    let name = name_of(req.name())?;
    let site = resolve_write_site(ctx, req.head().node_id.get(), &name).await?;
    let body = req.body();
    let perm = permissions(body.mode.get(), body.umask.get());
    let caller = GuestIds::new(req.head().uid.get(), req.head().gid.get());
    let (dir_fd, nm) = (Arc::clone(&site.dir_fd), site.name.clone());
    let host_perm = host_create_permissions(FileKind::Directory, perm);
    ctx.plane
        .io_pool
        .spawn(move || mkdirat(dir_fd.as_fd(), nm.as_bytes(), host_perm))
        .await
        .map_err(|_| Errno::IO)??;
    let resolved = adopt_created(ctx, &site, MadeEntry::Directory, caller, Some(perm)).await?;
    ctx.reply(&MkdirResponse {
        entry: entry_of(&resolved),
    })
}

pub async fn mknod(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame.request::<MknodRequest>().map_err(|_| Errno::INVAL)?;
    let name = name_of(req.name())?;
    let body = req.body();
    let entry_kind = match FileType::from_raw_mode(body.mode.get()) {
        FileType::Fifo => MadeEntry::Fifo,
        FileType::Socket => MadeEntry::Socket,
        _ => return Err(Errno::PERM),
    };
    let site = resolve_write_site(ctx, req.head().node_id.get(), &name).await?;
    let perm = permissions(body.mode.get(), body.umask.get());
    let caller = GuestIds::new(req.head().uid.get(), req.head().gid.get());
    let (dir_fd, nm) = (Arc::clone(&site.dir_fd), site.name.clone());
    let ftype = entry_kind.file_type();
    let host_perm = Mode::from_bits_truncate(host_mode(perm));
    ctx.plane
        .io_pool
        .spawn(move || mknodat(dir_fd.as_fd(), nm.as_bytes(), ftype, host_perm, 0))
        .await
        .map_err(|_| Errno::IO)??;
    let resolved = adopt_created(ctx, &site, entry_kind, caller, Some(perm)).await?;
    ctx.reply(&MknodResponse {
        entry: entry_of(&resolved),
    })
}

pub async fn symlink(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame
        .request::<SymlinkRequest>()
        .map_err(|_| Errno::INVAL)?;
    let name = name_of(req.name())?;
    let target = req.target().to_vec();
    let caller = GuestIds::new(req.head().uid.get(), req.head().gid.get());
    let site = resolve_write_site(ctx, req.head().node_id.get(), &name).await?;
    let (dir_fd, nm, tgt) = (Arc::clone(&site.dir_fd), site.name.clone(), target.clone());
    ctx.plane
        .io_pool
        .spawn(move || symlinkat(tgt.as_slice(), dir_fd.as_fd(), nm.as_bytes()))
        .await
        .map_err(|_| Errno::IO)??;
    let resolved = adopt_created(ctx, &site, MadeEntry::Symlink(&target), caller, None).await?;
    ctx.reply(&SymlinkResponse {
        entry: entry_of(&resolved),
    })
}

pub(super) async fn open_removable(
    ctx: &OpCtx<'_>,
    site: &WriteSite,
) -> Result<Option<(Arc<OwnedFd>, NodeIdentity)>, Errno> {
    let (dir_fd, nm) = (Arc::clone(&site.dir_fd), site.name.clone());
    let res = ctx
        .plane
        .budget
        .open_making_room(|| {
            let (dfd, nm) = (Arc::clone(&dir_fd), nm.clone());
            move || match pin_child(dfd.as_fd(), &nm) {
                Ok(fd) => {
                    let id = HostAttr::of(fd.as_fd())?.node_identity();
                    Ok(Some((fd, id)))
                }
                Err(Errno::NOENT) => Ok(None),
                Err(err) => Err(err),
            }
        })
        .await?;
    Ok(res.map(|(fd, id)| (Arc::new(fd), id)))
}

pub(super) async fn finish_removed(
    ctx: &OpCtx<'_>,
    site: &WriteSite,
    victim: Option<(Arc<OwnedFd>, NodeIdentity)>,
) {
    let Some((fd, identity)) = victim else {
        return;
    };
    let fd_check = Arc::clone(&fd);
    let no_name = ctx
        .plane
        .io_pool
        .spawn(move || HostAttr::of(fd_check.as_fd()).is_ok_and(|a| a.has_no_name()))
        .await
        .unwrap_or(false);
    if no_name {
        ctx.plane.budget.adopt_unnamed(identity, fd);
        ctx.plane.sessions.notify_unnamed(
            ctx.session.id(),
            identity.host_identity(),
            site.parent
                .node
                .identity
                .as_ref()
                .map(NodeIdentity::host_identity),
            Some(site.name.clone()),
        );
    }
    if let Some(pid) = site.parent.node.identity {
        ctx.plane.sessions.notify_removed_name(
            ctx.session.id(),
            pid.host_identity(),
            site.name.clone(),
            Some(identity.host_identity()),
        );
    }
}

async fn remove_entry(
    ctx: &OpCtx<'_>,
    parent_id: u64,
    raw_name: &[u8],
    flags: AtFlags,
) -> Result<(), Errno> {
    let name = name_of(raw_name)?;
    let site = resolve_write_site(ctx, parent_id, &name).await?;
    let victim = open_removable(ctx, &site).await?;
    let _victim_change = if let Some((_, id)) = &victim {
        Some(
            ctx.plane
                .coherence
                .give_way_to_own_change(ctx.session.coherence_session(), id.host_identity())
                .await
                .map_err(CoherenceError::to_errno)?,
        )
    } else {
        None
    };
    let (dir_fd, nm) = (Arc::clone(&site.dir_fd), site.name.clone());
    ctx.plane
        .io_pool
        .spawn(move || unlinkat(dir_fd.as_fd(), nm.as_bytes(), flags))
        .await
        .map_err(|_| Errno::IO)??;
    finish_removed(ctx, &site, victim).await;
    Ok(())
}

pub async fn unlink(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame.request::<UnlinkRequest>().map_err(|_| Errno::INVAL)?;
    remove_entry(ctx, req.head().node_id.get(), req.name(), AtFlags::empty()).await?;
    ctx.reply(&UnlinkResponse {})
}

pub async fn rmdir(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame.request::<RmdirRequest>().map_err(|_| Errno::INVAL)?;
    remove_entry(
        ctx,
        req.head().node_id.get(),
        req.name(),
        AtFlags::REMOVEDIR,
    )
    .await?;
    ctx.reply(&RmdirResponse {})
}
