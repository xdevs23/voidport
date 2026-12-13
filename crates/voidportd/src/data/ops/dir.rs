// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::sync::Arc;

use rustix::fs::{AtFlags, FileType, Mode};
use rustix::io::Errno;
use voidport_coherence::{CoherenceError, OwnChangeGuard, OwnDirWriteGuard};
use voidport_host::metadata::{
    MODE_PERM_MASK, MetadataError, PrivilegedBits, XattrMetadataStore, host_mode,
    host_mode_with_owner_floor,
};
use voidport_host::open::{MadeEntry, out_of_descriptors, pin_child};
use voidport_host::{
    FileKind, HostAttr, HostIdentity, HostLocator, NodeIdentity, chown_fd, mkdirat, mknodat,
    symlinkat, unlinkat,
};
use voidport_proto::attr::EntryOut;
use voidport_proto::frame::Frame;
use voidport_proto::message::RequestHead;
use voidport_proto::ops::dir::{
    MkdirRequest, MkdirResponse, MknodRequest, MknodResponse, RmdirRequest, RmdirResponse,
    SymlinkRequest, SymlinkResponse, UnlinkRequest, UnlinkResponse,
};
use voidport_rules::{EffectiveMode, GuestIds, HostBacking, Name, NamespacePath, Resolution};
use voidport_state::Namespace;
use voidport_transport::FrameOutcome;

use super::node::{
    ParentDir, PinnedChild, Resolved, admit_pinned, entry_of, is_direct_child_backing,
};
use super::{OpCtx, apply_mode_with_floor, name_of};
use crate::data::descriptor_budget::{PinId, Placement};
use crate::data::node::NodeSnapshot;

pub fn finish_created_attrs(
    namespace: &Namespace,
    fd: BorrowedFd<'_>,
    found: &mut HostAttr,
    caller: GuestIds,
    requested_mode: Option<(FileKind, u32)>,
) -> Result<Option<u32>, Errno> {
    let host_ids = namespace.ownership().reverse_for_create(caller);
    let chowned = found.owner() != host_ids
        && match chown_fd(fd, Some(host_ids.uid), Some(host_ids.gid)) {
            Ok(()) => true,
            Err(Errno::PERM) => false,
            Err(err) => {
                tracing::debug!(%err, "apply_create_ownership chown failed");
                false
            }
        };
    let mode_changed = if let Some((kind, mode)) = requested_mode
        && let (actual, needed_vmode) = host_mode_with_owner_floor(kind, mode)
        && (needed_vmode.is_some() || (found.host_mode() & MODE_PERM_MASK) != actual)
    {
        apply_mode_with_floor(fd, kind, mode)?;
        true
    } else {
        false
    };
    if chowned || mode_changed {
        *found = HostAttr::of(fd)?;
        XattrMetadataStore::read_virtual_mode_for(fd, found)
    } else {
        Ok(None)
    }
}

pub(super) async fn set_privileged_bits(
    ctx: &OpCtx<'_>,
    identity: NodeIdentity,
    locators: Vec<HostLocator>,
    bits: PrivilegedBits,
) -> Result<(), Errno> {
    match ctx
        .plane
        .metadata
        .set_privileged(ctx.session.name().clone(), identity, locators, bits)
        .await
    {
        Ok(_) | Err(MetadataError::Retired) => Ok(()),
        Err(MetadataError::Oom(_)) => Err(Errno::NOMEM),
        Err(_) => Err(Errno::IO),
    }
}

pub(super) async fn record_created_privileged(
    ctx: &OpCtx<'_>,
    site: &WriteSite,
    identity: NodeIdentity,
    mode: u32,
) -> Result<(), Errno> {
    let bits = PrivilegedBits::of(mode);
    if bits.is_empty() || ctx.session.privileged(&site.namespace).is_masked() {
        return Ok(());
    }
    set_privileged_bits(ctx, identity, vec![HostLocator::of(&site.host_path)], bits).await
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
    dir_write: Option<OwnDirWriteGuard>,
}

impl WriteSite {
    #[must_use]
    pub fn has_dir_write(&self) -> bool {
        self.dir_write.is_some()
    }

    pub fn commit(&mut self) {
        if let Some(guard) = self.dir_write.take() {
            guard.commit();
        }
    }

    #[must_use]
    pub fn placement(&self) -> Placement {
        Placement {
            path: self.path.clone(),
            backing: self.backing.clone(),
        }
    }

    pub fn pinned_child<'a>(
        &'a self,
        fd: OwnedFd,
        host_attr: &'a HostAttr,
        vmode: Option<u32>,
    ) -> PinnedChild<'a> {
        PinnedChild {
            parent: &self.parent,
            name: &self.name,
            path: self.path.clone(),
            backing: self.backing.clone(),
            host_path: self.host_path.clone(),
            mode: self.mode,
            fd,
            host_attr,
            vmode,
        }
    }
}

fn validate_write_child(
    namespace: &Namespace,
    parent: &ParentDir,
    name: &Name,
) -> Result<(HostBacking, HostBacking, EffectiveMode), Errno> {
    let (backing, mode) = match namespace.rules().resolve(&parent.context, name) {
        Resolution::HostBacked { backing, mode } => (backing, mode),
        Resolution::Nonexistent => return Err(Errno::ACCESS),
        Resolution::SynthesizedDir => return Err(Errno::ROFS),
    };
    if !mode.is_writable() {
        return Err(Errno::ROFS);
    }
    if !is_direct_child_backing(&parent.context, &backing, name) {
        return Err(Errno::XDEV);
    }
    let host_path = parent
        .host_path
        .as_ref()
        .map_or_else(|| backing.clone(), |hp| hp.child(name));
    Ok((backing, host_path, mode))
}

fn new_write_site(
    namespace: Arc<Namespace>,
    parent: ParentDir,
    dir_fd: Arc<OwnedFd>,
    name: &Name,
    (backing, host_path, mode): (HostBacking, HostBacking, EffectiveMode),
    dir_write: Option<OwnDirWriteGuard>,
) -> WriteSite {
    WriteSite {
        namespace,
        path: parent.context.path().child(name),
        parent,
        dir_fd,
        name: name.clone(),
        backing,
        host_path,
        mode,
        dir_write,
    }
}

async fn acquire_dir_write_guard(
    ctx: &OpCtx<'_>,
    identity: Option<NodeIdentity>,
    victim: Option<(HostIdentity, bool)>,
) -> Result<Option<OwnDirWriteGuard>, Errno> {
    let Some(pid) = identity else { return Ok(None) };
    ctx.plane
        .coherence
        .begin_own_dir_write(ctx.session.coherence_session(), pid.host_identity(), victim)
        .await
        .map(Some)
        .map_err(CoherenceError::to_errno)
}

async fn resolve_write_site_for(
    ctx: &OpCtx<'_>,
    parent_node: &NodeSnapshot,
    name: &Name,
    victim: Option<(HostIdentity, bool)>,
) -> Result<WriteSite, Errno> {
    let namespace = ctx.session.namespace();
    let parent = ParentDir::of(ctx, &namespace, parent_node).await?;
    let dir_fd = parent.fd.clone().ok_or(Errno::ROFS)?;
    let child = validate_write_child(&namespace, &parent, name)?;
    let guard = acquire_dir_write_guard(ctx, parent.node.identity, victim).await?;
    Ok(new_write_site(
        namespace, parent, dir_fd, name, child, guard,
    ))
}

pub async fn resolve_write_site(
    ctx: &OpCtx<'_>,
    parent_id: u64,
    name: &Name,
) -> Result<WriteSite, Errno> {
    let parent_node = ctx.session.directory(parent_id).await?;
    resolve_write_site_for(ctx, &parent_node, name, None).await
}

pub(super) async fn acquire_own_change(
    ctx: &OpCtx<'_>,
    id: Option<HostIdentity>,
) -> Result<Option<OwnChangeGuard>, Errno> {
    let Some(id) = id else { return Ok(None) };
    ctx.plane
        .coherence
        .give_way_to_own_change_self_invalidated(ctx.session.coherence_session(), id)
        .await
        .map(Some)
        .map_err(CoherenceError::to_errno)
}

pub(super) struct RenameSites {
    pub source: WriteSite,
    pub target: WriteSite,
    pub extra_guard: Option<OwnChangeGuard>,
    pub guarded_moved: Option<HostIdentity>,
    pub guarded_target: Option<HostIdentity>,
}

impl RenameSites {
    pub fn commit(&mut self) {
        self.source.commit();
        self.target.commit();
        if let Some(guard) = self.extra_guard.take() {
            guard.commit();
        }
    }
}

pub(super) async fn resolve_rename_sites(
    ctx: &OpCtx<'_>,
    old_parent_id: u64,
    old_name: &Name,
    new_parent_id: u64,
    new_name: &Name,
) -> Result<RenameSites, Errno> {
    let ((old_parent, warm_old), (new_parent, warm_new)) = tokio::try_join!(
        ctx.session.lookup_nodes(old_parent_id, old_name.clone()),
        ctx.session.lookup_nodes(new_parent_id, new_name.clone()),
    )?;
    let host = |c: Option<NodeSnapshot>| c?.identity.map(|id| id.host_identity());
    let moved = host(warm_old);
    let replaced = host(warm_new).filter(|id| Some(*id) != moved);
    if old_parent_id != new_parent_id {
        let (source, target) = tokio::try_join!(
            resolve_write_site_for(ctx, &old_parent, old_name, moved.map(|id| (id, true))),
            resolve_write_site_for(ctx, &new_parent, new_name, replaced.map(|id| (id, true))),
        )?;
        let guarded_moved = moved.filter(|_| source.has_dir_write());
        let guarded_target = replaced.filter(|_| target.has_dir_write());
        return Ok(RenameSites {
            source,
            target,
            extra_guard: None,
            guarded_moved,
            guarded_target,
        });
    }
    let namespace = ctx.session.namespace();
    let parent = ParentDir::of(ctx, &namespace, &old_parent).await?;
    let dir_fd = parent.fd.clone().ok_or(Errno::ROFS)?;
    let old_child = validate_write_child(&namespace, &parent, old_name)?;
    let new_child = validate_write_child(&namespace, &parent, new_name)?;
    let first = moved.or(replaced).map(|id| (id, true));
    let (guard, extra_guard) = tokio::try_join!(
        acquire_dir_write_guard(ctx, parent.node.identity, first),
        acquire_own_change(ctx, moved.and(replaced)),
    )?;
    let first_guarded = guard.is_some();
    let guarded_moved = moved.filter(|_| first_guarded);
    let guarded_target = replaced.filter(|_| {
        if moved.is_some() {
            extra_guard.is_some()
        } else {
            first_guarded
        }
    });
    let source = new_write_site(
        Arc::clone(&namespace),
        parent.clone(),
        Arc::clone(&dir_fd),
        old_name,
        old_child,
        guard,
    );
    let target = new_write_site(namespace, parent, dir_fd, new_name, new_child, None);
    Ok(RenameSites {
        source,
        target,
        extra_guard,
        guarded_moved,
        guarded_target,
    })
}

#[must_use]
pub const fn permissions(mode: u32, umask: u32) -> u32 {
    (mode & MODE_PERM_MASK) & !umask
}

#[must_use]
pub fn host_create_permissions(kind: FileKind, mode: u32) -> Mode {
    let (actual, _) = host_mode_with_owner_floor(kind, mode);
    Mode::from_bits_truncate(actual)
}

#[derive(Clone)]
enum CreateOp {
    Mkdir(u32),
    Mknod(FileType, u32),
    Symlink(Vec<u8>),
}

enum CreateAttempt {
    Done(OwnedFd, Box<HostAttr>, Option<u32>, bool),
    NeedsPin,
}

#[derive(Clone)]
struct CreateSpec {
    dir_fd: Arc<OwnedFd>,
    name: Name,
    ns: Arc<Namespace>,
    op: CreateOp,
    server_uid: u32,
    caller: GuestIds,
    requested_mode: Option<(FileKind, u32)>,
}

impl CreateSpec {
    fn create_on_host(&self) -> Result<(), Errno> {
        let (dfd, nm) = (self.dir_fd.as_fd(), self.name.as_bytes());
        match &self.op {
            CreateOp::Mkdir(p) => {
                mkdirat(dfd, nm, host_create_permissions(FileKind::Directory, *p))
            }
            CreateOp::Mknod(ft, p) => {
                mknodat(dfd, nm, *ft, Mode::from_bits_truncate(host_mode(*p)), 0)
            }
            CreateOp::Symlink(target) => symlinkat(target.as_slice(), dfd, nm),
        }
    }

    fn pin_and_finish(&self) -> Result<(OwnedFd, HostAttr, Option<u32>, bool), Errno> {
        let fd = pin_child(self.dir_fd.as_fd(), &self.name)?;
        let mut attr = HostAttr::of(fd.as_fd())?;
        let check = match &self.op {
            CreateOp::Mkdir(_) => MadeEntry::Directory,
            CreateOp::Mknod(FileType::Socket, _) => MadeEntry::Socket,
            CreateOp::Mknod(_, _) => MadeEntry::Fifo,
            CreateOp::Symlink(target) => MadeEntry::Symlink(target.as_slice()),
        };
        let matched = check.matches(fd.as_fd(), &attr, self.server_uid)?;
        let vmode = if matched {
            finish_created_attrs(
                &self.ns,
                fd.as_fd(),
                &mut attr,
                self.caller,
                self.requested_mode,
            )?
        } else {
            XattrMetadataStore::read_virtual_mode_for(fd.as_fd(), &attr)?
        };
        Ok((fd, attr, vmode, matched))
    }
}

async fn create_and_adopt(
    ctx: &OpCtx<'_>,
    site: &WriteSite,
    op: CreateOp,
    caller: GuestIds,
) -> Result<Resolved, Errno> {
    let requested_mode = match op {
        CreateOp::Mkdir(perm) => Some((FileKind::Directory, perm)),
        CreateOp::Mknod(_, perm) => Some((FileKind::Other, perm)),
        CreateOp::Symlink(_) => None,
    };
    let spec = CreateSpec {
        dir_fd: Arc::clone(&site.dir_fd),
        name: site.name.clone(),
        ns: Arc::clone(&site.namespace),
        op,
        server_uid: site.namespace.ownership().identity().uid,
        caller,
        requested_mode,
    };
    let first_spec = spec.clone();
    let first = ctx
        .plane
        .host_io
        .pool()
        .spawn(move || {
            first_spec.create_on_host()?;
            match first_spec.pin_and_finish() {
                Ok((fd, attr, vmode, matched)) => {
                    Ok(CreateAttempt::Done(fd, Box::new(attr), vmode, matched))
                }
                Err(err) if out_of_descriptors(err) => Ok(CreateAttempt::NeedsPin),
                Err(err) => Err(err),
            }
        })
        .await
        .map_err(|_| Errno::IO)??;
    let (fd, attr, vmode, matched) = match first {
        CreateAttempt::Done(fd, attr, vmode, matched) => (fd, *attr, vmode, matched),
        CreateAttempt::NeedsPin => {
            ctx.plane.budget.note_emfile();
            ctx.plane
                .budget
                .open_making_room(|| {
                    let retry_spec = spec.clone();
                    move || retry_spec.pin_and_finish()
                })
                .await?
        }
    };
    if matched && let Some((_, m)) = requested_mode {
        record_created_privileged(ctx, site, attr.node_identity(), m).await?;
    }
    let priv_after = ctx.session.privileged(&site.namespace);
    admit_pinned(
        ctx,
        &site.namespace,
        &priv_after,
        site.pinned_child(fd, &attr, vmode),
    )
    .await
}

async fn create_entry_at(
    ctx: &OpCtx<'_>,
    head: &RequestHead,
    raw_name: &[u8],
    op: CreateOp,
) -> Result<EntryOut, Errno> {
    let name = name_of(raw_name)?;
    let mut site = resolve_write_site(ctx, head.node_id.get(), &name).await?;
    let caller = GuestIds::new(head.uid.get(), head.gid.get());
    let resolved = create_and_adopt(ctx, &site, op, caller).await?;
    site.commit();
    Ok(entry_of(&resolved))
}

pub async fn mkdir(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame.request::<MkdirRequest>().map_err(|_| Errno::INVAL)?;
    let op = CreateOp::Mkdir(permissions(req.body().mode.get(), req.body().umask.get()));
    let entry = create_entry_at(ctx, req.head(), req.name(), op).await?;
    ctx.reply(&MkdirResponse { entry })
}

pub async fn mknod(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame.request::<MknodRequest>().map_err(|_| Errno::INVAL)?;
    let body = req.body();
    let ftype @ (FileType::Fifo | FileType::Socket) = FileType::from_raw_mode(body.mode.get())
    else {
        return Err(Errno::PERM);
    };
    let op = CreateOp::Mknod(ftype, permissions(body.mode.get(), body.umask.get()));
    let entry = create_entry_at(ctx, req.head(), req.name(), op).await?;
    ctx.reply(&MknodResponse { entry })
}

pub async fn symlink(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame
        .request::<SymlinkRequest>()
        .map_err(|_| Errno::INVAL)?;
    let op = CreateOp::Symlink(req.target().to_vec());
    let entry = create_entry_at(ctx, req.head(), req.name(), op).await?;
    ctx.reply(&SymlinkResponse { entry })
}

pub(super) fn finish_removed(
    ctx: &OpCtx<'_>,
    site: &WriteSite,
    victim: Option<(Arc<OwnedFd>, NodeIdentity)>,
    no_name: bool,
) {
    let Some((fd, identity)) = victim else {
        return;
    };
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

pub(super) fn pin_child_opt(
    dir: BorrowedFd<'_>,
    name: &Name,
) -> Result<Option<(OwnedFd, NodeIdentity)>, Errno> {
    match pin_child(dir, name) {
        Ok(fd) => {
            let id = HostAttr::of(fd.as_fd())?.node_identity();
            Ok(Some((fd, id)))
        }
        Err(Errno::NOENT) => Ok(None),
        Err(err) => Err(err),
    }
}

fn unlink_and_check(
    dir: BorrowedFd<'_>,
    name: &Name,
    flags: AtFlags,
    victim: Option<BorrowedFd<'_>>,
) -> Result<bool, Errno> {
    unlinkat(dir, name.as_bytes(), flags)?;
    Ok(victim.is_some_and(|fd| HostAttr::of(fd).is_ok_and(|a| a.has_no_name())))
}

enum RemoveAttempt {
    Done(Option<(OwnedFd, NodeIdentity)>, bool),
    NeedGuard(OwnedFd, NodeIdentity),
}

async fn remove_entry(
    ctx: &OpCtx<'_>,
    parent_id: u64,
    raw_name: &[u8],
    flags: AtFlags,
) -> Result<(), Errno> {
    let name = name_of(raw_name)?;
    let (parent_node, warm_child) = ctx.session.lookup_nodes(parent_id, name.clone()).await?;
    let warm_victim = warm_child.and_then(|c| {
        Some((
            c.identity?,
            flags.contains(AtFlags::REMOVEDIR) || c.is_directory(),
        ))
    });
    let mut site = resolve_write_site_for(
        ctx,
        &parent_node,
        &name,
        warm_victim.map(|(id, wait)| (id.host_identity(), wait)),
    )
    .await?;
    let guarded = warm_victim
        .filter(|_| site.has_dir_write())
        .map(|(id, _)| id);

    let (dfd, nm) = (Arc::clone(&site.dir_fd), site.name.clone());
    let (victim, no_name, victim_change) = match ctx
        .plane
        .budget
        .open_making_room(|| {
            let (dfd, nm) = (Arc::clone(&dfd), nm.clone());
            move || match pin_child_opt(dfd.as_fd(), &nm)? {
                Some((fd, actual)) if !guarded.is_some_and(|exp| exp.matches(&actual)) => {
                    Ok(RemoveAttempt::NeedGuard(fd, actual))
                }
                found => {
                    let no_name = unlink_and_check(
                        dfd.as_fd(),
                        &nm,
                        flags,
                        found.as_ref().map(|(fd, _)| fd.as_fd()),
                    )?;
                    Ok(RemoveAttempt::Done(found, no_name))
                }
            }
        })
        .await?
    {
        RemoveAttempt::Done(victim, no_name) => {
            (victim.map(|(fd, id)| (Arc::new(fd), id)), no_name, None)
        }
        RemoveAttempt::NeedGuard(fd, id) => {
            let victim_change = acquire_own_change(ctx, Some(id.host_identity())).await?;
            let fd = Arc::new(fd);
            let (dfd, nm, check_fd) =
                (Arc::clone(&site.dir_fd), site.name.clone(), Arc::clone(&fd));
            let no_name = ctx
                .plane
                .host_io
                .pool()
                .spawn(move || unlink_and_check(dfd.as_fd(), &nm, flags, Some(check_fd.as_fd())))
                .await
                .map_err(|_| Errno::IO)??;
            (Some((fd, id)), no_name, victim_change)
        }
    };
    finish_removed(ctx, &site, victim, no_name);
    if let Some(guard) = victim_change {
        guard.commit();
    }
    site.commit();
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
