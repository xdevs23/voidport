// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::sync::Arc;

use rustix::io::Errno;
use voidport_backend::{
    BackendAttr, BackendObject, StorageBackend, StorageError, host_mode_with_owner_floor, mode_bits,
};
use voidport_backend_posix::{PosixObject, PosixOwnedObject};
use voidport_coherence::{CoherenceError, OwnChangeGuard, OwnDirWriteGuard};
use voidport_host::open::{out_of_descriptors, pin_child};
use voidport_host::{HostIdentity, NodeIdentity, errno_of_storage};
use voidport_meta::{FileKind, MODE_PERM_MASK, StoredMetadata, host_mode};
use voidport_proto::attr::EntryOut;
use voidport_proto::frame::Frame;
use voidport_proto::message::RequestHead;
use voidport_proto::ops::dir::{
    MkdirRequest, MkdirResponse, MknodRequest, MknodResponse, RmdirRequest, RmdirResponse,
    SymlinkRequest, SymlinkResponse, UnlinkRequest, UnlinkResponse,
};
use voidport_rules::{
    EffectiveMode, GuestIds, HostBacking, HostIds, Name, NamespacePath, Resolution,
};
use voidport_state::Namespace;
use voidport_transport::FrameOutcome;

use super::node::{
    ParentDir, PinnedChild, Resolved, admit_pinned, entry_of, is_direct_child_backing,
};
use super::{OpCtx, name_of};
use crate::data::descriptor_budget::Placement;
use crate::data::metadata;
use crate::data::node::NodeSnapshot;

pub fn finish_created_attrs(
    namespace: &Namespace,
    backend: &dyn StorageBackend,
    obj: &dyn BackendObject,
    found: &mut BackendAttr,
    caller: GuestIds,
    requested_mode: Option<(FileKind, u32)>,
) -> Result<Option<StoredMetadata>, StorageError> {
    let host_ids = namespace.ownership().reverse_for_create(caller);
    let mut virtual_owner = None;
    if HostIds::new(found.uid, found.gid) != host_ids {
        if backend.capabilities().supports_native_chown() {
            match backend.chown(obj, Some(host_ids.uid), Some(host_ids.gid)) {
                Ok(()) => *found = backend.stat(obj)?,
                Err(err) if err == StorageError::PERM || err.is_not_supported() => {
                    virtual_owner =
                        metadata::created_virtual_owner(namespace, backend, obj, found, host_ids)?;
                }
                Err(err) => {
                    tracing::debug!(%err, "apply_create_ownership chown failed");
                }
            }
        } else {
            virtual_owner =
                metadata::created_virtual_owner(namespace, backend, obj, found, host_ids)?;
        }
    }
    metadata::record_created_metadata(
        namespace,
        backend,
        obj,
        found,
        requested_mode,
        virtual_owner,
    )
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
        attr: &'a BackendAttr,
        stored: Option<StoredMetadata>,
    ) -> PinnedChild<'a> {
        PinnedChild {
            parent: &self.parent,
            name: &self.name,
            path: self.path.clone(),
            backing: self.backing.clone(),
            host_path: self.host_path.clone(),
            mode: self.mode,
            fd,
            attr,
            stored,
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
pub const fn host_create_permissions(kind: FileKind, mode: u32) -> u32 {
    host_mode_with_owner_floor(kind, mode).0
}

#[derive(Clone)]
enum CreateOp {
    Mkdir(u32),
    Mknod(u32, u32),
    Symlink(Vec<u8>),
}

enum CreateAttempt {
    Done(OwnedFd, Box<BackendAttr>, Option<StoredMetadata>),
    NeedsPin,
}

#[derive(Clone)]
struct CreateSpec {
    backend: Arc<dyn StorageBackend>,
    dir_fd: Arc<OwnedFd>,
    name: Name,
    ns: Arc<Namespace>,
    op: CreateOp,
    server_uid: u32,
    caller: GuestIds,
    requested_mode: Option<(FileKind, u32)>,
}

fn matches_created_entry(
    op: &CreateOp,
    backend: &dyn StorageBackend,
    obj: &dyn BackendObject,
    attr: &BackendAttr,
    server_uid: u32,
) -> Result<bool, StorageError> {
    if attr.uid != server_uid {
        return Ok(false);
    }
    let new_links = match op {
        CreateOp::Mkdir(_) => 1..=2,
        CreateOp::Mknod(_, _) | CreateOp::Symlink(_) => 1..=1,
    };
    if !new_links.contains(&attr.link_count()) {
        return Ok(false);
    }
    match op {
        CreateOp::Mkdir(_) => Ok(attr.kind() == FileKind::Directory),
        CreateOp::Mknod(ftype_bits, _) => Ok((attr.mode() & mode_bits::S_IFMT) == *ftype_bits),
        CreateOp::Symlink(expected) => {
            if attr.kind() != FileKind::Symlink {
                return Ok(false);
            }
            Ok(backend.readlink(obj)?.as_slice() == expected.as_slice())
        }
    }
}

impl CreateSpec {
    fn create_on_host(&self) -> Result<(), Errno> {
        let dir_obj = PosixObject::new(Arc::clone(&self.dir_fd));
        let nm = self.name.as_bytes();
        let res = match &self.op {
            CreateOp::Mkdir(p) => self.backend.mkdir(
                &dir_obj,
                nm,
                host_create_permissions(FileKind::Directory, *p),
            ),
            CreateOp::Mknod(ftype_bits, p) => {
                self.backend
                    .mknod(&dir_obj, nm, *ftype_bits | host_mode(*p), 0)
            }
            CreateOp::Symlink(target) => self.backend.symlink(&dir_obj, nm, target.as_slice()),
        };
        res.map_err(errno_of_storage)
    }

    fn pin_and_finish(&self) -> Result<(OwnedFd, BackendAttr, Option<StoredMetadata>), Errno> {
        let obj = PosixOwnedObject::new(pin_child(self.dir_fd.as_fd(), &self.name)?);
        let mut attr = self.backend.stat(&obj).map_err(errno_of_storage)?;
        let matched = matches_created_entry(
            &self.op,
            self.backend.as_ref(),
            &obj,
            &attr,
            self.server_uid,
        )
        .map_err(errno_of_storage)?;
        let stored = if matched {
            finish_created_attrs(
                &self.ns,
                self.backend.as_ref(),
                &obj,
                &mut attr,
                self.caller,
                self.requested_mode,
            )
            .map_err(errno_of_storage)?
        } else {
            metadata::read_for_object(&self.ns, self.backend.as_ref(), &obj, &attr, false)
                .map_err(errno_of_storage)?
        };
        Ok((obj.into_fd(), attr, stored))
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
    if let Some((kind, perm)) = requested_mode {
        metadata::check_privileged_writable(&site.namespace, kind, perm, true)
            .map_err(errno_of_storage)?;
    }
    let spec = CreateSpec {
        backend: Arc::clone(&ctx.plane.backend),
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
                Ok((fd, attr, stored)) => Ok(CreateAttempt::Done(fd, Box::new(attr), stored)),
                Err(err) if out_of_descriptors(err) => Ok(CreateAttempt::NeedsPin),
                Err(err) => Err(err),
            }
        })
        .await
        .map_err(|_| Errno::IO)??;
    let (fd, attr, stored) = match first {
        CreateAttempt::Done(fd, attr, stored) => (fd, *attr, stored),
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
    admit_pinned(ctx, &site.namespace, site.pinned_child(fd, &attr, stored)).await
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
    let ftype_bits @ (mode_bits::S_IFIFO | mode_bits::S_IFSOCK) =
        body.mode.get() & mode_bits::S_IFMT
    else {
        return Err(Errno::PERM);
    };
    let op = CreateOp::Mknod(ftype_bits, permissions(body.mode.get(), body.umask.get()));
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
    backend: &dyn StorageBackend,
    dir: BorrowedFd<'_>,
    name: &Name,
) -> Result<Option<(Arc<OwnedFd>, NodeIdentity)>, Errno> {
    match pin_child(dir, name) {
        Ok(fd) => {
            let fd = Arc::new(fd);
            let obj = PosixObject::new(Arc::clone(&fd));
            let attr = backend.stat(&obj).map_err(errno_of_storage)?;
            let id = NodeIdentity::from_backend_attr(&attr);
            Ok(Some((fd, id)))
        }
        Err(Errno::NOENT) => Ok(None),
        Err(err) => Err(err),
    }
}

fn unlink_and_check(
    ns: &Namespace,
    backend: &dyn StorageBackend,
    dir: &Arc<OwnedFd>,
    name: &Name,
    is_dir: bool,
    victim: Option<&Arc<OwnedFd>>,
) -> Result<bool, Errno> {
    let dir_obj = PosixObject::new(Arc::clone(dir));
    backend
        .unlink(&dir_obj, name.as_bytes(), is_dir)
        .map_err(errno_of_storage)?;
    let no_name = match victim {
        Some(fd) => {
            let victim_obj = PosixObject::new(Arc::clone(fd));
            match backend.stat(&victim_obj) {
                Ok(attr) if attr.has_no_name() => {
                    metadata::remove_for_object(ns, backend, &victim_obj, &attr);
                    true
                }
                _ => false,
            }
        }
        None => false,
    };
    Ok(no_name)
}

enum RemoveAttempt {
    Done(Option<(Arc<OwnedFd>, NodeIdentity)>, bool),
    NeedGuard(Arc<OwnedFd>, NodeIdentity),
}

async fn remove_entry(
    ctx: &OpCtx<'_>,
    parent_id: u64,
    raw_name: &[u8],
    is_dir: bool,
) -> Result<(), Errno> {
    let name = name_of(raw_name)?;
    let (parent_node, warm_child) = ctx.session.lookup_nodes(parent_id, name.clone()).await?;
    let warm_victim = warm_child.and_then(|c| Some((c.identity?, is_dir || c.is_directory())));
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

    let (ns_unlink, backend_unlink, dfd, nm) = (
        Arc::clone(&site.namespace),
        Arc::clone(&ctx.plane.backend),
        Arc::clone(&site.dir_fd),
        site.name.clone(),
    );
    let (victim, no_name, victim_change) = match ctx
        .plane
        .budget
        .open_making_room(|| {
            let (ns, backend, dfd, nm) = (
                Arc::clone(&ns_unlink),
                Arc::clone(&backend_unlink),
                Arc::clone(&dfd),
                nm.clone(),
            );
            move || match pin_child_opt(backend.as_ref(), dfd.as_fd(), &nm)? {
                Some((fd, actual)) if !guarded.is_some_and(|exp| exp.matches(&actual)) => {
                    Ok(RemoveAttempt::NeedGuard(fd, actual))
                }
                found => {
                    let no_name = unlink_and_check(
                        &ns,
                        backend.as_ref(),
                        &dfd,
                        &nm,
                        is_dir,
                        found.as_ref().map(|(fd, _)| fd),
                    )?;
                    Ok(RemoveAttempt::Done(found, no_name))
                }
            }
        })
        .await?
    {
        RemoveAttempt::Done(victim, no_name) => (victim, no_name, None),
        RemoveAttempt::NeedGuard(fd, id) => {
            let victim_change = acquire_own_change(ctx, Some(id.host_identity())).await?;
            let (ns, backend, dfd, nm, check_fd) = (
                Arc::clone(&site.namespace),
                Arc::clone(&ctx.plane.backend),
                Arc::clone(&site.dir_fd),
                site.name.clone(),
                Arc::clone(&fd),
            );
            let no_name = ctx
                .plane
                .host_io
                .pool()
                .spawn(move || {
                    unlink_and_check(&ns, backend.as_ref(), &dfd, &nm, is_dir, Some(&check_fd))
                })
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
    remove_entry(ctx, req.head().node_id.get(), req.name(), false).await?;
    ctx.reply(&UnlinkResponse {})
}

pub async fn rmdir(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame.request::<RmdirRequest>().map_err(|_| Errno::INVAL)?;
    remove_entry(ctx, req.head().node_id.get(), req.name(), true).await?;
    ctx.reply(&RmdirResponse {})
}

#[cfg(test)]
mod tests {
    use rustix::fs::{CWD, Mode, openat};
    use voidport_backend_posix::PosixBackend;
    use voidport_host::PIN_FLAGS;
    use voidport_test_server::TempDir;

    use super::*;

    #[test]
    fn matches_created_rejects_multi_link_entries_swapped_during_create_race()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new("create-race-nlink");
        let backend = PosixBackend::new();
        let uid = rustix::process::geteuid().as_raw();
        let dir_obj =
            PosixObject::new(Arc::new(openat(CWD, dir.path(), PIN_FLAGS, Mode::empty())?));

        backend.mknod(&dir_obj, b"fifo", mode_bits::S_IFIFO | 0o600, 0)?;
        let fifo_obj = PosixObject::new(Arc::new(openat(
            CWD,
            dir.join("fifo"),
            PIN_FLAGS,
            Mode::empty(),
        )?));
        let single_link_attr = backend.stat(&fifo_obj)?;
        let fifo_op = CreateOp::Mknod(mode_bits::S_IFIFO, 0o600);
        assert!(matches_created_entry(
            &fifo_op,
            &backend,
            &fifo_obj,
            &single_link_attr,
            uid
        )?);

        backend.link(&fifo_obj, &dir_obj, b"fifo-link")?;
        let multi_link_attr = backend.stat(&fifo_obj)?;
        assert_eq!(multi_link_attr.link_count(), 2);
        assert!(
            !matches_created_entry(&fifo_op, &backend, &fifo_obj, &multi_link_attr, uid)?,
            "multi-link FIFO must not match freshly created entry"
        );

        backend.symlink(&dir_obj, b"sym", b"target")?;
        let sym_obj = PosixObject::new(Arc::new(openat(
            CWD,
            dir.join("sym"),
            PIN_FLAGS,
            Mode::empty(),
        )?));
        let sym_op = CreateOp::Symlink(b"target".to_vec());
        let sym_attr = backend.stat(&sym_obj)?;
        assert!(matches_created_entry(
            &sym_op, &backend, &sym_obj, &sym_attr, uid
        )?);
        assert!(!matches_created_entry(
            &CreateOp::Symlink(b"other".to_vec()),
            &backend,
            &sym_obj,
            &sym_attr,
            uid
        )?);
        backend.link(&sym_obj, &dir_obj, b"sym-link")?;
        assert!(!matches_created_entry(
            &sym_op,
            &backend,
            &sym_obj,
            &backend.stat(&sym_obj)?,
            uid
        )?);

        backend.mkdir(&dir_obj, b"sub", 0o755)?;
        let sub_obj = PosixObject::new(Arc::new(openat(
            CWD,
            dir.join("sub"),
            PIN_FLAGS,
            Mode::empty(),
        )?));
        let mkdir_op = CreateOp::Mkdir(0o755);
        let sub_attr = backend.stat(&sub_obj)?;
        assert!(matches_created_entry(
            &mkdir_op, &backend, &sub_obj, &sub_attr, uid
        )?);
        assert!(!matches_created_entry(
            &fifo_op, &backend, &sub_obj, &sub_attr, uid
        )?);
        backend.mkdir(&sub_obj, b"nested", 0o755)?;
        assert!(!matches_created_entry(
            &mkdir_op,
            &backend,
            &sub_obj,
            &backend.stat(&sub_obj)?,
            uid
        )?);
        Ok(())
    }
}
