// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::{AsFd as _, OwnedFd};
use std::sync::Arc;

use rustix::io::Errno;
use voidport_coherence::{Coverage, DelegationGrant};
use voidport_host::metadata::XattrMetadataStore;
use voidport_host::open::{ImmutableFingerprint, pin_child, pin_relative};
use voidport_host::{
    FileKind, HostAttr, HostIdentity, PresentOutcome, fstatfs, readlink_fd, synthesized_attr,
};
use voidport_proto::attr::{Attr, EntryOut};
use voidport_proto::frame::Frame;
use voidport_proto::ops::handshake::{Mutability, RemovedNames};
use voidport_proto::ops::node::{
    LookupRequest, LookupResponse, ReadlinkRequest, ReadlinkResponse, StatfsRequest, StatfsResponse,
};
use voidport_proto::ops::recall::Grants;
use voidport_rules::{DirContext, EffectiveMode, HostBacking, Name, NamespacePath, Resolution};
use voidport_state::Namespace;
use voidport_transport::FrameOutcome;
use zerocopy::FromZeros as _;
use zerocopy::byteorder::little_endian::{U32, U64};

use super::{OpCtx, name_of};
use crate::data::descriptor_budget::{PinSpec, Placement};
use crate::data::ino::Numbered;
use crate::data::metadata::PrivilegedView;
use crate::data::node::{GENERATION, GivenName, NodeBacking, NodeKey, NodeSnapshot};
use crate::data::session::BatchInternItem;

#[derive(Clone, Debug)]
pub struct Resolved {
    pub node: NodeSnapshot,
    pub attr: Attr,
}

#[must_use]
pub fn entry_of(resolved: &Resolved) -> EntryOut {
    EntryOut {
        node_id: U64::new(resolved.node.id),
        generation: U64::new(GENERATION),
        attr: resolved.attr,
    }
}

pub struct ParentDir {
    pub context: DirContext,
    pub node: NodeSnapshot,
    pub fd: Option<Arc<OwnedFd>>,
    pub host_path: Option<HostBacking>,
}

impl ParentDir {
    pub async fn of(
        ctx: &OpCtx<'_>,
        namespace: &Arc<Namespace>,
        node: &NodeSnapshot,
    ) -> Result<Self, Errno> {
        if !node.is_directory() {
            return Err(Errno::NOTDIR);
        }
        let context = namespace.rules().walk(&node.path).ok_or(Errno::NOENT)?;
        let (fd, host_path) = match context.backing() {
            Some(live_backing) => {
                let cached = match node.pin {
                    Some(pin) => {
                        ctx.plane
                            .budget
                            .descriptor_for_graft(
                                pin,
                                live_backing.graft().clone(),
                                Arc::clone(namespace),
                            )
                            .await?
                    }
                    None => None,
                };
                if let Some((fd, hp)) = cached {
                    (Some(fd), Some(hp))
                } else {
                    let (ns_open, backing_open) = (Arc::clone(namespace), live_backing.clone());
                    let fd = ctx
                        .plane
                        .budget
                        .open_making_room(|| {
                            let (ns, backing) = (Arc::clone(&ns_open), backing_open.clone());
                            move || {
                                let graft = ns.grafts().get(backing.graft()).ok_or(Errno::NOENT)?;
                                pin_relative(graft, backing.relative())
                            }
                        })
                        .await?;
                    (Some(Arc::new(fd)), Some(live_backing.clone()))
                }
            }
            None => (None, None),
        };
        Ok(Self {
            context,
            node: node.clone(),
            fd,
            host_path,
        })
    }
}

pub async fn admit_name(
    ctx: &OpCtx<'_>,
    namespace: &Arc<Namespace>,
    privileged: &PrivilegedView,
    parent: &ParentDir,
    name: &Name,
) -> Result<Resolved, Errno> {
    admit_name_with_fd(ctx, namespace, privileged, parent, name)
        .await
        .map(|(resolved, _)| resolved)
}

async fn admit_name_with_fd(
    ctx: &OpCtx<'_>,
    namespace: &Arc<Namespace>,
    privileged: &PrivilegedView,
    parent: &ParentDir,
    name: &Name,
) -> Result<(Resolved, Option<Arc<OwnedFd>>), Errno> {
    match namespace.rules().resolve(&parent.context, name) {
        Resolution::Nonexistent => Err(Errno::NOENT),
        Resolution::SynthesizedDir => {
            let path = parent.context.path().child(name);
            let hold = ctx
                .plane
                .ino
                .hold(Numbered::synthesized(ctx.session.name(), &path))
                .await?;
            let ino = hold.ino();
            let node = ctx
                .session
                .intern(BatchInternItem {
                    key: NodeKey::Directory(path.clone()),
                    path,
                    ino,
                    backing: NodeBacking::Synthesized { _ino_hold: hold },
                    host_path: None,
                    given: None,
                })
                .await?;
            let attr = synthesized_attr(ino, namespace.ownership(), ctx.plane.synthesized_times);
            Ok((Resolved { node, attr }, None))
        }
        Resolution::HostBacked { backing, mode } => {
            admit_host_child(ctx, namespace, privileged, parent, name, backing, mode).await
        }
    }
}

async fn admit_host_child(
    ctx: &OpCtx<'_>,
    namespace: &Arc<Namespace>,
    privileged: &PrivilegedView,
    parent: &ParentDir,
    name: &Name,
    backing: HostBacking,
    mode: EffectiveMode,
) -> Result<(Resolved, Option<Arc<OwnedFd>>), Errno> {
    let use_parent_fd = parent.context.backing().is_some_and(|pb| {
        backing.graft() == pb.graft()
            && backing.relative().len() == pb.relative().len() + 1
            && backing.relative().starts_with(pb.relative())
            && backing.relative().last() == Some(name)
    });
    let parent_fd = if use_parent_fd {
        parent.fd.clone()
    } else {
        None
    };
    let host_path = match (&parent_fd, &parent.host_path) {
        (Some(_), Some(hp)) => hp.child(name),
        _ => backing.clone(),
    };
    let child_path = parent.context.path().child(name);
    let (ns_open, name_open, backing_open, parent_fd_open) = (
        Arc::clone(namespace),
        name.clone(),
        backing.clone(),
        parent_fd.clone(),
    );
    let (fd, host_attr, vmode) = ctx
        .plane
        .budget
        .open_making_room(|| {
            let (ns, nm, bk, pfd) = (
                Arc::clone(&ns_open),
                name_open.clone(),
                backing_open.clone(),
                parent_fd_open.clone(),
            );
            move || {
                let fd = if let Some(pfd) = pfd {
                    pin_child(pfd.as_fd(), &nm)?
                } else {
                    let graft = ns.grafts().graft_of(&bk).ok_or(Errno::NOENT)?;
                    pin_relative(graft, bk.relative())?
                };
                let attr = HostAttr::of(fd.as_fd())?;
                let vmode = XattrMetadataStore::read_virtual_mode_for(fd.as_fd(), &attr)?;
                Ok((fd, attr, vmode))
            }
        })
        .await?;

    admit_pinned_with_fd(
        ctx,
        namespace,
        privileged,
        PinnedChild {
            parent,
            name,
            path: child_path,
            backing,
            host_path,
            mode,
            fd,
            host_attr,
            vmode,
        },
    )
    .await
}

pub struct PinnedChild<'a> {
    pub parent: &'a ParentDir,
    pub name: &'a Name,
    pub path: NamespacePath,
    pub backing: HostBacking,
    pub host_path: HostBacking,
    pub mode: EffectiveMode,
    pub fd: OwnedFd,
    pub host_attr: HostAttr,
    pub vmode: Option<u32>,
}

pub async fn admit_pinned(
    ctx: &OpCtx<'_>,
    namespace: &Arc<Namespace>,
    privileged: &PrivilegedView,
    child: PinnedChild<'_>,
) -> Result<Resolved, Errno> {
    admit_pinned_with_fd(ctx, namespace, privileged, child)
        .await
        .map(|(resolved, _)| resolved)
}

async fn admit_pinned_with_fd(
    ctx: &OpCtx<'_>,
    namespace: &Arc<Namespace>,
    privileged: &PrivilegedView,
    child: PinnedChild<'_>,
) -> Result<(Resolved, Option<Arc<OwnedFd>>), Errno> {
    let identity = child.host_attr.node_identity();
    let host_id = identity.host_identity();
    let hold = ctx.plane.ino.hold(Numbered::host(host_id)).await?;
    let ino = hold.ino();
    let attr = match child.host_attr.present(
        ino,
        namespace.ownership(),
        privileged.of(&identity),
        child.vmode,
    ) {
        PresentOutcome::Visible(a) => a,
        PresentOutcome::HiddenOwner => {
            ctx.plane.io_pool.defer_close(child.fd);
            return Err(Errno::NOENT);
        }
        PresentOutcome::DeviceNumberTooWide => {
            ctx.plane.io_pool.defer_close(child.fd);
            return Err(Errno::OVERFLOW);
        }
    };
    let given = if ctx.session.removed_names() == RemovedNames::Asked {
        child.parent.node.identity.map(|pid| GivenName {
            parent_id: child.parent.node.id,
            parent_host: pid.host_identity(),
            name: child.name.clone(),
        })
    } else {
        None
    };
    let key = NodeKey::of(&child.path, host_id, child.mode);
    if let Some(existing) = ctx
        .session
        .revisit(key.clone(), Some(identity), given.clone())
        .await
    {
        if let Some(existing_pin) = existing.pin {
            ctx.plane
                .budget
                .add_host_path(existing_pin, child.host_path);
        }
        ctx.plane.io_pool.defer_close(child.fd);
        return Ok((
            Resolved {
                node: existing,
                attr,
            },
            None,
        ));
    }
    let immutable_fingerprint = (child.mode.is_immutable() && identity.kind == FileKind::Regular)
        .then(|| ImmutableFingerprint::from_attr(&child.host_attr));
    let (pin, installed_fd) = ctx
        .plane
        .budget
        .install_with_fd(PinSpec {
            fd: child.fd,
            placement: Placement {
                path: child.path.clone(),
                backing: child.backing,
            },
            host_path: child.host_path.clone(),
            identity,
            immutable_fingerprint,
        })
        .await?;
    let node = match ctx
        .session
        .intern(BatchInternItem {
            key,
            path: child.path,
            ino,
            backing: NodeBacking::Host {
                pin,
                identity,
                mode: child.mode,
                _ino_hold: hold,
            },
            host_path: Some(child.host_path),
            given,
        })
        .await
    {
        Ok(node) => node,
        Err(err) => {
            if err == Errno::NODEV {
                ctx.plane.budget.drop_pin(pin);
            }
            return Err(err);
        }
    };
    let returned_fd = (node.pin == Some(pin)).then_some(installed_fd);
    Ok((Resolved { node, attr }, returned_fd))
}

pub async fn try_delegation(
    ctx: &OpCtx<'_>,
    node: &NodeSnapshot,
    fd: Option<Arc<OwnedFd>>,
    parent: Option<HostIdentity>,
) -> Option<voidport_coherence::Holding> {
    let (Some(id), Some(mode), Some(fd)) = (node.identity, node.mode, fd) else {
        return None;
    };
    if !matches!(node.kind, FileKind::Regular | FileKind::Directory) {
        return None;
    }
    let coverage = if mode.is_immutable() {
        Coverage::Immutable
    } else {
        Coverage::HostLease
    };
    ctx.plane
        .coherence
        .acquire_delegation(
            ctx.session.coherence_session(),
            id.host_identity(),
            node.id,
            coverage,
            fd,
            parent,
        )
        .await
        .ok()
        .flatten()
}

pub async fn lookup(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame.request::<LookupRequest>().map_err(|_| Errno::INVAL)?;
    let parent_node = ctx.session.node(req.head().node_id.get()).await?;
    let name = name_of(req.name())?;
    let namespace = ctx.session.namespace();
    let privileged = ctx.session.privileged(&namespace);
    let parent = ParentDir::of(ctx, &namespace, &parent_node).await?;
    let parent_holding = try_delegation(ctx, &parent_node, parent.fd.clone(), None).await;
    match admit_name_with_fd(ctx, &namespace, &privileged, &parent, &name).await {
        Ok((resolved, admitted_fd)) => {
            let mut grants = Grants::NONE;
            if let (Some(ph), Some(p_id), Some(c_id), Some(c_pin)) = (
                parent_holding,
                parent_node.identity,
                resolved.node.identity,
                resolved.node.pin,
            ) {
                let c_fd = match admitted_fd {
                    Some(fd) => Ok(fd),
                    None => {
                        ctx.plane
                            .budget
                            .descriptor(c_pin, Arc::clone(&namespace))
                            .await
                    }
                };
                if let Ok(c_fd) = c_fd
                    && let Some(ch) =
                        try_delegation(ctx, &resolved.node, Some(c_fd), Some(p_id.host_identity()))
                            .await
                {
                    let coh = &ctx.plane.coherence;
                    let sid = ctx.session.coherence_session();
                    let (g1, g2) = tokio::join!(
                        coh.record_delegation_grant(
                            sid,
                            p_id.host_identity(),
                            ph,
                            DelegationGrant::EntryName {
                                of_a_directory: resolved.node.is_directory(),
                            },
                        ),
                        coh.record_delegation_grant(
                            sid,
                            c_id.host_identity(),
                            ch,
                            DelegationGrant::OwnName,
                        ),
                    );
                    if g1.unwrap_or(false)
                        && g2.unwrap_or(false)
                        && Arc::ptr_eq(&ctx.session.namespace(), &namespace)
                    {
                        grants = Grants::NAMES;
                    }
                }
            }
            ctx.reply(&LookupResponse::entry(entry_of(&resolved), grants))
        }
        Err(Errno::NOENT) if ctx.session.mutability() == Mutability::Immutable => {
            let mut grants = Grants::NONE;
            if let (Some(ph), Some(p_id)) = (parent_holding, parent_node.identity)
                && ctx
                    .plane
                    .coherence
                    .record_delegation_grant(
                        ctx.session.coherence_session(),
                        p_id.host_identity(),
                        ph,
                        DelegationGrant::Absence,
                    )
                    .await
                    .unwrap_or(false)
                && Arc::ptr_eq(&ctx.session.namespace(), &namespace)
            {
                grants = Grants::NAMES;
            }
            ctx.reply(&LookupResponse::absent(grants))
        }
        Err(err) => Err(err),
    }
}

pub async fn readlink(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame
        .request::<ReadlinkRequest>()
        .map_err(|_| Errno::INVAL)?;
    let node = ctx.session.node(req.head().node_id.get()).await?;
    let pin = node.pin.ok_or(Errno::INVAL)?;
    let fd = ctx
        .plane
        .budget
        .descriptor(pin, ctx.session.namespace())
        .await?;
    let target = ctx
        .plane
        .io_pool
        .spawn(move || readlink_fd(fd.as_fd()))
        .await
        .map_err(|_| Errno::IO)??;
    let target_len = u32::try_from(target.len()).map_err(|_| Errno::OVERFLOW)?;
    ctx.reply_with_payload(
        &ReadlinkResponse {
            target_len: U32::new(target_len),
        },
        &target,
    )
}

pub async fn statfs(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame.request::<StatfsRequest>().map_err(|_| Errno::INVAL)?;
    let node = ctx.session.node(req.head().node_id.get()).await?;
    let Some(pin) = node.pin else {
        return ctx.reply(&StatfsResponse::new_zeroed());
    };
    let fd = ctx
        .plane
        .budget
        .descriptor(pin, ctx.session.namespace())
        .await?;
    let response = ctx
        .plane
        .io_pool
        .spawn(move || {
            let stat = fstatfs(fd.as_fd())?;
            let to_u32 = |v| u32::try_from(v).map_err(|_| Errno::OVERFLOW);
            Ok::<StatfsResponse, Errno>(StatfsResponse {
                blocks: U64::new(stat.f_blocks),
                bfree: U64::new(stat.f_bfree),
                bavail: U64::new(stat.f_bavail),
                files: U64::new(stat.f_files),
                ffree: U64::new(stat.f_ffree),
                bsize: U32::new(to_u32(stat.f_bsize)?),
                namelen: U32::new(to_u32(stat.f_namelen)?),
                frsize: U32::new(to_u32(stat.f_frsize)?),
                reserved: U32::ZERO,
            })
        })
        .await
        .map_err(|_| Errno::IO)??;
    ctx.reply(&response)
}
