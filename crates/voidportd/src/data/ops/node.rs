// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::{AsFd as _, OwnedFd};
use std::sync::Arc;

use rustix::io::Errno;
use voidport_backend::BackendAttr;
use voidport_backend_posix::{PosixObject, PosixOwnedObject};
use voidport_coherence::{
    AttrGrantPolicy, Coverage, DelegationGrant, Delivery, LookupDelegationRequest,
};
use voidport_host::open::{ImmutableFingerprint, pin_child, pin_relative};
use voidport_host::{FileKind, HostAttr, NodeIdentity, errno_of_storage, synthesized_attr};
use voidport_meta::StoredMetadata;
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
use crate::data::metadata;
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

#[derive(Clone)]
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

pub(super) fn is_direct_child_backing(
    parent: &DirContext,
    backing: &HostBacking,
    name: &Name,
) -> bool {
    parent.backing().is_some_and(|pb| {
        backing.graft() == pb.graft()
            && backing.relative().len() == pb.relative().len() + 1
            && backing.relative().starts_with(pb.relative())
            && backing.relative().last() == Some(name)
    })
}

pub(super) async fn session_can_deliver(ctx: &OpCtx<'_>) -> bool {
    ctx.plane
        .coherence
        .delivery(ctx.session.coherence_session())
        .await
        .is_ok_and(|d| d == Delivery::Possible)
}

pub(super) fn given_name_for(
    ctx: &OpCtx<'_>,
    parent: &ParentDir,
    name: &Name,
) -> Option<GivenName> {
    if ctx.session.removed_names() != RemovedNames::Asked {
        return None;
    }
    Some(GivenName {
        parent_id: parent.node.id,
        parent_host: parent.node.identity?.host_identity(),
        name: name.clone(),
    })
}

struct AdmitCtx<'a> {
    op: &'a OpCtx<'a>,
    namespace: &'a Arc<Namespace>,
    parent: &'a ParentDir,
}

pub async fn admit_name(
    ctx: &OpCtx<'_>,
    namespace: &Arc<Namespace>,
    parent: &ParentDir,
    name: &Name,
) -> Result<Resolved, Errno> {
    let admit = AdmitCtx {
        op: ctx,
        namespace,
        parent,
    };
    admit_name_with_fd(&admit, name, None)
        .await
        .map(|(resolved, _)| resolved)
}

async fn admit_name_with_fd(
    admit: &AdmitCtx<'_>,
    name: &Name,
    warm_child: Option<&NodeSnapshot>,
) -> Result<(Resolved, Option<Arc<OwnedFd>>), Errno> {
    match admit.namespace.rules().resolve(&admit.parent.context, name) {
        Resolution::Nonexistent => Err(Errno::NOENT),
        Resolution::SynthesizedDir => {
            let path = admit.parent.context.path().child(name);
            let plane = admit.op.plane;
            let hold = plane
                .ino
                .hold(Numbered::synthesized(admit.op.session.name(), &path))
                .await?;
            let ino = hold.ino();
            let node = admit
                .op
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
            let attr = synthesized_attr(ino, admit.namespace.ownership(), plane.synthesized_times);
            Ok((Resolved { node, attr }, None))
        }
        Resolution::HostBacked { backing, mode } => {
            admit_host_child(admit, name, backing, mode, warm_child).await
        }
    }
}

async fn revisit_host_node(
    ctx: &OpCtx<'_>,
    key: NodeKey,
    identity: voidport_host::NodeIdentity,
    given: Option<GivenName>,
    host_path: &HostBacking,
    mut attr: Attr,
) -> Option<Resolved> {
    let node = ctx.session.revisit(key, Some(identity), given).await?;
    attr.ino = U64::new(node.ino);
    if let Some(pin) = node.pin {
        ctx.plane.budget.add_host_path(pin, host_path.clone());
    }
    Some(Resolved { node, attr })
}

async fn try_warm_host_child(
    admit: &AdmitCtx<'_>,
    parent_fd: &Arc<OwnedFd>,
    name: &Name,
    host_path: &HostBacking,
    mode: EffectiveMode,
    warm: &NodeSnapshot,
) -> Result<Option<(Resolved, Option<Arc<OwnedFd>>)>, Errno> {
    let (Some(expected), Some(pin)) = (warm.identity, warm.pin) else {
        return Ok(None);
    };
    if warm.mode != Some(mode) {
        return Ok(None);
    }
    let plane = admit.op.plane;
    let Ok(existing_fd) = plane
        .budget
        .descriptor(pin, Arc::clone(admit.namespace))
        .await
    else {
        return Ok(None);
    };
    let host_attr = HostAttr::of_child_io(&plane.host_io, Arc::clone(parent_fd), name).await?;
    let identity = host_attr.node_identity();
    if !expected.matches(&identity) {
        return Ok(None);
    }
    let backend_attr = host_attr.to_backend_attr();
    let is_immutable = mode.is_immutable();
    let stored = if metadata::needs_attr_metadata(admit.namespace, &backend_attr, is_immutable) {
        let ns = Arc::clone(admit.namespace);
        let backend = Arc::clone(&plane.backend);
        let obj = PosixObject::new(Arc::clone(&existing_fd));
        plane
            .host_io
            .pool()
            .spawn(move || {
                metadata::read_for_object(&ns, backend.as_ref(), &obj, &backend_attr, is_immutable)
            })
            .await
            .map_err(|_| Errno::IO)?
            .map_err(errno_of_storage)?
    } else {
        None
    };
    let attr = metadata::present_attr(&backend_attr, warm.ino, admit.namespace, stored.as_ref())
        .map_err(errno_of_storage)?;
    let key = NodeKey::of(
        &admit.parent.context.path().child(name),
        identity.host_identity(),
        mode,
    );
    let given = given_name_for(admit.op, admit.parent, name);
    Ok(
        revisit_host_node(admit.op, key, identity, given, host_path, attr)
            .await
            .map(|resolved| (resolved, Some(existing_fd))),
    )
}

async fn admit_host_child(
    admit: &AdmitCtx<'_>,
    name: &Name,
    backing: HostBacking,
    mode: EffectiveMode,
    warm_child: Option<&NodeSnapshot>,
) -> Result<(Resolved, Option<Arc<OwnedFd>>), Errno> {
    let parent_fd = is_direct_child_backing(&admit.parent.context, &backing, name)
        .then(|| admit.parent.fd.clone())
        .flatten();
    let host_path = match (&parent_fd, &admit.parent.host_path) {
        (Some(_), Some(hp)) => hp.child(name),
        _ => backing.clone(),
    };
    if let (Some(pfd), Some(warm)) = (&parent_fd, warm_child)
        && let Some(hit) = try_warm_host_child(admit, pfd, name, &host_path, mode, warm).await?
    {
        return Ok(hit);
    }
    let child_path = admit.parent.context.path().child(name);
    let (ns_open, backend_open, name_open, backing_open, parent_fd_open) = (
        Arc::clone(admit.namespace),
        Arc::clone(&admit.op.plane.backend),
        name.clone(),
        backing.clone(),
        parent_fd.clone(),
    );
    let is_immutable = mode.is_immutable();
    let (fd, attr, stored) = admit
        .op
        .plane
        .budget
        .open_making_room(|| {
            let (ns, backend, nm, bk, pfd) = (
                Arc::clone(&ns_open),
                Arc::clone(&backend_open),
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
                let obj = PosixOwnedObject::new(fd);
                let attr = backend.stat(&obj).map_err(errno_of_storage)?;
                let stored =
                    metadata::read_for_object(&ns, backend.as_ref(), &obj, &attr, is_immutable)
                        .map_err(errno_of_storage)?;
                Ok((obj.into_fd(), attr, stored))
            }
        })
        .await?;

    admit_pinned_with_fd(
        admit.op,
        admit.namespace,
        PinnedChild {
            parent: admit.parent,
            name,
            path: child_path,
            backing,
            host_path,
            mode,
            fd,
            attr: &attr,
            stored,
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
    pub attr: &'a BackendAttr,
    pub stored: Option<StoredMetadata>,
}

pub async fn admit_pinned(
    ctx: &OpCtx<'_>,
    namespace: &Arc<Namespace>,
    child: PinnedChild<'_>,
) -> Result<Resolved, Errno> {
    admit_pinned_with_fd(ctx, namespace, child)
        .await
        .map(|(resolved, _)| resolved)
}

async fn admit_pinned_with_fd(
    ctx: &OpCtx<'_>,
    namespace: &Arc<Namespace>,
    child: PinnedChild<'_>,
) -> Result<(Resolved, Option<Arc<OwnedFd>>), Errno> {
    let identity = NodeIdentity::from_backend_attr(child.attr);
    let host_id = identity.host_identity();
    let hold = ctx.plane.ino.hold(Numbered::host(host_id)).await?;
    let ino = hold.ino();
    let attr = match metadata::present_attr(child.attr, ino, namespace, child.stored.as_ref()) {
        Ok(a) => a,
        Err(err) => {
            ctx.plane.defer_close(child.fd);
            return Err(errno_of_storage(err));
        }
    };
    let given = given_name_for(ctx, child.parent, child.name);
    let key = NodeKey::of(&child.path, host_id, child.mode);
    if let Some(resolved) = revisit_host_node(
        ctx,
        key.clone(),
        identity,
        given.clone(),
        &child.host_path,
        attr,
    )
    .await
    {
        ctx.plane.defer_close(child.fd);
        return Ok((resolved, None));
    }
    let immutable_fingerprint = (child.mode.is_immutable() && identity.kind == FileKind::Regular)
        .then(|| ImmutableFingerprint::from_backend_attr(child.attr));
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

async fn try_parent_delegation(
    ctx: &OpCtx<'_>,
    node: &NodeSnapshot,
    fd: Option<Arc<OwnedFd>>,
) -> Option<voidport_coherence::Holding> {
    let (Some(id), Some(mode), Some(fd)) = (node.identity, node.mode, fd) else {
        return None;
    };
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
            None,
        )
        .await
        .ok()
        .flatten()
}

async fn lookup_grants(
    admit: &AdmitCtx<'_>,
    parent_holding: Option<voidport_coherence::Holding>,
    child: &NodeSnapshot,
    admitted_fd: Option<Arc<OwnedFd>>,
) -> Grants {
    let (ctx, parent_node) = (admit.op, &admit.parent.node);
    let parent_deleg = match (parent_node.pin, parent_holding, parent_node.identity) {
        (None, _, _) => None,
        (Some(_), Some(ph), Some(p_id)) => Some((p_id.host_identity(), ph)),
        _ => return Grants::NONE,
    };
    let grants = if child.pin.is_none() {
        if parent_deleg.is_none() && session_can_deliver(ctx).await {
            Grants::NAMES | Grants::ATTRIBUTES
        } else {
            return Grants::NONE;
        }
    } else {
        let (Some(cid), Some(cpin), Some(cmode)) = (child.identity, child.pin, child.mode) else {
            return Grants::NONE;
        };
        if !matches!(child.kind, FileKind::Regular | FileKind::Directory) {
            return Grants::NONE;
        }
        let child_fd = match admitted_fd {
            Some(fd) => fd,
            None => match ctx
                .plane
                .budget
                .descriptor(cpin, Arc::clone(admit.namespace))
                .await
            {
                Ok(fd) => fd,
                Err(_) => return Grants::NONE,
            },
        };
        let child_coverage = if cmode.is_immutable() {
            Coverage::Immutable
        } else {
            Coverage::HostLease
        };
        ctx.plane
            .coherence
            .acquire_and_record_lookup_grants(LookupDelegationRequest {
                session: ctx.session.coherence_session(),
                parent: parent_deleg,
                child_identity: cid.host_identity(),
                child_node_id: child.id,
                child_coverage,
                child_pinned: child_fd,
                child_is_directory: child.is_directory(),
                child_attributes: AttrGrantPolicy::IfNoAtime,
            })
            .await
            .unwrap_or(Grants::NONE)
    };
    if Arc::ptr_eq(&ctx.session.namespace(), admit.namespace) {
        grants
    } else {
        Grants::NONE
    }
}

fn can_cache_absent(ns: &Namespace, parent: &ParentDir, name: &Name) -> bool {
    parent.node.pin.is_some()
        && match ns.rules().resolve(&parent.context, name) {
            Resolution::HostBacked { backing, mode } => {
                mode.is_immutable() && is_direct_child_backing(&parent.context, &backing, name)
            }
            Resolution::Nonexistent => parent.node.mode.is_some_and(EffectiveMode::is_immutable),
            Resolution::SynthesizedDir => false,
        }
}

pub async fn lookup(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame.request::<LookupRequest>().map_err(|_| Errno::INVAL)?;
    let name = name_of(req.name())?;
    let (parent_node, warm_child) = ctx
        .session
        .lookup_nodes(req.head().node_id.get(), name.clone())
        .await?;
    let namespace = ctx.session.namespace();
    let parent = ParentDir::of(ctx, &namespace, &parent_node).await?;
    let parent_holding = try_parent_delegation(ctx, &parent_node, parent.fd.clone()).await;
    let admit = AdmitCtx {
        op: ctx,
        namespace: &namespace,
        parent: &parent,
    };
    let is_imm_session = ctx.session.mutability() == Mutability::Immutable;
    match admit_name_with_fd(&admit, &name, warm_child.as_ref()).await {
        Ok((resolved, admitted_fd)) => {
            let grants = lookup_grants(&admit, parent_holding, &resolved.node, admitted_fd).await;
            ctx.reply(&LookupResponse::entry(entry_of(&resolved), grants))
        }
        Err(Errno::NOENT) if is_imm_session || can_cache_absent(&namespace, &parent, &name) => {
            let granted = match (parent_node.pin, parent_holding, parent_node.identity) {
                (None, _, _) if is_imm_session => session_can_deliver(ctx).await,
                (Some(_), Some(ph), Some(p_id)) => ctx
                    .plane
                    .coherence
                    .record_delegation_grant(
                        ctx.session.coherence_session(),
                        p_id.host_identity(),
                        ph,
                        DelegationGrant::Absence,
                    )
                    .await
                    .unwrap_or(false),
                _ => false,
            };
            if granted && Arc::ptr_eq(&ctx.session.namespace(), &namespace) {
                ctx.reply(&LookupResponse::absent(Grants::NAMES))
            } else if is_imm_session {
                ctx.reply(&LookupResponse::absent(Grants::NONE))
            } else {
                Err(Errno::NOENT)
            }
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
    let backend = Arc::clone(&ctx.plane.backend);
    let obj = PosixObject::new(fd);
    let target = ctx
        .plane
        .host_io
        .pool()
        .spawn(move || backend.readlink(&obj))
        .await
        .map_err(|_| Errno::IO)?
        .map_err(errno_of_storage)?;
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
    let backend = Arc::clone(&ctx.plane.backend);
    let obj = PosixObject::new(fd);
    let response = ctx
        .plane
        .host_io
        .pool()
        .spawn(move || {
            let stat = backend.statfs(&obj).map_err(errno_of_storage)?;
            let to_u32 = |v| u32::try_from(v).map_err(|_| Errno::OVERFLOW);
            Ok::<StatfsResponse, Errno>(StatfsResponse {
                blocks: U64::new(stat.blocks),
                bfree: U64::new(stat.bfree),
                bavail: U64::new(stat.bavail),
                files: U64::new(stat.files),
                ffree: U64::new(stat.ffree),
                bsize: U32::new(to_u32(stat.bsize)?),
                namelen: U32::new(to_u32(stat.namelen)?),
                frsize: U32::new(to_u32(stat.frsize)?),
                reserved: U32::ZERO,
            })
        })
        .await
        .map_err(|_| Errno::IO)??;
    ctx.reply(&response)
}
