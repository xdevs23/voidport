// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;

use rustix::io::Errno;
use voidport_actor::try_vec_with_capacity;
use voidport_host::open::ImmutableFingerprint;
use voidport_host::{FileKind, PresentOutcome};
use voidport_proto::frame::Frame;
use voidport_proto::ops::dir::{EntryType, ReaddirplusRequest};
use voidport_proto::ops::handshake::RemovedNames;
use voidport_proto::piece::{self, Closing};
use voidport_rules::RuleChildId;
use voidport_state::Namespace;
use voidport_transport::FrameOutcome;

use super::OpCtx;
use super::node::{ParentDir, Resolved, admit_name, entry_of};
use super::readdir_scan::{
    ListingPosition, ScannedHostEntry, append_entry, ensure_dir_list_fd, entry_wire_len,
    scan_host_batch, start_reply,
};
use crate::data::descriptor_budget::{PinSpec, Placement};
use crate::data::ino::{InoHold, Numbered};
use crate::data::metadata::PrivilegedView;
use crate::data::node::{GivenName, NodeBacking, NodeKey, NodeSnapshot};
use crate::data::session::{BatchInternItem, OpenHandle, RevisitCandidate, SessionHandle};

struct LookupRollback<'a> {
    session: &'a SessionHandle,
    node_ids: Vec<u64>,
}

impl<'a> LookupRollback<'a> {
    const fn new(session: &'a SessionHandle) -> Self {
        Self {
            session,
            node_ids: Vec::new(),
        }
    }

    fn reserve(&mut self, additional: usize) -> Result<(), Errno> {
        self.node_ids
            .try_reserve(additional)
            .map_err(|_| Errno::NOMEM)
    }

    fn record(&mut self, node_id: u64) {
        self.node_ids.push(node_id);
    }

    fn commit(mut self) {
        self.node_ids.clear();
    }
}

impl Drop for LookupRollback<'_> {
    fn drop(&mut self) {
        for id in self.node_ids.drain(..) {
            self.session.forget(id, 1);
        }
    }
}

struct EmitState<'a> {
    out: Vec<u8>,
    rollback: LookupRollback<'a>,
    budget_bytes: usize,
    used_bytes: usize,
    emitted: usize,
}

struct PreparedHostEntry {
    entry: ScannedHostEntry,
    identity: voidport_host::NodeIdentity,
    key: NodeKey,
    hold: InoHold,
    wire_attr: voidport_proto::attr::Attr,
    dtype: EntryType,
    given: Option<GivenName>,
}

async fn prepare_host_entries(
    ctx: &OpCtx<'_>,
    namespace: &Arc<Namespace>,
    privileged: &PrivilegedView,
    parent: &ParentDir,
    entries: Vec<ScannedHostEntry>,
    emit: &mut EmitState<'_>,
) -> Result<(Vec<PreparedHostEntry>, Vec<RevisitCandidate>, bool), Errno> {
    let mut prepared: Vec<PreparedHostEntry> = Vec::with_capacity(entries.len());
    let mut candidates = Vec::with_capacity(entries.len());
    let mut overflowed_later = false;
    let ask_removed = ctx.session.removed_names() == RemovedNames::Asked;

    let mut to_close = Vec::new();
    let mut iter = entries.into_iter();
    for entry in iter.by_ref() {
        let identity = entry.attr.node_identity();
        let host_id = identity.host_identity();
        let hold = match ctx.plane.ino.hold(Numbered::host(host_id)).await {
            Ok(hold) => hold,
            Err(err) => {
                to_close.push(entry.fd);
                to_close.extend(iter.map(|leftover| leftover.fd));
                to_close.extend(prepared.into_iter().map(|item| item.entry.fd));
                ctx.plane.io_pool.defer_close_batch(to_close);
                return Err(err);
            }
        };
        let wire_attr = match entry.attr.present(
            hold.ino(),
            namespace.ownership(),
            privileged.of(&identity),
            entry.vmode,
        ) {
            PresentOutcome::Visible(a) => a,
            PresentOutcome::HiddenOwner | PresentOutcome::DeviceNumberTooWide => {
                to_close.push(entry.fd);
                continue;
            }
        };
        let needed = entry_wire_len(&entry.name);
        if emit.used_bytes.saturating_add(needed) > emit.budget_bytes {
            to_close.push(entry.fd);
            if emit.emitted == 0 {
                to_close.extend(iter.map(|leftover| leftover.fd));
                to_close.extend(prepared.into_iter().map(|item| item.entry.fd));
                ctx.plane.io_pool.defer_close_batch(to_close);
                return Err(Errno::OVERFLOW);
            }
            overflowed_later = true;
            break;
        }
        emit.used_bytes += needed;
        emit.emitted += 1;

        let given = ask_removed
            .then(|| {
                parent.node.identity.map(|pid| GivenName {
                    parent_id: parent.node.id,
                    parent_host: pid.host_identity(),
                    name: entry.name.clone(),
                })
            })
            .flatten();
        let key = NodeKey::of(&entry.path, host_id, entry.mode);
        let dtype = EntryType::of_mode(entry.attr.host_mode()).unwrap_or(EntryType::Unknown);
        candidates.push(RevisitCandidate {
            key: key.clone(),
            expected: identity,
            given: given.clone(),
            host_path: entry.host_path.clone(),
        });
        prepared.push(PreparedHostEntry {
            entry,
            identity,
            key,
            hold,
            wire_attr,
            dtype,
            given,
        });
    }
    to_close.extend(iter.map(|leftover| leftover.fd));
    if !to_close.is_empty() {
        ctx.plane.io_pool.defer_close_batch(to_close);
    }
    Ok((prepared, candidates, overflowed_later))
}

struct PendingHostMeta {
    key: NodeKey,
    path: voidport_rules::NamespacePath,
    identity: voidport_host::NodeIdentity,
    mode: voidport_rules::EffectiveMode,
    hold: InoHold,
    host_path: voidport_rules::HostBacking,
    given: Option<GivenName>,
}

async fn install_and_intern_missing(
    ctx: &OpCtx<'_>,
    pin_specs: Vec<PinSpec>,
    pending_meta: Vec<PendingHostMeta>,
) -> Result<Vec<NodeSnapshot>, Errno> {
    let pins = ctx.plane.budget.install_batch(pin_specs).await?;
    let Ok(mut missing_items) = try_vec_with_capacity(pins.len()) else {
        ctx.plane.budget.drop_pins(pins);
        return Err(Errno::NOMEM);
    };
    let Ok(mut installed_pins) = try_vec_with_capacity(pins.len()) else {
        ctx.plane.budget.drop_pins(pins);
        return Err(Errno::NOMEM);
    };
    installed_pins.extend_from_slice(&pins);
    for (pin, meta) in pins.into_iter().zip(pending_meta) {
        let ino = meta.hold.ino();
        missing_items.push(BatchInternItem {
            key: meta.key,
            path: meta.path,
            ino,
            backing: NodeBacking::Host {
                pin,
                identity: meta.identity,
                mode: meta.mode,
                _ino_hold: meta.hold,
            },
            host_path: Some(meta.host_path),
            given: meta.given,
        });
    }
    match ctx.session.intern_batch(missing_items).await {
        Ok(interned) => Ok(interned),
        Err(err) => {
            if err == Errno::NODEV {
                ctx.plane.budget.drop_pins(installed_pins);
            }
            Err(err)
        }
    }
}

async fn emit_host_entries(
    ctx: &OpCtx<'_>,
    namespace: &Arc<Namespace>,
    privileged: &PrivilegedView,
    parent: &ParentDir,
    entries: Vec<ScannedHostEntry>,
    emit: &mut EmitState<'_>,
) -> Result<bool, Errno> {
    let (prepared, candidates, overflowed_later) =
        prepare_host_entries(ctx, namespace, privileged, parent, entries, emit).await?;
    if prepared.is_empty() {
        return Ok(overflowed_later);
    }

    if let Err(err) = emit.rollback.reserve(prepared.len()) {
        ctx.plane
            .io_pool
            .defer_close_batch(prepared.into_iter().map(|item| item.entry.fd).collect());
        return Err(err);
    }
    let revisited = match ctx.session.revisit_batch(candidates).await {
        Ok(hits) => hits,
        Err(err) => {
            ctx.plane
                .io_pool
                .defer_close_batch(prepared.into_iter().map(|item| item.entry.fd).collect());
            return Err(err);
        }
    };
    for existing in revisited.iter().flatten() {
        emit.rollback.record(existing.id);
    }
    let mut nodes: Vec<Option<NodeSnapshot>> = Vec::with_capacity(prepared.len());
    let mut missing_indices = Vec::new();
    let mut pin_specs = Vec::new();
    let mut pending_meta = Vec::new();
    let mut revisited_fds = Vec::new();
    let mut wire_meta = Vec::with_capacity(prepared.len());

    for (idx, (item, hit)) in prepared.into_iter().zip(revisited).enumerate() {
        wire_meta.push((
            item.entry.name,
            item.entry.next_offset,
            item.wire_attr,
            item.dtype,
        ));
        if let Some(existing) = hit {
            revisited_fds.push(item.entry.fd);
            nodes.push(Some(existing));
        } else {
            let immutable_fp = (item.entry.mode.is_immutable()
                && item.identity.kind == FileKind::Regular)
                .then(|| ImmutableFingerprint::from_attr(&item.entry.attr));
            pin_specs.push(PinSpec {
                fd: item.entry.fd,
                placement: Placement {
                    path: item.entry.path.clone(),
                    backing: item.entry.backing,
                },
                host_path: item.entry.host_path.clone(),
                identity: item.identity,
                immutable_fingerprint: immutable_fp,
            });
            pending_meta.push(PendingHostMeta {
                key: item.key,
                path: item.entry.path,
                identity: item.identity,
                mode: item.entry.mode,
                hold: item.hold,
                host_path: item.entry.host_path,
                given: item.given,
            });
            missing_indices.push(idx);
            nodes.push(None);
        }
    }
    if !revisited_fds.is_empty() {
        ctx.plane.io_pool.defer_close_batch(revisited_fds);
    }

    if !pin_specs.is_empty() {
        let interned = install_and_intern_missing(ctx, pin_specs, pending_meta).await?;
        for (idx, node) in missing_indices.into_iter().zip(interned) {
            emit.rollback.record(node.id);
            nodes[idx] = Some(node);
        }
    }

    for (node, (name, next_off, attr, dtype)) in nodes.into_iter().zip(wire_meta) {
        if let Some(node) = node {
            let resolved = Resolved { node, attr };
            append_entry(
                &mut emit.out,
                &entry_of(&resolved),
                ListingPosition::Host(next_off).encode(),
                dtype,
                &name,
            )?;
        }
    }
    Ok(overflowed_later)
}

async fn emit_rule_children(
    ctx: &OpCtx<'_>,
    namespace: &Arc<Namespace>,
    privileged: &PrivilegedView,
    parent: &ParentDir,
    last_rule_child: Option<RuleChildId>,
    emit: &mut EmitState<'_>,
) -> Result<Closing, Errno> {
    for child in namespace
        .rules()
        .rule_children_after(&parent.context, last_rule_child)
    {
        emit.rollback.reserve(1)?;
        match admit_name(ctx, namespace, privileged, parent, child.name()).await {
            Ok(resolved) => {
                let needed = entry_wire_len(child.name());
                if emit.used_bytes.saturating_add(needed) > emit.budget_bytes {
                    ctx.session.forget(resolved.node.id, 1);
                    if emit.emitted == 0 {
                        return Err(Errno::OVERFLOW);
                    }
                    return Ok(Closing::done(false));
                }
                emit.rollback.record(resolved.node.id);
                let dtype =
                    EntryType::of_mode(resolved.attr.mode.get()).unwrap_or(EntryType::Unknown);
                append_entry(
                    &mut emit.out,
                    &entry_of(&resolved),
                    ListingPosition::RuleChildren(child.id()).encode(),
                    dtype,
                    child.name(),
                )?;
                emit.used_bytes += needed;
                emit.emitted += 1;
            }
            Err(Errno::NOENT) => {}
            Err(err) => {
                if emit.emitted == 0 {
                    return Err(err);
                }
                return Ok(Closing {
                    status: -err.raw_os_error(),
                    exhausted: false,
                });
            }
        }
    }
    Ok(Closing::done(true))
}

pub async fn readdirplus(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame
        .request::<ReaddirplusRequest>()
        .map_err(|_| Errno::INVAL)?;
    let node = ctx.session.directory(req.head().node_id.get()).await?;
    let handle_id = req.body().handle.get();
    let dir_handle = match ctx.session.handle(handle_id).await? {
        OpenHandle::Directory(dir) if dir.node_id == node.id => dir,
        OpenHandle::File(file) if file.node_id == node.id => return Err(Errno::NOTDIR),
        _ => return Err(Errno::BADF),
    };
    let from = ListingPosition::decode(req.body().cookie)
        .filter(|pos| dir_handle.listed_host || !matches!(pos, ListingPosition::Host(_)))
        .ok_or(Errno::INVAL)?;

    let budget_bytes = usize::try_from(req.body().size.get()).unwrap_or(usize::MAX);
    let namespace = ctx.session.namespace();
    let privileged = ctx.session.privileged(&namespace);
    let parent = ParentDir::of(ctx, &namespace, &node).await?;

    let mut emit = EmitState {
        out: start_reply(ctx.request_id)?,
        rollback: LookupRollback::new(ctx.session),
        budget_bytes,
        used_bytes: 0,
        emitted: 0,
    };
    let mut host_exhausted =
        !dir_handle.listed_host || parent.fd.is_none() || from.host_offset().is_none();

    if let (true, Some(parent_fd), Some(start_offset)) = (
        dir_handle.listed_host,
        parent.fd.clone(),
        from.host_offset(),
    ) {
        if let Some(list_fd) =
            ensure_dir_list_fd(ctx, handle_id, dir_handle.list_fd.clone(), &parent_fd).await?
        {
            let scan = scan_host_batch(
                ctx,
                &namespace,
                &parent,
                parent_fd,
                list_fd,
                start_offset,
                budget_bytes,
            )
            .await?;
            if scan.overflowed_first {
                return Err(Errno::OVERFLOW);
            }
            host_exhausted = scan.exhausted;
            if !scan.entries.is_empty()
                && emit_host_entries(
                    ctx,
                    &namespace,
                    &privileged,
                    &parent,
                    scan.entries,
                    &mut emit,
                )
                .await?
            {
                host_exhausted = false;
            }
        } else {
            host_exhausted = true;
        }
    }

    let closing = if host_exhausted {
        emit_rule_children(
            ctx,
            &namespace,
            &privileged,
            &parent,
            from.last_rule_child(),
            &mut emit,
        )
        .await?
    } else {
        Closing::done(false)
    };
    emit.out
        .try_reserve(piece::CLOSING_LEN)
        .map_err(|_| Errno::NOMEM)?;
    emit.out.extend_from_slice(&closing.encode());
    emit.rollback.commit();
    Ok(FrameOutcome::Reply(emit.out))
}
