// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::OwnedFd;
use std::sync::Arc;

use rustix::io::Errno;
use voidport_actor::try_vec_with_capacity;
use voidport_host::open::ImmutableFingerprint;
use voidport_host::{FileKind, PresentOutcome};
use voidport_proto::frame::Frame;
use voidport_proto::ops::dir::{EntryType, ReaddirplusRequest};
use voidport_proto::piece::{self, Closing};
use voidport_rules::RuleChildId;
use voidport_state::Namespace;
use voidport_transport::FrameOutcome;

use super::OpCtx;
use super::node::{ParentDir, Resolved, admit_name, entry_of, given_name_for};
use super::readdir_scan::{
    ListingPosition, ScannedHostEntry, append_entry, entry_wire_len, pin_cold_entries,
    scan_host_batch, start_reply,
};
use crate::data::descriptor_budget::{PinSpec, Placement};
use crate::data::ino::{InoHold, Numbered};
use crate::data::metadata::PrivilegedView;
use crate::data::node::{GivenName, NodeBacking, NodeKey, NodeSnapshot};
use crate::data::session::{BatchInternItem, RevisitCandidate, SessionHandle};

struct LookupRollback<'a> {
    session: &'a SessionHandle,
    node_ids: Vec<u64>,
}

impl LookupRollback<'_> {
    fn reserve(&mut self, additional: usize) -> Result<(), Errno> {
        self.node_ids
            .try_reserve(additional)
            .map_err(|_| Errno::NOMEM)
    }

    async fn drop_from(&mut self, len: usize) {
        for id in self.node_ids.drain(len..) {
            self.session.forget(id, 1).await;
        }
    }
}

impl Drop for LookupRollback<'_> {
    fn drop(&mut self) {
        for id in self.node_ids.drain(..) {
            self.session.forget_detached(id, 1);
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

impl EmitState<'_> {
    fn emit(
        &mut self,
        resolved: &Resolved,
        pos: ListingPosition,
        name: &voidport_rules::Name,
    ) -> Result<(), Errno> {
        let dtype = EntryType::of_mode(resolved.attr.mode.get()).unwrap_or(EntryType::Unknown);
        append_entry(
            &mut self.out,
            &entry_of(resolved),
            pos.encode(),
            dtype,
            name,
        )?;
        self.used_bytes += entry_wire_len(name);
        self.emitted += 1;
        Ok(())
    }
}

struct PreparedHostEntry {
    entry: ScannedHostEntry,
    key: NodeKey,
    hold: Option<InoHold>,
    wire_attr: voidport_proto::attr::Attr,
    given: Option<GivenName>,
}

struct PreparedBatch<'a> {
    ctx: &'a OpCtx<'a>,
    items: Vec<PreparedHostEntry>,
}

impl Drop for PreparedBatch<'_> {
    fn drop(&mut self) {
        defer_close_iter(
            self.ctx,
            self.items.iter_mut().filter_map(|i| i.entry.fd.take()),
        );
    }
}

fn push_close_fd(ctx: &OpCtx<'_>, out: &mut Vec<OwnedFd>, fd: OwnedFd) {
    if out.try_reserve(1).is_ok() {
        out.push(fd);
    } else {
        defer_close_vec(ctx, std::mem::take(out));
        ctx.plane.host_io.pool().defer_close(fd);
    }
}

fn defer_close_vec(ctx: &OpCtx<'_>, fds: Vec<OwnedFd>) {
    if !fds.is_empty() {
        ctx.plane.host_io.pool().defer_close_batch(fds);
    }
}

fn defer_close_iter(ctx: &OpCtx<'_>, fds: impl Iterator<Item = OwnedFd>) {
    let mut batch = Vec::new();
    for fd in fds {
        push_close_fd(ctx, &mut batch, fd);
    }
    defer_close_vec(ctx, batch);
}

struct ReaddirView<'a> {
    ctx: &'a OpCtx<'a>,
    namespace: &'a Arc<Namespace>,
    privileged: &'a PrivilegedView,
    parent: &'a ParentDir,
}

async fn prepare_host_entries<'a>(
    view: &'a ReaddirView<'a>,
    mut entries: Vec<ScannedHostEntry>,
) -> Result<PreparedBatch<'a>, Errno> {
    let Ok(mut keys) = try_vec_with_capacity(entries.len()) else {
        defer_close_iter(view.ctx, entries.iter_mut().filter_map(|e| e.fd.take()));
        return Err(Errno::NOMEM);
    };
    for e in &entries {
        keys.push(Numbered::host(e.attr.host_identity()));
    }
    let holds = view.ctx.plane.ino.hold_batch(keys).await.inspect_err(|_| {
        defer_close_iter(view.ctx, entries.iter_mut().filter_map(|e| e.fd.take()));
    })?;
    let Ok(mut items) = try_vec_with_capacity(entries.len()) else {
        defer_close_iter(view.ctx, entries.iter_mut().filter_map(|e| e.fd.take()));
        return Err(Errno::NOMEM);
    };
    let mut to_close = Vec::new();
    for (entry, hold) in entries.into_iter().zip(holds) {
        let identity = entry.attr.node_identity();
        let PresentOutcome::Visible(wire_attr) = entry.attr.present(
            hold.ino(),
            view.namespace.ownership(),
            view.privileged.of(&identity),
            entry.vmode,
        ) else {
            if let Some(fd) = entry.fd {
                push_close_fd(view.ctx, &mut to_close, fd);
            }
            continue;
        };
        let given = given_name_for(view.ctx, view.parent, &entry.name);
        let key = NodeKey::of(&entry.path, identity.host_identity(), entry.mode);
        items.push(PreparedHostEntry {
            entry,
            key,
            hold: Some(hold),
            wire_attr,
            given,
        });
    }
    defer_close_vec(view.ctx, to_close);
    Ok(PreparedBatch {
        ctx: view.ctx,
        items,
    })
}

async fn install_and_intern_missing(
    ctx: &OpCtx<'_>,
    prepared: &mut [PreparedHostEntry],
    nodes: &mut [Option<NodeSnapshot>],
    rollback: &mut LookupRollback<'_>,
) -> Result<(), Errno> {
    let missing_count = prepared
        .iter()
        .zip(nodes.iter())
        .filter(|(item, hit)| hit.is_none() && item.entry.fd.is_some())
        .count();
    let mut missing_indices = try_vec_with_capacity(missing_count).map_err(|_| Errno::NOMEM)?;
    let mut pin_specs = try_vec_with_capacity(missing_count).map_err(|_| Errno::NOMEM)?;
    let mut to_close = Vec::new();
    for (idx, (item, hit)) in prepared.iter_mut().zip(nodes.iter()).enumerate() {
        if hit.is_some() {
            if let Some(fd) = item.entry.fd.take() {
                push_close_fd(ctx, &mut to_close, fd);
            }
        } else if let Some(fd) = item.entry.fd.take() {
            let identity = item.entry.attr.node_identity();
            pin_specs.push(PinSpec {
                fd,
                placement: Placement {
                    path: item.entry.path.clone(),
                    backing: item.entry.backing.clone(),
                },
                host_path: item.entry.host_path.clone(),
                identity,
                immutable_fingerprint: (item.entry.mode.is_immutable()
                    && identity.kind == FileKind::Regular)
                    .then(|| ImmutableFingerprint::from_attr(&item.entry.attr)),
            });
            missing_indices.push(idx);
        }
    }
    defer_close_vec(ctx, to_close);
    if pin_specs.is_empty() {
        return Ok(());
    }
    let pins = ctx.plane.budget.install_batch(pin_specs).await?;
    let (Ok(mut missing_items), Ok(mut installed_pins)) = (
        try_vec_with_capacity(pins.len()),
        try_vec_with_capacity(pins.len()),
    ) else {
        ctx.plane.budget.drop_pins(pins);
        return Err(Errno::NOMEM);
    };
    installed_pins.extend_from_slice(&pins);
    for (pin, &idx) in pins.into_iter().zip(&missing_indices) {
        let item = &mut prepared[idx];
        let Some(hold) = item.hold.take() else {
            ctx.plane.budget.drop_pin(pin);
            continue;
        };
        missing_items.push(BatchInternItem {
            key: item.key.clone(),
            path: item.entry.path.clone(),
            ino: hold.ino(),
            backing: NodeBacking::Host {
                pin,
                identity: item.entry.attr.node_identity(),
                mode: item.entry.mode,
                _ino_hold: hold,
            },
            host_path: Some(item.entry.host_path.clone()),
            given: item.given.clone(),
        });
    }
    let interned = ctx
        .session
        .intern_batch(missing_items)
        .await
        .inspect_err(|&e| {
            if e == Errno::NODEV {
                ctx.plane.budget.drop_pins(installed_pins);
            }
        })?;
    for (idx, node) in missing_indices.into_iter().zip(interned) {
        rollback.node_ids.push(node.id);
        nodes[idx] = Some(node);
    }
    Ok(())
}

async fn pin_missing_entries(
    view: &ReaddirView<'_>,
    parent_fd: &Arc<OwnedFd>,
    prepared: &mut Vec<PreparedHostEntry>,
    nodes: &mut Vec<Option<NodeSnapshot>>,
    rollback: &mut LookupRollback<'_>,
    rollback_base: usize,
) -> Result<bool, Errno> {
    let missing = (0..prepared.len())
        .filter(|&i| nodes[i].is_none() && prepared[i].entry.fd.is_none())
        .count();
    if missing == 0 {
        return Ok(false);
    }
    let mut to_pin = try_vec_with_capacity(missing).map_err(|_| Errno::NOMEM)?;
    let mut names = try_vec_with_capacity(missing).map_err(|_| Errno::NOMEM)?;
    for i in 0..prepared.len() {
        if nodes[i].is_none() && prepared[i].entry.fd.is_none() {
            to_pin.push(i);
            names.push(prepared[i].entry.name.clone());
        }
    }
    let opened = pin_cold_entries(view.ctx, parent_fd, names).await?;
    let mut extra_close = Vec::new();
    let truncated = opened.len() < to_pin.len();
    if truncated {
        let cut = to_pin[opened.len()];
        if cut == 0 {
            defer_close_iter(view.ctx, opened.into_iter().flatten().map(|x| x.0));
            return Err(Errno::MFILE);
        }
        for fd in prepared.drain(cut..).filter_map(|i| i.entry.fd) {
            push_close_fd(view.ctx, &mut extra_close, fd);
        }
        nodes.truncate(cut);
        rollback
            .drop_from(rollback_base + nodes.iter().flatten().count())
            .await;
    }
    for (idx, pinned) in to_pin.into_iter().zip(opened) {
        let Some((fd, attr, vmode)) = pinned else {
            continue;
        };
        let item = &mut prepared[idx];
        let identity = item.entry.attr.node_identity();
        if identity.matches(&attr.node_identity())
            && let Some(ino) = item.hold.as_ref().map(InoHold::ino)
            && let PresentOutcome::Visible(wire_attr) = attr.present(
                ino,
                view.namespace.ownership(),
                view.privileged.of(&identity),
                vmode,
            )
        {
            item.wire_attr = wire_attr;
            item.entry.attr = attr;
            item.entry.fd = Some(fd);
        } else {
            push_close_fd(view.ctx, &mut extra_close, fd);
        }
    }
    defer_close_vec(view.ctx, extra_close);
    Ok(truncated)
}

async fn emit_host_entries(
    view: &ReaddirView<'_>,
    parent_fd: &Arc<OwnedFd>,
    entries: Vec<ScannedHostEntry>,
    emit: &mut EmitState<'_>,
) -> Result<bool, Errno> {
    if entries.is_empty() {
        return Ok(false);
    }
    let mut batch = prepare_host_entries(view, entries).await?;
    if batch.items.is_empty() {
        return Ok(false);
    }
    emit.rollback.reserve(batch.items.len())?;
    let mut candidates = try_vec_with_capacity(batch.items.len()).map_err(|_| Errno::NOMEM)?;
    for i in &batch.items {
        candidates.push(RevisitCandidate {
            key: i.key.clone(),
            expected: i.entry.attr.node_identity(),
            given: i.given.clone(),
            host_path: i.entry.host_path.clone(),
        });
    }
    let mut nodes = view.ctx.session.revisit_batch(candidates).await?;
    let rollback_base = emit.rollback.node_ids.len();
    emit.rollback
        .node_ids
        .extend(nodes.iter().flatten().map(|n| n.id));
    let truncated = pin_missing_entries(
        view,
        parent_fd,
        &mut batch.items,
        &mut nodes,
        &mut emit.rollback,
        rollback_base,
    )
    .await?;
    install_and_intern_missing(view.ctx, &mut batch.items, &mut nodes, &mut emit.rollback).await?;
    let extra = nodes
        .iter()
        .zip(&batch.items)
        .filter(|(n, _)| n.is_some())
        .fold(piece::CLOSING_LEN, |acc, (_, i)| {
            acc.saturating_add(piece::PIECE_LEN_LEN + entry_wire_len(&i.entry.name))
        });
    emit.out.try_reserve(extra).map_err(|_| Errno::NOMEM)?;
    for (node, item) in nodes.into_iter().zip(std::mem::take(&mut batch.items)) {
        if let Some(node) = node {
            let resolved = Resolved {
                node,
                attr: item.wire_attr,
            };
            let pos = ListingPosition::Host(item.entry.next_offset);
            emit.emit(&resolved, pos, &item.entry.name)?;
        }
    }
    Ok(truncated)
}

async fn emit_rule_children(
    view: &ReaddirView<'_>,
    last_rule_child: Option<RuleChildId>,
    emit: &mut EmitState<'_>,
) -> Result<Closing, Errno> {
    for child in view
        .namespace
        .rules()
        .rule_children_after(&view.parent.context, last_rule_child)
    {
        emit.rollback.reserve(1)?;
        match admit_name(
            view.ctx,
            view.namespace,
            view.privileged,
            view.parent,
            child.name(),
        )
        .await
        {
            Ok(resolved) => {
                let needed = entry_wire_len(child.name());
                if emit.used_bytes.saturating_add(needed) > emit.budget_bytes {
                    view.ctx.session.forget(resolved.node.id, 1).await;
                    return if emit.emitted == 0 {
                        Err(Errno::OVERFLOW)
                    } else {
                        Ok(Closing::done(false))
                    };
                }
                emit.rollback.node_ids.push(resolved.node.id);
                let pos = ListingPosition::RuleChildren(child.id());
                emit.emit(&resolved, pos, child.name())?;
            }
            Err(Errno::NOENT) => {}
            Err(err) if emit.emitted == 0 => return Err(err),
            Err(err) => {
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
    let handle_id = req.body().handle.get();
    let (node, dir_handle) = ctx
        .session
        .dir_handle(req.head().node_id.get(), handle_id)
        .await?;
    let from = ListingPosition::decode(req.body().cookie)
        .filter(|pos| dir_handle.listed_host || !matches!(pos, ListingPosition::Host(_)))
        .ok_or(Errno::INVAL)?;

    let budget_bytes = usize::try_from(req.body().size.get()).unwrap_or(usize::MAX);
    let namespace = ctx.session.namespace();
    let privileged = ctx.session.privileged(&namespace);
    let parent = match namespace.rules().walk(&node.path) {
        Some(context)
            if context.backing() == dir_handle.host_path.as_ref()
                && context.backing().is_some() == dir_handle.pin_fd.is_some() =>
        {
            ParentDir {
                context,
                node: node.clone(),
                fd: dir_handle.pin_fd.clone(),
                host_path: dir_handle.host_path.clone(),
            }
        }
        _ => ParentDir::of(ctx, &namespace, &node).await?,
    };
    let view = ReaddirView {
        ctx,
        namespace: &namespace,
        privileged: &privileged,
        parent: &parent,
    };
    let mut emit = EmitState {
        out: start_reply(ctx.request_id)?,
        rollback: LookupRollback {
            session: ctx.session,
            node_ids: Vec::new(),
        },
        budget_bytes,
        used_bytes: 0,
        emitted: 0,
    };
    let host_exhausted = if let (true, Some(parent_fd), Some(start_offset)) = (
        dir_handle.listed_host,
        parent.fd.as_ref(),
        from.host_offset(),
    ) {
        let scan = scan_host_batch(
            ctx,
            &namespace,
            &parent,
            parent_fd,
            dir_handle.list_fd.as_ref(),
            start_offset,
            budget_bytes,
        )
        .await?;
        if let Some(fd) = scan.opened_list_fd {
            ctx.session.set_dir_list_fd(handle_id, fd).await?;
        }
        !emit_host_entries(&view, parent_fd, scan.entries, &mut emit).await? && scan.exhausted
    } else {
        true
    };

    let closing = if host_exhausted {
        emit_rule_children(&view, from.last_rule_child(), &mut emit).await?
    } else {
        Closing::done(false)
    };
    emit.out
        .try_reserve(piece::CLOSING_LEN)
        .map_err(|_| Errno::NOMEM)?;
    emit.out.extend_from_slice(&closing.encode());
    emit.rollback.node_ids.clear();
    Ok(FrameOutcome::Reply(emit.out))
}
