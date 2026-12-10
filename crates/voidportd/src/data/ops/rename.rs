// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::AsFd as _;
use std::sync::Arc;

use rustix::fs::RenameFlags;
use rustix::io::Errno;
use voidport_coherence::CoherenceError;
use voidport_host::metadata::XattrMetadataStore;
use voidport_host::open::dup;
use voidport_host::{HostAttr, HostLocator, NodeIdentity, RecordMove, linkat_fd, renameat_with};
use voidport_proto::frame::Frame;
use voidport_proto::ops::dir::{
    LinkRequest, LinkResponse, RenameRequest, RenameResponse, rename_flags,
};
use voidport_transport::FrameOutcome;

use super::dir::{WriteSite, finish_removed, open_removable, resolve_write_site};
use super::node::{PinnedChild, admit_pinned, entry_of};
use super::{OpCtx, name_of};
use crate::data::node::{GivenName, NodeMove};

fn record_moved_side(
    ctx: &OpCtx<'_>,
    id: NodeIdentity,
    from: &WriteSite,
    to: &WriteSite,
    node_moves: &mut Vec<NodeMove>,
    record_moves: &mut Vec<RecordMove>,
) {
    let host_id = id.host_identity();
    node_moves.push(NodeMove {
        entry: host_id,
        old_host: Some(from.host_path.clone()),
        new_host: to.host_path.clone(),
        old_place: Some(from.placement()),
        new_place: Some(to.placement()),
    });
    record_moves.push(RecordMove {
        entry: host_id,
        from: Some(HostLocator::of(&from.host_path)),
        to: HostLocator::of(&to.host_path),
    });
    if let (Some(fpid), Some(tpid)) = (from.parent.node.identity, to.parent.node.identity) {
        ctx.session.rename_given_name(
            host_id,
            fpid.host_identity(),
            from.name.clone(),
            GivenName {
                parent_id: to.parent.node.id,
                parent_host: tpid.host_identity(),
                name: to.name.clone(),
            },
        );
    }
    if let Some(pid) = from.parent.node.identity {
        ctx.plane.sessions.notify_removed_name(
            ctx.session.id(),
            pid.host_identity(),
            from.name.clone(),
            Some(host_id),
        );
    }
}

async fn verify_child_identity(
    ctx: &OpCtx<'_>,
    site: &WriteSite,
    expected: NodeIdentity,
) -> Option<NodeIdentity> {
    let (dir, nm) = (Arc::clone(&site.dir_fd), site.name.clone());
    let actual = ctx
        .plane
        .io_pool
        .spawn(move || {
            HostAttr::of_child(dir.as_fd(), &nm)
                .ok()
                .map(|a| a.node_identity())
        })
        .await
        .ok()
        .flatten()?;
    expected.matches(&actual).then_some(actual)
}

pub async fn rename(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame.request::<RenameRequest>().map_err(|_| Errno::INVAL)?;
    let old_name = name_of(req.old_name())?;
    let new_name = name_of(req.new_name())?;
    let source = resolve_write_site(ctx, req.head().node_id.get(), &old_name).await?;
    let target = resolve_write_site(ctx, req.body().new_parent_node_id.get(), &new_name).await?;
    let flags = rename_flags_of(req.body().flags.get());
    let exchange = flags.contains(RenameFlags::EXCHANGE);

    let moved_pin = open_removable(ctx, &source).await?;
    let moved_id = moved_pin.as_ref().map(|(_, id)| *id);
    let victim = if exchange {
        None
    } else {
        open_removable(ctx, &target).await?
    };
    let exchanged_pin = if exchange {
        open_removable(ctx, &target).await?
    } else {
        None
    };
    let exchanged_id = exchanged_pin.as_ref().map(|(_, id)| *id);

    let (s_dir, s_nm) = (Arc::clone(&source.dir_fd), source.name.clone());
    let (t_dir, t_nm) = (Arc::clone(&target.dir_fd), target.name.clone());
    ctx.plane
        .io_pool
        .spawn(move || {
            renameat_with(
                s_dir.as_fd(),
                s_nm.as_bytes(),
                t_dir.as_fd(),
                t_nm.as_bytes(),
                flags,
            )
        })
        .await
        .map_err(|_| Errno::IO)??;

    let same_target = moved_id.is_some()
        && victim
            .as_ref()
            .is_some_and(|(_, vid)| moved_id == Some(*vid));
    if !same_target {
        finish_removed(ctx, &target, victim).await;
        let (mut node_moves, mut record_moves, mut host_swaps) =
            (Vec::new(), Vec::new(), Vec::new());
        if let Some(id) = moved_id
            && let Some(verified) = verify_child_identity(ctx, &target, id).await
        {
            record_moved_side(
                ctx,
                verified,
                &source,
                &target,
                &mut node_moves,
                &mut record_moves,
            );
            host_swaps.push((source.host_path.clone(), target.host_path.clone()));
        }
        if let Some(id) = exchanged_id
            && let Some(verified) = verify_child_identity(ctx, &source, id).await
        {
            record_moved_side(
                ctx,
                verified,
                &target,
                &source,
                &mut node_moves,
                &mut record_moves,
            );
            host_swaps.push((target.host_path.clone(), source.host_path.clone()));
        }
        ctx.plane.budget.rewrite_host_paths(host_swaps);
        ctx.plane.sessions.rebind_all(node_moves).await;
        ctx.plane
            .metadata
            .relocate(ctx.session.name().clone(), record_moves);
    }
    drop((moved_pin, exchanged_pin));
    ctx.reply(&RenameResponse {})
}

pub async fn link(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame.request::<LinkRequest>().map_err(|_| Errno::INVAL)?;
    let target = ctx.session.node(req.body().target_node_id.get()).await?;
    target.require_writable()?;
    let target_pin = target.pin.ok_or(Errno::PERM)?;
    let name = name_of(req.name())?;
    let site = resolve_write_site(ctx, req.head().node_id.get(), &name).await?;
    let target_fd = ctx
        .plane
        .budget
        .descriptor(target_pin, Arc::clone(&site.namespace))
        .await?;
    let _target_change = if let Some(id) = target.identity {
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

    let (tfd, dfd, nm) = (
        Arc::clone(&target_fd),
        Arc::clone(&site.dir_fd),
        site.name.clone(),
    );
    let (linked_fd, attr, vmode) = ctx
        .plane
        .budget
        .open_making_room(|| {
            let (tfd, dfd, nm) = (Arc::clone(&tfd), Arc::clone(&dfd), nm.clone());
            move || {
                let duped = dup(tfd.as_fd())?;
                linkat_fd(tfd.as_fd(), dfd.as_fd(), nm.as_bytes())?;
                let attr = HostAttr::of(duped.as_fd())?;
                let vmode = XattrMetadataStore::read_virtual_mode_for(duped.as_fd(), &attr)?;
                Ok((duped, attr, vmode))
            }
        })
        .await?;

    let host_id = attr.host_identity();
    ctx.plane
        .sessions
        .rebind_all(vec![NodeMove {
            entry: host_id,
            old_host: None,
            new_host: site.host_path.clone(),
            old_place: None,
            new_place: None,
        }])
        .await;
    ctx.plane.metadata.relocate(
        ctx.session.name().clone(),
        vec![RecordMove {
            entry: host_id,
            from: None,
            to: HostLocator::of(&site.host_path),
        }],
    );

    let privileged = ctx.session.privileged(&site.namespace);
    let resolved = admit_pinned(
        ctx,
        &site.namespace,
        &privileged,
        PinnedChild {
            parent: &site.parent,
            name: &site.name,
            path: site.path.clone(),
            backing: site.backing.clone(),
            host_path: site.host_path.clone(),
            mode: site.mode,
            fd: linked_fd,
            host_attr: attr,
            vmode,
        },
    )
    .await?;
    ctx.reply(&LinkResponse {
        entry: entry_of(&resolved),
    })
}

fn rename_flags_of(raw: u32) -> RenameFlags {
    let mut flags = RenameFlags::empty();
    if raw & rename_flags::NOREPLACE != 0 {
        flags |= RenameFlags::NOREPLACE;
    }
    if raw & rename_flags::EXCHANGE != 0 {
        flags |= RenameFlags::EXCHANGE;
    }
    flags
}
