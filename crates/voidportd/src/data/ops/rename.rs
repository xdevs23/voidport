// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::{AsFd as _, OwnedFd};
use std::sync::Arc;

use rustix::fs::RenameFlags;
use rustix::io::Errno;
use voidport_actor::try_push_vec;
use voidport_host::metadata::XattrMetadataStore;
use voidport_host::open::dup;
use voidport_host::{
    HostAttr, HostIdentity, HostLocator, NodeIdentity, RecordMove, linkat_fd, renameat_with,
};
use voidport_proto::frame::Frame;
use voidport_proto::ops::dir::{
    LinkRequest, LinkResponse, RenameRequest, RenameResponse, rename_flags,
};
use voidport_rules::Name;
use voidport_transport::FrameOutcome;

use super::dir::{
    WriteSite, acquire_own_change, finish_removed, pin_child_opt, resolve_rename_sites,
    resolve_write_site,
};
use super::node::{admit_pinned, entry_of};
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

struct RenameOutcome {
    victim: Option<(OwnedFd, NodeIdentity)>,
    no_name: bool,
    moved_verified: Option<NodeIdentity>,
    exchanged_verified: Option<NodeIdentity>,
}

enum RenameAttempt {
    Done(Option<RenameOutcome>),
    NeedGuards([Option<HostIdentity>; 2]),
}

async fn run_rename_on_host(
    ctx: &OpCtx<'_>,
    source: &WriteSite,
    target: &WriteSite,
    flags: RenameFlags,
    guarded: Arc<[HostIdentity]>,
) -> Result<RenameAttempt, Errno> {
    let exchange = flags.contains(RenameFlags::EXCHANGE);
    let (s_dir, s_nm) = (Arc::clone(&source.dir_fd), source.name.clone());
    let (t_dir, t_nm) = (Arc::clone(&target.dir_fd), target.name.clone());
    ctx.plane
        .budget
        .open_making_room(|| {
            let (s_dir, s_nm, t_dir, t_nm, guarded) = (
                Arc::clone(&s_dir),
                s_nm.clone(),
                Arc::clone(&t_dir),
                t_nm.clone(),
                Arc::clone(&guarded),
            );
            move || {
                let stat_id = |dir: &OwnedFd, nm: &Name| match HostAttr::of_child(dir.as_fd(), nm) {
                    Ok(a) => Ok(Some(a.node_identity())),
                    Err(Errno::NOENT) => Ok(None),
                    Err(err) => Err(err),
                };
                let moved_id = stat_id(&s_dir, &s_nm)?;
                let (victim, exchanged_id) = if exchange {
                    (None, stat_id(&t_dir, &t_nm)?)
                } else {
                    (pin_child_opt(t_dir.as_fd(), &t_nm)?, None)
                };
                let missing_moved = moved_id
                    .map(|id| id.host_identity())
                    .filter(|id| !guarded.contains(id));
                let missing_target = victim
                    .as_ref()
                    .map(|(_, id)| id.host_identity())
                    .or_else(|| exchanged_id.map(|id| id.host_identity()))
                    .filter(|id| Some(*id) != missing_moved && !guarded.contains(id));
                if missing_moved.is_some() || missing_target.is_some() {
                    return Ok(RenameAttempt::NeedGuards([missing_moved, missing_target]));
                }
                let same_target = moved_id.is_some()
                    && victim
                        .as_ref()
                        .is_some_and(|(_, vid)| moved_id == Some(*vid));
                renameat_with(
                    s_dir.as_fd(),
                    s_nm.as_bytes(),
                    t_dir.as_fd(),
                    t_nm.as_bytes(),
                    flags,
                )?;
                if same_target {
                    return Ok(RenameAttempt::Done(None));
                }
                let no_name = victim
                    .as_ref()
                    .is_some_and(|(fd, _)| HostAttr::of(fd.as_fd()).is_ok_and(|a| a.has_no_name()));
                let check = |dir: &OwnedFd, nm: &Name, expected: Option<NodeIdentity>| {
                    let expected = expected?;
                    let actual = HostAttr::of_child(dir.as_fd(), nm).ok()?.node_identity();
                    expected.matches(&actual).then_some(actual)
                };
                Ok(RenameAttempt::Done(Some(RenameOutcome {
                    victim,
                    no_name,
                    moved_verified: check(&t_dir, &t_nm, moved_id),
                    exchanged_verified: check(&s_dir, &s_nm, exchanged_id),
                })))
            }
        })
        .await
}

pub async fn rename(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame.request::<RenameRequest>().map_err(|_| Errno::INVAL)?;
    let old_name = name_of(req.old_name())?;
    let new_name = name_of(req.new_name())?;
    let mut sites = resolve_rename_sites(
        ctx,
        req.head().node_id.get(),
        &old_name,
        req.body().new_parent_node_id.get(),
        &new_name,
    )
    .await?;
    let flags = rename_flags_of(req.body().flags.get());
    let parent_id = |s: &WriteSite| {
        s.has_dir_write()
            .then(|| s.parent.node.identity.map(|i| i.host_identity()))
            .flatten()
    };
    let mut guarded = Vec::new();
    for id in [
        sites.guarded_moved,
        sites.guarded_target,
        parent_id(&sites.source),
        parent_id(&sites.target),
    ]
    .into_iter()
    .flatten()
    {
        if !guarded.contains(&id) {
            try_push_vec(&mut guarded, id).map_err(|_| Errno::NOMEM)?;
        }
    }
    let mut dynamic_guards = Vec::new();
    let outcome = loop {
        match run_rename_on_host(
            ctx,
            &sites.source,
            &sites.target,
            flags,
            Arc::from(guarded.as_slice()),
        )
        .await?
        {
            RenameAttempt::Done(outcome) => break outcome,
            RenameAttempt::NeedGuards([m0, m1]) => {
                let (g0, g1) =
                    tokio::try_join!(acquire_own_change(ctx, m0), acquire_own_change(ctx, m1),)?;
                for (id, guard) in [(m0, g0), (m1, g1)] {
                    if let Some(guard) = guard {
                        try_push_vec(&mut dynamic_guards, guard).map_err(|_| Errno::NOMEM)?;
                    }
                    if let Some(id) = id {
                        try_push_vec(&mut guarded, id).map_err(|_| Errno::NOMEM)?;
                    }
                }
            }
        }
    };

    if let Some(outcome) = outcome {
        finish_removed(
            ctx,
            &sites.target,
            outcome.victim.map(|(fd, id)| (Arc::new(fd), id)),
            outcome.no_name,
        );
        let (mut node_moves, mut record_moves, mut host_swaps) =
            (Vec::new(), Vec::new(), Vec::new());
        for (verified, from, to) in [
            (outcome.moved_verified, &sites.source, &sites.target),
            (outcome.exchanged_verified, &sites.target, &sites.source),
        ] {
            if let Some(id) = verified {
                record_moved_side(ctx, id, from, to, &mut node_moves, &mut record_moves);
                host_swaps.push((from.host_path.clone(), to.host_path.clone()));
            }
        }
        ctx.plane.budget.rewrite_host_paths(host_swaps);
        ctx.plane.sessions.rebind_all(node_moves).await;
        ctx.plane
            .metadata
            .relocate(ctx.session.name().clone(), record_moves);
    }
    let reply = ctx.reply(&RenameResponse {})?;
    sites.commit();
    for guard in dynamic_guards {
        guard.commit();
    }
    Ok(reply)
}

pub async fn link(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame.request::<LinkRequest>().map_err(|_| Errno::INVAL)?;
    let target = ctx.session.node(req.body().target_node_id.get()).await?;
    target.require_writable()?;
    let target_pin = target.pin.ok_or(Errno::PERM)?;
    let name = name_of(req.name())?;
    let mut site = resolve_write_site(ctx, req.head().node_id.get(), &name).await?;
    let target_fd = ctx
        .plane
        .budget
        .descriptor(target_pin, Arc::clone(&site.namespace))
        .await?;
    let identity = target.identity.as_ref().map(NodeIdentity::host_identity);
    let target_change = acquire_own_change(ctx, identity).await?;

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
        site.pinned_child(linked_fd, &attr, vmode),
    )
    .await?;
    let reply = ctx.reply(&LinkResponse {
        entry: entry_of(&resolved),
    })?;
    if let Some(guard) = target_change {
        guard.commit();
    }
    site.commit();
    Ok(reply)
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
