// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::{AsFd as _, OwnedFd};
use std::sync::Arc;

use rustix::fs::OFlags;
use rustix::io::Errno;
use voidport_actor::{try_push_vec, try_vec_with_capacity};
use voidport_backend::{BackendAttr, BackendObject, StorageBackend};
use voidport_backend_posix::{PosixObject, PosixOwnedObject};
use voidport_host::dir::{DirReadError, RawDirEntry, read_dir_chunk, seek_dir};
use voidport_host::errno_of_storage;
use voidport_host::open::{out_of_descriptors, pin_child, pin_relative, reopen};
use voidport_linux_limits::LIMITS;
use voidport_meta::StoredMetadata;
use voidport_proto::frame::FrameWriter;
use voidport_proto::length::wire_len;
use voidport_proto::ops::dir::{DirCursor, DirEntryHeader, EntryType, ReaddirplusResponse};
use voidport_proto::piece;
use voidport_rules::{
    DirContext, EffectiveMode, HostBacking, HostIds, Name, NamespacePath, OwnerPresentation,
    Resolution, RuleChildId,
};
use voidport_state::Namespace;
use zerocopy::byteorder::little_endian::U64;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use super::OpCtx;
use super::node::{ParentDir, is_direct_child_backing};
use crate::data::metadata;

const START: u8 = 0;
const HOST: u8 = 1;
const RULE_CHILDREN: u8 = 2;

#[derive(FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
#[repr(C)]
struct CursorBytes {
    part: u8,
    reserved: [u8; 7],
    position: U64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ListingPosition {
    Start,
    Host(u64),
    RuleChildren(RuleChildId),
}

impl ListingPosition {
    pub(super) fn decode(cursor: DirCursor) -> Option<Self> {
        let bytes: CursorBytes = zerocopy::transmute!(cursor.to_bytes());
        if bytes.reserved != [0; 7] {
            return None;
        }
        match (bytes.part, bytes.position.get()) {
            (START, 0) => Some(Self::Start),
            (HOST, pos) => Some(Self::Host(pos)),
            (RULE_CHILDREN, pos) => Some(Self::RuleChildren(RuleChildId::new(pos))),
            _ => None,
        }
    }

    pub(super) fn encode(self) -> DirCursor {
        let (part, pos) = match self {
            Self::Start => (START, 0),
            Self::Host(off) => (HOST, off),
            Self::RuleChildren(id) => (RULE_CHILDREN, id.get()),
        };
        let bytes = CursorBytes {
            part,
            reserved: [0; 7],
            position: U64::new(pos),
        };
        DirCursor::from_bytes(zerocopy::transmute!(bytes))
    }

    pub(super) const fn host_offset(self) -> Option<u64> {
        match self {
            Self::Start => Some(0),
            Self::Host(off) => Some(off),
            Self::RuleChildren(_) => None,
        }
    }

    pub(super) const fn last_rule_child(self) -> Option<RuleChildId> {
        match self {
            Self::Start | Self::Host(_) => None,
            Self::RuleChildren(id) => Some(id),
        }
    }
}

pub(super) fn start_reply(request_id: u64) -> Result<Vec<u8>, Errno> {
    let head_len = FrameWriter::response_len::<ReaddirplusResponse>(0);
    let mut out = try_vec_with_capacity::<u8>(head_len).map_err(|_| Errno::NOMEM)?;
    out.resize(head_len, 0);
    let len = FrameWriter::response(&mut out, &LIMITS, request_id, &ReaddirplusResponse {})
        .and_then(FrameWriter::finish)
        .map_err(|_| Errno::IO)?
        .len();
    out.truncate(len);
    Ok(out)
}

pub(super) fn append_entry(
    out: &mut Vec<u8>,
    entry: &voidport_proto::attr::EntryOut,
    next_cookie: DirCursor,
    file_type: EntryType,
    name: &Name,
) -> Result<(), Errno> {
    let name_bytes = name.as_bytes();
    let name_len = wire_len(name_bytes.len()).map_err(|_| Errno::OVERFLOW)?;
    let header = DirEntryHeader::new(*entry, next_cookie, file_type, name_len);
    let written = size_of::<DirEntryHeader>() + name_bytes.len();
    let len_prefix = piece::length(written).map_err(|_| Errno::IO)?;
    out.try_reserve(len_prefix.len() + written)
        .map_err(|_| Errno::NOMEM)?;
    out.extend_from_slice(&len_prefix);
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(name_bytes);
    Ok(())
}

pub(super) struct ScannedHostEntry {
    pub(super) name: Name,
    pub(super) next_offset: u64,
    pub(super) path: NamespacePath,
    pub(super) backing: HostBacking,
    pub(super) host_path: HostBacking,
    pub(super) mode: EffectiveMode,
    pub(super) fd: Option<OwnedFd>,
    pub(super) attr: BackendAttr,
    pub(super) stored: Option<StoredMetadata>,
}

pub(super) type PinnedCold = (OwnedFd, BackendAttr, Option<StoredMetadata>);

pub(super) struct ScanOutcome {
    pub(super) entries: Vec<ScannedHostEntry>,
    pub(super) exhausted: bool,
    pub(super) opened_list_fd: Option<Arc<OwnedFd>>,
}

pub(super) fn entry_wire_len(name: &Name) -> usize {
    size_of::<DirEntryHeader>() + name.as_bytes().len()
}

fn scan_chunk_entry(
    ns: &Namespace,
    backend: &dyn StorageBackend,
    parent_ctx: &DirContext,
    parent_obj: &dyn BackendObject,
    parent_host_path: Option<&HostBacking>,
    raw: RawDirEntry<'_>,
) -> Result<Option<ScannedHostEntry>, Errno> {
    let Ok(name) = Name::new(raw.name) else {
        return Ok(None);
    };
    if ns.rules().lists_from_rules(parent_ctx, &name) {
        return Ok(None);
    }
    let Resolution::HostBacked { backing, mode } = ns.rules().resolve(parent_ctx, &name) else {
        return Ok(None);
    };
    let use_parent = is_direct_child_backing(parent_ctx, &backing, &name);
    let stat_res = if use_parent {
        backend
            .stat_child(parent_obj, name.as_bytes())
            .map(|a| (None, a))
            .map_err(errno_of_storage)
    } else {
        let Some(graft) = ns.grafts().graft_of(&backing) else {
            return Ok(None);
        };
        pin_relative(graft, backing.relative()).and_then(|fd| {
            let obj = PosixOwnedObject::new(fd);
            let attr = backend.stat(&obj).map_err(errno_of_storage)?;
            Ok((Some(obj), attr))
        })
    };
    let (pinned, attr) = match stat_res {
        Ok(pair) => pair,
        Err(Errno::NOENT) => return Ok(None),
        Err(err) => return Err(err),
    };
    if !matches!(
        ns.ownership().forward(HostIds::new(attr.uid, attr.gid)),
        OwnerPresentation::Visible(_)
    ) {
        return Ok(None);
    }
    let is_immutable = mode.is_immutable();
    let (fd, stored) = if let Some(obj) = pinned {
        let stored = metadata::read_for_object(ns, backend, &obj, &attr, is_immutable)
            .map_err(errno_of_storage)?;
        (Some(obj.into_fd()), stored)
    } else {
        let stored = metadata::read_for_child(
            ns,
            backend,
            parent_obj,
            name.as_bytes(),
            &attr,
            is_immutable,
        )
        .map_err(errno_of_storage)?;
        (None, stored)
    };
    let host_path = match (use_parent, parent_host_path) {
        (true, Some(hp)) => hp.child(&name),
        _ => backing.clone(),
    };
    Ok(Some(ScannedHostEntry {
        path: parent_ctx.path().child(&name),
        name,
        next_offset: raw.d_off.cast_unsigned(),
        backing,
        host_path,
        mode,
        fd,
        attr,
        stored,
    }))
}

fn verify_unpinned_entries(
    ns: &Namespace,
    backend: &dyn StorageBackend,
    parent_fd: &OwnedFd,
    entries: &mut Vec<ScannedHostEntry>,
    dir_changed: bool,
) -> Result<(), Errno> {
    let mut write = 0;
    for read in 0..entries.len() {
        if entries[read].fd.is_none() && (dir_changed || entries[read].stored.is_some()) {
            let obj = match pin_child(parent_fd.as_fd(), &entries[read].name) {
                Ok(fd) => PosixOwnedObject::new(fd),
                Err(Errno::NOENT) => continue,
                Err(err) => return Err(err),
            };
            let attr = backend.stat(&obj).map_err(errno_of_storage)?;
            if !matches!(
                ns.ownership().forward(HostIds::new(attr.uid, attr.gid)),
                OwnerPresentation::Visible(_)
            ) {
                continue;
            }
            let stored = metadata::read_for_object(
                ns,
                backend,
                &obj,
                &attr,
                entries[read].mode.is_immutable(),
            )
            .map_err(errno_of_storage)?;
            entries[read].attr = attr;
            entries[read].stored = stored;
        }
        if write != read {
            entries.swap(write, read);
        }
        write += 1;
    }
    entries.truncate(write);
    Ok(())
}

fn pin_cold_batch(
    ns: &Namespace,
    backend: &dyn StorageBackend,
    pfd: &OwnedFd,
    entries: &[(Name, EffectiveMode)],
    partial: bool,
) -> Result<Vec<Option<PinnedCold>>, Errno> {
    let mut out = try_vec_with_capacity(entries.len()).map_err(|_| Errno::NOMEM)?;
    for (name, mode) in entries {
        match pin_child(pfd.as_fd(), name).and_then(|fd| {
            let obj = PosixOwnedObject::new(fd);
            let attr = backend.stat(&obj).map_err(errno_of_storage)?;
            let stored = metadata::read_for_object(ns, backend, &obj, &attr, mode.is_immutable())
                .map_err(errno_of_storage)?;
            Ok((obj.into_fd(), attr, stored))
        }) {
            Ok(p) => out.push(Some(p)),
            Err(Errno::NOENT) => out.push(None),
            Err(e) if partial && out_of_descriptors(e) => break,
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

pub(super) async fn pin_cold_entries(
    ctx: &OpCtx<'_>,
    namespace: &Arc<Namespace>,
    parent_fd: &Arc<OwnedFd>,
    entries: Vec<(Name, EffectiveMode)>,
) -> Result<Vec<Option<PinnedCold>>, Errno> {
    let entries = Arc::new(entries);
    let backend_outer = Arc::clone(&ctx.plane.backend);
    match ctx
        .plane
        .budget
        .open_making_room(|| {
            let (ns, backend, pfd, entries) = (
                Arc::clone(namespace),
                Arc::clone(&backend_outer),
                Arc::clone(parent_fd),
                Arc::clone(&entries),
            );
            move || pin_cold_batch(&ns, backend.as_ref(), &pfd, &entries, false)
        })
        .await
    {
        Ok(res) => Ok(res),
        Err(err) if out_of_descriptors(err) => {
            let (ns, backend, pfd) = (
                Arc::clone(namespace),
                Arc::clone(&ctx.plane.backend),
                Arc::clone(parent_fd),
            );
            ctx.plane
                .host_io
                .pool()
                .spawn(move || pin_cold_batch(&ns, backend.as_ref(), &pfd, &entries, true))
                .await
                .map_err(|_| Errno::IO)?
        }
        Err(err) => Err(err),
    }
}

struct BlockingScanArgs {
    namespace: Arc<Namespace>,
    backend: Arc<dyn StorageBackend>,
    parent_ctx: DirContext,
    parent_host_path: Option<HostBacking>,
    parent_fd: Arc<OwnedFd>,
    list_fd: Option<Arc<OwnedFd>>,
    start_offset: u64,
    budget_bytes: usize,
    fd_released: Arc<tokio::sync::Notify>,
}

enum OpenedScanDir {
    Ready {
        dir_fd: Arc<OwnedFd>,
        opened: Option<Arc<OwnedFd>>,
        freshly_opened: bool,
    },
    UnlinkedEmpty,
}

fn open_scan_dir(
    backend: &dyn StorageBackend,
    parent_fd: &OwnedFd,
    parent_obj: &dyn BackendObject,
    list_fd: Option<Arc<OwnedFd>>,
) -> Result<OpenedScanDir, Errno> {
    if let Some(dir_fd) = list_fd {
        return Ok(OpenedScanDir::Ready {
            dir_fd,
            opened: None,
            freshly_opened: false,
        });
    }
    match reopen(parent_fd.as_fd(), OFlags::RDONLY | OFlags::DIRECTORY) {
        Ok(fd) => {
            let fd = Arc::new(fd);
            Ok(OpenedScanDir::Ready {
                dir_fd: Arc::clone(&fd),
                opened: Some(fd),
                freshly_opened: true,
            })
        }
        Err(Errno::NOENT) if backend.stat(parent_obj).is_ok_and(|a| a.has_no_name()) => {
            Ok(OpenedScanDir::UnlinkedEmpty)
        }
        Err(err) => Err(err),
    }
}

fn verify_scanned_batch(
    ns: &Namespace,
    backend: &dyn StorageBackend,
    parent_fd: &OwnedFd,
    parent_obj: &dyn BackendObject,
    parent_before: &BackendAttr,
    entries: &mut Vec<ScannedHostEntry>,
) -> Result<(), Errno> {
    if entries.is_empty() {
        return Ok(());
    }
    let parent_after = backend.stat(parent_obj).map_err(errno_of_storage)?;
    let dir_changed = parent_before.ctime() != parent_after.ctime()
        || parent_before.mtime() != parent_after.mtime()
        || parent_before.size() != parent_after.size();
    if dir_changed || entries.iter().any(|e| e.fd.is_none() && e.stored.is_some()) {
        verify_unpinned_entries(ns, backend, parent_fd, entries, dir_changed)?;
    }
    Ok(())
}

fn scan_host_batch_blocking(args: BlockingScanArgs) -> Result<ScanOutcome, Errno> {
    let BlockingScanArgs {
        namespace: ns,
        backend,
        parent_ctx,
        parent_host_path,
        parent_fd,
        list_fd,
        start_offset,
        budget_bytes,
        fd_released,
    } = args;
    let parent_obj = PosixObject::new(Arc::clone(&parent_fd));
    let OpenedScanDir::Ready {
        dir_fd,
        mut opened,
        freshly_opened,
    } = open_scan_dir(backend.as_ref(), &parent_fd, &parent_obj, list_fd)?
    else {
        return Ok(ScanOutcome {
            entries: Vec::new(),
            exhausted: true,
            opened_list_fd: None,
        });
    };
    if (!freshly_opened || start_offset != 0)
        && seek_dir(dir_fd.as_fd(), start_offset.cast_signed())? < 0
    {
        return Err(Errno::IO);
    }
    let dir_obj = PosixObject::new(Arc::clone(&dir_fd));
    let parent_before = backend.stat(&parent_obj).map_err(errno_of_storage)?;
    let (mut raw_buf, mut entries, mut used, mut exhausted) =
        (Vec::new(), Vec::new(), 0usize, false);
    'scan: loop {
        let chunk = match read_dir_chunk(dir_fd.as_fd(), &mut raw_buf) {
            Ok(chunk) => chunk,
            Err(DirReadError::Errno(Errno::NOENT))
                if backend.stat(&dir_obj).is_ok_and(|a| a.has_no_name()) =>
            {
                exhausted = true;
                break;
            }
            Err(DirReadError::Errno(err)) => return Err(err),
            Err(DirReadError::Oom(_)) => return Err(Errno::NOMEM),
            Err(DirReadError::MalformedRecord) => return Err(Errno::IO),
        };
        if chunk.is_empty() {
            exhausted = true;
            break;
        }
        for raw in chunk {
            let entry = match scan_chunk_entry(
                &ns,
                backend.as_ref(),
                &parent_ctx,
                &parent_obj,
                parent_host_path.as_ref(),
                raw,
            ) {
                Ok(Some(entry)) => entry,
                Ok(None) => continue,
                Err(err) if out_of_descriptors(err) && !entries.is_empty() => break 'scan,
                Err(err) => return Err(err),
            };
            let needed = entry_wire_len(&entry.name);
            if used.saturating_add(needed) > budget_bytes {
                if entries.is_empty() {
                    return Err(Errno::OVERFLOW);
                }
                break 'scan;
            }
            used += needed;
            try_push_vec(&mut entries, entry).map_err(|_| Errno::NOMEM)?;
        }
    }
    verify_scanned_batch(
        &ns,
        backend.as_ref(),
        &parent_fd,
        &parent_obj,
        &parent_before,
        &mut entries,
    )?;
    drop((dir_obj, dir_fd));
    let opened_list_fd = if exhausted {
        if let Some(fd) = opened.take() {
            drop(fd);
            fd_released.notify_waiters();
        }
        None
    } else {
        opened
    };
    Ok(ScanOutcome {
        entries,
        exhausted,
        opened_list_fd,
    })
}

pub(super) async fn scan_host_batch(
    ctx: &OpCtx<'_>,
    namespace: &Arc<Namespace>,
    parent: &ParentDir,
    parent_fd: &Arc<OwnedFd>,
    list_fd: Option<&Arc<OwnedFd>>,
    start_offset: u64,
    budget_bytes: usize,
) -> Result<ScanOutcome, Errno> {
    let fd_released = ctx.plane.accept_gate.released();
    let backend = Arc::clone(&ctx.plane.backend);
    ctx.plane
        .budget
        .open_making_room(|| {
            let args = BlockingScanArgs {
                namespace: Arc::clone(namespace),
                backend: Arc::clone(&backend),
                parent_ctx: parent.context.clone(),
                parent_host_path: parent.host_path.clone(),
                parent_fd: Arc::clone(parent_fd),
                list_fd: list_fd.cloned(),
                start_offset,
                budget_bytes,
                fd_released: Arc::clone(&fd_released),
            };
            move || scan_host_batch_blocking(args)
        })
        .await
}
