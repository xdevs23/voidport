// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::{AsFd as _, OwnedFd};
use std::sync::Arc;

use rustix::fs::OFlags;
use rustix::io::Errno;
use voidport_actor::{try_push_vec, try_vec_with_capacity};
use voidport_host::dir::{DirReadError, RawDirEntry, read_dir_chunk, seek_dir};
use voidport_host::metadata::XattrMetadataStore;
use voidport_host::open::{out_of_descriptors, pin_child, pin_relative, reopen};
use voidport_host::{ChildXattrProbe, HostAttr};
use voidport_linux_limits::LIMITS;
use voidport_proto::frame::FrameWriter;
use voidport_proto::length::wire_len;
use voidport_proto::ops::dir::{DirCursor, DirEntryHeader, EntryType, ReaddirplusResponse};
use voidport_proto::piece;
use voidport_rules::{
    DirContext, EffectiveMode, HostBacking, Name, NamespacePath, OwnerPresentation, Resolution,
    RuleChildId,
};
use voidport_state::Namespace;
use zerocopy::byteorder::little_endian::U64;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use super::OpCtx;
use super::node::{ParentDir, is_direct_child_backing};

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
    pub(super) attr: HostAttr,
    pub(super) vmode: Option<u32>,
}

pub(super) type PinnedCold = (OwnedFd, HostAttr, Option<u32>);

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
    parent_ctx: &DirContext,
    parent_fd: &OwnedFd,
    parent_host_path: Option<&HostBacking>,
    child_xattr: ChildXattrProbe,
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
        HostAttr::of_child(parent_fd.as_fd(), &name).map(|a| (None, a))
    } else {
        let Some(graft) = ns.grafts().graft_of(&backing) else {
            return Ok(None);
        };
        pin_relative(graft, backing.relative())
            .and_then(|fd| HostAttr::of(fd.as_fd()).map(|a| (Some(fd), a)))
    };
    let (fd, attr) = match stat_res {
        Ok(pair) => pair,
        Err(Errno::NOENT) => return Ok(None),
        Err(err) => return Err(err),
    };
    if !matches!(
        ns.ownership().forward(attr.owner()),
        OwnerPresentation::Visible(_)
    ) {
        return Ok(None);
    }
    let vmode = match &fd {
        Some(fd) => XattrMetadataStore::read_virtual_mode_for(fd.as_fd(), &attr)?,
        None => XattrMetadataStore::read_virtual_mode_of_child(
            parent_fd.as_fd(),
            name.as_bytes(),
            &attr,
            child_xattr,
        )?,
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
        vmode,
    }))
}

fn verify_unpinned_entries(
    ns: &Namespace,
    parent_fd: &OwnedFd,
    entries: &mut Vec<ScannedHostEntry>,
    dir_changed: bool,
) -> Result<(), Errno> {
    let mut write = 0;
    for read in 0..entries.len() {
        if entries[read].fd.is_none() && (dir_changed || entries[read].vmode.is_some()) {
            let fd = match pin_child(parent_fd.as_fd(), &entries[read].name) {
                Ok(fd) => fd,
                Err(Errno::NOENT) => continue,
                Err(err) => return Err(err),
            };
            let attr = HostAttr::of(fd.as_fd())?;
            if !matches!(
                ns.ownership().forward(attr.owner()),
                OwnerPresentation::Visible(_)
            ) {
                continue;
            }
            let vmode = XattrMetadataStore::read_virtual_mode_for(fd.as_fd(), &attr)?;
            entries[read].attr = attr;
            entries[read].vmode = vmode;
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
    pfd: &OwnedFd,
    names: &[Name],
    partial: bool,
) -> Result<Vec<Option<PinnedCold>>, Errno> {
    let mut out = try_vec_with_capacity(names.len()).map_err(|_| Errno::NOMEM)?;
    for name in names {
        match pin_child(pfd.as_fd(), name).and_then(|fd| {
            let attr = HostAttr::of(fd.as_fd())?;
            let vmode = XattrMetadataStore::read_virtual_mode_for(fd.as_fd(), &attr)?;
            Ok((fd, attr, vmode))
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
    parent_fd: &Arc<OwnedFd>,
    names: Vec<Name>,
) -> Result<Vec<Option<PinnedCold>>, Errno> {
    let names = Arc::new(names);
    match ctx
        .plane
        .budget
        .open_making_room(|| {
            let (pfd, names) = (Arc::clone(parent_fd), Arc::clone(&names));
            move || pin_cold_batch(&pfd, &names, false)
        })
        .await
    {
        Ok(res) => Ok(res),
        Err(err) if out_of_descriptors(err) => {
            let pfd = Arc::clone(parent_fd);
            ctx.plane
                .host_io
                .pool()
                .spawn(move || pin_cold_batch(&pfd, &names, true))
                .await
                .map_err(|_| Errno::IO)?
        }
        Err(err) => Err(err),
    }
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
    let child_xattr = ctx.plane.child_xattr;
    ctx.plane
        .budget
        .open_making_room(|| {
            let (ns, parent_ctx, parent_host_path, parent_fd, list_fd) = (
                Arc::clone(namespace),
                parent.context.clone(),
                parent.host_path.clone(),
                Arc::clone(parent_fd),
                list_fd.cloned(),
            );
            move || {
                let mut opened = None;
                let (dir_fd, freshly_opened) = match list_fd.as_deref() {
                    Some(fd) => (fd, false),
                    None => match reopen(parent_fd.as_fd(), OFlags::RDONLY | OFlags::DIRECTORY) {
                        Ok(fd) => (&*opened.insert(fd), true),
                        Err(Errno::NOENT)
                            if HostAttr::of(parent_fd.as_fd()).is_ok_and(|a| a.has_no_name()) =>
                        {
                            return Ok(ScanOutcome {
                                entries: Vec::new(),
                                exhausted: true,
                                opened_list_fd: None,
                            });
                        }
                        Err(err) => return Err(err),
                    },
                };
                if (!freshly_opened || start_offset != 0)
                    && seek_dir(dir_fd.as_fd(), start_offset.cast_signed())? < 0
                {
                    return Err(Errno::IO);
                }
                let parent_before = HostAttr::of(parent_fd.as_fd())?;
                let (mut raw_buf, mut entries, mut used, mut exhausted) =
                    (Vec::new(), Vec::new(), 0usize, false);
                'scan: loop {
                    let chunk = match read_dir_chunk(dir_fd.as_fd(), &mut raw_buf) {
                        Ok(chunk) => chunk,
                        Err(DirReadError::Errno(Errno::NOENT))
                            if HostAttr::of(dir_fd.as_fd()).is_ok_and(|a| a.has_no_name()) =>
                        {
                            exhausted = true;
                            break;
                        }
                        Err(DirReadError::Errno(e)) => return Err(e),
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
                            &parent_ctx,
                            &parent_fd,
                            parent_host_path.as_ref(),
                            child_xattr,
                            raw,
                        ) {
                            Ok(Some(entry)) => entry,
                            Ok(None) => continue,
                            Err(err) if out_of_descriptors(err) && !entries.is_empty() => {
                                break 'scan;
                            }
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
                if !entries.is_empty() {
                    let parent_after = HostAttr::of(parent_fd.as_fd())?;
                    let dir_changed = parent_before.ctime() != parent_after.ctime()
                        || parent_before.mtime() != parent_after.mtime()
                        || parent_before.size() != parent_after.size();
                    if dir_changed || entries.iter().any(|e| e.fd.is_none() && e.vmode.is_some()) {
                        verify_unpinned_entries(&ns, &parent_fd, &mut entries, dir_changed)?;
                    }
                }
                Ok(ScanOutcome {
                    entries,
                    exhausted,
                    opened_list_fd: opened.filter(|_| !exhausted).map(Arc::new),
                })
            }
        })
        .await
}
