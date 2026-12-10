// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::{AsFd as _, OwnedFd};
use std::sync::Arc;

use rustix::fs::OFlags;
use rustix::io::Errno;
use voidport_actor::try_vec_with_capacity;
use voidport_host::HostAttr;
use voidport_host::dir::{read_dir_chunk, seek_dir};
use voidport_host::metadata::XattrMetadataStore;
use voidport_host::open::{out_of_descriptors, pin_child, pin_relative, reopen};
use voidport_linux_limits::LIMITS;
use voidport_proto::frame::FrameWriter;
use voidport_proto::length::wire_len;
use voidport_proto::ops::dir::{
    DirCursor, DirEntryHeader, DirEntryWriter, EntryType, ReaddirplusResponse,
};
use voidport_proto::piece;
use voidport_rules::{
    DirContext, EffectiveMode, HostBacking, Name, NamespacePath, OwnerPresentation, Resolution,
    RuleChildId,
};
use voidport_state::Namespace;
use zerocopy::byteorder::little_endian::U64;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use super::OpCtx;
use super::node::ParentDir;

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
        let pos = bytes.position.get();
        match bytes.part {
            START if pos == 0 => Some(Self::Start),
            HOST => Some(Self::Host(pos)),
            RULE_CHILDREN => Some(Self::RuleChildren(RuleChildId::new(pos))),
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
    let entry_bytes_len = entry_wire_len(name);
    let mut piece_buf = try_vec_with_capacity::<u8>(entry_bytes_len).map_err(|_| Errno::NOMEM)?;
    piece_buf.resize(entry_bytes_len, 0);
    let name_len = wire_len(name.as_bytes().len()).map_err(|_| Errno::OVERFLOW)?;
    let header = DirEntryHeader::new(*entry, next_cookie, file_type, name_len);
    let written = {
        let mut writer = DirEntryWriter::new(&mut piece_buf);
        writer
            .push(&header, name.as_bytes())
            .map_err(|_| Errno::IO)?;
        writer.written()
    };
    let len_prefix = piece::length(written).map_err(|_| Errno::IO)?;
    out.try_reserve(len_prefix.len() + written)
        .map_err(|_| Errno::NOMEM)?;
    out.extend_from_slice(&len_prefix);
    out.extend_from_slice(&piece_buf[..written]);
    Ok(())
}

pub(super) struct ScannedHostEntry {
    pub(super) name: Name,
    pub(super) next_offset: u64,
    pub(super) path: NamespacePath,
    pub(super) backing: HostBacking,
    pub(super) host_path: HostBacking,
    pub(super) mode: EffectiveMode,
    pub(super) fd: OwnedFd,
    pub(super) attr: HostAttr,
    pub(super) vmode: Option<u32>,
}

pub(super) struct ScanOutcome {
    pub(super) entries: Vec<ScannedHostEntry>,
    pub(super) exhausted: bool,
    pub(super) overflowed_first: bool,
}

pub(super) fn entry_wire_len(name: &Name) -> usize {
    size_of::<DirEntryHeader>() + name.as_bytes().len()
}

fn scan_chunk_entry(
    ns: &Namespace,
    parent_ctx: &DirContext,
    parent_fd: &OwnedFd,
    parent_host_path: Option<&HostBacking>,
    raw_name: &[u8],
    d_off: i64,
) -> Result<Option<ScannedHostEntry>, Errno> {
    if raw_name == b"." || raw_name == b".." {
        return Ok(None);
    }
    let Ok(name) = Name::new(raw_name) else {
        return Ok(None);
    };
    if ns.rules().lists_from_rules(parent_ctx, &name) {
        return Ok(None);
    }
    let Resolution::HostBacked { backing, mode } = ns.rules().resolve(parent_ctx, &name) else {
        return Ok(None);
    };
    let use_parent = parent_ctx.backing().is_some_and(|pb| {
        backing.graft() == pb.graft()
            && backing.relative().len() == pb.relative().len() + 1
            && backing.relative().starts_with(pb.relative())
            && backing.relative().last() == Some(&name)
    });
    let pinned = if use_parent {
        pin_child(parent_fd.as_fd(), &name)
    } else {
        let Some(graft) = ns.grafts().graft_of(&backing) else {
            return Ok(None);
        };
        pin_relative(graft, backing.relative())
    };
    let fd = match pinned {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(err) => return Err(err),
    };
    let attr = match HostAttr::of(fd.as_fd()) {
        Ok(a) => a,
        Err(Errno::NOENT) => return Ok(None),
        Err(err) => return Err(err),
    };
    if !matches!(
        ns.ownership().forward(attr.owner()),
        OwnerPresentation::Visible(_)
    ) {
        return Ok(None);
    }
    let vmode = XattrMetadataStore::read_virtual_mode_for(fd.as_fd(), &attr)?;
    let host_path = match (use_parent, parent_host_path) {
        (true, Some(hp)) => hp.child(&name),
        _ => backing.clone(),
    };
    Ok(Some(ScannedHostEntry {
        path: parent_ctx.path().child(&name),
        name,
        next_offset: d_off.cast_unsigned(),
        backing,
        host_path,
        mode,
        fd,
        attr,
        vmode,
    }))
}

pub(super) async fn ensure_dir_list_fd(
    ctx: &OpCtx<'_>,
    handle_id: u64,
    cached: Option<Arc<OwnedFd>>,
    parent_fd: &Arc<OwnedFd>,
) -> Result<Option<Arc<OwnedFd>>, Errno> {
    if let Some(fd) = cached {
        return Ok(Some(fd));
    }
    match ctx
        .plane
        .budget
        .open_making_room(|| {
            let pfd = Arc::clone(parent_fd);
            move || reopen(pfd.as_fd(), OFlags::RDONLY | OFlags::DIRECTORY)
        })
        .await
    {
        Ok(fd) => {
            let fd = Arc::new(fd);
            ctx.session.set_dir_list_fd(handle_id, Arc::clone(&fd));
            Ok(Some(fd))
        }
        Err(Errno::NOENT) => {
            let pfd = Arc::clone(parent_fd);
            let unlinked = ctx
                .plane
                .io_pool
                .spawn(move || HostAttr::of(pfd.as_fd()).is_ok_and(|a| a.has_no_name()))
                .await
                .unwrap_or(false);
            if unlinked {
                Ok(None)
            } else {
                Err(Errno::NOENT)
            }
        }
        Err(err) => Err(err),
    }
}

pub(super) async fn scan_host_batch(
    ctx: &OpCtx<'_>,
    namespace: &Arc<Namespace>,
    parent: &ParentDir,
    parent_fd: Arc<OwnedFd>,
    dir_fd: Arc<OwnedFd>,
    start_offset: u64,
    budget_bytes: usize,
) -> Result<ScanOutcome, Errno> {
    let (ns, parent_ctx, parent_host_path) = (
        Arc::clone(namespace),
        parent.context.clone(),
        parent.host_path.clone(),
    );
    ctx.plane
        .budget
        .open_making_room(|| {
            let (ns, parent_ctx, parent_host_path, parent_fd, dir_fd) = (
                Arc::clone(&ns),
                parent_ctx.clone(),
                parent_host_path.clone(),
                Arc::clone(&parent_fd),
                Arc::clone(&dir_fd),
            );
            move || {
                if seek_dir(dir_fd.as_fd(), start_offset.cast_signed())? < 0 {
                    return Err(Errno::IO);
                }
                let (mut raw_buf, mut entries, mut used, mut exhausted) =
                    (Vec::new(), Vec::new(), 0usize, false);
                loop {
                    let chunk = match read_dir_chunk(dir_fd.as_fd(), &mut raw_buf) {
                        Ok(chunk) => chunk,
                        Err(voidport_host::DirReadError::Errno(Errno::NOENT))
                            if HostAttr::of(dir_fd.as_fd()).is_ok_and(|a| a.has_no_name()) =>
                        {
                            exhausted = true;
                            break;
                        }
                        Err(voidport_host::DirReadError::Errno(e)) => return Err(e),
                        Err(voidport_host::DirReadError::Oom(_)) => return Err(Errno::NOMEM),
                        Err(voidport_host::DirReadError::MalformedRecord) => return Err(Errno::IO),
                    };
                    if chunk.is_empty() {
                        exhausted = true;
                        break;
                    }
                    let mut stopped_early = false;
                    for raw in chunk {
                        let entry = match scan_chunk_entry(
                            &ns,
                            &parent_ctx,
                            &parent_fd,
                            parent_host_path.as_ref(),
                            raw.name,
                            raw.d_off,
                        ) {
                            Ok(Some(entry)) => entry,
                            Ok(None) => continue,
                            Err(err) if out_of_descriptors(err) && !entries.is_empty() => {
                                stopped_early = true;
                                break;
                            }
                            Err(err) => return Err(err),
                        };
                        let needed = entry_wire_len(&entry.name);
                        if used.saturating_add(needed) > budget_bytes {
                            if entries.is_empty() {
                                return Ok(ScanOutcome {
                                    entries,
                                    exhausted: false,
                                    overflowed_first: true,
                                });
                            }
                            stopped_early = true;
                            break;
                        }
                        used += needed;
                        entries.push(entry);
                    }
                    if stopped_early {
                        break;
                    }
                }
                Ok(ScanOutcome {
                    entries,
                    exhausted,
                    overflowed_first: false,
                })
            }
        })
        .await
}
