use std::os::fd::AsFd;
use std::sync::Arc;

use rustix::fs::{AtFlags, CWD, Mode, RenameFlags};
use rustix::io::Errno;
use voidport_memory::Promise;
use voidport_proto::length::wire_len;
use voidport_proto::message::Request;
use voidport_proto::ops::dir::{
    DirCursor, DirEntryHeader, DirEntryWriter, LinkRequest, LinkResponse, MkdirRequest,
    MkdirResponse, MknodRequest, MknodResponse, ReaddirplusRequest, RenameRequest, RenameResponse,
    RmdirRequest, RmdirResponse, SymlinkRequest, SymlinkResponse, UnlinkRequest, UnlinkResponse,
    rename_flags,
};
use voidport_rules::{GuestIds, Name, RuleChild};

use super::node::entry_of;
use super::{Context, Needed, Reply, Served, name_of};
use crate::data::cache::Unserved;
use crate::data::handle::{DirHandle, ListedDirectory};
use crate::data::node::{Move, Moves, NodeRoom};
use crate::data::session::{
    Admission, HostDirectory, OpenedEntry, ParentDir, PrivilegedView, Resolved, Session, Site,
};
use crate::host::attr::NodeIdentity;
use crate::host::open::{MadeEntry, dup, pin_child, proc_path};
use crate::host::{HostAttr, HostIdentity};
use crate::namespace::Namespace;

mod cursor;

pub use cursor::ListingPosition;

pub fn mkdir(
    context: &Context<'_>,
    request: Request<'_, MkdirRequest>,
    mut room: NodeRoom,
) -> Result<Reply, Unserved> {
    let session = context.session;
    let parent = session.node(request.head().node_id.get())?;
    let name = name_of(request.name())?;
    let mut site = session.site(&parent, &name)?;
    let body = request.body();
    let mode = permissions(body.mode.get(), body.umask.get());
    rustix::fs::mkdirat(
        site.directory.as_fd(),
        site.name.as_bytes(),
        host_permissions(mode),
    )?;
    let resolved = adopt(
        session,
        &mut site,
        &parent,
        &name,
        &Adoption {
            made: MadeEntry::Directory,
            caller: caller(&request),
            mode: Some(mode),
        },
        &mut room,
    )?;
    Ok(context.reply(&MkdirResponse {
        entry: entry_of(&resolved),
    })?)
}

/// Only FIFOs and sockets: a device node is refused with `EPERM` here as well
/// as at the client.
///
/// The host inode is a marker. Once the entry reply has `S_IFIFO`, the guest
/// kernel installs its own pipe operations and no open, read or write for it
/// reaches this server, so two mounts of one host FIFO are two independent
/// pipes.
pub fn mknod(
    context: &Context<'_>,
    request: Request<'_, MknodRequest>,
    mut room: NodeRoom,
) -> Result<Reply, Unserved> {
    let session = context.session;
    let parent = session.node(request.head().node_id.get())?;
    let name = name_of(request.name())?;
    let body = request.body();
    let kind = special_kind(body.mode.get())?;
    let mut site = session.site(&parent, &name)?;
    let mode = permissions(body.mode.get(), body.umask.get());
    // The device number is never passed on: the only kinds served take none.
    rustix::fs::mknodat(
        site.directory.as_fd(),
        site.name.as_bytes(),
        kind.file_type(),
        host_permissions(mode),
        0,
    )?;
    let resolved = adopt(
        session,
        &mut site,
        &parent,
        &name,
        &Adoption {
            made: kind,
            caller: caller(&request),
            mode: Some(mode),
        },
        &mut room,
    )?;
    Ok(context.reply(&MknodResponse {
        entry: entry_of(&resolved),
    })?)
}

/// Device nodes are refused with `EPERM`, and so is every other kind the
/// file-type bits can spell: naming a host device is a privileged decision.
fn special_kind(mode: u32) -> Result<MadeEntry<'static>, Errno> {
    match rustix::fs::FileType::from_raw_mode(mode) {
        rustix::fs::FileType::Fifo => Ok(MadeEntry::Fifo),
        rustix::fs::FileType::Socket => Ok(MadeEntry::Socket),
        _ => Err(Errno::PERM),
    }
}

pub fn unlink(
    context: &Context<'_>,
    request: Request<'_, UnlinkRequest>,
) -> Result<Reply, Unserved> {
    let session = context.session;
    let parent = session.node(request.head().node_id.get())?;
    let name = name_of(request.name())?;
    let mut site = session.site(&parent, &name)?;
    let entry = session.open_entry(&mut site)?;
    session.remove_entry(&site, entry, || {
        rustix::fs::unlinkat(
            site.directory.as_fd(),
            site.name.as_bytes(),
            AtFlags::empty(),
        )
    })?;
    Ok(context.reply(&UnlinkResponse {})?)
}

pub fn rmdir(context: &Context<'_>, request: Request<'_, RmdirRequest>) -> Result<Reply, Unserved> {
    let session = context.session;
    let parent = session.node(request.head().node_id.get())?;
    let name = name_of(request.name())?;
    let mut site = session.site(&parent, &name)?;
    let entry = session.open_entry(&mut site)?;
    session.remove_entry(&site, entry, || {
        rustix::fs::unlinkat(
            site.directory.as_fd(),
            site.name.as_bytes(),
            AtFlags::REMOVEDIR,
        )
    })?;
    Ok(context.reply(&RmdirResponse {})?)
}

/// An evicted node slot is reopened by walking a host path it recorded. Every
/// node of an entry that moved, in every mount and for a directory every node
/// beneath it, is therefore re-pointed by [`Session::rebind`], or its next
/// reopen would fail with `ESTALE` for a move the guest asked for. The entries
/// are identified before the syscall, because afterwards the old names are
/// gone. A target the rename may replace is opened then and identified through
/// that descriptor, which [`Session::remove_entry`] needs. Each entry found is
/// counted into the change of its site ([`Session::count_entry`]), since the
/// rename breaks its delegation.
pub fn rename(
    context: &Context<'_>,
    request: Request<'_, RenameRequest>,
    rekey: Option<Promise>,
) -> Result<Served, Unserved> {
    let session = context.session;
    let source_parent = session.node(request.head().node_id.get())?;
    let target_parent = session.node(request.body().new_parent_node_id.get())?;
    let old = name_of(request.old_name())?;
    let new = name_of(request.new_name())?;
    let mut source = session.site(&source_parent, &old)?;
    let mut target = match session.site(&target_parent, &new) {
        Ok(target) => target,
        Err(unserved) => return Err(source.keep_change_through(unserved)),
    };
    let flags = rename_flags_of(request.body().flags.get());
    let exchange = flags.contains(RenameFlags::EXCHANGE);
    // An exchange leaves its target a name, so the target is only stat'd.
    let (replaced, at_target) = if exchange {
        (None, identity_at(session, &mut target))
    } else {
        let replaced = session.open_entry(&mut target)?;
        let at_target = replaced.as_ref().map(OpenedEntry::identity);
        (replaced, at_target)
    };
    let (moved, at_target, replaced) = match (identity_at(session, &mut source), at_target) {
        // The host leaves both names of one file in place.
        (Some(moving), Some(there)) if moving == there => (None, None, None),
        (moving, there) => (moving, there, replaced),
    };
    let exchanged = at_target.filter(|_| exchange);
    let move_set = match (moved, exchanged) {
        (Some(first), Some(second)) => Some(Moves::exchange(
            renamed(first.host_identity(), &source, &target),
            renamed(second.host_identity(), &target, &source),
        )),
        (Some(moved), None) => Some(Moves::one(renamed(moved.host_identity(), &source, &target))),
        (None, Some(exchanged)) => Some(Moves::one(renamed(
            exchanged.host_identity(),
            &target,
            &source,
        ))),
        (None, None) => None,
    };
    let rekey = match &move_set {
        Some(move_set) => match session.rekey_room(move_set, rekey) {
            Ok(room) => Some(room),
            Err(wanted) => return Ok(Served::NeedsRoom(Needed::Rekey(wanted))),
        },
        None => None,
    };
    let rebind = move_set.map(|move_set| session.rebind(move_set, rekey));
    let host = || {
        session.remove_entry(&target, replaced, || {
            rustix::fs::renameat_with(
                source.directory.as_fd(),
                source.name.as_bytes(),
                target.directory.as_fd(),
                target.name.as_bytes(),
                flags,
            )
        })
    };
    let rebind = if let Some(rebind) = rebind {
        Some(rebind.run_host(host)?)
    } else {
        host()?;
        None
    };
    if let Some(moved) = moved {
        session.move_name(moved, &source, &target);
    }
    if let Some(exchanged) = exchanged {
        session.move_name(exchanged, &target, &source);
    }
    let reply = context.reply(&RenameResponse {})?;
    Ok(match rebind {
        Some(rebind) => Served::Rebinding { rebind, reply },
        None => Served::Reply(reply),
    })
}

/// A renamed directory also moves the namespace paths by which its nodes are
/// keyed.
fn renamed(entry: HostIdentity, from: &Site, to: &Site) -> Move {
    let moved = Move::renamed(entry, from.host_path.clone(), to.host_path.clone());
    if entry.kind.is_directory() {
        moved.with_placements(from.placement(), to.placement())
    } else {
        moved
    }
}

/// The identity of the entry at the name of `site`, counted into the change of
/// the site ([`Session::count_entry`]). `None` where the entry cannot be
/// stat'd: the rename below then fails on the same entry and returns the
/// errno, or the target name is free.
fn identity_at(session: &Session, site: &mut Site) -> Option<NodeIdentity> {
    let identity = HostAttr::of_child(site.directory.as_fd(), &site.name)
        .ok()?
        .node_identity();
    session.count_entry(site, identity);
    Some(identity)
}

/// The link is made from the `/proc/self/fd` entry of the target with
/// `AT_SYMLINK_FOLLOW`, the unprivileged way to link the inode of a descriptor:
/// `AT_EMPTY_PATH` would need `CAP_DAC_READ_SEARCH`. The descriptor of the node
/// is opened `O_PATH | O_NOFOLLOW`, so for a symlink node the flag follows only
/// the `/proc` magic link to that inode, and the second name is the symlink
/// itself.
///
/// The node of the new name is built from a duplicate of the descriptor of the
/// node linked, so a host rename that puts another file at the new name before
/// the reply changes neither the node nor the reply. A hard link changes no
/// ownership and no mode: a chown would change the file under every one of its
/// names.
///
/// [`Session::site`] checks the destination, but the source node must be
/// writable too: linking a read-only node into a read-write directory would let
/// the guest open that inode for writing under the new name.
pub fn link(
    context: &Context<'_>,
    request: Request<'_, LinkRequest>,
    mut room: NodeRoom,
) -> Result<Served, Unserved> {
    let session = context.session;
    let target = session.node(request.body().target_node_id.get())?;
    target.require_writable()?;
    let parent = session.node(request.head().node_id.get())?;
    let name = name_of(request.name())?;
    let target_fd = target
        .descriptor(&session.namespace())?
        .ok_or(Errno::PERM)?;
    let linked_change = session.start_change(target.identity())?;
    let site = match session.site(&parent, &name) {
        Ok(site) => site,
        Err(unserved) => return Err(linked_change.keep_through(unserved)),
    };
    let rebind = target.identity().map(|identity| {
        session.rebind(
            Moves::one(Move::linked(
                identity.host_identity(),
                site.host_path.clone(),
            )),
            None,
        )
    });
    let linked = session
        .descriptor_budget()
        .open_making_room(|| dup(target_fd.as_fd()))?;
    let host = || {
        rustix::fs::linkat(
            CWD,
            proc_path(target_fd.as_fd()).as_str(),
            site.directory.as_fd(),
            site.name.as_bytes(),
            AtFlags::SYMLINK_FOLLOW,
        )
    };
    let rebind = if let Some(rebind) = rebind {
        Some(rebind.run_host(host)?)
    } else {
        host()?;
        None
    };
    let resolved = session.admit_created(&site, &parent, &name, linked, &mut room)?;
    let reply = context.reply(&LinkResponse {
        entry: entry_of(&resolved),
    })?;
    Ok(match rebind {
        Some(rebind) => Served::Rebinding { rebind, reply },
        None => Served::Reply(reply),
    })
}

pub fn symlink(
    context: &Context<'_>,
    request: Request<'_, SymlinkRequest>,
    mut room: NodeRoom,
) -> Result<Reply, Unserved> {
    let session = context.session;
    let parent = session.node(request.head().node_id.get())?;
    let name = name_of(request.name())?;
    let mut site = session.site(&parent, &name)?;
    rustix::fs::symlinkat(
        request.target(),
        site.directory.as_fd(),
        site.name.as_bytes(),
    )?;
    let resolved = adopt(
        session,
        &mut site,
        &parent,
        &name,
        &Adoption {
            made: MadeEntry::Symlink(request.target()),
            caller: caller(&request),
            mode: None,
        },
        &mut room,
    )?;
    Ok(context.reply(&SymlinkResponse {
        entry: entry_of(&resolved),
    })?)
}

/// A reply of a listing that resumes at the position its cursor names: the
/// host entries the rules leave to the host, in the order the host directory
/// gives them, then the rule children in the order of their ids
/// ([`voidport_rules::RuleTable::rule_children`]). Nothing of the listing is
/// kept between requests. The snapshot, the record table and the policy
/// context are taken once for the whole reply, so the privileged bits of an
/// entry cost a map lookup.
#[derive(Debug)]
pub struct Listing {
    directory: Arc<DirHandle>,
    namespace: Arc<Namespace>,
    privileged: PrivilegedView,
    parent: ParentDir,
    from: ListingPosition,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admit {
    Entry(Admitted),
    /// The name is gone, or the rules or the ownership policy now hide it;
    /// nothing was counted.
    Gone,
    /// The entry is still there and does not fit in the room the reply has
    /// left; nothing was counted.
    Unfit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Admitted {
    pub node_id: u64,
    pub len: usize,
}

/// The bytes the entry of `name` takes of the size a listing asks for.
#[must_use]
pub fn entry_len(name: &Name) -> usize {
    size_of::<DirEntryHeader>() + name.as_bytes().len()
}

pub fn listing(
    session: &Session,
    request: &Request<'_, ReaddirplusRequest>,
) -> Result<Listing, Errno> {
    let node = session.directory(request.head().node_id.get())?;
    let handle = request.body().handle.get();
    // The listing must belong to this node: its names are those of the
    // directory it was opened on, and walking it under another node would
    // resolve them in a directory they do not belong to.
    session.handles().owned_by(handle, node.id)?;
    let directory = session.handles().directory(handle)?;
    // A host offset on a handle that reads no host directory is no cursor
    // this server handed out for it.
    let from = ListingPosition::decode(request.body().cookie)
        .filter(|from| {
            directory.listed() == ListedDirectory::HostBacked
                || !matches!(from, ListingPosition::Host(_))
        })
        .ok_or(Errno::INVAL)?;
    let namespace = session.namespace();
    let privileged = session.privileged(&namespace);
    let parent = ParentDir::of(&namespace, &node)?;
    Ok(Listing {
        directory,
        namespace,
        privileged,
        parent,
        from,
    })
}

impl Listing {
    #[must_use]
    pub fn resumes_at(&self) -> ListingPosition {
        self.from
    }

    /// Whether the entries before the rule children come from the host
    /// directory: not where the directory is synthesized, also by a rule
    /// changed since the handle was opened.
    #[must_use]
    pub fn reads_host(&self) -> bool {
        self.directory.listed() == ListedDirectory::HostBacked
            && self.parent.context.backing().is_some()
    }

    /// The host directory the entries before the rule children come from,
    /// opened for this reply alone, `None` where [`Self::reads_host`] is
    /// `false`.
    pub fn open_host_directory(&self, session: &Session) -> Result<Option<HostDirectory>, Errno> {
        if !self.reads_host() {
            return Ok(None);
        }
        session.open_host_directory(&self.namespace, &self.parent)
    }

    /// Whether the rules list `name` among the rule children, so its host
    /// entry is no entry of the listing.
    #[must_use]
    pub fn lists_from_rules(&self, name: &Name) -> bool {
        self.namespace
            .rules()
            .lists_from_rules(&self.parent.context, name)
    }

    /// The rule children the listing has not listed yet, in the order of
    /// their ids.
    #[must_use]
    pub fn rule_children_left(&self) -> &[RuleChild] {
        self.namespace
            .rules()
            .rule_children_after(&self.parent.context, self.from.last_rule_child())
    }

    /// Each entry is an entry reply like any other: it counts a lookup, and the
    /// client balances it with `forget`. Whether the entry is still there is
    /// decided before whether it fits, so an entry that is gone is skipped
    /// whatever its length, and one that does not fit counts nothing. `next`
    /// is the cursor the listing resumes after this entry at.
    ///
    /// An error is the session failing, not the entry vanishing: dropping such
    /// an entry silently would hand the client a short listing with no way to
    /// tell.
    pub fn admit(
        &self,
        session: &Session,
        name: &Name,
        next: DirCursor,
        piece: &mut [u8],
        room: usize,
        nodes: &mut NodeRoom,
    ) -> Result<Admit, Errno> {
        let admitted = session.admit(Admission {
            namespace: &self.namespace,
            privileged: &self.privileged,
            parent: &self.parent,
            name,
            room: nodes,
        });
        let resolved = match admitted {
            Ok(resolved) => resolved,
            Err(Errno::NOENT) => return Ok(Admit::Gone),
            Err(error) => return Err(error),
        };
        let name_bytes = name.as_bytes();
        if entry_len(name) > room {
            session.nodes().forget(resolved.node.id, 1);
            return Ok(Admit::Unfit);
        }
        let encoded = (|| {
            let name_len = wire_len(name_bytes.len()).map_err(|_| Errno::NAMETOOLONG)?;
            let header = DirEntryHeader::new(
                entry_of(&resolved),
                next,
                resolved
                    .kind
                    .dirent_type(resolved.attr.mode.get())
                    .try_into()
                    .map_err(|_| Errno::IO)?,
                name_len,
            );
            let mut stream = DirEntryWriter::new(piece);
            stream
                .push(&header, name_bytes)
                .map_err(|_| Errno::NAMETOOLONG)?;
            Ok(stream.written())
        })();
        match encoded {
            Ok(len) => Ok(Admit::Entry(Admitted {
                node_id: resolved.node.id,
                len,
            })),
            Err(error) => {
                session.nodes().forget(resolved.node.id, 1);
                Err(error)
            }
        }
    }
}

/// The entry is opened by name right after the syscall that made it, because
/// `mkdirat`, `mknodat` and `symlinkat` return no descriptor. Ownership, mode
/// and the record of privileged bits are applied through that descriptor, and
/// only when [`MadeEntry::matches`] shows it refers to the entry made, which
/// is first counted into the change of the site ([`Session::count_entry`]),
/// so no delegation of it is placed while its ownership and mode change.
/// Otherwise nothing is applied, and the reply describes whatever is at the
/// name.
fn adopt(
    session: &Session,
    site: &mut Site,
    parent: &crate::data::node::Node,
    name: &voidport_rules::Name,
    adoption: &Adoption<'_>,
    room: &mut NodeRoom,
) -> Result<Resolved, Errno> {
    let fd = session
        .descriptor_budget()
        .open_making_room(|| pin_child(site.directory.as_fd(), &site.name))?;
    // Everything an operation does to the new entry is done to this descriptor.
    // The descriptor of the node would be a different inode whenever the
    // session already has a node under this name (directory nodes are keyed by
    // namespace path, so a host-side replacement leaves one behind), and the mode
    // a guest asked for would be set on a directory it never changed.
    let found = HostAttr::of(fd.as_fd())?;
    let made_by = rustix::process::geteuid().as_raw();
    if adoption.made.matches(fd.as_fd(), &found, made_by)? {
        session.count_entry(site, found.node_identity());
        session.apply_create_ownership(fd.as_fd(), adoption.caller);
        // `mkdirat` and `mknodat` are both subject to the umask of the server,
        // while the umask of the guest has already been subtracted.
        if let Some(mode) = adoption.mode {
            super::file::apply_mode(fd.as_fd(), mode)?;
            // Before the entry reply is built, because that reply presents the
            // recorded bits.
            super::file::record_created_mode(session, fd.as_fd(), &site.host_path, mode)?;
        }
    } else {
        tracing::debug!(
            name = %site.name,
            expected_type = ?adoption.made.file_type(),
            expected_uid = made_by,
            found_mode = %format_args!("{:o}", found.host_mode()),
            found_uid = found.owner().uid,
            found_links = found.link_count(),
            "the entry at a created name is not the entry made, so its ownership and mode \
             are left as they are"
        );
    }
    session.admit_created(site, parent, name, fd, room)
}

/// For a symlink, the ownership applies to the link itself and never follows to
/// its target.
struct Adoption<'a> {
    made: MadeEntry<'a>,
    caller: GuestIds,
    /// The host takes it less the privileged bits, and the record takes those.
    /// `None` for a symlink.
    mode: Option<u32>,
}

fn caller<M: voidport_proto::message::RequestBody>(request: &Request<'_, M>) -> GuestIds {
    GuestIds::new(request.head().uid.get(), request.head().gid.get())
}

/// The privileged bits are kept, because the record takes its new value from
/// them. [`host_permissions`] is what reaches the host.
pub(super) fn permissions(mode: u32, umask: u32) -> u32 {
    mode & !umask & 0o7777
}

/// The one shared masking rule, the same one a chmod goes through.
pub(super) fn host_permissions(delivered: u32) -> Mode {
    Mode::from_bits_truncate(crate::records::host_mode(delivered))
}

fn rename_flags_of(flags: u32) -> RenameFlags {
    let mut host = RenameFlags::empty();
    if flags & rename_flags::NOREPLACE != 0 {
        host |= RenameFlags::NOREPLACE;
    }
    if flags & rename_flags::EXCHANGE != 0 {
        host |= RenameFlags::EXCHANGE;
    }
    if flags & rename_flags::WHITEOUT != 0 {
        host |= RenameFlags::WHITEOUT;
    }
    host
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::conn::tests::harness::Plane;

    /// The entry a mkdir made did not exist when its site counted the entry
    /// at the name, so its adoption counts it into the change of the site
    /// before changing its ownership and mode, and the count ends with the
    /// site.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_adopted_directory_is_counted_with_the_change_of_its_site() {
        let harness = Plane::start("adopt-counted");
        let (client, serving) = harness.mount().await;
        let session = harness.session();
        let tree = harness.tree(&session).await;
        let name = voidport_rules::Name::new("made").expect("a valid name");
        let mut site = session.site(&tree, &name).expect("a site");
        let mode = permissions(0o750, 0);
        rustix::fs::mkdirat(
            site.directory.as_fd(),
            name.as_bytes(),
            host_permissions(mode),
        )
        .expect("the directory is made");
        let mut room = session.node_room().await;
        let adoption = Adoption {
            made: MadeEntry::Directory,
            caller: GuestIds::new(
                rustix::process::geteuid().as_raw(),
                rustix::process::getegid().as_raw(),
            ),
            mode: Some(mode),
        };
        let resolved = adopt(&session, &mut site, &tree, &name, &adoption, &mut room)
            .expect("the directory is adopted");
        let entry = resolved
            .node
            .identity()
            .expect("the directory is host-backed");
        let leases = harness.plane.leases();

        assert!(leases.written(entry), "the directory made is counted");
        drop(site);
        assert!(!leases.written(entry), "the count ended with the site");
        drop(client);
        serving.await.expect("the connection ends");
    }

    #[test]
    fn a_umask_takes_bits_away_and_never_adds_any() {
        assert_eq!(permissions(0o777, 0o022), 0o755);
        assert_eq!(permissions(0o666, 0o077), 0o600);
        assert_eq!(permissions(0o100_644, 0), 0o644);
    }

    #[test]
    fn a_create_masks_the_privileged_bits_out_of_the_host_mode() {
        assert_eq!(permissions(0o6755, 0), 0o6755);
        assert_eq!(
            host_permissions(permissions(0o6755, 0)),
            Mode::from_bits_truncate(0o755)
        );
        assert_eq!(
            host_permissions(permissions(0o4644, 0o022)),
            Mode::from_bits_truncate(0o644)
        );
        assert_eq!(
            host_permissions(permissions(0o1777, 0)),
            Mode::from_bits_truncate(0o1777)
        );
    }

    #[test]
    fn only_fifos_and_sockets_are_creatable() {
        assert_eq!(special_kind(0o010_644), Ok(MadeEntry::Fifo));
        assert_eq!(special_kind(0o140_644), Ok(MadeEntry::Socket));
        assert_eq!(special_kind(0o020_644), Err(Errno::PERM));
        assert_eq!(special_kind(0o060_644), Err(Errno::PERM));
        assert_eq!(special_kind(0o100_644), Err(Errno::PERM));
        assert_eq!(special_kind(0o040_755), Err(Errno::PERM));
        assert_eq!(special_kind(0o644), Err(Errno::PERM));
    }

    #[test]
    fn rename_flags_map_one_for_one() {
        assert_eq!(rename_flags_of(0), RenameFlags::empty());
        assert_eq!(
            rename_flags_of(rename_flags::NOREPLACE),
            RenameFlags::NOREPLACE
        );
        assert_eq!(
            rename_flags_of(rename_flags::EXCHANGE),
            RenameFlags::EXCHANGE
        );
        assert_eq!(
            rename_flags_of(rename_flags::WHITEOUT),
            RenameFlags::WHITEOUT
        );
    }
}
