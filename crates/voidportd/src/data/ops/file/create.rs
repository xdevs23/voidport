//! A create makes its host entry and counts the lookup of its node before it
//! opens its handle, and the cache of the file may delay that open. A delayed
//! create is finished from where it waited and never run again: its entry
//! exists by then, so an exclusive create run again would fail with `EEXIST`.

use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;

use rustix::fs::OFlags;
use rustix::io::Errno;
use voidport_memory::Promise;
use voidport_proto::message::Request;
use voidport_proto::ops::file::{CreateRequest, CreateResponse};
use voidport_rules::GuestIds;
use zerocopy::byteorder::little_endian::{U32, U64};

use super::super::node::entry_of;
use super::super::{Context, Reply, dir, name_of};
use super::{apply_mode, handle, open_flags, record_created_mode, reply_flags, writes};
use crate::data::cache::{Postponed, Unserved};
use crate::data::handle::Handle;
use crate::data::node::NodeRoom;
use crate::data::session::{Resolved, Session};
use crate::data::unnamed::NodeFd;
use crate::host::open::{IfExists, Opened, create_or_pin};

#[derive(Debug)]
pub enum Created {
    Answered(Reply),
    /// The cache of the file delays the open of the handle, which
    /// [`finish_create`] makes once the wait has ended.
    Waiting(PendingCreate, Postponed),
}

/// A create whose host entry exists and whose node lookup is counted, and
/// whose handle is not open yet. Dropped unanswered, it forgets that lookup.
#[derive(Debug)]
pub struct PendingCreate {
    lookup: CountedLookup,
    pinned: NodeFd,
    flags: OFlags,
    /// The descriptor the create made the file with, until the cache describes
    /// the file with it. It is kept across the wait because a file made with a
    /// mode that denies its owner cannot be opened again.
    created: Option<OwnedFd>,
}

/// The lookup that admitting the node counted. The guest learns of it only
/// from the reply, so a create that ends before its reply is built forgets it.
#[derive(Debug)]
struct CountedLookup {
    session: Arc<Session>,
    resolved: Resolved,
    replied: bool,
}

impl CountedLookup {
    /// The reply carries the node to the guest, which forgets it in turn.
    fn hand_to_guest(mut self) {
        self.replied = true;
    }
}

impl Drop for CountedLookup {
    fn drop(&mut self) {
        if !self.replied {
            self.session.nodes().forget(self.resolved.node.id, 1);
        }
    }
}

/// The new file is opened read-write whatever the guest asked for, which is the
/// description of it used by the session; the handle reads and writes only as
/// its flags allow.
pub fn create(
    context: &Context<'_>,
    request: Request<'_, CreateRequest>,
    mut room: NodeRoom,
    place: Promise,
    lock_set: Promise,
) -> Result<Created, Unserved> {
    let pending = create_entry(context, request, &mut room)?;
    Ok(open_handle(context, pending, place, lock_set)?)
}

/// The reply presents the attributes the file has now, which the wait may have
/// changed.
pub fn finish_create(
    context: &Context<'_>,
    mut pending: PendingCreate,
    place: Promise,
    lock_set: Promise,
) -> Result<Created, Errno> {
    let resolved = &mut pending.lookup.resolved;
    resolved.attr = context.session.attr(&resolved.node)?;
    open_handle(context, pending, place, lock_set)
}

fn create_entry(
    context: &Context<'_>,
    request: Request<'_, CreateRequest>,
    room: &mut NodeRoom,
) -> Result<PendingCreate, Unserved> {
    let session = context.session;
    let parent = session.node(request.head().node_id.get())?;
    let name = name_of(request.name())?;
    let site = session.site(&parent, &name)?;
    let body = request.body();

    let flags = open_flags(body.flags.get(), session.namespace().direct_io());
    let mode = dir::permissions(body.mode.get(), body.umask.get());
    let if_exists = if OFlags::from_bits_truncate(body.flags.get()).contains(OFlags::EXCL) {
        IfExists::Refuse
    } else {
        IfExists::Open
    };
    // Whether this call created the entry decides who owns it and what its mode
    // is. A create over something that already exists opens it as an open does,
    // without changing its ownership or mode.
    let Opened { pinned, created } = create_or_pin(
        site.directory.as_fd(),
        &site.name,
        dir::host_permissions(mode),
        if_exists,
    )?;
    if let Some(fd) = &created {
        let caller = GuestIds::new(request.head().uid.get(), request.head().gid.get());
        session.apply_create_ownership(fd.as_fd(), caller);
        apply_mode(fd.as_fd(), mode)?;
        // Before the entry reply is built, because that reply presents the
        // recorded bits.
        record_created_mode(session, fd.as_fd(), &site.host_path, mode)?;
    }

    // The node is built from the `O_PATH` descriptor returned by
    // `create_or_pin`, so a rename that puts another file at the name in the
    // meantime changes neither the reply nor the handle.
    let lookup = CountedLookup {
        session: Arc::clone(session),
        resolved: session.admit_created(&site, &parent, &name, pinned, room)?,
        replied: false,
    };
    let node_pin = lookup
        .resolved
        .node
        .descriptor(&session.namespace())?
        .ok_or(Errno::STALE)?;
    if created.is_none() && writes(flags) {
        lookup.resolved.node.require_writable()?;
    }
    Ok(PendingCreate {
        lookup,
        pinned: node_pin,
        flags,
        created,
    })
}

fn open_handle(
    context: &Context<'_>,
    mut pending: PendingCreate,
    mut place: Promise,
    mut lock_set: Promise,
) -> Result<Created, Errno> {
    let session = context.session;
    let opened = handle(
        session,
        &pending.lookup.resolved.node,
        &pending.pinned,
        pending.flags,
        &mut pending.created,
        &mut lock_set,
    );
    let file = match opened {
        Ok(file) => file,
        Err(Unserved::Failed(errno)) => return Err(errno),
        Err(Unserved::Postponed(postponed)) => return Ok(Created::Waiting(pending, postponed)),
    };
    let pages = reply_flags(file.grant());
    // The insert is a separate statement so the lock of the handle table is
    // released with it. Written inside the reply below, the lock would be held
    // for the whole reply expression, and holding the handle table across the
    // node table would give the request path a lock order against
    // `Session::summary`.
    let handle = session.handles().insert(
        &mut place,
        pending.lookup.resolved.node.id,
        Handle::File(Arc::new(file)),
        Some(pending.pinned),
    );
    let reply = context.reply(&CreateResponse {
        entry: entry_of(&pending.lookup.resolved),
        handle: U64::new(handle),
        flags: U32::new(pages),
        reserved: U32::ZERO,
    })?;
    pending.lookup.hand_to_guest();
    Ok(Created::Answered(reply))
}

#[cfg(test)]
mod tests;
