// SPDX-License-Identifier: GPL-2.0

use super::guest::{Endpoint, raw_mount, require_balanced};
use super::server::{
    Behaviour, Flow, Handle, Opened, Rendezvous, Session, SharedFailure, State, Stream, WINDOW_NS,
    error_reply, page, renewed, send, serve_sessions, subscribed,
};
use crate::supervision::{Listener, unix_listener};
use crate::{LIMITS, Result, attr, piece_of, read_reply, response};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, TcpListener};
use std::ops::Range;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use voidport_proto::attr::{Attr, EntryOut};
use voidport_proto::frame::{Frame, FrameWriter};
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::connection::CancelRequest;
use voidport_proto::ops::dir::{MknodRequest, MknodResponse};
use voidport_proto::ops::file::{
    CreateRequest, CreateResponse, FileLock, FlushRequest, FlushResponse, FsyncRequest,
    FsyncResponse, GetlkRequest, GetlkResponse, LockDomain, OpenRequest, OpenResponse, ReadRequest,
    ReadResponse, ReleaseRequest, ReleaseResponse, SetlkRequest, SetlkResponse, WriteRequest,
    WriteResponse, fsync_flags, lock_type, open_flags, read_flags, release_flags, setlk_flags,
};
use voidport_proto::ops::node::{
    ForgetRequest, GetattrRequest, GetattrResponse, LookupRequest, LookupResponse, SetattrRequest,
    SetattrResponse, StatfsResponse, setattr_valid,
};
use voidport_proto::ops::recall::{Grants, Recall, RecalledRequest, RecalledResponse};
use voidport_proto::ops::xattr::GetxattrRequest;
use voidport_proto::piece::Closing;
use zerocopy::byteorder::little_endian::{U32, U64};

pub(super) const MOUNT: &str = "/vfs-writable";
const NAMESPACE: &CStr = c"vfs-writable";
const UNIX_SOCKET: &str = "/vfs-unix/writable.sock";

const ROOT: u64 = 1;
pub(super) const FIRST_FILE: u64 = 2;
/// The handle that the first open of a session returns.
const FIRST_HANDLE: u64 = 1;

const FLUSH: &str = "flush-withheld-";

/// The bytes of file data in each piece of a reply of the peer.
pub(super) const PIECE: usize = 65_536;

/// The bytes a write with `seed` puts at `range` of a file, `seed` 0 being
/// the bytes a file of a case starts with. No page size is a multiple of the
/// period, so bytes placed at the wrong page differ.
pub(super) fn pattern(seed: u8, range: Range<u64>) -> Vec<u8> {
    range
        .map(|offset| ((offset % 251) as u8).wrapping_add(seed))
        .collect()
}

pub(super) fn read_at(file: &File, offset: u64, len: usize) -> Result<Vec<u8>> {
    let mut bytes = vec![0; len];
    let read = file.read_at(&mut bytes, offset)?;
    bytes.truncate(read);
    Ok(bytes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Read {
    pub(super) offset: u64,
    pub(super) size: u32,
    pub(super) ahead: bool,
}

/// The reads of `node` among `received`.
pub(super) fn reads_of(node: u64, received: &[Received]) -> Vec<Read> {
    received
        .iter()
        .filter_map(|request| match *request {
            Received::Read {
                node: target,
                offset,
                size,
                ahead,
            } if target == node => Some(Read {
                offset,
                size,
                ahead,
            }),
            _ => None,
        })
        .collect()
}

pub(super) struct Mapping {
    address: *mut u8,
    len: usize,
}

// SAFETY: the mapping is memory of the process, which every thread of it may
// read, and the object only owns its unmapping, which needs exclusive access.
unsafe impl Sync for Mapping {}

impl Mapping {
    /// A mapping of the first `len` bytes of `file` with `protection` and
    /// `flags`, as `mmap` takes them.
    pub(super) fn new(
        file: &std::fs::File,
        len: usize,
        protection: libc::c_int,
        flags: libc::c_int,
    ) -> std::io::Result<Self> {
        // SAFETY: mmap receives a live descriptor and no fixed address. Its
        // result is checked before access, and this object owns the mapping
        // until munmap.
        let address = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                protection,
                flags,
                file.as_raw_fd(),
                0,
            )
        };
        if address == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self {
            address: address.cast(),
            len,
        })
    }

    /// A shared mapping that a case reads and writes.
    pub(super) fn shared(file: &std::fs::File, len: usize) -> std::io::Result<Self> {
        Self::new(
            file,
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
        )
    }

    /// The bytes of a mapping created with `PROT_READ`.
    pub(super) fn bytes(&self) -> Vec<u8> {
        // SAFETY: the mapping is live and `len` bytes long, and the caller
        // created it readable.
        unsafe { std::slice::from_raw_parts(self.address, self.len) }.to_vec()
    }

    /// The byte at `offset` of a mapping created with `PROT_READ`, read with
    /// one load.
    pub(super) fn byte(&self, offset: usize) -> u8 {
        assert!(offset < self.len);
        // SAFETY: the offset is inside the live mapping, which the caller
        // created readable.
        unsafe { self.address.add(offset).read_volatile() }
    }

    /// Discards the pages the mapping maps, so the next access of each page
    /// faults again, as `MADV_DONTNEED` does.
    pub(super) fn discard(&self) -> std::io::Result<()> {
        // SAFETY: the range is the whole live mapping, whose private pages
        // the process gives up.
        if unsafe { libc::madvise(self.address.cast(), self.len, libc::MADV_DONTNEED) } == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    pub(super) fn store(&self, seed: u8, range: Range<u64>) {
        let bytes = pattern(seed, range.clone());
        assert!(range.end as usize <= self.len);
        // SAFETY: the range is inside the live, writable mapping, and the
        // source is a separate allocation.
        unsafe {
            std::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                self.address.add(range.start as usize),
                bytes.len(),
            )
        };
    }

    /// Copies the byte at `offset` of the mapping into a pipe. A fault that
    /// the module fails ends the copy with `EFAULT`, where a load would raise
    /// `SIGBUS`.
    pub(super) fn copy_byte_at(&self, offset: usize) -> std::io::Result<()> {
        assert!(offset < self.len, "a byte of the mapping");
        let (reader, writer) = std::io::pipe()?;
        // SAFETY: the byte lies inside the live mapping that this object
        // owns, and the kernel reads it on behalf of the call.
        let byte = unsafe { self.address.add(offset) };
        // SAFETY: as above.
        let copied = if unsafe { libc::write(writer.as_raw_fd(), byte.cast(), 1) } == 1 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        };
        // The open reader lets the write fill the pipe instead of failing
        // with `EPIPE`.
        drop(reader);
        copied
    }

    /// Changes the protection of the mapping to `protection`, a value of the
    /// `prot` argument of `mprotect`.
    pub(super) fn protect(&self, protection: libc::c_int) -> std::io::Result<()> {
        // SAFETY: the range is the whole live mapping, and the callers hold no
        // slice of it.
        if unsafe { libc::mprotect(self.address.cast(), self.len, protection) } == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    /// The mapping, moved by `mremap` to a range that this process reserved,
    /// with the pages that the mapping maps.
    pub(super) fn moved(self) -> std::io::Result<Self> {
        // SAFETY: an anonymous mapping at no fixed address changes no memory
        // of the process. Its result is checked before use.
        let reserved = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                self.len,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if reserved == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: the source is the whole live mapping, which no slice
        // borrows, and the target is the range reserved above, which the
        // move replaces.
        let address = unsafe {
            libc::mremap(
                self.address.cast(),
                self.len,
                self.len,
                libc::MREMAP_MAYMOVE | libc::MREMAP_FIXED,
                reserved,
            )
        };
        if address == libc::MAP_FAILED {
            let failure = std::io::Error::last_os_error();
            // SAFETY: the reserved range is live, and nothing else uses it.
            assert_eq!(unsafe { libc::munmap(reserved, self.len) }, 0);
            return Err(failure);
        }
        // The move unmapped the old range, which this object no longer owns.
        let source = std::mem::ManuallyDrop::new(self);
        Ok(Self {
            address: address.cast(),
            len: source.len,
        })
    }

    /// Locks the pages of the mapping in memory, which faults each of them
    /// in first, as `mlock` does.
    pub(super) fn lock(&self) -> std::io::Result<()> {
        // SAFETY: the range is the whole live mapping.
        if unsafe { libc::mlock(self.address.cast(), self.len) } == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    /// Whether a page of the mapped range of the file is in the page cache.
    pub(super) fn cached(&self) -> Result<bool> {
        let page = usize::try_from(page()?)?;
        let mut resident = vec![0; self.len.div_ceil(page)];
        // SAFETY: the range is the whole live mapping, and `resident` has a
        // byte for each of its pages.
        let found = unsafe { libc::mincore(self.address.cast(), self.len, resident.as_mut_ptr()) };
        if found != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(resident.iter().any(|page| page & 1 != 0))
    }

    pub(super) fn sync(&self) -> std::io::Result<()> {
        // SAFETY: the range is the whole live mapping.
        if unsafe { libc::msync(self.address.cast(), self.len, libc::MS_SYNC) } == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: this object owns the live mapping.
        let unmapped = unsafe { libc::munmap(self.address.cast(), self.len) };
        if unmapped != 0 && !std::thread::panicking() {
            panic!("munmap failed: {}", std::io::Error::last_os_error());
        }
    }
}

pub(super) fn path(name: &str) -> String {
    format!("{MOUNT}/{name}")
}

pub(super) struct Held {
    name: Vec<u8>,
    mode: u32,
    content: Vec<u8>,
    mtime: i64,
    /// The flags of the reply to an open of the file, which set how long the
    /// handle caches its pages.
    open_flags: u32,
    /// Whether a getattr reply grants the attributes of the file, and a lookup
    /// reply its name, until the peer recalls them.
    granted: bool,
    /// The bytes of file data in each piece of a reply to a read of the file.
    piece: usize,
    /// Whether the peer records the locks placed on the file and answers a
    /// lock that conflicts with a lock of another holder with `EAGAIN`.
    refuses_conflicts: bool,
}

impl Held {
    pub(super) fn new(name: &str, mode: u32, content: Vec<u8>) -> Self {
        Self {
            name: name.as_bytes().to_vec(),
            mode,
            content,
            mtime: 1,
            open_flags: open_flags::KEEP_CACHE,
            granted: false,
            piece: PIECE,
            refuses_conflicts: false,
        }
    }

    /// The peer records the locks placed on the file, as a server does, and
    /// answers a lock that conflicts with a lock of another holder with
    /// `EAGAIN`. The holder of a `flock(2)` lock is the handle, the holder of
    /// a record lock is the lock owner, and the Release of a handle ends the
    /// locks of both.
    pub(super) fn refusing_conflicts(self) -> Self {
        Self {
            refuses_conflicts: true,
            ..self
        }
    }

    /// The replies to reads of the file carry its bytes in pieces of `len`
    /// bytes.
    pub(super) fn in_pieces(self, len: usize) -> Self {
        Self { piece: len, ..self }
    }

    /// The peer grants the attributes and the name of the file.
    pub(super) fn granted(self) -> Self {
        Self {
            granted: true,
            ..self
        }
    }

    /// The peer opens the file without a lease.
    pub(super) fn uncached(self) -> Self {
        Self {
            open_flags: open_flags::UNCACHED,
            ..self
        }
    }

    /// The peer leases the file for the lifetime of each handle.
    pub(super) fn until_close(self) -> Self {
        Self {
            open_flags: 0,
            ..self
        }
    }

    fn attributes(&self, node: u64) -> Attr {
        let mut value = attr(node, self.content.len() as u64);
        value.mode = U32::new(self.mode);
        value.mtime.sec = self.mtime.into();
        value
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Received {
    Open {
        node: u64,
        flags: u32,
    },
    Read {
        node: u64,
        offset: u64,
        size: u32,
        ahead: bool,
    },
    /// The mount ended the stream of a read of `node` that asked for
    /// read-ahead.
    Cancel {
        node: u64,
    },
    Write {
        node: u64,
        offset: u64,
        len: u32,
    },
    Flush {
        node: u64,
        owner: u64,
    },
    Fsync {
        node: u64,
        datasync: bool,
    },
    Release {
        node: u64,
    },
    Setattr {
        node: u64,
        change: Change,
    },
    Create {
        name: Vec<u8>,
    },
    Forget {
        node: u64,
        count: u64,
    },
    Setlk {
        node: u64,
        handle: u64,
        lock: FileLock,
        wait: bool,
        domain: LockDomain,
    },
    Recalled {
        node: u64,
        recall: u64,
    },
    /// A connection asked to join the session, and the peer delays the reply
    /// to the join ([`Peer::hold_next_join`]).
    JoinHeld,
    /// A connection asked to open a session, and the peer delays the reply to
    /// the hello ([`Peer::hold_next_hello`]).
    HelloHeld,
}

/// The handshakes of a connection whose reply the peer can delay.
#[derive(Clone, Copy)]
enum Handshake {
    /// The hello of a connection that opens a session.
    Hello,
    /// The join of a connection to the session.
    Join,
}

impl Handshake {
    fn held(self) -> Received {
        match self {
            Self::Hello => Received::HelloHeld,
            Self::Join => Received::JoinHeld,
        }
    }
}

/// The handshakes of one kind whose reply the peer delays.
#[derive(Default)]
struct HeldHandshakes {
    /// Whether the peer delays the reply to the next one.
    hold_next: bool,
    /// How many replies the peer delayed, and how many of those went out,
    /// oldest first.
    held: usize,
    released: usize,
}

/// A Release of a handle of `node`, which ends the locks of
/// `unlocks_owner`: the open file description that closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Released {
    pub(super) node: u64,
    /// The lock owner of the request when it carries
    /// [`release_flags::UNLOCK`], and `None` without it.
    pub(super) unlocks_owner: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Change {
    pub(super) valid: u32,
    pub(super) mode: u32,
    pub(super) size: u64,
    pub(super) handle: u64,
    pub(super) atime: i64,
    pub(super) mtime: i64,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Answer {
    Took(u32),
    Failed(i32),
}

/// How the peer answers a read: with the bytes of the file from where the
/// read starts up to `end`, as far as the read asks for them, and then with
/// `closing`.
#[derive(Clone, Copy, Debug)]
pub(super) struct ReadAnswer {
    pub(super) end: u64,
    pub(super) closing: Closing,
}

#[derive(Default)]
struct Log {
    received: Vec<Received>,
    /// Every Release, with the locks it ends, in the order of `received`.
    releases: Vec<Released>,
    seen: usize,
    withheld: Vec<Opcode>,
    /// The connections whose request the peer withholds the reply to, until
    /// that reply is among the withheld ones. The peer decides this before it
    /// records the request, so once no connection is left here, the reply to
    /// every request a case has seen withheld is among them.
    withholding: HashSet<u64>,
    answers: VecDeque<Answer>,
    /// How the peer answers the next reads of a node, by the node, in the
    /// order of the reads.
    read_answers: VecDeque<(u64, ReadAnswer)>,
    stop_at_data: bool,
    stopped: bool,
    /// The window granted by the reply to a renewal, none when it is zero.
    window_ns: u64,
    /// How many renewals the peer answered without a window.
    windowless_renewals: usize,
    /// How many times the mount subscribed, by the session.
    subscriptions: HashMap<u64, usize>,
    /// The bytes of file data in every reply to a read.
    data_bytes: u64,
    /// The node and the byte of the file before which the reply to the next
    /// read of that node that asks for read-ahead stops.
    stream_pause: Option<(u64, u64)>,
    /// The request, keyed as [`Files::ahead`], whose reply stops after its
    /// first bytes, and how many bytes those are.
    stopped_reply: Option<((u64, u64, u64), usize)>,
    /// Whether the reply of a stream stopped, until the case resumes it.
    stream_paused: bool,
    joins: HeldHandshakes,
    hellos: HeldHandshakes,
    /// The connections of each session that completed their handshake and
    /// did not end, by the serial of the session.
    connections: HashMap<u64, usize>,
    /// The serial of the latest session that opened.
    session: u64,
    /// Whether an incoming `Cancel` answers a withheld `Setlk` with `EINTR`.
    cancel_locks: bool,
}

impl Log {
    /// The connections of the latest session that completed their handshake
    /// and did not end.
    fn session_connections(&self) -> usize {
        self.connections
            .get(&self.session)
            .copied()
            .unwrap_or_default()
    }

    fn held(&self, handshake: Handshake) -> &HeldHandshakes {
        match handshake {
            Handshake::Hello => &self.hellos,
            Handshake::Join => &self.joins,
        }
    }

    fn held_mut(&mut self, handshake: Handshake) -> &mut HeldHandshakes {
        match handshake {
            Handshake::Hello => &mut self.hellos,
            Handshake::Join => &mut self.joins,
        }
    }
}

struct Files {
    held: HashMap<u64, Held>,
    next_node: u64,
    handles: HashMap<u64, (u64, u32)>,
    next_handle: u64,
    /// The bytes a writer on the host puts into a file as the peer receives
    /// the reply to a recall, by the node and the recall.
    writes_at_reply: HashMap<(u64, u64), Vec<u8>>,
    /// How many getattrs and lookups the peer received about each node.
    asked: HashMap<u64, usize>,
    /// The node of each read that asked for read-ahead, keyed by the
    /// session, the connection and the request, the three values a cancel
    /// needs.
    ahead: HashMap<(u64, u64, u64), u64>,
    /// The node that a create of each name opens, which a lookup does not
    /// find.
    linked_at_create: HashMap<Vec<u8>, u64>,
    /// The locks placed on the files that answer conflicts with `EAGAIN`.
    locks: Vec<PlacedLock>,
}

/// What a Setlk asks for the range it names.
#[derive(Clone, Copy)]
enum LockChange {
    Place(LockAccess),
    Unlock,
}

impl LockChange {
    fn of(lock_type: u32) -> Result<Self> {
        match lock_type {
            lock_type::READ => Ok(Self::Place(LockAccess::Read)),
            lock_type::WRITE => Ok(Self::Place(LockAccess::Write)),
            lock_type::UNLOCK => Ok(Self::Unlock),
            unknown => Err(format!("a Setlk of the unknown lock type {unknown}").into()),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LockAccess {
    Read,
    Write,
}

/// A lock placed on a file that answers conflicts with `EAGAIN`.
#[derive(Clone, Copy)]
struct PlacedLock {
    node: u64,
    domain: LockDomain,
    /// The handle of a `flock(2)` lock, the lock owner of a record lock.
    holder: u64,
    access: LockAccess,
    start: u64,
    end: u64,
}

impl PlacedLock {
    fn overlaps(&self, node: u64, domain: LockDomain, start: u64, end: u64) -> bool {
        self.node == node && self.domain == domain && self.start <= end && start <= self.end
    }

    /// Whether `self` conflicts with a lock with `access` by another holder.
    fn excludes(&self, access: LockAccess) -> bool {
        access == LockAccess::Write || self.access == LockAccess::Write
    }
}

impl Files {
    fn node_named(&self, name: &[u8]) -> Option<u64> {
        self.held
            .iter()
            .find(|(_, file)| file.name == name)
            .map(|(&node, _)| node)
    }

    fn attributes(&self, node: u64) -> Result<Attr> {
        if node == ROOT {
            let mut root = attr(ROOT, 0);
            root.mode = U32::new(libc::S_IFDIR | 0o755);
            return Ok(root);
        }
        Ok(self.held(node)?.attributes(node))
    }

    /// Records a getattr or a lookup about `node`, and returns what its reply
    /// grants: `grant` where the file is granted, and nothing otherwise.
    fn ask(&mut self, node: u64, grant: Grants) -> U32 {
        *self.asked.entry(node).or_default() += 1;
        let granted = self.held.get(&node).is_some_and(|file| file.granted);
        if granted { grant } else { Grants::NONE }.to_wire()
    }

    fn held(&self, node: u64) -> Result<&Held> {
        self.held
            .get(&node)
            .ok_or_else(|| format!("unknown node {node}").into())
    }

    fn held_mut(&mut self, node: u64) -> Result<&mut Held> {
        self.held
            .get_mut(&node)
            .ok_or_else(|| format!("unknown node {node}").into())
    }

    fn entry(&self, node: u64) -> Result<EntryOut> {
        Ok(EntryOut {
            node_id: U64::new(node),
            generation: U64::new(1),
            attr: self.attributes(node)?,
        })
    }

    fn add(&mut self, file: Held) -> u64 {
        let node = self.next_node;
        self.next_node += 1;
        self.held.insert(node, file);
        node
    }

    fn open(&mut self, node: u64, flags: u32) -> u64 {
        let handle = self.next_handle;
        self.next_handle += 1;
        self.handles.insert(handle, (node, flags));
        handle
    }

    fn handle(&self, handle: u64) -> Result<(u64, u32)> {
        self.handles
            .get(&handle)
            .copied()
            .ok_or_else(|| format!("unknown handle {handle}").into())
    }

    /// Places or ends the lock of `body` on `node`, when the file answers
    /// conflicts with `EAGAIN`. Returns the errno of a conflict.
    fn set_lock(&mut self, node: u64, body: &SetlkRequest) -> Result<Option<i32>> {
        if !self.held(node)?.refuses_conflicts {
            return Ok(None);
        }
        let domain = body.domain();
        let holder = match domain {
            LockDomain::Flock => body.handle.get(),
            LockDomain::Record => body.lock.owner.get(),
        };
        let (start, end) = (body.lock.start.get(), body.lock.end.get());
        let change = LockChange::of(body.lock.lock_type.get())?;
        if let LockChange::Place(access) = change {
            let conflicts = self.locks.iter().any(|placed| {
                placed.overlaps(node, domain, start, end)
                    && placed.holder != holder
                    && placed.excludes(access)
            });
            if conflicts {
                if body.flags.get() & setlk_flags::WAIT != 0 {
                    return Err("a waiting lock conflicts on a file that refuses conflicts".into());
                }
                return Ok(Some(libc::EAGAIN));
            }
        }
        self.locks
            .retain(|placed| placed.holder != holder || !placed.overlaps(node, domain, start, end));
        if let LockChange::Place(access) = change {
            self.locks.push(PlacedLock {
                node,
                domain,
                holder,
                access,
                start,
                end,
            });
        }
        Ok(None)
    }

    /// Ends the locks of the session, and numbers the handles of the next
    /// session from the first again.
    fn end_session(&mut self) {
        self.locks.clear();
        self.next_handle = FIRST_HANDLE;
    }

    /// Ends the record locks of `owner` on `node`, and the `flock(2)` locks
    /// of `handle` when one is given.
    fn end_locks(&mut self, node: u64, owner: Option<u64>, handle: Option<u64>) {
        self.locks.retain(|placed| {
            let holder = match placed.domain {
                LockDomain::Flock => handle,
                LockDomain::Record => owner,
            };
            placed.node != node || holder != Some(placed.holder)
        });
    }

    /// Changes the bytes of `node` as a writer on the host does, with the
    /// size and the modification time the mount saw before.
    fn replace(&mut self, node: u64, content: Vec<u8>) -> Result {
        let file = self.held_mut(node)?;
        assert_eq!(file.content.len(), content.len());
        file.content = content;
        Ok(())
    }
}

/// Connection numbers start again in each session.
struct Subscription {
    session: u64,
    connection: u64,
    handle: Box<dyn Handle>,
}

impl Subscription {
    fn is_on(&self, session: u64, connection: u64) -> bool {
        (self.session, self.connection) == (session, connection)
    }
}

struct Withheld {
    session: u64,
    connection: u64,
    request_id: u64,
    opcode: Opcode,
    node: u64,
    handle: Box<dyn Handle>,
    reply: Vec<u8>,
}

pub(super) struct Peer {
    files: Mutex<Files>,
    log: Rendezvous<Log>,
    flushes: AtomicUsize,
    withheld: Mutex<Vec<Withheld>>,
    serving: OnceLock<Weak<State>>,
    /// The connection the mount subscribed on, until it ends.
    subscription: Mutex<Option<Subscription>>,
    /// Held while a reply on the connection of the subscription or a recall
    /// is written, so the two never mix there.
    sending: Mutex<()>,
    /// How many sessions the peer serves, the last one until the unmount.
    sessions: u64,
    /// The serial of the session the mount is in, and the cut that ends it.
    cut: Mutex<Option<(u64, Box<dyn FnOnce() -> Result + Send>)>>,
}

impl Peer {
    pub(super) fn new(files: Vec<Held>) -> Arc<Self> {
        Self::with_window(files, WINDOW_NS)
    }

    /// A peer that grants a window of `window_ns` to each renewal.
    pub(super) fn with_window(files: Vec<Held>, window_ns: u64) -> Arc<Self> {
        Self::serving(files, window_ns, 1)
    }

    /// A peer that grants a window of `window_ns` to each renewal, and serves
    /// a second session once [`Self::restart`] ended the first.
    pub(super) fn restarting(files: Vec<Held>, window_ns: u64) -> Arc<Self> {
        Self::serving(files, window_ns, 2)
    }

    fn serving(files: Vec<Held>, window_ns: u64, sessions: u64) -> Arc<Self> {
        let mut held = Files {
            held: HashMap::new(),
            next_node: FIRST_FILE,
            handles: HashMap::new(),
            next_handle: FIRST_HANDLE,
            writes_at_reply: HashMap::new(),
            asked: HashMap::new(),
            ahead: HashMap::new(),
            linked_at_create: HashMap::new(),
            locks: Vec::new(),
        };
        for file in files {
            held.add(file);
        }
        Arc::new(Self {
            files: Mutex::new(held),
            log: Rendezvous::new(Log {
                window_ns,
                ..Log::default()
            }),
            flushes: AtomicUsize::new(0),
            withheld: Mutex::default(),
            serving: OnceLock::new(),
            subscription: Mutex::default(),
            sending: Mutex::default(),
            sessions,
            cut: Mutex::default(),
        })
    }

    /// Ends the session of the mount, as a server that restarts does, so the
    /// mount goes on in the next session. The locks of the session end with
    /// the session, and the next session numbers handles from the first
    /// again. A request through a handle of the ended session finds the file
    /// of that handle, unless an open in the next session got the same
    /// number.
    pub(super) fn restart(&self) -> Result {
        match self.cut.lock().unwrap().take() {
            Some((serial, cut)) if serial < self.sessions => {
                self.files.lock().unwrap().end_session();
                cut()
            }
            _ => Err("the peer did not open a later session".into()),
        }
    }

    /// Ends the last session of the mount and stops listening, as a server
    /// that goes away does, so the mount has no session from then on.
    pub(super) fn leave(&self) -> Result {
        match self.cut.lock().unwrap().take() {
            Some((serial, cut)) if serial == self.sessions => cut(),
            _ => Err("the mount is not in the last session of the peer".into()),
        }
    }

    /// Recalls the lease of `node` on the connection the mount subscribed on.
    pub(super) fn recall(&self, node: u64, recall: u64) -> Result {
        self.recall_covering(node, recall, Grants::PAGES)
    }

    /// Recalls what `covers` lists of `node` on the connection the mount
    /// subscribed on.
    pub(super) fn recall_covering(&self, node: u64, recall: u64, covers: Grants) -> Result {
        let mut bytes = [0; 64];
        let notification = Recall {
            node_id: U64::new(node),
            recall: U64::new(recall),
            covers: covers.to_wire(),
            reserved: U32::ZERO,
        };
        let frame = FrameWriter::notification(&mut bytes, &LIMITS, &notification)?.finish()?;
        let _sending = self.sending.lock().unwrap();
        let mut subscription = self.subscription.lock().unwrap();
        let subscription = subscription.as_mut().ok_or("the mount did not subscribe")?;
        subscription.handle.write_all(frame)?;
        Ok(())
    }

    /// Recalls the lease of `node` for a writer on the host, which replaces
    /// the bytes of the file with `content` as the peer receives the reply.
    pub(super) fn recall_for_writer(&self, node: u64, recall: u64, content: Vec<u8>) -> Result {
        self.files
            .lock()
            .unwrap()
            .writes_at_reply
            .insert((node, recall), content);
        self.recall(node, recall)
    }

    /// Ends the connection the mount subscribed on.
    pub(super) fn end_subscription(&self) -> Result {
        let subscription = self.subscription.lock().unwrap().take();
        subscription
            .ok_or("the mount did not subscribe")?
            .handle
            .shut()?;
        Ok(())
    }

    /// Waits until the mount subscribed `count` times in the session
    /// `session`.
    pub(super) fn wait_subscribed(&self, session: u64, count: usize) -> Result {
        self.log.wait(|log| {
            log.subscriptions
                .get(&session)
                .is_some_and(|made| *made >= count)
        })
    }

    /// Answers every later renewal without a window, and waits until the peer
    /// answered one.
    pub(super) fn withdraw_window(&self) -> Result {
        let mut answered = 0;
        self.log.update(|log| {
            log.window_ns = 0;
            answered = log.windowless_renewals;
        });
        self.log.wait(|log| log.windowless_renewals > answered)
    }

    /// Changes the bytes of `node` as a writer on the host does, with the
    /// size and the modification time the mount saw before.
    pub(super) fn replace_content(&self, node: u64, content: Vec<u8>) -> Result {
        self.files.lock().unwrap().replace(node, content)
    }

    pub(super) fn set_permissions(&self, node: u64, permissions: u32) -> Result {
        let mut files = self.files.lock().unwrap();
        let file = files.held_mut(node)?;
        file.mode = (file.mode & libc::S_IFMT) | permissions;
        Ok(())
    }

    pub(super) fn asked_about(&self, node: u64) -> usize {
        self.files
            .lock()
            .unwrap()
            .asked
            .get(&node)
            .copied()
            .unwrap_or(0)
    }

    pub(super) fn withhold(&self, opcodes: &[Opcode]) {
        self.log.update(|log| log.withheld = opcodes.to_vec());
    }

    pub(super) fn cancel_withheld_locks(&self, cancel: bool) {
        self.log.update(|log| log.cancel_locks = cancel);
    }

    /// Delays the reply to the join of the next connection that asks to join
    /// the session, which [`Received::JoinHeld`] records, until
    /// [`Self::release_held_join`]. The request that dialed the connection
    /// waits for the connection meanwhile.
    pub(super) fn hold_next_join(&self) {
        self.log.update(|log| log.joins.hold_next = true);
    }

    /// Sends the reply to the oldest join that the peer delays.
    pub(super) fn release_held_join(&self) {
        self.log.update(|log| log.joins.released += 1);
    }

    /// Delays the reply to the hello of the next connection that asks to open
    /// a session, which [`Received::HelloHeld`] records, until
    /// [`Self::release_held_hello`]. The mount has no session meanwhile.
    pub(super) fn hold_next_hello(&self) {
        self.log.update(|log| log.hellos.hold_next = true);
    }

    /// Sends the reply to the oldest hello that the peer delays.
    pub(super) fn release_held_hello(&self) {
        self.log.update(|log| log.hellos.released += 1);
    }

    /// Sends `reply` to the handshake of a connection of the session `serial`,
    /// once the case released the reply when the peer was asked to delay it.
    fn complete_handshake(
        &self,
        handshake: Handshake,
        serial: u64,
        reply: &[u8],
        stream: &mut dyn Stream,
    ) -> Result<Flow> {
        let mut held = None;
        self.log.update(|log| {
            let handshakes = log.held_mut(handshake);
            if std::mem::take(&mut handshakes.hold_next) {
                handshakes.held += 1;
                held = Some(handshakes.held);
                log.received.push(handshake.held());
            }
        });
        if let Some(held) = held {
            self.log.wait(|log| log.held(handshake).released >= held)?;
        }
        self.log.update(|log| {
            if let Handshake::Hello = handshake {
                log.session = serial;
            }
            *log.connections.entry(serial).or_default() += 1;
        });
        send(stream, reply)
    }

    /// Leaves the cleanup worker of the mount waiting for a connection, with
    /// a record taken. Opens the file `spare` once more than the session has
    /// connections, and closes those opens one at a time while the peer
    /// withholds the reply to each Release. Each withheld reply leaves a
    /// connection busy, until the worker dials a connection for a Release and
    /// the peer delays the reply to that join. The peer goes on withholding
    /// the replies to Releases. Returns the opens of `spare` left open.
    pub(super) fn hold_cleanup_worker(&self, spare: &str) -> Result<Vec<File>> {
        let node = self
            .files
            .lock()
            .unwrap()
            .node_named(spare.as_bytes())
            .ok_or("the peer serves no spare file of that name")?;
        let opens = self.log.read(Log::session_connections) + 1;
        let mut spares = (0..opens)
            .map(|_| File::open(path(spare)))
            .collect::<std::io::Result<Vec<_>>>()?
            .into_iter();
        self.take();
        self.withhold(&[Opcode::Release]);
        self.hold_next_join();
        let release = Received::Release { node };
        for spare in spares.by_ref() {
            drop(spare);
            self.wait(|fresh| fresh.contains(&release) || fresh.contains(&Received::JoinHeld))?;
            if self.take().contains(&Received::JoinHeld) {
                return Ok(spares.collect());
            }
        }
        Err("every Release found a connection, and the cleanup worker dialed none".into())
    }

    pub(super) fn withholds_a_reply(&self) -> bool {
        !self.withheld.lock().unwrap().is_empty()
    }

    pub(super) fn answer_writes(&self, answers: &[Answer]) {
        self.log.update(|log| log.answers.extend(answers));
    }

    /// Answers the next reads of `node` with `answers`, one each, in order.
    pub(super) fn answer_reads(&self, node: u64, answers: &[ReadAnswer]) {
        self.log.update(|log| {
            log.read_answers
                .extend(answers.iter().map(|answer| (node, *answer)));
        });
    }

    pub(super) fn stop_at_data(&self) {
        self.log.update(|log| log.stop_at_data = true);
    }

    pub(super) fn wait_stopped(&self) -> Result {
        self.log.wait(|log| log.stopped)
    }

    pub(super) fn resume(&self) {
        self.log.update(|log| {
            log.stop_at_data = false;
            log.stopped = false;
        });
    }

    pub(super) fn send_withheld(&self) {
        self.send_withheld_and_withhold(&[]);
    }

    pub(super) fn send_withheld_and_withhold(&self, opcodes: &[Opcode]) {
        self.withhold(opcodes);
        let flush = self.flushes.fetch_add(1, Ordering::Relaxed);
        let found = std::fs::metadata(path(&format!("{FLUSH}{flush}")));
        assert_eq!(found.unwrap_err().raw_os_error(), Some(libc::ENOENT));
    }

    /// Sends the withheld replies from the calling thread and withholds no
    /// more, for a case whose caller waits for a reply while it holds the
    /// lock of the directory that the lookup of [`Self::send_withheld`]
    /// waits for.
    pub(super) fn answer_withheld(&self) -> Result {
        self.withhold(&[]);
        self.write_withheld()
    }

    /// Answers the oldest withheld reply and goes on withholding the others
    /// and the replies to come.
    pub(super) fn answer_oldest_withheld(&self) -> Result {
        let (mut connection, reply) = self.take_oldest_withheld()?;
        connection.write_all(&reply)?;
        Ok(())
    }

    /// Takes the oldest withheld reply, and the connection it is owed on,
    /// for the case to send, and goes on withholding the others and the
    /// replies to come.
    pub(super) fn take_oldest_withheld(&self) -> Result<(Box<dyn Handle>, Vec<u8>)> {
        self.log.wait(|log| log.withholding.is_empty())?;
        let mut withheld = self
            .withheld
            .lock()
            .map_err(|_| "a thread of the peer panicked while it withheld a reply")?;
        if withheld.is_empty() {
            return Err("the peer withholds no reply".into());
        }
        let entry = withheld.remove(0);
        Ok((entry.handle, entry.reply))
    }

    fn write_withheld(&self) -> Result {
        for mut entry in self.take_withheld()? {
            entry.handle.write_all(&entry.reply)?;
        }
        Ok(())
    }

    pub(super) fn send_withheld_and_cut(&self) -> Result {
        self.end_withheld(true)
    }

    pub(super) fn cut_withheld(&self) -> Result {
        self.end_withheld(false)
    }

    fn end_withheld(&self, send: bool) -> Result {
        for mut entry in self.take_withheld()? {
            if send {
                entry.handle.write_all(&entry.reply)?;
            }
            entry.handle.shut()?;
        }
        Ok(())
    }

    pub(super) fn wait_retired(&self, count: usize) -> Result {
        let state = self.serving.get().and_then(Weak::upgrade);
        let state = state.ok_or("the peer serves no session")?;
        state.wait_retired(1, count).map(drop)
    }

    pub(super) fn wait(&self, ready: impl Fn(&[Received]) -> bool) -> Result {
        self.log.wait(|log| ready(&log.received[log.seen..]))
    }

    pub(super) fn wait_for(&self, request: &Received) -> Result {
        self.wait(|fresh| fresh.contains(request))
    }

    pub(super) fn take(&self) -> Vec<Received> {
        let mut taken = Vec::new();
        self.log.update(|log| {
            taken = log.received[log.seen..].to_vec();
            log.seen = log.received.len();
        });
        taken
    }

    pub(super) fn received(&self) -> Vec<Received> {
        self.log.read(|log| log.received.clone())
    }

    pub(super) fn releases(&self) -> Vec<Released> {
        self.log.read(|log| log.releases.clone())
    }

    pub(super) fn content(&self, node: u64) -> Vec<u8> {
        self.files.lock().unwrap().held[&node].content.clone()
    }

    pub(super) fn data_bytes(&self) -> u64 {
        self.log.read(|log| log.data_bytes)
    }

    /// Stops the reply to the next read of `node` that asks for read-ahead
    /// before the byte of the file at `at`, and before the length of the
    /// piece that starts there, until [`Self::resume_stream`].
    pub(super) fn pause_stream(&self, node: u64, at: u64) {
        self.log.update(|log| log.stream_pause = Some((node, at)));
    }

    pub(super) fn wait_stream_paused(&self) -> Result {
        self.log.wait(|log| log.stream_paused)
    }

    pub(super) fn resume_stream(&self) {
        self.log.update(|log| log.stream_paused = false);
    }

    /// Links `name` to `node` as a writer on the host does between a lookup
    /// of the mount and its create, so a lookup does not find the name, and
    /// a create of it opens `node`.
    pub(super) fn link_at_create(&self, name: &str, node: u64) {
        self.files
            .lock()
            .unwrap()
            .linked_at_create
            .insert(name.as_bytes().to_vec(), node);
    }

    fn record(&self, request: Received) {
        self.log.update(|log| log.received.push(request));
    }

    /// Records a Release as [`Received::Release`], which a case that waits
    /// for it sees once the locks it ends are recorded too.
    fn record_release(&self, release: Released) {
        self.log.update(|log| {
            log.releases.push(release);
            log.received.push(Received::Release { node: release.node });
        });
    }

    fn take_withheld(&self) -> Result<Vec<Withheld>> {
        self.log.wait(|log| log.withholding.is_empty())?;
        Ok(std::mem::take(&mut *self.withheld.lock().unwrap()))
    }
}

#[derive(Debug)]
struct CutInWrite;

impl std::fmt::Display for CutInWrite {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the connection ended inside the bytes of a write")
    }
}

impl std::error::Error for CutInWrite {}

impl Behaviour for Peer {
    fn namespace(&self) -> &'static [u8] {
        NAMESPACE.to_bytes()
    }

    fn hello(
        &self,
        _state: &State,
        serial: u64,
        reply: &[u8],
        stream: &mut dyn Stream,
    ) -> Result<Flow> {
        self.complete_handshake(Handshake::Hello, serial, reply, stream)
    }

    fn join(
        &self,
        _state: &State,
        serial: u64,
        _id: u64,
        reply: &[u8],
        stream: &mut dyn Stream,
    ) -> Result<Flow> {
        self.complete_handshake(Handshake::Join, serial, reply, stream)
    }

    fn arrived(&self, _state: &State, _serial: u64, frame: &Frame<'_>) -> Result<Flow> {
        if frame.opcode()? == Opcode::Lookup
            && frame
                .request::<LookupRequest>()?
                .name()
                .starts_with(FLUSH.as_bytes())
        {
            self.write_withheld()?;
        }
        Ok(Flow::Next)
    }

    fn reply(
        &self,
        session: &Session,
        frame: &Frame<'_>,
        stream: &mut dyn Stream,
    ) -> Result<Option<Vec<u8>>> {
        let (opcode, connection) = (frame.opcode()?, stream.connection());
        self.log.update(|log| {
            if log.withheld.contains(&opcode) {
                log.withholding.insert(connection);
            }
        });
        reply(self, session.serial(), frame, stream)
    }

    fn deliver(
        &self,
        _state: &State,
        serial: u64,
        frame: &Frame<'_>,
        reply: Vec<u8>,
        stream: &mut dyn Stream,
    ) -> Result<Flow> {
        let connection = stream.connection();
        let request = (serial, connection, frame.request_id());
        let mut stopped = None;
        self.log.update(|log| {
            stopped = log.stopped_reply.take_if(|(key, _)| *key == request);
        });
        if let Some((_, first)) = stopped {
            stream.write_all(&reply[..first])?;
            self.log.update(|log| log.stream_paused = true);
            self.log.wait(|log| !log.stream_paused)?;
            return send(stream, &reply[first..]);
        }
        if !self.log.read(|log| log.withholding.contains(&connection)) {
            // Recalls go out only on the connection of the subscription, so
            // only a reply there waits for a recall to be written whole.
            let subscribed = self
                .subscription
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|subscription| subscription.is_on(serial, connection));
            let _sending = subscribed.then(|| self.sending.lock().unwrap());
            return send(stream, &reply);
        }
        let opcode = frame.opcode()?;
        let node = if opcode == Opcode::Setlk {
            frame.request::<SetlkRequest>()?.head().node_id.get()
        } else {
            0
        };
        self.withheld.lock().unwrap().push(Withheld {
            session: serial,
            connection,
            request_id: frame.request_id(),
            opcode,
            node,
            handle: stream.handle()?,
            reply,
        });
        self.log.update(|log| {
            log.withholding.remove(&connection);
        });
        Ok(Flow::Next)
    }

    /// The mount waits until both ends of a connection are closed, so the
    /// subscription is dropped with its connection.
    fn end(&self, _state: &State, serial: u64, stream: &mut dyn Stream) -> Result {
        self.log.update(|log| {
            if let Some(connections) = log.connections.get_mut(&serial) {
                *connections -= 1;
            }
        });
        let mut subscription = self.subscription.lock().unwrap();
        if subscription
            .as_ref()
            .is_some_and(|subscription| subscription.is_on(serial, stream.connection()))
        {
            *subscription = None;
        }
        Ok(())
    }

    fn severed(&self, error: &(dyn std::error::Error + 'static)) -> bool {
        error.is::<CutInWrite>()
    }
}

fn reply(
    peer: &Peer,
    session: u64,
    frame: &Frame<'_>,
    stream: &mut dyn Stream,
) -> Result<Option<Vec<u8>>> {
    let id = frame.request_id();
    let opcode = frame.opcode()?;
    let mut files = peer.files.lock().unwrap();
    Ok(Some(match opcode {
        Opcode::Getattr => {
            let node = frame.request::<GetattrRequest>()?.head().node_id.get();
            let attr = files.attributes(node)?;
            let reply = GetattrResponse {
                attr,
                grants: files.ask(node, Grants::ATTRIBUTES),
                reserved: U32::ZERO,
            };
            response(id, &reply, &[])?
        }
        Opcode::Statfs => response(id, &StatfsResponse::default(), &[])?,
        // The kernel asks for the capabilities of a file before a change that
        // removes them, and the files of this peer have no extended
        // attributes.
        Opcode::Getxattr => {
            frame.request::<GetxattrRequest>()?;
            error_reply(id, opcode, libc::ENODATA)?
        }
        Opcode::Lookup => {
            let request = frame.request::<LookupRequest>()?;
            assert_eq!(request.head().node_id.get(), ROOT);
            match files.node_named(request.name()) {
                Some(node) => {
                    let entry = files.entry(node)?;
                    let reply = LookupResponse {
                        entry,
                        grants: files.ask(node, Grants::NAMES),
                        flags: U32::ZERO,
                    };
                    response(id, &reply, &[])?
                }
                None => error_reply(id, opcode, libc::ENOENT)?,
            }
        }
        Opcode::Open => {
            let request = frame.request::<OpenRequest>()?;
            let (node, flags) = (request.head().node_id.get(), request.body().flags.get());
            if flags & libc::O_TRUNC as u32 != 0 {
                files.held_mut(node)?.content.clear();
            }
            let handle = files.open(node, flags);
            peer.record(Received::Open { node, flags });
            let open = OpenResponse {
                handle: U64::new(handle),
                flags: U32::new(files.held(node)?.open_flags),
                reserved: U32::ZERO,
            };
            response(id, &open, &[])?
        }
        Opcode::Create => {
            let request = frame.request::<CreateRequest>()?;
            assert_eq!(request.head().node_id.get(), ROOT);
            let body = request.body();
            let node = match files.linked_at_create.remove(request.name()) {
                Some(node) => {
                    if body.flags.get() & libc::O_TRUNC as u32 != 0 {
                        files.held_mut(node)?.content.clear();
                    }
                    node
                }
                None => {
                    let mode = libc::S_IFREG | (body.mode.get() & !body.umask.get() & 0o7777);
                    files.add(Held::new(
                        std::str::from_utf8(request.name())?,
                        mode,
                        vec![],
                    ))
                }
            };
            let handle = files.open(node, body.flags.get());
            peer.record(Received::Create {
                name: request.name().to_vec(),
            });
            let created = CreateResponse {
                entry: files.entry(node)?,
                handle: U64::new(handle),
                flags: U32::new(open_flags::KEEP_CACHE),
                reserved: U32::ZERO,
            };
            response(id, &created, &[])?
        }
        Opcode::Mknod => {
            let request = frame.request::<MknodRequest>()?;
            let body = request.body();
            let mode = body.mode.get() & !(body.umask.get() & 0o7777);
            let node = files.add(Held::new(
                std::str::from_utf8(request.name())?,
                mode,
                vec![],
            ));
            let entry = files.entry(node)?;
            response(id, &MknodResponse { entry }, &[])?
        }
        Opcode::Read => {
            let body = *frame.request::<ReadRequest>()?.body();
            let (node, _) = files.handle(body.handle.get())?;
            let (offset, size) = (body.offset.get(), body.size.get());
            let ahead = body.flags.get() & read_flags::AHEAD != 0;
            peer.record(Received::Read {
                node,
                offset,
                size,
                ahead,
            });
            let file = files.held(node)?;
            let content = &file.content;
            let start = usize::try_from(offset)?.min(content.len());
            // As the server does, a read of a leased file that asks for
            // read-ahead goes on to the end of the file.
            let end = if ahead && file.open_flags & open_flags::UNCACHED == 0 {
                content.len()
            } else {
                (start + size as usize).min(content.len())
            };
            let mut answer = None;
            peer.log.update(|log| {
                answer = log
                    .read_answers
                    .iter()
                    .position(|(answered, _)| *answered == node)
                    .and_then(|at| log.read_answers.remove(at));
            });
            let (end, closing) = match answer {
                Some((_, answer)) => (
                    usize::try_from(answer.end)?.clamp(start, end),
                    answer.closing,
                ),
                None => (end, Closing::done(end == content.len())),
            };
            let piece = file.piece;
            let pieces: Vec<&[u8]> = content[start..end].chunks(piece).collect();
            let reply = read_reply(id, &pieces, closing.status, closing.exhausted)?;
            let request = (session, stream.connection(), id);
            let mut stopped = None;
            peer.log.update(|log| {
                log.data_bytes += (end - start) as u64;
                stopped = log
                    .stream_pause
                    .take_if(|(paused, _)| ahead && *paused == node);
            });
            if let Some((_, at)) = stopped {
                let before = content
                    .get(start..usize::try_from(at)?)
                    .ok_or("a stream stops outside its reply")?;
                let pieces: usize = before.chunks(piece).map(|part| piece_of(part).len()).sum();
                let first = response(id, &ReadResponse, &[])?.len() + pieces;
                peer.log
                    .update(|log| log.stopped_reply = Some((request, first)));
            }
            if ahead {
                files.ahead.insert(request, node);
            }
            reply
        }
        Opcode::Cancel => {
            let request = frame.request::<CancelRequest>()?.body().request_id.get();
            if let Some(node) = files.ahead.remove(&(session, stream.connection(), request)) {
                peer.record(Received::Cancel { node });
                return Ok(None);
            }
            drop(files);
            let cancel_locks = peer.log.read(|log| log.cancel_locks);
            let mut withheld = peer.withheld.lock().unwrap();
            if let Some(index) = withheld.iter().position(|entry| {
                entry.session == session
                    && entry.connection == stream.connection()
                    && entry.request_id == request
            }) {
                let node = withheld[index].node;
                let opcode = withheld[index].opcode;
                if cancel_locks && opcode == Opcode::Setlk {
                    let mut cancelled = withheld.remove(index);
                    drop(withheld);
                    let reply = error_reply(request, opcode, libc::EINTR)?;
                    cancelled.handle.write_all(&reply)?;
                } else {
                    drop(withheld);
                }
                if node != 0 {
                    peer.record(Received::Cancel { node });
                }
            }
            return Ok(None);
        }
        Opcode::Write => {
            let body = *frame.request::<WriteRequest>()?.body();
            let (node, flags) = files.handle(body.handle.get())?;
            let (offset, len) = (body.offset.get(), body.data_len.get());
            peer.record(Received::Write { node, offset, len });
            let mut stopped = false;
            peer.log.update(|log| {
                stopped = log.stop_at_data;
                log.stopped = stopped;
            });
            if stopped {
                drop(files);
                peer.log.wait(|log| !log.stopped)?;
                files = peer.files.lock().unwrap();
            }
            let mut data = vec![0; len as usize];
            stream.read_exact(&mut data).map_err(
                |error| -> Box<dyn std::error::Error + Send + Sync> {
                    match error.kind() {
                        ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset => {
                            Box::new(CutInWrite)
                        }
                        _ => Box::new(error),
                    }
                },
            )?;
            let mut answer = None;
            peer.log.update(|log| answer = log.answers.pop_front());
            let took = match answer.unwrap_or(Answer::Took(len)) {
                Answer::Took(took) => took,
                Answer::Failed(errno) => return Ok(Some(error_reply(id, opcode, errno)?)),
            };
            let file = files.held_mut(node)?;
            let at = if flags & libc::O_APPEND as u32 != 0 {
                file.content.len()
            } else {
                usize::try_from(offset)?
            };
            let end = at + took as usize;
            if file.content.len() < end {
                file.content.resize(end, 0);
            }
            file.content[at..end].copy_from_slice(&data[..took as usize]);
            file.mtime += 1;
            response(
                id,
                &WriteResponse {
                    written: U32::new(took),
                },
                &[],
            )?
        }
        Opcode::Setattr => {
            let request = frame.request::<SetattrRequest>()?;
            let (node, body) = (request.head().node_id.get(), *request.body());
            let change = Change {
                valid: body.valid.get(),
                mode: body.mode.get(),
                size: body.size.get(),
                handle: body.handle.get(),
                atime: body.atime.sec.get(),
                mtime: body.mtime.sec.get(),
            };
            peer.record(Received::Setattr { node, change });
            let file = files.held_mut(node)?;
            if change.valid & setattr_valid::MODE != 0 {
                file.mode = (file.mode & libc::S_IFMT) | (change.mode & 0o7777);
            }
            if change.valid & setattr_valid::SIZE != 0 {
                file.content.resize(usize::try_from(change.size)?, 0);
            }
            if change.valid & setattr_valid::MTIME != 0 {
                file.mtime = change.mtime;
            }
            let attr = file.attributes(node);
            response(id, &SetattrResponse { attr }, &[])?
        }
        Opcode::Flush => {
            let body = *frame.request::<FlushRequest>()?.body();
            let (node, _) = files.handle(body.handle.get())?;
            let owner = body.lock_owner.get();
            files.end_locks(node, Some(owner), None);
            peer.record(Received::Flush { node, owner });
            response(id, &FlushResponse {}, &[])?
        }
        Opcode::Fsync => {
            let body = *frame.request::<FsyncRequest>()?.body();
            let (node, _) = files.handle(body.handle.get())?;
            let datasync = body.flags.get() & fsync_flags::DATASYNC != 0;
            peer.record(Received::Fsync { node, datasync });
            response(id, &FsyncResponse {}, &[])?
        }
        Opcode::Getlk => {
            let body = *frame.request::<GetlkRequest>()?.body();
            files.handle(body.handle.get())?;
            let mut lock = body.lock;
            lock.lock_type = U32::new(lock_type::UNLOCK);
            response(id, &GetlkResponse { lock }, &[])?
        }
        Opcode::Setlk => {
            let request = frame.request::<SetlkRequest>()?;
            let (node, body) = (request.head().node_id.get(), *request.body());
            peer.record(Received::Setlk {
                node,
                handle: body.handle.get(),
                lock: body.lock,
                wait: body.flags.get() & setlk_flags::WAIT != 0,
                domain: body.domain(),
            });
            match files.set_lock(node, &body)? {
                Some(errno) => error_reply(id, opcode, errno)?,
                None => response(id, &SetlkResponse {}, &[])?,
            }
        }
        Opcode::Release => {
            let body = *frame.request::<ReleaseRequest>()?.body();
            let (node, _) = files
                .handles
                .remove(&body.handle.get())
                .ok_or("a release of an unknown handle")?;
            let unlocks = body.release_flags.get() & release_flags::UNLOCK != 0;
            files.end_locks(
                node,
                unlocks.then_some(body.lock_owner.get()),
                Some(body.handle.get()),
            );
            peer.record_release(Released {
                node,
                unlocks_owner: unlocks.then_some(body.lock_owner.get()),
            });
            response(id, &ReleaseResponse {}, &[])?
        }
        Opcode::Forget => {
            let request = frame.request::<ForgetRequest>()?;
            peer.record(Received::Forget {
                node: request.head().node_id.get(),
                count: request.body().nlookup.get(),
            });
            return Ok(None);
        }
        Opcode::Subscribe => {
            let reply = subscribed(id, frame)?;
            *peer.subscription.lock().unwrap() = Some(Subscription {
                session,
                connection: stream.connection(),
                handle: stream.handle()?,
            });
            peer.log
                .update(|log| *log.subscriptions.entry(session).or_default() += 1);
            reply
        }
        Opcode::Renew => {
            let window_ns = peer.log.read(|log| log.window_ns);
            let reply = renewed(id, frame, window_ns)?;
            if window_ns == 0 {
                peer.log.update(|log| log.windowless_renewals += 1);
            }
            reply
        }
        Opcode::Recalled => {
            let request = frame.request::<RecalledRequest>()?;
            let (node, recall) = (request.head().node_id.get(), request.body().recall.get());
            if let Some(content) = files.writes_at_reply.remove(&(node, recall)) {
                files.replace(node, content)?;
            }
            peer.record(Received::Recalled { node, recall });
            let answered = RecalledResponse {
                reserved: U32::ZERO,
            };
            response(id, &answered, &[])?
        }
        opcode => return Err(format!("unexpected writable peer opcode {opcode:?}").into()),
    }))
}

/// How the mount connects to the peer.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Transport {
    Tcp,
    Unix,
}

pub(super) fn mount(peer: &Arc<Peer>, options: &str) -> Result<std::thread::JoinHandle<Result>> {
    mount_over(peer, Transport::Tcp, options)
}

pub(super) fn mount_over(
    peer: &Arc<Peer>,
    transport: Transport,
    options: &str,
) -> Result<std::thread::JoinHandle<Result>> {
    match transport {
        Transport::Tcp => mount_on(peer, TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?, options),
        Transport::Unix => mount_on(peer, unix_listener(UNIX_SOCKET)?, options),
    }
}

fn mount_on<L: Listener + Endpoint>(
    peer: &Arc<Peer>,
    listener: L,
    options: &str,
) -> Result<std::thread::JoinHandle<Result>> {
    let endpoint = listener.endpoint_options()?;
    let state = Arc::new(State::with(peer.clone()));
    peer.serving
        .set(Arc::downgrade(&state))
        .map_err(|_| "the peer is mounted already")?;
    let serving = peer.clone();
    let session = std::thread::spawn(move || -> Result {
        let keep = |opened: Opened<L::Stream>| -> Result {
            let serial = opened.serial();
            *serving.cut.lock().unwrap() = Some((serial, Box::new(opened.into_cut())));
            Ok(())
        };
        let served = serve_sessions(&listener, serving.sessions, &state, keep, &|_| {})
            .map_err(SharedFailure::from);
        // A wait for an event fails once no session can bring it.
        match &served {
            Ok(()) => serving.log.end(),
            Err(failure) => serving.log.fail(failure.clone()),
        }
        served?;
        if !serving.withheld.lock().unwrap().is_empty() {
            return Err("withheld replies were never sent".into());
        }
        Ok(())
    });
    std::fs::create_dir_all(MOUNT)?;
    let options = CString::new(format!("{endpoint},{options}"))?;
    let target = CString::new(MOUNT)?;
    if raw_mount(NAMESPACE, &target, &options, 0) != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(session)
}

pub(super) fn remount(read_only: bool) -> std::io::Result<()> {
    let target = CString::new(MOUNT)?;
    let flags = libc::MS_REMOUNT | if read_only { libc::MS_RDONLY } else { 0 };
    if raw_mount(NAMESPACE, &target, c"", flags) == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

pub(super) fn unmount(session: std::thread::JoinHandle<Result>) -> Result {
    let target = CString::new(MOUNT)?;
    assert_eq!(
        unsafe { libc::umount(target.as_ptr()) },
        0,
        "{}",
        std::io::Error::last_os_error()
    );
    session.join().map_err(|_| "the writable peer panicked")??;
    require_balanced()
}
