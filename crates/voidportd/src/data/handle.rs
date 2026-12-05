//! Locks belong to the file, not to the handle: a POSIX record lock belongs to
//! its process for the whole file, whichever descriptor placed it, so a file
//! handle joins the lock set of the session for its file
//! ([`crate::data::locks`]), and a directory handle joins it for its
//! `flock(2)` locks, or has a set of its own on a directory the namespace
//! synthesizes. The handle decides whether a request through it may place
//! a record lock of its kind, from the access it was opened with.
//!
//! The listing a guest walks is materialized at opendir, so a readdirplus
//! cookie indexes into one stable vector, and cookie 0 rewinds.

use std::collections::HashMap;
use std::collections::hash_map::Entry as Slot;
use std::sync::Arc;

use rustix::fs::OFlags;
use rustix::io::{Errno, ReadWriteFlags};
use voidport_memory::{Attempt, Memory, Places, Promise, Refused, Room as _, Spare};
use voidport_proto::ops::file::ReadInto;
use voidport_rules::Name;

use crate::data::cache::{Grant, Unserved};
use crate::data::ids::IdSpace;
use crate::data::locks::{FileFlocks, FileLocks, LockAccess, Membership};
use crate::data::unnamed::NodeFd;
use crate::host::lock::LockKind;
use crate::host::{Description, Io, Transfer};

/// The listing contains only names. The file referred to by each name, and its
/// attributes, are resolved when the entry is sent, because the guest kernel
/// binds the name to the node in the entry.
#[derive(Debug)]
pub struct DirListing {
    entries: Vec<Name>,
}

impl DirListing {
    #[must_use]
    pub fn new(entries: Vec<Name>) -> Self {
        Self { entries }
    }

    /// Cookie 0 is the start of the listing, and entry `i` hands out cookie
    /// `i + 1`.
    #[must_use]
    pub fn starting_at(&self, cookie: u64) -> &[Name] {
        let start = usize::try_from(cookie).unwrap_or(usize::MAX);
        self.entries.get(start..).unwrap_or_default()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[derive(Debug)]
pub struct FileHandle {
    backing: Backing,
    locks: Membership,
    access: LockAccess,
    /// A description shared with other handles does not include the `O_APPEND`,
    /// `O_SYNC` and `O_DSYNC` this handle was opened with.
    write_flags: ReadWriteFlags,
}

/// How it moves its bytes is set once, from one `statx` and the flags the
/// handle was opened with, so a posture changed afterwards does not affect it.
#[derive(Debug)]
pub enum Backing {
    Session(Grant),
    Own(Io),
}

impl FileHandle {
    #[must_use]
    pub fn new(backing: Backing, locks: Membership, flags: OFlags) -> Self {
        let mut write_flags = ReadWriteFlags::empty();
        if flags.contains(OFlags::APPEND) {
            write_flags |= ReadWriteFlags::APPEND;
        }
        if flags.contains(OFlags::SYNC) {
            write_flags |= ReadWriteFlags::SYNC;
        } else if flags.contains(OFlags::DSYNC) {
            write_flags |= ReadWriteFlags::DSYNC;
        }
        Self {
            backing,
            locks,
            access: LockAccess::of(flags),
            write_flags,
        }
    }

    #[must_use]
    pub fn grant(&self) -> Option<&Grant> {
        match &self.backing {
            Backing::Session(grant) => Some(grant),
            Backing::Own(_) => None,
        }
    }

    pub fn io(&self) -> Result<Io, Unserved> {
        match &self.backing {
            Backing::Session(grant) => grant.io(),
            Backing::Own(io) => Ok(io.clone()),
        }
    }

    /// The description the locks placed through this handle go on, which never
    /// waits for the lease ([`Grant::lock_description`]).
    pub fn lock_description(&self) -> Result<Arc<Description>, Unserved> {
        match &self.backing {
            Backing::Session(grant) => grant.lock_description(),
            Backing::Own(io) => Ok(Arc::clone(io.description())),
        }
    }

    #[must_use]
    pub fn transfer(&self) -> Transfer {
        match &self.backing {
            Backing::Session(grant) => grant.transfer(),
            Backing::Own(io) => io.transfer(),
        }
    }

    /// A read may go on past its size only under a lease of the session.
    #[must_use]
    pub fn reads_ahead(&self) -> bool {
        self.grant().is_some_and(Grant::reads_ahead)
    }

    /// Returns once a read may no longer go on past its size.
    pub async fn stops_reading_ahead(&self) {
        if let Some(grant) = self.grant() {
            grant.stops_reading_ahead().await;
        }
    }

    pub fn reading(&self, into: ReadInto) -> Result<Io, Unserved> {
        self.permits(LockKind::Read)?;
        match (&self.backing, into) {
            (Backing::Session(grant), ReadInto::PageCache) => grant.filling(),
            (Backing::Session(grant), ReadInto::Caller) => grant.io(),
            (Backing::Own(io), _) => Ok(io.clone()),
        }
    }

    pub fn writing(&self) -> Result<Io, Unserved> {
        self.permits(LockKind::Write)?;
        self.io()
    }

    /// The description a range of the file is mapped into the window of the
    /// guest from, which only a lease of the session covers ([`Grant::window`]).
    /// A handle of its own has none.
    pub fn mapping(&self) -> Result<Io, Unserved> {
        match &self.backing {
            Backing::Session(grant) => grant.window(),
            Backing::Own(_) => Err(Errno::NODEV.into()),
        }
    }

    #[must_use]
    pub fn write_flags(&self) -> ReadWriteFlags {
        self.write_flags
    }

    #[must_use]
    pub fn appends(&self) -> bool {
        self.write_flags.contains(ReadWriteFlags::APPEND)
    }

    #[must_use]
    pub fn locks(&self) -> &Arc<FileLocks> {
        self.locks.locks()
    }

    #[must_use]
    pub fn flocks(&self) -> &Arc<FileFlocks> {
        self.locks.flocks()
    }

    #[must_use]
    pub fn access(&self) -> LockAccess {
        self.access
    }

    /// The kernel refuses a read lock through a descriptor not open for reading
    /// and a write lock through one not open for writing, with `EBADF`. The
    /// description the lock is placed on is shared with the other handles on the
    /// file, so the handle decides which kinds this request may take.
    pub fn permits(&self, kind: LockKind) -> Result<(), Errno> {
        self.access.permits(kind).then_some(()).ok_or(Errno::BADF)
    }
}

/// A directory has no record locks, only `flock(2)` locks.
#[derive(Debug)]
pub struct DirHandle {
    listing: Arc<DirListing>,
    flocks: DirectoryFlocks,
}

/// Where the `flock(2)` locks of a directory handle are.
#[derive(Debug)]
pub enum DirectoryFlocks {
    /// In the set of the host directory, in the lock sets of the session.
    Host(Membership),
    /// In the set of the handle, of a directory the namespace synthesizes,
    /// which places its lock where every session of the server meets it
    /// ([`crate::data::locks::SynthesizedFlocks`]).
    Synthesized(Arc<FileFlocks>),
}

impl DirHandle {
    #[must_use]
    pub fn new(listing: DirListing, flocks: DirectoryFlocks) -> Self {
        Self {
            listing: Arc::new(listing),
            flocks,
        }
    }

    #[must_use]
    pub fn flocks(&self) -> &Arc<FileFlocks> {
        match &self.flocks {
            DirectoryFlocks::Host(membership) => membership.flocks(),
            DirectoryFlocks::Synthesized(flocks) => flocks,
        }
    }
}

#[derive(Clone, Debug)]
pub enum Handle {
    File(Arc<FileHandle>),
    Directory(Arc<DirHandle>),
}

impl Handle {
    #[must_use]
    pub fn flocks(&self) -> &Arc<FileFlocks> {
        match self {
            Self::File(file) => file.flocks(),
            Self::Directory(directory) => directory.flocks(),
        }
    }

    /// Ends the locks of the open file description that this handle, `id`,
    /// is for, as its release does: its `flock(2)` lock, which nothing could
    /// unlock once the handle is gone, and the record locks of `lock_owner`
    /// when the release names it.
    pub fn release_locks(&self, id: u64, lock_owner: Option<u64>) {
        if let (Self::File(file), Some(owner)) = (self, lock_owner) {
            file.locks().release_holder(owner);
        }
        self.flocks().release_holder(id);
    }
}

#[derive(Debug)]
pub struct HandleTable {
    handles: HashMap<u64, Entry>,
    ids: IdSpace,
    /// The room the map has for handles not opened yet, which a
    /// [`HandleRoom`] is promised.
    spare: Spare,
}

#[derive(Clone, Debug)]
struct Entry {
    node_id: u64,
    handle: Handle,
    /// The path descriptor of the node exists for as long as the handle is
    /// open. A node evicted by the budget then returns it to the cache, and an
    /// open file whose names are all gone still has its attributes. The page
    /// cache of a regular file has a reference to the descriptor for its own
    /// use, and a file of any other kind has no page cache, so every kind of
    /// handle needs this reference. `None` for a directory whose listing came
    /// from no descriptor of the node.
    _node_descriptor: Option<NodeFd>,
}

impl HandleTable {
    #[must_use]
    pub fn new(ids: IdSpace, memory: &Arc<Memory>) -> Self {
        Self {
            handles: HashMap::new(),
            ids,
            spare: Spare::new(memory),
        }
    }

    /// Hands out the free places of the table without its lock.
    #[must_use]
    pub fn places(&self) -> Places {
        self.spare.places()
    }

    /// A place for a handle not opened yet, with room in the map.
    ///
    /// # Errors
    ///
    /// [`Refused`] when the host fails to allocate the room.
    pub fn promise(&mut self, attempt: &Attempt<'_>) -> Result<Promise, Refused> {
        let Self { handles, spare, .. } = self;
        spare.promise(attempt, 1, |attempt, places| {
            attempt.reserve(handles, places)?;
            Ok(handles.spare())
        })
    }

    /// The table has no size limit: an open handle costs a descriptor, and the
    /// host limits how many the process may have.
    ///
    /// The handle spends a place of `room`. An open runs on a pool thread under
    /// the table lock, where it cannot wait for memory, and after host calls it
    /// cannot undo, so its place is reserved before.
    ///
    /// # Panics
    ///
    /// When every place of `room` is spent, or `room` was promised by another
    /// table.
    pub fn insert(
        &mut self,
        room: &mut Promise,
        node_id: u64,
        handle: Handle,
        node_descriptor: Option<NodeFd>,
    ) -> u64 {
        self.spare
            .spend(room)
            .expect("an open reserves the place of its handle");
        let id = self.ids.take();
        match self.handles.entry(id) {
            Slot::Vacant(vacant) => {
                let _inserted = vacant.insert(Entry {
                    node_id,
                    handle,
                    _node_descriptor: node_descriptor,
                });
            }
            Slot::Occupied(_) => tracing::error!(id, "a handle id was handed out twice"),
        }
        id
    }

    #[must_use]
    pub fn get(&self, id: u64) -> Option<Handle> {
        self.handles.get(&id).map(|entry| entry.handle.clone())
    }

    pub fn file(&self, id: u64) -> Result<Arc<FileHandle>, Errno> {
        match self.get(id) {
            Some(Handle::File(file)) => Ok(file),
            Some(Handle::Directory(_)) => Err(Errno::ISDIR),
            None => Err(Errno::BADF),
        }
    }

    pub fn listing(&self, id: u64) -> Result<Arc<DirListing>, Errno> {
        match self.get(id) {
            Some(Handle::Directory(directory)) => Ok(Arc::clone(&directory.listing)),
            Some(Handle::File(_)) => Err(Errno::NOTDIR),
            None => Err(Errno::BADF),
        }
    }

    #[must_use]
    pub fn node_of(&self, id: u64) -> Option<u64> {
        self.handles.get(&id).map(|entry| entry.node_id)
    }

    /// An operation naming both a node and a handle must name one file with
    /// them. Without this check the enforcement and the attributes would come
    /// from the node while the work would go to whatever file the handle has.
    pub fn owned_by(&self, id: u64, node_id: u64) -> Result<(), Errno> {
        match self.node_of(id) {
            Some(owner) if owner == node_id => Ok(()),
            _ => Err(Errno::BADF),
        }
    }

    pub fn remove(&mut self, id: u64) -> bool {
        let removed = self.handles.remove(&id).is_some();
        self.spare.credit(self.handles.spare());
        removed
    }

    /// Clearing does not shrink the map, whose room promised places may need.
    pub fn clear(&mut self) {
        self.handles.clear();
        self.spare.credit(self.handles.spare());
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.handles.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.handles.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::{AsFd, OwnedFd};

    use crate::data::locks::{LockRoom, LockSets, Placed, SynthesizedFlocks};
    use crate::host::lock::{FlockMode, LockKind, LockRange};
    use voidport_test_host::TempDir;

    fn name(raw: &str) -> Name {
        Name::new(raw).expect("valid name")
    }

    fn membership(pinned: &OwnedFd) -> Membership {
        let identity = crate::host::attr::HostAttr::of(pinned.as_fd())
            .expect("stattable")
            .node_identity();
        let memory = Memory::host();
        let sets = Arc::new(LockSets::new(&memory));
        let mut place = memory
            .optional(|attempt| sets.promise(attempt))
            .expect("a place");
        sets.join(identity, &mut place)
            .expect("the place of the set")
    }

    fn handle(scratch: &TempDir) -> FileHandle {
        let path = scratch.write("file", &[0u8; 64]);
        let pinned = Arc::new(
            rustix::fs::openat(
                rustix::fs::CWD,
                &path,
                OFlags::PATH,
                rustix::fs::Mode::empty(),
            )
            .expect("the file pins"),
        );
        let io = Io::reopen(pinned.as_fd(), OFlags::RDWR).expect("the path descriptor reopens");
        FileHandle::new(Backing::Own(io), membership(&pinned), OFlags::RDWR)
    }

    #[test]
    fn a_listing_hands_out_cookies_that_resume_and_rewind() {
        let listing = DirListing::new(["a", "b", "c"].map(name).to_vec());
        assert_eq!(listing.len(), 3);
        assert!(!listing.is_empty());
        assert_eq!(listing.starting_at(0).len(), 3);
        assert_eq!(listing.starting_at(2).len(), 1);
        assert_eq!(listing.starting_at(3).len(), 0);
        assert_eq!(listing.starting_at(u64::MAX).len(), 0);
        assert_eq!(listing.starting_at(1)[0], name("b"));
    }

    #[test]
    fn a_handle_permits_the_lock_kinds_its_access_covers() {
        let scratch = TempDir::new("handle");
        let opened = |flags: OFlags| {
            let path = scratch.write("file", &[0u8; 64]);
            let pinned = Arc::new(
                rustix::fs::openat(
                    rustix::fs::CWD,
                    &path,
                    OFlags::PATH,
                    rustix::fs::Mode::empty(),
                )
                .expect("the file pins"),
            );
            let io = Io::reopen(pinned.as_fd(), flags).expect("the path descriptor reopens");
            FileHandle::new(Backing::Own(io), membership(&pinned), flags)
        };
        let both = opened(OFlags::RDWR);
        assert!(both.permits(LockKind::Read).is_ok());
        assert!(both.permits(LockKind::Write).is_ok());
        let reader = opened(OFlags::RDONLY);
        assert!(reader.permits(LockKind::Read).is_ok());
        assert_eq!(reader.permits(LockKind::Write), Err(Errno::BADF));
        let writer = opened(OFlags::WRONLY);
        assert_eq!(writer.permits(LockKind::Read), Err(Errno::BADF));
        assert!(writer.permits(LockKind::Write).is_ok());
        for handle in [&both, &reader, &writer] {
            assert!(
                handle.permits(LockKind::Unlock).is_ok(),
                "releasing needs no access"
            );
        }
    }

    fn synthesized_directory(flocks: Arc<FileFlocks>) -> Handle {
        Handle::Directory(Arc::new(DirHandle::new(
            DirListing::new(Vec::new()),
            DirectoryFlocks::Synthesized(flocks),
        )))
    }

    #[test]
    fn a_release_ends_the_flock_lock_of_its_handle_on_a_synthesized_directory() {
        let registry = SynthesizedFlocks::new(&Memory::host());
        let released = synthesized_directory(registry.open(2));
        let other = synthesized_directory(registry.open(2));
        let flock = |handle: &Handle, id: u64| {
            handle.flocks().place(
                id,
                FlockMode::Exclusive,
                false,
                || panic!("a synthesized directory has no host directory to open"),
                LockRoom::default(),
            )
        };
        assert!(matches!(flock(&released, 7), Ok(Placed::Done)));
        assert_eq!(
            flock(&other, 8).expect_err("the first handle has the directory"),
            Errno::AGAIN
        );
        released.release_locks(7, None);
        assert!(
            matches!(flock(&other, 8), Ok(Placed::Done)),
            "the flock lock of the released handle is gone"
        );
    }

    #[test]
    fn a_release_ends_the_flock_lock_of_its_handle_and_the_record_locks_of_its_owner_only() {
        let scratch = TempDir::new("handle");
        let opened = Arc::new(handle(&scratch));
        let file = Handle::File(Arc::clone(&opened));
        let description = Arc::clone(opened.io().expect("its own").description());
        let record = |owner: u64, start: u64| {
            opened.locks().place(
                owner,
                LockKind::Write,
                LockRange::new(start, start + 9),
                false,
                &description,
                LockRoom::default(),
            )
        };
        let flock = |id: u64| {
            opened.flocks().place(
                id,
                FlockMode::Exclusive,
                false,
                || Ok(Arc::clone(&description)),
                LockRoom::default(),
            )
        };
        let handle_id = 3;
        assert!(matches!(record(7, 0), Ok(Placed::Done)));
        assert!(matches!(record(8, 20), Ok(Placed::Done)));
        assert!(matches!(flock(handle_id), Ok(Placed::Done)));

        file.release_locks(handle_id, Some(7));
        assert!(
            matches!(record(9, 0), Ok(Placed::Done)),
            "the record locks of the released owner are gone"
        );
        assert_eq!(
            record(9, 20).expect_err("another owner keeps its record locks"),
            Errno::AGAIN
        );
        assert!(
            matches!(flock(9), Ok(Placed::Done)),
            "the flock lock of the released handle is gone"
        );
    }

    #[test]
    fn a_handle_records_that_it_appends_and_its_preferred_block() {
        let scratch = TempDir::new("handle");
        let path = scratch.write("log", b"x");
        let pinned = Arc::new(
            rustix::fs::openat(
                rustix::fs::CWD,
                &path,
                OFlags::PATH,
                rustix::fs::Mode::empty(),
            )
            .expect("the file pins"),
        );
        let flags = OFlags::WRONLY | OFlags::APPEND;
        let io = Io::reopen(pinned.as_fd(), flags).expect("reopens");
        let blksize = usize::try_from(rustix::fs::fstat(io.fd()).expect("stat").st_blksize)
            .expect("a block size");
        let handle = FileHandle::new(Backing::Own(io), membership(&pinned), flags);
        assert!(handle.appends());
        assert_eq!(
            handle.io().expect("its own").transfer().piece_len(),
            blksize
        );
    }

    #[test]
    fn handles_are_typed_and_named_once() {
        let scratch = TempDir::new("handle");
        let memory = Memory::host();
        let mut table = HandleTable::new(crate::data::ids::Generations::seeded().space(), &memory);
        assert!(table.is_empty());
        let place = |table: &mut HandleTable| {
            memory
                .optional(|attempt| table.promise(attempt))
                .expect("a place")
        };
        let (mut first, mut second) = (place(&mut table), place(&mut table));

        let file = table.insert(
            &mut first,
            1,
            Handle::File(Arc::new(handle(&scratch))),
            None,
        );
        let listing = table.insert(
            &mut second,
            2,
            synthesized_directory(SynthesizedFlocks::new(&memory).open(2)),
            None,
        );
        assert_eq!(table.len(), 2);
        assert_eq!(table.node_of(file), Some(1));
        assert_eq!(table.node_of(listing), Some(2));

        assert!(table.file(file).is_ok());
        assert_eq!(table.file(listing).expect_err("a directory"), Errno::ISDIR);
        assert!(table.listing(listing).is_ok());
        assert_eq!(table.listing(file).expect_err("a file"), Errno::NOTDIR);
        assert_eq!(table.file(99).expect_err("unknown"), Errno::BADF);
        assert_eq!(table.listing(99).expect_err("unknown"), Errno::BADF);

        assert!(table.owned_by(file, 1).is_ok());
        assert_eq!(
            table.owned_by(file, 2).expect_err("another node's handle"),
            Errno::BADF
        );
        assert_eq!(table.owned_by(99, 1).expect_err("unknown"), Errno::BADF);

        assert!(table.remove(file));
        assert!(!table.remove(file));
        let mut third = place(&mut table);
        let _id = table.insert(
            &mut third,
            3,
            Handle::File(Arc::new(handle(&scratch))),
            None,
        );

        table.clear();
        assert!(table.is_empty());
        let mut fourth = place(&mut table);
        let after = table.insert(
            &mut fourth,
            4,
            Handle::File(Arc::new(handle(&scratch))),
            None,
        );
        assert!(after > listing, "handle ids are not reused");
    }
}
