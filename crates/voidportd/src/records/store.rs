//! In memory the table is keyed by node identity, so one inode is one record and
//! every name of a hard link presents and strips it. On disk the sidecar is
//! keyed by a revalidating locator, see [`super::sidecar`].
//!
//! A session captures its store at handshake, so a namespace deleted under a
//! mount does not take the store from a session still serving.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use voidport_control::NamespaceName;
use voidport_memory::{Attempt, Refused};

use super::bits::PrivilegedBits;
use super::sidecar::{HostLocator, RecordHome, SidecarDocument};
use crate::data::host_paths::HostPaths;
use crate::data::node::Move;
use crate::host::attr::NodeIdentity;
use crate::state::PersistError;
use crate::state::persist::{STATE_FILE_MODE, write_and_rename};

/// A crash loses at most this much recorded truth, and a burst of chmods or the
/// repeated strip marks of a chunked write coalesce into one rename-over. A
/// table whose write failed is written by the next mark or the final flush.
pub const SIDECAR_CADENCE: Duration = Duration::from_millis(250);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub bits: PrivilegedBits,
    pub locators: HostPaths<HostLocator>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Records(BTreeMap<NodeIdentity, Record>);

impl Records {
    #[must_use]
    pub fn of(records: BTreeMap<NodeIdentity, Record>) -> Self {
        Self(records)
    }

    #[must_use]
    pub fn bits(&self, identity: &NodeIdentity) -> PrivilegedBits {
        self.0
            .get(identity)
            .map_or(PrivilegedBits::NONE, |record| record.bits)
    }

    #[must_use]
    pub fn get(&self, identity: &NodeIdentity) -> Option<&Record> {
        self.0.get(identity)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&NodeIdentity, &Record)> {
        self.0.iter()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[derive(Debug)]
pub struct RecordStore {
    name: NamespaceName,
    published: RwLock<Arc<Records>>,
    sidecar: Arc<Sidecar>,
    flusher: Mutex<Option<JoinHandle<()>>>,
    retired: AtomicBool,
}

/// A store has a file and a thread, so it has no value equality. Two registry
/// snapshots are equal where they share the very instance.
impl PartialEq for RecordStore {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

impl Eq for RecordStore {}

impl RecordStore {
    /// The only place a sidecar is read: server startup for a name of the state
    /// file, and the namespace-create that introduces one. Never at namespace
    /// build, so no two tables race one sidecar.
    /// # Errors
    ///
    /// [`RecordError::Io`] if the sidecar cannot be read and
    /// [`RecordError::Parse`] if it is not a record document, which the server
    /// cannot serve.
    pub fn open(name: &NamespaceName, home: &RecordHome) -> Result<Arc<Self>, RecordError> {
        let sidecar = Sidecar::new(name, home);
        let records = load(&sidecar.path)?;
        let store = Arc::new(Self {
            name: name.clone(),
            published: RwLock::new(Arc::new(records)),
            sidecar: Arc::new(sidecar),
            flusher: Mutex::new(None),
            retired: AtomicBool::new(false),
        });
        let sidecar = Arc::clone(&store.sidecar);
        let flusher = std::thread::Builder::new()
            .name(format!("voidport-records-{}", name.as_str()))
            .spawn(move || sidecar.serve())
            .map_err(|source| RecordError::Io {
                path: store.sidecar.path.clone(),
                source,
            })?;
        *store.flusher() = Some(flusher);
        Ok(store)
    }

    #[must_use]
    pub fn name(&self) -> &NamespaceName {
        &self.name
    }

    #[must_use]
    pub fn sidecar(&self) -> &Path {
        &self.sidecar.path
    }

    /// Taken once per operation beside the namespace snapshot, so a listing
    /// walks hundreds of entries against one table without synchronizing.
    #[must_use]
    pub fn records(&self) -> Arc<Records> {
        Arc::clone(
            &self
                .published
                .read()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    #[must_use]
    pub fn bits(&self, identity: &NodeIdentity) -> PrivilegedBits {
        self.records().bits(identity)
    }

    /// An assignment, never a merge: the mode that a chmod or a create delivered
    /// has passed the permission and setgid-clearing logic of the guest kernel,
    /// so its privileged bits are the new value of the record, and a plain chmod
    /// clears as local semantics demand. A store that would not change writes
    /// nothing. Returns whether the bits of the entry changed.
    pub fn assign(
        &self,
        identity: NodeIdentity,
        locators: HostPaths<HostLocator>,
        bits: PrivilegedBits,
    ) -> bool {
        if self.is_retired() {
            return false;
        }
        let mut published = self
            .published
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let held = published.get(&identity);
        let wanted = (!bits.is_empty()).then_some(Record { bits, locators });
        if held == wanted.as_ref() {
            return false;
        }
        let changed = held.map(|record| record.bits) != wanted.as_ref().map(|record| record.bits);
        let mut table = published.0.clone();
        drop(match wanted {
            Some(record) => table.insert(identity, record),
            None => table.remove(&identity),
        });
        let fresh = Arc::new(Records(table));
        *published = Arc::clone(&fresh);
        self.sidecar.owe(fresh);
        drop(published);
        changed
    }

    /// The record of the entry follows it by identity, through every name of a
    /// hard link, and the records beneath a moved directory follow by prefix
    /// rewrite, as the host paths of a node do. All moves apply in one pass, so
    /// an exchange applies at most one of them to any locator.
    ///
    /// # Errors
    ///
    /// [`Refused`] when the host fails to reserve the rewritten locators.
    pub fn relocate(&self, attempt: &Attempt<'_>, moves: &[Move]) -> Result<(), Refused> {
        if self.is_retired() || moves.is_empty() {
            return Ok(());
        }
        let mut published = self
            .published
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let mut table: Option<BTreeMap<NodeIdentity, Record>> = None;
        for (identity, record) in published.iter() {
            let Some(locators) = relocated(attempt, moves, identity, &record.locators)? else {
                continue;
            };
            // A BTreeMap clone cannot return an allocation error, so a refusal
            // of one of its nodes aborts the process.
            drop(table.get_or_insert_with(|| published.0.clone()).insert(
                *identity,
                Record {
                    bits: record.bits,
                    locators,
                },
            ));
        }
        let Some(table) = table else {
            return Ok(());
        };
        // `Arc::new` cannot return an allocation error, so a refusal aborts the
        // process.
        let fresh = Arc::new(Records(table));
        *published = Arc::clone(&fresh);
        self.sidecar.owe(fresh);
        drop(published);
        Ok(())
    }

    /// The daemon calls this for every store after both planes stop and before
    /// the instance lock drops.
    /// # Errors
    ///
    /// Returns why the sidecar could not be written; the store still serves its
    /// records either way, and the next mark or flush writes the table again.
    pub fn flush(&self) -> Result<(), RecordError> {
        self.sidecar.flush()
    }

    /// Stops all further writes and removes the sidecar. A re-created name starts
    /// a fresh, empty store.
    pub fn retire(&self) {
        self.retired.store(true, Ordering::Release);
        self.stop();
        self.sidecar.discard();
        if let Err(source) = std::fs::remove_file(&self.sidecar.path)
            && source.kind() != io::ErrorKind::NotFound
        {
            tracing::warn!(
                namespace = self.name.as_str(),
                sidecar = %self.sidecar.path.display(),
                %source,
                "the record sidecar of a removed namespace could not be deleted"
            );
        }
    }

    /// Whether the namespace this store belongs to is gone.
    #[must_use]
    pub fn is_retired(&self) -> bool {
        self.retired.load(Ordering::Acquire)
    }

    fn stop(&self) {
        self.sidecar.stop();
        if let Some(flusher) = self.flusher().take()
            && flusher.join().is_err()
        {
            tracing::error!("the record flusher panicked, so the last records may not be written");
        }
    }

    fn flusher(&self) -> MutexGuard<'_, Option<JoinHandle<()>>> {
        self.flusher.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A retired store writes nothing, so the sidecar of a removed namespace
/// is not written back.
impl Drop for RecordStore {
    fn drop(&mut self) {
        if let Err(source) = self.sidecar.flush() {
            tracing::warn!(
                namespace = self.name.as_str(),
                %source,
                "the record sidecar could not be written as the store was released"
            );
        }
        self.stop();
    }
}

/// A locator at or underneath a path that moved follows it, and the record of
/// the entry that moved, whatever name reached it, has the new path first.
fn relocated(
    attempt: &Attempt<'_>,
    moves: &[Move],
    identity: &NodeIdentity,
    locators: &HostPaths<HostLocator>,
) -> Result<Option<HostPaths<HostLocator>>, Refused> {
    let additional = moves
        .iter()
        .filter(|moved| identity.names(moved.entry()))
        .count();
    let fresh = locators.followed(
        attempt,
        additional,
        |locator| {
            moves.iter().find_map(|moved| {
                locator.rebased(
                    &HostLocator::of(moved.from()?),
                    &HostLocator::of(moved.to()),
                )
            })
        },
        moves
            .iter()
            .filter(|moved| identity.names(moved.entry()))
            .map(|moved| HostLocator::of(moved.to())),
    )?;
    Ok((fresh != *locators).then_some(fresh))
}

fn load(path: &Path) -> Result<Records, RecordError> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(Records::default()),
        Err(source) => {
            return Err(RecordError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let document: SidecarDocument = toml::from_str(&text).map_err(|source| RecordError::Parse {
        path: path.to_path_buf(),
        source: Box::new(source),
    })?;
    Ok(document.revalidate())
}

#[derive(Debug)]
struct Sidecar {
    path: PathBuf,
    temporaries: Temporaries,
    owed: Mutex<Owed>,
    wake: Condvar,
    /// Locked before `owed`, from beginning to write the owed table until its
    /// rename, so tables are renamed into place in the order they were begun
    /// and a flush waits for a write already in flight.
    writing: Mutex<()>,
}

#[derive(Debug, Default)]
struct Owed {
    pending: Pending,
    stopped: bool,
}

#[derive(Debug, Default)]
enum Pending {
    #[default]
    Nothing,
    /// The flusher writes the table once `at` passes.
    Due { table: Arc<Records>, at: Instant },
    /// A flush is writing the table, or its write failed. The next mark or
    /// flush writes it.
    Unscheduled(Arc<Records>),
}

impl Owed {
    /// The window is not extended by later marks, so it bounds how long
    /// recorded truth can be newer than the file while writes succeed.
    fn owe(&mut self, table: Arc<Records>) {
        let at = match self.pending {
            Pending::Due { at, .. } => at,
            Pending::Nothing | Pending::Unscheduled(_) => Instant::now() + SIDECAR_CADENCE,
        };
        self.pending = Pending::Due { table, at };
    }

    fn due(&self) -> Option<Instant> {
        match self.pending {
            Pending::Due { at, .. } => Some(at),
            Pending::Nothing | Pending::Unscheduled(_) => None,
        }
    }

    fn begin_write(&mut self) -> Option<Arc<Records>> {
        let table = match &self.pending {
            Pending::Nothing => return None,
            Pending::Due { table, .. } | Pending::Unscheduled(table) => Arc::clone(table),
        };
        self.pending = Pending::Unscheduled(Arc::clone(&table));
        Some(table)
    }

    /// A table owed or discarded while it was written is left as it is.
    fn written(&mut self, table: &Arc<Records>) {
        if let Pending::Unscheduled(owed) = &self.pending
            && Arc::ptr_eq(owed, table)
        {
            self.pending = Pending::Nothing;
        }
    }
}

#[derive(Debug)]
struct Temporaries {
    home: RecordHome,
    name: NamespaceName,
    sequence: AtomicU64,
}

impl Temporaries {
    fn next(&self) -> PathBuf {
        self.home
            .temporary(&self.name, self.sequence.fetch_add(1, Ordering::Relaxed))
    }
}

impl Sidecar {
    fn new(name: &NamespaceName, home: &RecordHome) -> Self {
        Self {
            path: home.sidecar(name),
            temporaries: Temporaries {
                home: home.clone(),
                name: name.clone(),
                sequence: AtomicU64::new(0),
            },
            owed: Mutex::new(Owed::default()),
            wake: Condvar::new(),
            writing: Mutex::new(()),
        }
    }

    /// Sleeps until a pending write is due, writes it, and repeats until the
    /// store stops. A table whose write failed has no due time, so the flusher
    /// waits for the next mark instead of retrying the write at once.
    fn serve(&self) {
        let mut owed = self.lock();
        loop {
            if owed.stopped {
                return;
            }
            let Some(due) = owed.due() else {
                owed = self.wake.wait(owed).unwrap_or_else(PoisonError::into_inner);
                continue;
            };
            let now = Instant::now();
            if now < due {
                owed = self
                    .wake
                    .wait_timeout(owed, due - now)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
                continue;
            }
            drop(owed);
            self.persist();
            owed = self.lock();
        }
    }

    /// Called under the write lock of the published table, so the owed table is
    /// never older than the published one.
    fn owe(&self, table: Arc<Records>) {
        let mut owed = self.lock();
        if owed.stopped {
            return;
        }
        owed.owe(table);
        drop(owed);
        self.wake.notify_all();
    }

    fn flush(&self) -> Result<(), RecordError> {
        let _writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(table) = self.lock().begin_write() else {
            return Ok(());
        };
        self.write(&table)?;
        self.lock().written(&table);
        Ok(())
    }

    fn discard(&self) {
        self.lock().pending = Pending::Nothing;
    }

    fn stop(&self) {
        let mut owed = self.lock();
        owed.stopped = true;
        drop(owed);
        self.wake.notify_all();
    }

    fn persist(&self) {
        if let Err(source) = self.flush() {
            tracing::warn!(
                sidecar = %self.path.display(),
                %source,
                "the record sidecar could not be written"
            );
        }
    }

    fn write(&self, table: &Records) -> Result<(), RecordError> {
        let document = SidecarDocument::of(table);
        let text = toml::to_string(&document).map_err(RecordError::Serialize)?;
        let directory = crate::state::containing_directory(&self.path);
        let temporary = self.temporaries.next();
        Ok(write_and_rename(
            &temporary,
            &self.path,
            directory,
            text.as_bytes(),
            STATE_FILE_MODE,
        )?)
    }

    fn lock(&self) -> MutexGuard<'_, Owed> {
        self.owed.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Why the records of a namespace could not be read or written.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RecordError {
    #[error("cannot read the record sidecar {path}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("invalid record sidecar {path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: Box<toml::de::Error>,
    },
    #[error("cannot render the recorded metadata")]
    Serialize(#[source] toml::ser::Error),
    #[error(transparent)]
    Persist(#[from] PersistError),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::attr::HostAttr;
    use voidport_memory::Memory;
    use voidport_test_host::TempDir;

    fn relocate(store: &RecordStore, moves: &[Move]) {
        Memory::host()
            .optional(|attempt| store.relocate(attempt, moves))
            .expect("room for the relocated paths");
    }

    fn name(raw: &str) -> NamespaceName {
        NamespaceName::new(raw).expect("valid namespace name")
    }

    fn identity(path: &Path) -> NodeIdentity {
        HostAttr::of_host_path(path)
            .expect("stattable")
            .node_identity()
    }

    fn locators(path: &Path) -> HostPaths<HostLocator> {
        HostPaths::new(HostLocator::of(&voidport_rules::HostBacking::graft_root(
            voidport_rules::HostTarget::new(path.to_string_lossy().into_owned()),
        )))
    }

    fn records_birth(path: &Path) -> bool {
        identity(path).birth.is_some()
    }

    fn one_record(file: &Path, mode: u32) -> Arc<Records> {
        Arc::new(Records::of(BTreeMap::from([(
            identity(file),
            Record {
                bits: PrivilegedBits::of(mode),
                locators: locators(file),
            },
        )])))
    }

    fn owe_now(sidecar: &Sidecar, table: Arc<Records>) {
        sidecar.lock().pending = Pending::Due {
            table,
            at: Instant::now(),
        };
        sidecar.wake.notify_all();
    }

    /// Stops the flusher also when an assertion fails, so the scope can end.
    struct Stopping<'sidecar>(&'sidecar Sidecar);

    impl Drop for Stopping<'_> {
        fn drop(&mut self) {
            self.0.stop();
        }
    }

    fn attempts(sidecar: &Sidecar) -> u64 {
        sidecar.temporaries.sequence.load(Ordering::Relaxed)
    }

    #[test]
    fn an_assignment_is_a_new_value_and_an_empty_one_deletes() {
        let scratch = TempDir::new("records-assign");
        let file = scratch.write("tool", b"x");
        let home = RecordHome::for_state_file(&scratch.join("state.toml"));
        let store = RecordStore::open(&name("project"), &home).expect("a fresh store");
        let held = identity(&file);

        assert_eq!(store.bits(&held), PrivilegedBits::NONE);
        let _changed = store.assign(held, locators(&file), PrivilegedBits::of(0o6755));
        assert_eq!(store.bits(&held), PrivilegedBits::of(0o6000));
        let _changed = store.assign(held, locators(&file), PrivilegedBits::of(0o2755));
        assert_eq!(store.bits(&held), PrivilegedBits::new(false, true));
        let _changed = store.assign(held, locators(&file), PrivilegedBits::of(0o0644));
        assert_eq!(store.bits(&held), PrivilegedBits::NONE);
        assert!(store.records().is_empty());
    }

    #[test]
    fn a_write_that_changes_nothing_does_not_swap_the_table() {
        let scratch = TempDir::new("records-noop");
        let file = scratch.write("tool", b"x");
        let home = RecordHome::for_state_file(&scratch.join("state.toml"));
        let store = RecordStore::open(&name("project"), &home).expect("a fresh store");
        let held = identity(&file);

        let _changed = store.assign(held, locators(&file), PrivilegedBits::of(0o4755));
        let published = store.records();
        let _changed = store.assign(held, locators(&file), PrivilegedBits::of(0o4755));
        assert!(Arc::ptr_eq(&published, &store.records()));
        let _changed = store.assign(
            identity(&scratch.write("other", b"y")),
            locators(&file),
            PrivilegedBits::NONE,
        );
        assert!(Arc::ptr_eq(&published, &store.records()));
    }

    #[test]
    fn an_assignment_reports_whether_the_bits_changed() {
        let scratch = TempDir::new("records-changed");
        let file = scratch.write("tool", b"x");
        let home = RecordHome::for_state_file(&scratch.join("state.toml"));
        let store = RecordStore::open(&name("project"), &home).expect("a fresh store");
        let held = identity(&file);

        assert!(store.assign(held, locators(&file), PrivilegedBits::of(0o4755)));
        assert!(!store.assign(held, locators(&file), PrivilegedBits::of(0o4755)));
        assert!(
            !store.assign(
                held,
                locators(&scratch.write("moved", b"x")),
                PrivilegedBits::of(0o4755)
            ),
            "a new locator alone changes no bits"
        );
        assert!(store.assign(held, locators(&file), PrivilegedBits::NONE));
    }

    #[test]
    fn the_sidecar_is_written_debounced_and_flushed_on_demand() {
        let scratch = TempDir::new("records-flush");
        let file = scratch.write("tool", b"x");
        let home = RecordHome::for_state_file(&scratch.join("state.toml"));
        let store = RecordStore::open(&name("project"), &home).expect("a fresh store");
        let sidecar = store.sidecar().to_path_buf();

        let _changed = store.assign(identity(&file), locators(&file), PrivilegedBits::of(0o4755));
        assert!(
            !sidecar.exists(),
            "the write is owed, not taken: {}",
            sidecar.display()
        );
        store.flush().expect("the sidecar writes");
        let text = std::fs::read_to_string(&sidecar).expect("readable");
        assert!(text.contains("setuid = true"), "{text}");
        assert_eq!(
            std::fs::read_dir(scratch.path())
                .expect("readable")
                .filter_map(Result::ok)
                .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
                .count(),
            0,
            "a finished persist leaves no temporary behind"
        );
    }

    #[test]
    fn a_flushed_store_reopens_with_the_rows_that_still_name_their_file() {
        let scratch = TempDir::new("records-reopen");
        let file = scratch.write("tool", b"x");
        if !records_birth(&file) {
            return;
        }
        let home = RecordHome::for_state_file(&scratch.join("state.toml"));
        let held = identity(&file);
        {
            let store = RecordStore::open(&name("project"), &home).expect("a fresh store");
            let _changed = store.assign(held, locators(&file), PrivilegedBits::of(0o6755));
            store.flush().expect("the sidecar writes");
        }
        let reopened = RecordStore::open(&name("project"), &home).expect("the sidecar loads");
        assert_eq!(reopened.bits(&held), PrivilegedBits::of(0o6000));

        let other = RecordStore::open(&name("other"), &home).expect("a fresh store");
        assert!(other.records().is_empty());
    }

    #[test]
    fn a_flush_behind_a_write_in_flight_ends_with_the_later_table() {
        let scratch = TempDir::new("records-order");
        let file = scratch.write("tool", b"x");
        let home = RecordHome::for_state_file(&scratch.join("state.toml"));
        let sidecar = Sidecar::new(&name("project"), &home);

        sidecar.owe(one_record(&file, 0o4755));
        let writing = sidecar.writing.lock().expect("not poisoned");
        let earlier = sidecar.lock().begin_write().expect("a table is owed");
        sidecar.owe(one_record(&file, 0o2755));
        std::thread::scope(|scope| {
            let flush = scope.spawn(|| sidecar.flush());
            sidecar.write(&earlier).expect("the sidecar writes");
            sidecar.lock().written(&earlier);
            drop(writing);
            flush
                .join()
                .expect("the flush does not panic")
                .expect("the sidecar writes");
        });

        let text = std::fs::read_to_string(&sidecar.path).expect("readable");
        assert!(!text.contains("setuid = true"), "{text}");
        assert!(text.contains("setgid = true"), "{text}");
    }

    #[test]
    fn a_flush_with_nothing_owed_returns_after_the_write_in_flight() {
        let scratch = TempDir::new("records-settle");
        let file = scratch.write("tool", b"x");
        let home = RecordHome::for_state_file(&scratch.join("state.toml"));
        let sidecar = Sidecar::new(&name("project"), &home);

        sidecar.owe(one_record(&file, 0o4755));
        let writing = sidecar.writing.lock().expect("not poisoned");
        let in_flight = sidecar.lock().begin_write().expect("a table is owed");
        std::thread::scope(|scope| {
            let flush = scope.spawn(|| {
                sidecar.flush().expect("the sidecar writes");
                std::fs::read_to_string(&sidecar.path).expect("readable")
            });
            sidecar.write(&in_flight).expect("the sidecar writes");
            sidecar.lock().written(&in_flight);
            drop(writing);
            let text = flush.join().expect("the flush does not panic");
            assert!(text.contains("setuid = true"), "{text}");
        });
    }

    #[test]
    fn a_table_that_could_not_be_written_is_written_by_the_next_flush() {
        let scratch = TempDir::new("records-unwritten");
        let file = scratch.write("tool", b"x");
        let directory = scratch.join("state");
        let home = RecordHome::for_state_file(&directory.join("state.toml"));
        let sidecar = Sidecar::new(&name("project"), &home);

        sidecar.owe(one_record(&file, 0o4755));
        drop(
            sidecar
                .flush()
                .expect_err("the directory for the sidecar does not exist"),
        );
        std::fs::create_dir(&directory).expect("a creatable directory");
        sidecar.flush().expect("the sidecar writes");

        let text = std::fs::read_to_string(&sidecar.path).expect("readable");
        assert!(text.contains("setuid = true"), "{text}");
    }

    #[test]
    fn a_mark_after_a_failed_write_opens_a_window_for_the_newer_table() {
        let scratch = TempDir::new("records-remark");
        let file = scratch.write("tool", b"x");
        let directory = scratch.join("state");
        let home = RecordHome::for_state_file(&directory.join("state.toml"));
        let sidecar = Sidecar::new(&name("project"), &home);

        sidecar.owe(one_record(&file, 0o4755));
        drop(
            sidecar
                .flush()
                .expect_err("the directory for the sidecar does not exist"),
        );
        assert_eq!(sidecar.lock().due(), None, "a failed write opens no window");
        sidecar.owe(one_record(&file, 0o2755));
        assert!(sidecar.lock().due().is_some(), "the mark opens a window");
        std::fs::create_dir(&directory).expect("a creatable directory");
        sidecar.flush().expect("the sidecar writes");

        let text = std::fs::read_to_string(&sidecar.path).expect("readable");
        assert!(!text.contains("setuid = true"), "{text}");
        assert!(text.contains("setgid = true"), "{text}");
    }

    #[test]
    fn a_table_discarded_while_its_write_fails_is_not_written_afterwards() {
        let scratch = TempDir::new("records-discard");
        let file = scratch.write("tool", b"x");
        let directory = scratch.join("state");
        let home = RecordHome::for_state_file(&directory.join("state.toml"));
        let sidecar = Sidecar::new(&name("project"), &home);

        sidecar.owe(one_record(&file, 0o4755));
        let writing = sidecar.writing.lock().expect("not poisoned");
        let in_flight = sidecar.lock().begin_write().expect("a table is owed");
        sidecar.discard();
        drop(
            sidecar
                .write(&in_flight)
                .expect_err("the directory for the sidecar does not exist"),
        );
        drop(writing);
        std::fs::create_dir(&directory).expect("a creatable directory");
        sidecar.flush().expect("nothing is owed");

        assert!(!sidecar.path.exists(), "{}", sidecar.path.display());
    }

    #[test]
    fn the_flusher_writes_a_due_table_and_ends_once_stopped() {
        let scratch = TempDir::new("records-flusher");
        let file = scratch.write("tool", b"x");
        let home = RecordHome::for_state_file(&scratch.join("state.toml"));
        let sidecar = Sidecar::new(&name("project"), &home);

        owe_now(&sidecar, one_record(&file, 0o4755));
        std::thread::scope(|scope| {
            let flusher = scope.spawn(|| sidecar.serve());
            let stopping = Stopping(&sidecar);
            while sidecar.lock().due().is_some() {
                assert!(!flusher.is_finished(), "the flusher ended with a table due");
                std::thread::yield_now();
            }
            drop(sidecar.writing.lock().expect("not poisoned"));
            let text = std::fs::read_to_string(&sidecar.path).expect("readable");
            assert!(text.contains("setuid = true"), "{text}");
            drop(stopping);
            flusher.join().expect("the flusher does not panic");
        });
    }

    #[test]
    fn the_flusher_retries_a_failed_write_only_after_the_next_mark() {
        let scratch = TempDir::new("records-flusher-retry");
        let file = scratch.write("tool", b"x");
        let directory = scratch.join("state");
        let home = RecordHome::for_state_file(&directory.join("state.toml"));
        let sidecar = Sidecar::new(&name("project"), &home);

        owe_now(&sidecar, one_record(&file, 0o4755));
        std::thread::scope(|scope| {
            let flusher = scope.spawn(|| sidecar.serve());
            let stopping = Stopping(&sidecar);
            while attempts(&sidecar) == 0 {
                std::thread::yield_now();
            }
            drop(sidecar.writing.lock().expect("not poisoned"));
            assert_eq!(
                attempts(&sidecar),
                1,
                "the failed write is not retried at once"
            );
            std::fs::create_dir(&directory).expect("a creatable directory");
            owe_now(&sidecar, one_record(&file, 0o2755));
            while !sidecar.path.exists() {
                assert!(!flusher.is_finished(), "the flusher ended with a table due");
                std::thread::yield_now();
            }
            drop(sidecar.writing.lock().expect("not poisoned"));
            let text = std::fs::read_to_string(&sidecar.path).expect("readable");
            assert!(text.contains("setgid = true"), "{text}");
            assert_eq!(attempts(&sidecar), 2, "the mark writes the table once");
            drop(stopping);
            flusher.join().expect("the flusher does not panic");
        });
    }

    #[test]
    fn retiring_deletes_the_sidecar_and_takes_no_further_writes() {
        let scratch = TempDir::new("records-retire");
        let file = scratch.write("tool", b"x");
        let home = RecordHome::for_state_file(&scratch.join("state.toml"));
        let store = RecordStore::open(&name("project"), &home).expect("a fresh store");
        let held = identity(&file);
        let _changed = store.assign(held, locators(&file), PrivilegedBits::of(0o4755));
        store.flush().expect("the sidecar writes");
        assert!(store.sidecar().exists());

        store.retire();
        assert!(store.is_retired());
        assert!(!store.sidecar().exists(), "removal deletes the sidecar");
        let _changed = store.assign(held, locators(&file), PrivilegedBits::of(0o6755));
        assert_eq!(
            store.bits(&held),
            PrivilegedBits::of(0o4000),
            "a retired store takes no further writes"
        );
        let fresh = RecordStore::open(&name("project"), &home).expect("a fresh store");
        assert!(fresh.records().is_empty());
    }

    #[test]
    fn a_sidecar_that_does_not_parse_refuses_the_store() {
        let scratch = TempDir::new("records-refuse");
        let home = RecordHome::for_state_file(&scratch.join("state.toml"));
        std::fs::write(home.sidecar(&name("project")), "this is not toml").expect("writable");
        let error = RecordStore::open(&name("project"), &home).expect_err("not a record document");
        assert!(matches!(error, RecordError::Parse { .. }), "{error}");
    }

    #[test]
    fn a_record_is_found_at_a_restart_through_the_name_left_after_a_link_and_an_unlink() {
        use voidport_rules::{HostTarget, Name};

        let scratch = TempDir::new("records-names");
        let file = scratch.write("tool", b"x");
        if !records_birth(&file) {
            return;
        }
        let home = RecordHome::for_state_file(&scratch.join("state.toml"));
        let held = identity(&file);
        let graft = voidport_rules::HostBacking::graft_root(HostTarget::new(
            scratch.path().to_string_lossy().into_owned(),
        ));
        let (first, linked) = (
            graft.child(&Name::new("tool").expect("valid")),
            graft.child(&Name::new("linked").expect("valid")),
        );
        {
            let store = RecordStore::open(&name("project"), &home).expect("a fresh store");
            let _changed = store.assign(
                held,
                HostPaths::new(HostLocator::of(&first)),
                PrivilegedBits::of(0o4755),
            );
            std::fs::hard_link(&file, scratch.join("linked")).expect("linkable");
            relocate(&store, &[Move::linked(held.host_identity(), linked)]);
            std::fs::remove_file(scratch.join("linked")).expect("removable");
            store.flush().expect("the sidecar writes");
        }
        let reopened = RecordStore::open(&name("project"), &home).expect("the sidecar loads");
        assert_eq!(reopened.bits(&held), PrivilegedBits::of(0o4755));
        assert_eq!(
            reopened.records().get(&held).expect("recorded").locators,
            HostPaths::new(HostLocator::of(&first)),
            "the removed name is dropped"
        );
    }

    #[test]
    fn a_rename_through_the_server_moves_the_locator_with_the_entry() {
        use voidport_rules::{HostTarget, Name};

        let scratch = TempDir::new("records-relocate");
        let directory = scratch.directory("tree");
        let file = scratch.write("tree/tool", b"x");
        let home = RecordHome::for_state_file(&scratch.join("state.toml"));
        let store = RecordStore::open(&name("project"), &home).expect("a fresh store");
        let held = identity(&file);
        let graft = voidport_rules::HostBacking::graft_root(HostTarget::new(
            scratch.path().to_string_lossy().into_owned(),
        ));
        let old = graft
            .child(&Name::new("tree").expect("valid"))
            .child(&Name::new("tool").expect("valid"));
        let _changed = store.assign(
            held,
            HostPaths::new(HostLocator::of(&old)),
            PrivilegedBits::of(0o4755),
        );

        let renamed = graft.child(&Name::new("renamed").expect("valid"));
        relocate(
            &store,
            &[Move::renamed(
                held.host_identity(),
                old.clone(),
                renamed.clone(),
            )],
        );
        assert_eq!(
            store.records().get(&held).expect("recorded").locators,
            HostPaths::new(HostLocator::of(&renamed))
        );

        let _changed = store.assign(
            held,
            HostPaths::new(HostLocator::of(&old)),
            PrivilegedBits::of(0o4755),
        );
        let moved = graft.child(&Name::new("moved").expect("valid"));
        relocate(
            &store,
            &[Move::renamed(
                identity(&directory).host_identity(),
                graft.child(&Name::new("tree").expect("valid")),
                moved.clone(),
            )],
        );
        assert_eq!(
            store.records().get(&held).expect("recorded").locators,
            HostPaths::new(HostLocator::of(
                &moved.child(&Name::new("tool").expect("valid"))
            ))
        );
    }
}
