//! A directory the namespace synthesizes has no host directory that
//! `flock(2)` could lock, so the server keeps its lock: one for each such
//! directory, keyed by the ino the server gives it, which every session of the
//! server sees for that directory. Each open of the directory has a `flock`
//! set of its own, with an opener entry in that lock, where the set places the
//! strongest lock of its holders as a set of a host file places it on a
//! description: the openers exclude or share as their descriptions would. The
//! set of an open goes with its handle, and its opener entry with it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use rustix::io::Errno;
use tokio::sync::watch;
use voidport_memory::Memory;

use super::{FileFlocks, FlockTarget};
use crate::host::lock::FlockMode;

/// The locks the server keeps for the directories the namespaces synthesize,
/// by their ino, while an open of the directory has a set.
#[derive(Debug)]
pub struct SynthesizedFlocks {
    locks: Mutex<HashMap<u64, Weak<DirectoryFlock>>>,
    memory: Arc<Memory>,
}

impl SynthesizedFlocks {
    #[must_use]
    pub fn new(memory: &Arc<Memory>) -> Arc<Self> {
        Arc::new(Self {
            locks: Mutex::default(),
            memory: Arc::clone(memory),
        })
    }

    /// The `flock` set of one open of the synthesized directory with the ino
    /// `ino`, whose locks meet those of every other open of it.
    #[must_use]
    pub fn open(self: &Arc<Self>, ino: u64) -> Arc<FileFlocks> {
        let opener = Opener::in_lock(self.lock_of(ino));
        Arc::new(FileFlocks::placing_on(
            FlockTarget::Server(opener),
            &self.memory,
        ))
    }

    fn lock_of(self: &Arc<Self>, ino: u64) -> Arc<DirectoryFlock> {
        let mut locks = self.locks();
        let kept = locks.entry(ino).or_default();
        if let Some(lock) = kept.upgrade() {
            return lock;
        }
        let lock = Arc::new(DirectoryFlock {
            ino,
            registry: Arc::downgrade(self),
            openers: Mutex::default(),
            changed: watch::Sender::new(()),
        });
        *kept = Arc::downgrade(&lock);
        lock
    }

    /// Forgets the lock of `ino` once no open of its directory has a set. An
    /// open that took a new lock for the directory meanwhile keeps it.
    fn forget(&self, ino: u64) {
        let mut locks = self.locks();
        if locks.get(&ino).is_some_and(|lock| lock.strong_count() == 0) {
            drop(locks.remove(&ino));
        }
    }

    /// Ignores poisoning: a panicking caller leaves the map well-formed.
    fn locks(&self) -> MutexGuard<'_, HashMap<u64, Weak<DirectoryFlock>>> {
        self.locks.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The lock of one synthesized directory: the mode each opener holds.
#[derive(Debug)]
struct DirectoryFlock {
    ino: u64,
    registry: Weak<SynthesizedFlocks>,
    openers: Mutex<Openers>,
    /// Sends whenever an opener places, converts or removes its lock, which
    /// an opener that waits for it sees.
    changed: watch::Sender<()>,
}

#[derive(Debug, Default)]
struct Openers {
    held: HashMap<u64, FlockMode>,
    next: u64,
}

impl DirectoryFlock {
    /// As `flock(2)` converts the lock of a description, the opener loses the
    /// mode it held when another opener is in the way of the new one. A
    /// refusal that took no lock away changes nothing, so it wakes no waiter:
    /// the waiter would only be refused again.
    fn set(&self, opener: u64, mode: FlockMode) -> Result<(), Errno> {
        let mut openers = self.openers();
        let in_the_way = openers
            .held
            .iter()
            .any(|(&other, &held)| other != opener && mode.conflicts_with(held));
        let (placed, changed) = if in_the_way {
            (Err(Errno::AGAIN), openers.held.remove(&opener).is_some())
        } else {
            (Ok(()), openers.held.insert(opener, mode) != Some(mode))
        };
        drop(openers);
        if changed {
            self.announce();
        }
        placed
    }

    fn remove(&self, opener: u64) {
        let released = self.openers().held.remove(&opener);
        if released.is_some() {
            self.announce();
        }
    }

    fn announce(&self) {
        self.changed.send_modify(|()| {});
    }

    /// Ignores poisoning: a panicking caller leaves behind at worst a lock
    /// that outlasts its need.
    fn openers(&self) -> MutexGuard<'_, Openers> {
        self.openers.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for DirectoryFlock {
    fn drop(&mut self) {
        if let Some(registry) = self.registry.upgrade() {
            registry.forget(self.ino);
        }
    }
}

/// One open's entry in the lock of its synthesized directory.
#[derive(Debug)]
pub(super) struct Opener {
    lock: Arc<DirectoryFlock>,
    id: u64,
}

impl Opener {
    fn in_lock(lock: Arc<DirectoryFlock>) -> Self {
        let id = {
            let mut openers = lock.openers();
            let id = openers.next;
            openers.next += 1;
            id
        };
        Self { lock, id }
    }

    /// # Errors
    ///
    /// `EAGAIN` while another open of the directory holds a lock in the way.
    pub(super) fn set(&self, mode: FlockMode) -> Result<(), Errno> {
        self.lock.set(self.id, mode)
    }

    pub(super) fn remove(&self) {
        self.lock.remove(self.id);
    }

    /// Sees the next change of the lock of the directory.
    pub(super) fn changes(&self) -> watch::Receiver<()> {
        self.lock.changed.subscribe()
    }
}

#[cfg(test)]
mod tests;
