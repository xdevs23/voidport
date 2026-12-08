use std::sync::atomic::{AtomicBool, Ordering, fence};
use std::sync::{Arc, OnceLock};

use crate::data::cache::FileCache;

/// The [`FileCache`] of a regular file, made on the first open of the node
/// and shared by every clone of the node. A slot without a made cache is
/// treated as a cache without a lease, pages or handles.
#[derive(Debug, Default)]
pub struct FileCacheSlot {
    cache: OnceLock<Arc<FileCache>>,
    /// Set once the rules that made the file immutable were replaced. A
    /// cache made after that is retired before any open uses it.
    retired: AtomicBool,
}

impl FileCacheSlot {
    #[must_use]
    pub fn get(&self) -> Option<&Arc<FileCache>> {
        self.cache.get()
    }

    /// The cache, made by `make` where the slot has none yet. Opens racing
    /// for the first cache wait for the open that makes the cache.
    pub fn get_or_make(&self, make: impl FnOnce() -> Arc<FileCache>) -> &Arc<FileCache> {
        let cache = self.cache.get_or_init(make);
        // Pairs with the fence in `retire`: either `retire` finds this cache,
        // or this load finds the flag `retire` set. Every caller checks, since
        // the caller that made the cache may not have retired it yet.
        fence(Ordering::SeqCst);
        if self.retired.load(Ordering::SeqCst) {
            cache.retire();
        }
        cache
    }

    /// Retires the cache, or the cache made later, without making a cache.
    pub fn retire(&self) {
        self.retired.store(true, Ordering::SeqCst);
        fence(Ordering::SeqCst);
        if let Some(cache) = self.cache.get() {
            cache.retire();
        }
    }
}
