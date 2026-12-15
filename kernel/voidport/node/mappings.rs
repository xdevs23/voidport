// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::prelude::*;
use kernel::sync::atomic::{Acquire, Atomic, Full, Release};
use kernel::sync::{new_mutex, Mutex};

use super::VoidportInode;
use crate::handle::Handle;
use crate::mapping::Mapping;
use crate::rwsem::{Exclusive, InvalidateLock};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SharedMapMode {
    PageCache,
    Dax,
}

const SHARED_MODE_NONE: u32 = 0;
const SHARED_MODE_PAGE_CACHE: u32 = 1;
const SHARED_MODE_DAX: u32 = 2;

fn encode_shared_mode(mode: Option<SharedMapMode>) -> u32 {
    match mode {
        None => SHARED_MODE_NONE,
        Some(SharedMapMode::PageCache) => SHARED_MODE_PAGE_CACHE,
        Some(SharedMapMode::Dax) => SHARED_MODE_DAX,
    }
}

fn decode_shared_mode(raw: u32) -> Option<SharedMapMode> {
    match raw {
        SHARED_MODE_PAGE_CACHE => Some(SharedMapMode::PageCache),
        SHARED_MODE_DAX => Some(SharedMapMode::Dax),
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum IoPath {
    Direct,
    Dax,
    PageCache,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DaxOffer {
    Always,
    JoinExisting,
    Never,
}

pub(crate) enum SharedFallback<P> {
    PageCache(P),
    UncachedReadOnly,
    Unavailable,
}

pub(crate) enum SharedMapDecision<P> {
    Dax,
    PageCache(P),
    UncachedReadOnly,
}

#[derive(Clone, Copy)]
pub(crate) enum UncachedInvalidation {
    GenerationOnly,
    All {
        old_size: u64,
        new_size: u64,
    },
    Pages {
        start: bindings::loff_t,
        end: bindings::loff_t,
    },
}

struct SharedMaps {
    dax: usize,
    pagecache: usize,
}

impl SharedMaps {
    fn count(&mut self, mode: SharedMapMode) -> &mut usize {
        match mode {
            SharedMapMode::PageCache => &mut self.pagecache,
            SharedMapMode::Dax => &mut self.dax,
        }
    }

    fn mode(&self) -> Option<SharedMapMode> {
        if self.dax > 0 {
            Some(SharedMapMode::Dax)
        } else if self.pagecache > 0 {
            Some(SharedMapMode::PageCache)
        } else {
            None
        }
    }
}

pub(crate) struct UncachedMappings {
    maps: Atomic<u64>,
    generation: Atomic<u64>,
}

impl UncachedMappings {
    fn new() -> Self {
        Self {
            maps: Atomic::new(0),
            generation: Atomic::new(0),
        }
    }

    fn enter(&self) {
        self.maps.fetch_add(1, Release);
    }

    fn leave(&self) {
        self.maps.fetch_sub(1, Release);
    }

    fn has_any(&self) -> bool {
        self.maps.load(Acquire) > 0
    }

    fn generation(&self) -> u64 {
        self.generation.load(Acquire)
    }

    fn invalidate(
        &self,
        mapping: &Mapping,
        _lock: &InvalidateLock<'_, Exclusive>,
        kind: UncachedInvalidation,
    ) {
        if !self.has_any() {
            return;
        }
        self.generation.fetch_add(1, Full);
        match kind {
            UncachedInvalidation::GenerationOnly => {}
            UncachedInvalidation::All { old_size, new_size } => {
                mapping.unmap_all(old_size, new_size);
            }
            UncachedInvalidation::Pages { start, end } => {
                mapping.unmap_pages(start, end);
            }
        }
    }
}

#[pin_data]
pub(crate) struct NodeMappings {
    #[pin]
    shared: Mutex<SharedMaps>,
    shared_mode: Atomic<u32>,
    writable_dax_extents: Atomic<usize>,
    uncached: UncachedMappings,
}

impl NodeMappings {
    pub(super) fn new() -> impl PinInit<Self> {
        pin_init!(Self {
            shared <- new_mutex!(
                SharedMaps {
                    dax: 0,
                    pagecache: 0,
                },
                "voidport::shared_maps"
            ),
            shared_mode: Atomic::new(SHARED_MODE_NONE),
            writable_dax_extents: Atomic::new(0),
            uncached: UncachedMappings::new(),
        })
    }

    fn publish_shared_mode(&self, maps: &SharedMaps) {
        self.shared_mode
            .store(encode_shared_mode(maps.mode()), Release);
    }
}

impl VoidportInode<'_> {
    pub(crate) fn io_path(self, handle: Option<&Handle>, o_direct: bool) -> IoPath {
        if o_direct || self.mount().direct_io() || handle.is_some_and(|handle| !handle.leased()) {
            IoPath::Direct
        } else if self.mount().dax().is_some()
            && self.shared_map_mode() != Some(SharedMapMode::PageCache)
        {
            IoPath::Dax
        } else {
            IoPath::PageCache
        }
    }

    pub(crate) fn page_cache_bypasses_writes(self) -> bool {
        crate::dax::writes_bypass_page_cache(self)
    }

    pub(crate) fn page_cache_ready(self) -> bool {
        !self.page_cache_bypasses_writes() && !self.size_doubted()
    }

    pub(crate) fn shared_map_mode(self) -> Option<SharedMapMode> {
        decode_shared_mode(self.node().mappings.shared_mode.load(Acquire))
    }

    pub(crate) fn add_writable_dax_extent(self) {
        self.node()
            .mappings
            .writable_dax_extents
            .fetch_add(1, Release);
    }

    pub(crate) fn remove_writable_dax_extent(self) {
        self.node()
            .mappings
            .writable_dax_extents
            .fetch_sub(1, Release);
    }

    pub(crate) fn has_writable_dax_extent(self) -> bool {
        self.node().mappings.writable_dax_extents.load(Acquire) > 0
    }

    pub(crate) fn enter_shared_mapping<P>(
        self,
        offer: DaxOffer,
        fallback: SharedFallback<impl FnOnce() -> Result<P>>,
    ) -> Result<SharedMapDecision<P>> {
        let mappings = &self.node().mappings;
        let mut maps = mappings.shared.lock();
        let window = match offer {
            DaxOffer::Always => maps.pagecache == 0,
            DaxOffer::JoinExisting => maps.dax > 0,
            DaxOffer::Never if maps.dax > 0 => return Err(ENODEV),
            DaxOffer::Never => false,
        };
        let decision = match fallback {
            _ if window => SharedMapDecision::Dax,
            SharedFallback::PageCache(allocate) => SharedMapDecision::PageCache(allocate()?),
            SharedFallback::UncachedReadOnly => SharedMapDecision::UncachedReadOnly,
            SharedFallback::Unavailable => return Err(ENODEV),
        };
        match decision {
            SharedMapDecision::Dax => *maps.count(SharedMapMode::Dax) += 1,
            SharedMapDecision::PageCache(_) => *maps.count(SharedMapMode::PageCache) += 1,
            SharedMapDecision::UncachedReadOnly => {}
        }
        mappings.publish_shared_mode(&maps);
        Ok(decision)
    }

    pub(crate) fn copy_shared(self, mode: SharedMapMode) {
        let mappings = &self.node().mappings;
        let mut maps = mappings.shared.lock();
        *maps.count(mode) += 1;
        mappings.publish_shared_mode(&maps);
    }

    pub(crate) fn leave_shared(self, mode: SharedMapMode) -> bool {
        let mappings = &self.node().mappings;
        let mut maps = mappings.shared.lock();
        let count = maps.count(mode);
        *count -= 1;
        let empty = *count == 0;
        mappings.publish_shared_mode(&maps);
        empty
    }

    pub(crate) fn enter_uncached_mapping(self) {
        self.node().mappings.uncached.enter();
    }

    pub(crate) fn leave_uncached_mapping(self) {
        self.node().mappings.uncached.leave();
    }

    pub(crate) fn has_uncached_mappings(self) -> bool {
        self.node().mappings.uncached.has_any()
    }

    pub(crate) fn uncached_generation(self) -> u64 {
        self.node().mappings.uncached.generation()
    }
}

impl InvalidateLock<'_, Exclusive> {
    pub(crate) fn invalidate_uncached(&self, kind: UncachedInvalidation) {
        let inode = self.inode();
        inode
            .node()
            .mappings
            .uncached
            .invalidate(inode.mapping(), self, kind);
    }
}
