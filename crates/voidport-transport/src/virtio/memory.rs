// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::{Notify, watch};
use vm_memory::{Address as _, GuestAddress, GuestMemoryMmap};
use voidport_actor::{OomError, try_reserve_vec, try_vec_with_capacity};

const CLOSED_BIT: u64 = 1 << 63;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Area {
    pub start: GuestAddress,
    pub len: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Areas {
    #[default]
    Empty,
    One(Area),
    Many(Vec<Area>),
}

impl Areas {
    #[must_use]
    pub fn as_slice(&self) -> &[Area] {
        match self {
            Self::Empty => &[],
            Self::One(area) => std::slice::from_ref(area),
            Self::Many(areas) => areas,
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.as_slice().iter().map(|area| area.len).sum()
    }

    pub fn iter_range(&self, mut skip: usize, mut left: usize) -> impl Iterator<Item = Area> + '_ {
        self.as_slice().iter().filter_map(move |area| {
            if left == 0 || skip >= area.len {
                skip = skip.saturating_sub(area.len);
                return None;
            }
            let covered = (area.len - skip).min(left);
            let piece = Area {
                start: area.start.unchecked_add(skip as u64),
                len: covered,
            };
            left -= covered;
            skip = 0;
            Some(piece)
        })
    }

    pub fn push(&mut self, start: GuestAddress, len: usize) -> Result<(), OomError> {
        if len == 0 {
            return Ok(());
        }
        let area = Area { start, len };
        match self {
            Self::Empty => *self = Self::One(area),
            Self::One(first) => {
                let mut areas = try_vec_with_capacity(2)?;
                areas.push(*first);
                areas.push(area);
                *self = Self::Many(areas);
            }
            Self::Many(areas) => {
                try_reserve_vec(areas, 1)?;
                areas.push(area);
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct MappedWriter {
    tx: watch::Sender<Arc<GuestMemoryMmap>>,
    reader: Mapped,
}

impl Default for MappedWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl MappedWriter {
    #[must_use]
    pub fn new() -> Self {
        let (tx, rx) = watch::channel(Arc::new(GuestMemoryMmap::new()));
        Self {
            tx,
            reader: Mapped { rx },
        }
    }

    #[must_use]
    pub fn reader(&self) -> Mapped {
        self.reader.clone()
    }

    #[must_use]
    pub fn get(&self) -> Arc<GuestMemoryMmap> {
        self.reader.get()
    }

    pub fn replace(&mut self, memory: GuestMemoryMmap) {
        self.tx.send_modify(|cur| *cur = Arc::new(memory));
    }

    pub fn clear(&mut self) {
        self.replace(GuestMemoryMmap::new());
    }
}

#[derive(Clone, Debug)]
pub struct Mapped {
    rx: watch::Receiver<Arc<GuestMemoryMmap>>,
}

impl Mapped {
    #[must_use]
    pub fn get(&self) -> Arc<GuestMemoryMmap> {
        Arc::clone(&self.rx.borrow())
    }
}

#[derive(Debug, Default)]
pub struct AccessGate {
    state: AtomicU64,
    drained: Notify,
}

impl AccessGate {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    #[must_use]
    pub fn try_enter(self: &Arc<Self>) -> Option<AccessGuard> {
        let mut current = self.state.load(Ordering::Acquire);
        loop {
            if current & CLOSED_BIT != 0 {
                return None;
            }
            let next = current.checked_add(1)?;
            if next & CLOSED_BIT != 0 {
                return None;
            }
            match self.state.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(AccessGuard {
                        gate: Arc::clone(self),
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.state.load(Ordering::Acquire) & CLOSED_BIT != 0
    }

    pub async fn close_and_wait(&self) {
        let prev = self.state.fetch_or(CLOSED_BIT, Ordering::AcqRel);
        if prev & !CLOSED_BIT == 0 {
            return;
        }
        loop {
            let mut notified = std::pin::pin!(self.drained.notified());
            if notified.as_mut().enable() || self.state.load(Ordering::Acquire) & !CLOSED_BIT == 0 {
                return;
            }
            notified.await;
        }
    }
}

#[derive(Debug)]
pub struct AccessGuard {
    gate: Arc<AccessGate>,
}

impl Drop for AccessGuard {
    fn drop(&mut self) {
        let prev = self.gate.state.fetch_sub(1, Ordering::AcqRel);
        if prev == (CLOSED_BIT | 1) {
            self.gate.drained.notify_waiters();
        }
    }
}
