// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{HashMap, TryReserveError, VecDeque};
use std::future;
use std::hash::{BuildHasher, Hash};
use std::mem::size_of;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use thiserror::Error;
use tokio::sync::{Notify, oneshot, watch};
use tokio::task::JoinHandle;

use crate::pressure::{PressureLevel, PressureSource};

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("memory allocation failed")]
pub struct OomError {
    requested: Option<usize>,
}

impl OomError {
    #[must_use]
    pub const fn new() -> Self {
        Self { requested: None }
    }

    #[must_use]
    pub const fn with_size(bytes: usize) -> Self {
        Self {
            requested: Some(bytes),
        }
    }

    #[must_use]
    pub const fn requested(&self) -> Option<usize> {
        self.requested
    }
}

impl Default for OomError {
    fn default() -> Self {
        Self::new()
    }
}

impl From<TryReserveError> for OomError {
    fn from(_err: TryReserveError) -> Self {
        Self::new()
    }
}

pub fn try_vec_with_capacity<T>(capacity: usize) -> Result<Vec<T>, OomError> {
    let mut vec = Vec::new();
    vec.try_reserve_exact(capacity)
        .map_err(|_| OomError::with_size(capacity.saturating_mul(size_of::<T>())))?;
    Ok(vec)
}

pub fn try_reserve_vec<T>(vec: &mut Vec<T>, additional: usize) -> Result<(), OomError> {
    vec.try_reserve(additional)
        .map_err(|_| OomError::with_size(additional.saturating_mul(size_of::<T>())))
}

pub fn try_push_vec<T>(vec: &mut Vec<T>, value: T) -> Result<(), OomError> {
    if vec.len() == vec.capacity() {
        try_reserve_vec(vec, 1)?;
    }
    vec.push(value);
    Ok(())
}

pub fn try_reserve_deque<T>(deque: &mut VecDeque<T>, additional: usize) -> Result<(), OomError> {
    deque
        .try_reserve(additional)
        .map_err(|_| OomError::with_size(additional.saturating_mul(size_of::<T>())))
}

pub fn try_reserve_map<K: Eq + Hash, V, S: BuildHasher>(
    map: &mut HashMap<K, V, S>,
    additional: usize,
) -> Result<(), OomError> {
    map.try_reserve(additional)
        .map_err(|_| OomError::with_size(additional.saturating_mul(size_of::<(K, V)>())))
}

pub fn try_box_slice<T: Clone>(len: usize, value: T) -> Result<Box<[T]>, OomError> {
    let mut vec = try_vec_with_capacity(len)?;
    vec.resize(len, value);
    Ok(vec.into_boxed_slice())
}

pub fn try_clone_slice<T: Clone>(slice: &[T]) -> Result<Box<[T]>, OomError> {
    let mut vec = try_vec_with_capacity(slice.len())?;
    vec.extend_from_slice(slice);
    Ok(vec.into_boxed_slice())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MemoryState {
    pressure: PressureLevel,
    reclaim_gen: u64,
    reclaim_level: PressureLevel,
    available_gen: u64,
}

#[derive(Debug, Default)]
struct MemorySignal {
    oom_count: AtomicU64,
    available_count: AtomicU64,
    notify: Notify,
}

impl MemorySignal {
    fn report_oom(&self) {
        let prev = self.oom_count.fetch_add(1, Ordering::Release);
        tracing::trace!(oom_seq = prev, "oom signaled");
        self.notify.notify_one();
    }

    fn signal_available(&self) {
        let prev = self.available_count.fetch_add(1, Ordering::Release);
        tracing::trace!(available_seq = prev, "memory available signaled");
        self.notify.notify_one();
    }
}

#[derive(Clone, Debug)]
pub struct MemoryHandle {
    signal: Arc<MemorySignal>,
    state_rx: watch::Receiver<MemoryState>,
}

impl MemoryHandle {
    #[must_use]
    pub fn pressure(&self) -> PressureLevel {
        self.state_rx.borrow().pressure
    }

    pub fn report_oom(&self) {
        self.signal.report_oom();
    }

    pub fn signal_memory_available(&self) {
        self.signal.signal_available();
    }

    #[must_use]
    pub fn subscribe_reclaim(&self) -> ReclaimSubscription {
        let seen_reclaim_gen = self.state_rx.borrow().reclaim_gen;
        ReclaimSubscription {
            signal: Arc::clone(&self.signal),
            state_rx: self.state_rx.clone(),
            seen_reclaim_gen,
        }
    }

    #[must_use]
    pub(crate) fn waiter(&self) -> MemoryWaiter {
        let seen_reclaim_gen = self.state_rx.borrow().reclaim_gen;
        MemoryWaiter {
            signal: Arc::clone(&self.signal),
            state_rx: self.state_rx.clone(),
            seen_reclaim_gen,
        }
    }

    #[must_use]
    pub(crate) fn watch_pressure(&self) -> MemoryPressureWatch {
        let mut state_rx = self.state_rx.clone();
        let last_pressure = state_rx.borrow_and_update().pressure;
        MemoryPressureWatch {
            state_rx,
            last_pressure,
        }
    }
}

pub(crate) struct MemoryPressureWatch {
    state_rx: watch::Receiver<MemoryState>,
    last_pressure: PressureLevel,
}

impl MemoryPressureWatch {
    pub(crate) const fn current(&self) -> PressureLevel {
        self.last_pressure
    }

    pub(crate) async fn next_change(&mut self) -> Option<PressureLevel> {
        loop {
            let current = self.state_rx.borrow_and_update().pressure;
            if current != self.last_pressure {
                self.last_pressure = current;
                return Some(current);
            }
            if self.state_rx.changed().await.is_err() {
                return None;
            }
        }
    }
}

#[derive(Debug)]
pub struct ReclaimSubscription {
    signal: Arc<MemorySignal>,
    state_rx: watch::Receiver<MemoryState>,
    seen_reclaim_gen: u64,
}

impl ReclaimSubscription {
    pub async fn next_reclaim(&mut self) -> Option<PressureLevel> {
        next_reclaim_watch(&mut self.state_rx, &mut self.seen_reclaim_gen).await
    }

    pub fn report_reclaimed(&self) {
        self.signal.signal_available();
    }
}

pub(crate) enum ParkedWake {
    Reclaim(PressureLevel),
    MemoryAvailable,
    CoordinatorClosed,
}

pub(crate) struct MemoryWaiter {
    signal: Arc<MemorySignal>,
    state_rx: watch::Receiver<MemoryState>,
    seen_reclaim_gen: u64,
}

impl MemoryWaiter {
    pub(crate) fn snapshot_gen(&mut self) -> u64 {
        self.state_rx.borrow_and_update().available_gen
    }

    pub(crate) fn report_oom(&self) {
        self.signal.report_oom();
    }

    pub(crate) fn signal_memory_available(&self) {
        self.signal.signal_available();
    }

    pub(crate) async fn next_reclaim(&mut self) -> Option<PressureLevel> {
        next_reclaim_watch(&mut self.state_rx, &mut self.seen_reclaim_gen).await
    }

    pub(crate) async fn wait_parked(&mut self, parked_gen: u64) -> ParkedWake {
        loop {
            let state = *self.state_rx.borrow_and_update();
            if state.reclaim_gen != self.seen_reclaim_gen {
                self.seen_reclaim_gen = state.reclaim_gen;
                return ParkedWake::Reclaim(state.reclaim_level);
            }
            if state.available_gen != parked_gen {
                return ParkedWake::MemoryAvailable;
            }
            if self.state_rx.changed().await.is_err() {
                return ParkedWake::CoordinatorClosed;
            }
        }
    }
}

async fn next_reclaim_watch(
    state_rx: &mut watch::Receiver<MemoryState>,
    seen_reclaim_gen: &mut u64,
) -> Option<PressureLevel> {
    loop {
        let state = *state_rx.borrow_and_update();
        if state.reclaim_gen != *seen_reclaim_gen {
            *seen_reclaim_gen = state.reclaim_gen;
            return Some(state.reclaim_level);
        }
        if state_rx.changed().await.is_err() {
            return None;
        }
    }
}

pub struct MemoryCoordinator {
    stop_tx: Option<oneshot::Sender<()>>,
    join: JoinHandle<()>,
}

impl MemoryCoordinator {
    #[must_use]
    pub fn start<P: PressureSource>(source: P) -> (MemoryHandle, Self) {
        let signal = Arc::new(MemorySignal::default());
        let (state_tx, state_rx) = watch::channel(MemoryState {
            pressure: PressureLevel::Normal,
            reclaim_gen: 0,
            reclaim_level: PressureLevel::Normal,
            available_gen: 0,
        });
        let (stop_tx, stop_rx) = oneshot::channel();

        let handle = MemoryHandle {
            signal: Arc::clone(&signal),
            state_rx,
        };

        let join = tokio::spawn(run_coordinator(source, signal, state_tx, stop_rx));

        (
            handle,
            Self {
                stop_tx: Some(stop_tx),
                join,
            },
        )
    }

    pub async fn stop(mut self) {
        drop(self.stop_tx.take());
        if let Err(err) = self.join.await {
            tracing::error!(error = %err, "memory coordinator task terminated abnormally");
        }
    }
}

async fn next_source_pressure<P: PressureSource>(source: &mut Option<P>) -> Option<PressureLevel> {
    match source.as_mut() {
        Some(src) => src.next_pressure().await,
        None => future::pending().await,
    }
}

async fn wait_signal(
    signal: &MemorySignal,
    seen_oom: &mut u64,
    seen_avail: &mut u64,
) -> (bool, bool) {
    loop {
        let notified = signal.notify.notified();
        tokio::pin!(notified);
        let was_ready = notified.as_mut().enable();
        let oom = signal.oom_count.load(Ordering::Acquire);
        let avail = signal.available_count.load(Ordering::Acquire);
        let got_oom = oom != *seen_oom;
        let got_avail = avail != *seen_avail;
        if got_oom || got_avail {
            *seen_oom = oom;
            *seen_avail = avail;
            return (got_oom, got_avail);
        }
        if !was_ready {
            notified.await;
        }
    }
}

async fn run_coordinator<P: PressureSource>(
    source: P,
    signal: Arc<MemorySignal>,
    state_tx: watch::Sender<MemoryState>,
    mut stop_rx: oneshot::Receiver<()>,
) {
    let mut source = Some(source);
    let mut seen_oom = 0u64;
    let mut seen_avail = 0u64;

    loop {
        tokio::select! {
            biased;
            _ = &mut stop_rx => break,
            maybe_level = next_source_pressure(&mut source) => {
                match maybe_level {
                    Some(new_level) => {
                        state_tx.send_modify(|state| {
                            let prev = state.pressure;
                            state.pressure = new_level;
                            if new_level < prev {
                                state.available_gen = state.available_gen.wrapping_add(1);
                            }
                            if new_level > PressureLevel::Normal
                                && (new_level > prev || new_level == PressureLevel::Critical)
                            {
                                state.reclaim_gen = state.reclaim_gen.wrapping_add(1);
                                state.reclaim_level = new_level;
                            }
                        });
                    }
                    None => {
                        source = None;
                    }
                }
            }
            (got_oom, got_avail) = wait_signal(&signal, &mut seen_oom, &mut seen_avail) => {
                state_tx.send_modify(|state| {
                    if got_oom {
                        state.reclaim_gen = state.reclaim_gen.wrapping_add(1);
                        state.reclaim_level = PressureLevel::Critical;
                    }
                    if got_avail {
                        state.available_gen = state.available_gen.wrapping_add(1);
                    }
                });
            }
        }
    }
}
