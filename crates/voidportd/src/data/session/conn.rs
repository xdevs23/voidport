// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use tokio::sync::{mpsc, watch};
use voidport_actor::{ActorRunner, try_reserve_deque};
use voidport_locks::HandleRelease;
use voidport_state::ShareSet as StateShareSet;
use voidport_transport::subscribe::{
    NoticeProvider, NotificationQueue, RecallNotice, RemovedName, ShareEntry as WireShareEntry,
    ShareKind as WireShareKind, ShareMode as WireShareMode, ShareSet as WireShareSet,
};

use crate::data::ResultTraceExt as _;

#[derive(Debug)]
pub struct CancelTarget {
    cancel_tx: watch::Sender<bool>,
    cancelled_flag: Arc<AtomicBool>,
    release: Option<Arc<HandleRelease>>,
    pub(super) readahead_node: Option<u64>,
}

impl CancelTarget {
    #[must_use]
    pub fn new(
        release: Option<Arc<HandleRelease>>,
    ) -> (Self, watch::Receiver<bool>, Arc<AtomicBool>) {
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let cancelled_flag = Arc::new(AtomicBool::new(false));
        let target = Self {
            cancel_tx,
            cancelled_flag: Arc::clone(&cancelled_flag),
            release,
            readahead_node: None,
        };
        (target, cancel_rx, cancelled_flag)
    }

    #[must_use]
    pub fn for_readahead(node_id: u64) -> (Self, watch::Receiver<bool>) {
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let target = Self {
            cancel_tx,
            cancelled_flag: Arc::new(AtomicBool::new(false)),
            release: None,
            readahead_node: Some(node_id),
        };
        (target, cancel_rx)
    }

    pub fn trigger(&self) {
        self.cancelled_flag.store(true, Ordering::Release);
        self.cancel_tx.send_modify(|c| *c = true);
        if let Some(rel) = &self.release {
            rel.release();
        }
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.cancel_tx.is_closed()
    }
}

#[derive(Debug)]
pub(super) struct ConnectionSlot {
    pub(super) open: bool,
    pub(super) closing: bool,
    pub(super) queue: NotificationQueue,
    pub(super) queue_runner: Option<ActorRunner>,
    pub(super) close_tx: watch::Sender<bool>,
    pub(super) ended_tx: watch::Sender<bool>,
    pub(super) last_read: Option<u64>,
    pub(super) completed_watermark: Option<u64>,
    pub(super) in_flight_settled: HashSet<u64>,
    pub(super) kept_replies: HashMap<u64, Arc<[u8]>>,
    pub(super) not_started: HashSet<u64>,
}

#[derive(Clone, Copy)]
pub(super) enum NoticeAck {
    Recalls(u64),
    Names(u64),
}

const IDX_BITS: u32 = 24;
const IDX_MASK: u64 = (1 << IDX_BITS) - 1;
const SEQ_MASK: u64 = (1 << (u64::BITS - IDX_BITS)) - 1;
const MAX_BATCH: usize = 1 << 20;

struct BatchReader<T> {
    rx: watch::Receiver<(u64, Arc<[T]>)>,
    state: AtomicU64,
}

impl<T: Clone> BatchReader<T> {
    fn new(rx: watch::Receiver<(u64, Arc<[T]>)>) -> Self {
        Self {
            rx,
            state: AtomicU64::new(0),
        }
    }

    fn take(&self, on_done: impl FnOnce(u64)) -> Option<T> {
        let (seq, items) = self.rx.borrow().clone();
        if seq == 0 {
            return None;
        }
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let cur_seq = cur >> IDX_BITS;
            let cur_idx = if cur_seq == seq {
                usize::try_from(cur & IDX_MASK).unwrap_or(usize::MAX)
            } else {
                0
            };
            if cur_idx > items.len() {
                return None;
            }
            let next_idx = u64::try_from(cur_idx + 1).unwrap_or(IDX_MASK);
            let next = (seq << IDX_BITS) | (next_idx & IDX_MASK);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    if let Some(item) = items.get(cur_idx) {
                        return Some(item.clone());
                    }
                    on_done(seq);
                    return None;
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

pub(super) struct SessionNoticeProvider {
    recalls: BatchReader<RecallNotice>,
    names: BatchReader<RemovedName>,
    ack_tx: mpsc::UnboundedSender<NoticeAck>,
}

impl NoticeProvider for SessionNoticeProvider {
    fn take_owed_recall(&self, _queue: &NotificationQueue) -> Option<RecallNotice> {
        self.recalls.take(|seq| {
            self.ack_tx
                .send(NoticeAck::Recalls(seq))
                .or_trace("notice ack channel closed");
        })
    }

    fn take_removed_name(&self, _queue: &NotificationQueue) -> Option<RemovedName> {
        self.names.take(|seq| {
            self.ack_tx
                .send(NoticeAck::Names(seq))
                .or_trace("notice ack channel closed");
        })
    }
}

pub(super) struct NoticeBatch<T> {
    pub(super) owed: VecDeque<T>,
    in_flight: Vec<T>,
    seq: u64,
    active: bool,
    tx: watch::Sender<(u64, Arc<[T]>)>,
}

impl<T: Clone> NoticeBatch<T> {
    fn new() -> Self {
        let (tx, _) = watch::channel((0u64, Arc::<[T]>::from([])));
        Self {
            owed: VecDeque::new(),
            in_flight: Vec::new(),
            seq: 0,
            active: false,
            tx,
        }
    }

    fn reader(&self) -> BatchReader<T> {
        BatchReader::new(self.tx.subscribe())
    }

    fn pump(&mut self, notify: impl FnOnce()) {
        if self.active || self.owed.is_empty() {
            return;
        }
        let count = self.owed.len().min(MAX_BATCH);
        let batch: Vec<T> = self.owed.drain(..count).collect();
        self.in_flight.clone_from(&batch);
        self.seq = self.seq.wrapping_add(1) & SEQ_MASK;
        if self.seq == 0 {
            self.seq = 1;
        }
        self.active = true;
        drop(self.tx.send_replace((self.seq, Arc::from(batch))));
        notify();
    }

    fn requeue_in_flight(&mut self) {
        if self.active {
            self.active = false;
            drop(self.tx.send_replace((0, Arc::from([]))));
            for item in std::mem::take(&mut self.in_flight).into_iter().rev() {
                self.owed.push_front(item);
            }
        }
    }

    fn ack(&mut self, seq: u64) -> Option<Vec<T>> {
        if !self.active || seq != self.seq {
            return None;
        }
        self.active = false;
        Some(std::mem::take(&mut self.in_flight))
    }
}

pub(super) struct NoticePump {
    pub(super) recalls: NoticeBatch<RecallNotice>,
    pub(super) names: NoticeBatch<RemovedName>,
    sent_on_route: VecDeque<(u64, RemovedName)>,
    next_name_seq: u64,
    acked_name_seq: u64,
    ack_tx: mpsc::UnboundedSender<NoticeAck>,
}

impl NoticePump {
    pub(super) fn new() -> (Self, mpsc::UnboundedReceiver<NoticeAck>) {
        let (ack_tx, ack_rx) = mpsc::unbounded_channel();
        (
            Self {
                recalls: NoticeBatch::new(),
                names: NoticeBatch::new(),
                sent_on_route: VecDeque::new(),
                next_name_seq: 0,
                acked_name_seq: 0,
                ack_tx,
            },
            ack_rx,
        )
    }

    pub(super) fn provider(&self) -> Arc<dyn NoticeProvider> {
        Arc::new(SessionNoticeProvider {
            recalls: self.recalls.reader(),
            names: self.names.reader(),
            ack_tx: self.ack_tx.clone(),
        })
    }

    pub(super) fn pump_recalls(&mut self, queue: Option<&NotificationQueue>) {
        if let Some(queue) = queue {
            self.recalls.pump(|| queue.owe_recalls());
        }
    }

    pub(super) fn pump_names(&mut self, queue: Option<&NotificationQueue>) {
        if let Some(queue) = queue {
            self.names.pump(|| queue.owe_names());
        }
    }

    pub(super) fn reset_route(&mut self) {
        self.recalls.requeue_in_flight();
        self.names.requeue_in_flight();
        while let Some((seq, item)) = self.sent_on_route.pop_back() {
            if seq > self.acked_name_seq {
                self.names.owed.push_front(item);
            }
        }
        self.sent_on_route.shrink_to_fit();
    }

    pub(super) fn acknowledge_all_sent(&mut self) {
        self.acked_name_seq = self.next_name_seq;
        self.sent_on_route.clear();
        self.sent_on_route.shrink_to_fit();
    }

    pub(super) fn forget_parent(&mut self, parent_id: u64) {
        self.sent_on_route
            .retain(|(_, item)| item.parent != parent_id);
        if self.sent_on_route.is_empty() && self.sent_on_route.capacity() > 0 {
            self.sent_on_route.shrink_to_fit();
        }
    }

    pub(super) fn on_ack(&mut self, ack: NoticeAck, queue: Option<&NotificationQueue>) {
        match ack {
            NoticeAck::Recalls(seq) => {
                if self.recalls.ack(seq).is_some() {
                    self.pump_recalls(queue);
                }
            }
            NoticeAck::Names(seq) => {
                if let Some(sent) = self.names.ack(seq) {
                    if try_reserve_deque(&mut self.sent_on_route, sent.len()).is_ok() {
                        for item in sent {
                            self.next_name_seq = self.next_name_seq.wrapping_add(1);
                            self.sent_on_route.push_back((self.next_name_seq, item));
                        }
                    } else {
                        tracing::warn!("OOM retaining removed-name replay entries");
                    }
                    self.pump_names(queue);
                }
            }
        }
    }
}

pub(super) fn convert_share_set(src: &StateShareSet) -> WireShareSet {
    src.iter()
        .map(|(path, entry)| {
            let mode = if entry.mode.is_writable() {
                WireShareMode::Rw
            } else {
                WireShareMode::Ro
            };
            let kind = match entry.kind {
                voidport_state::ShareKind::Unknown => WireShareKind::Unknown,
                voidport_state::ShareKind::Directory => WireShareKind::Directory,
                voidport_state::ShareKind::File => WireShareKind::File,
            };
            (path.clone(), WireShareEntry { mode, kind })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use voidport_proto::ops::recall::Grants;
    use voidport_transport::subscribe::RecallCovers;

    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reset_route_requeues_in_flight_recalls() -> Result<(), Box<dyn std::error::Error>> {
        let (mut pump, mut ack_rx) = NoticePump::new();
        let (queue_a, run_a) = NotificationQueue::spawn();
        let (queue_b, run_b) = NotificationQueue::spawn();
        let provider_a = pump.provider();
        let provider_b = pump.provider();

        let notice = RecallNotice {
            node_id: 7,
            recall: 42,
            covers: RecallCovers::Grants(Grants::PAGES),
        };
        pump.recalls.owed.push_back(notice);
        pump.pump_recalls(Some(&queue_a));

        pump.reset_route();
        assert!(provider_a.take_owed_recall(&queue_a).is_none());

        pump.pump_recalls(Some(&queue_b));
        let delivered = provider_b
            .take_owed_recall(&queue_b)
            .ok_or("requeued recall missing on new route")?;
        assert_eq!(delivered.recall, 42);
        assert_eq!(delivered.node_id, 7);
        assert!(provider_b.take_owed_recall(&queue_b).is_none());

        let ack = ack_rx.recv().await.ok_or("missing recall ack")?;
        pump.on_ack(ack, Some(&queue_b));
        assert!(pump.recalls.owed.is_empty());

        run_a.stop().await?;
        run_b.stop().await?;
        Ok(())
    }
}
