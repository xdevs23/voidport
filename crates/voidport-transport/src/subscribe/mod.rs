// SPDX-License-Identifier: AGPL-3.0-only

mod encode;
mod pump;

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;

use tokio::sync::{oneshot, watch};
use voidport_actor::{Actor, ActorContext, ActorHandle, ActorRunner, Control, Reply, spawn_actor};
use voidport_proto::error::FramingError;
use voidport_proto::fixed::FixedFrame;
use voidport_proto::ops::recall::Grants;

pub use encode::{
    NAME_REMOVED_LONGEST, SHARE_CHANGE_LONGEST, ShareChange, encode_entry, ended_frame,
    name_removed_frame, namespace_removed_frame, recall_frame,
};
pub use pump::{NoticeError, NoticeProvider, NoticeSink, pump_notifications};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareMode {
    Ro,
    Rw,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareKind {
    Unknown,
    Directory,
    File,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShareEntry {
    pub mode: ShareMode,
    pub kind: ShareKind,
}

pub type ShareSet = BTreeMap<String, ShareEntry>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecallCovers {
    Grants(Grants),
    WindowFrom(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecallNotice {
    pub node_id: u64,
    pub recall: u64,
    pub covers: RecallCovers,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovedName {
    pub parent: u64,
    pub name: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Snapshot(Arc<ShareSet>);

impl Snapshot {
    #[must_use]
    pub const fn new(set: Arc<ShareSet>) -> Self {
        Self(set)
    }

    pub fn entries(&self) -> impl Iterator<Item = (&String, &ShareEntry)> {
        self.0.iter()
    }

    #[must_use]
    pub fn count(&self) -> usize {
        self.0.len()
    }

    /// # Errors
    /// Returns [`FramingError`] if encoding fails.
    pub fn begin(&self) -> Result<FixedFrame, FramingError> {
        encode::snapshot_begin(self.count())
    }

    /// # Errors
    /// Returns [`FramingError`] if encoding fails.
    pub fn end() -> Result<FixedFrame, FramingError> {
        encode::snapshot_end()
    }
}

#[derive(Clone, Debug)]
pub struct Delta {
    sent: Arc<ShareSet>,
    latest: Arc<ShareSet>,
}

impl Delta {
    pub fn changes(&self) -> impl Iterator<Item = ShareChange<'_>> {
        let (sent, latest) = (&*self.sent, &*self.latest);
        let gone_or_changed = sent
            .iter()
            .filter_map(|(path, was)| match latest.get(path) {
                None => Some(ShareChange::Removed(path)),
                Some(now) if now != was => Some(ShareChange::Changed(path, *now)),
                Some(_) => None,
            });
        let added = latest
            .iter()
            .filter(|(path, _)| !sent.contains_key(*path))
            .map(|(path, now)| ShareChange::Added(path, *now));
        gone_or_changed.chain(added)
    }
}

#[derive(Debug)]
pub enum ShareUpdate {
    Snapshot { gen_id: u64, snapshot: Snapshot },
    Delta { gen_id: u64, delta: Delta },
    Ended(FixedFrame),
}

#[derive(Debug)]
pub enum Wake {
    RecallsOwed,
    Shares(ShareUpdate),
    NamesOwed,
}

#[derive(Debug, Default)]
struct SharesState {
    latest: Option<Arc<ShareSet>>,
    sent: Option<Arc<ShareSet>>,
    ended: Option<FixedFrame>,
    gen_id: u64,
}

impl SharesState {
    fn take(&mut self) -> Option<ShareUpdate> {
        if let Some(ended) = self.ended.take() {
            return Some(ShareUpdate::Ended(ended));
        }
        let latest = Arc::clone(self.latest.as_ref()?);
        let gen_id = self.gen_id;
        match self.sent.replace(Arc::clone(&latest)) {
            None => Some(ShareUpdate::Snapshot {
                gen_id,
                snapshot: Snapshot(latest),
            }),
            Some(sent) if Arc::ptr_eq(&sent, &latest) => None,
            Some(sent) => Some(ShareUpdate::Delta {
                gen_id,
                delta: Delta { sent, latest },
            }),
        }
    }

    fn put_back(&mut self, update: ShareUpdate) {
        match update {
            ShareUpdate::Ended(frame) => {
                if self.ended.is_none() {
                    self.ended = Some(frame);
                }
            }
            ShareUpdate::Snapshot { gen_id, .. } if gen_id == self.gen_id => {
                self.sent = None;
            }
            ShareUpdate::Delta { gen_id, delta } if gen_id == self.gen_id => {
                self.sent = Some(delta.sent);
            }
            ShareUpdate::Snapshot { .. } | ShareUpdate::Delta { .. } => {}
        }
    }
}

enum QueueMsg {
    OweRecalls,
    OweNames,
    Open {
        entries: Arc<ShareSet>,
        reply: Option<Reply<u64>>,
    },
    Publish {
        entries: Arc<ShareSet>,
    },
    Unsubscribe {
        reply: Option<Reply<u64>>,
    },
    Finish {
        frame: Option<FixedFrame>,
    },
    Next {
        reply: oneshot::Sender<Wake>,
    },
}

struct QueueActor {
    recalls_owed: bool,
    shares: SharesState,
    names_owed: bool,
    waiter: Option<oneshot::Sender<Wake>>,
    sub_gen_tx: watch::Sender<u64>,
}

impl QueueActor {
    fn take_next(&mut self) -> Option<Wake> {
        if std::mem::take(&mut self.recalls_owed) {
            return Some(Wake::RecallsOwed);
        }
        if std::mem::take(&mut self.names_owed) {
            return Some(Wake::NamesOwed);
        }
        if let Some(update) = self.shares.take() {
            return Some(Wake::Shares(update));
        }
        None
    }

    fn put_back(&mut self, wake: Wake) {
        match wake {
            Wake::RecallsOwed => self.recalls_owed = true,
            Wake::Shares(update) => self.shares.put_back(update),
            Wake::NamesOwed => self.names_owed = true,
        }
    }

    fn flush_waiter(&mut self) {
        let Some(tx) = self.waiter.take() else {
            return;
        };
        if tx.is_closed() {
            return;
        }
        let Some(wake) = self.take_next() else {
            self.waiter = Some(tx);
            return;
        };
        if let Err(unsent) = tx.send(wake) {
            self.put_back(unsent);
        }
    }
}

impl Actor for QueueActor {
    type Message = QueueMsg;

    fn handle(
        &mut self,
        msg: Self::Message,
        _ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = Control<Self::Message>> + Send {
        match msg {
            QueueMsg::OweRecalls => {
                self.recalls_owed = true;
                self.flush_waiter();
            }
            QueueMsg::OweNames => {
                self.names_owed = true;
                self.flush_waiter();
            }
            QueueMsg::Open { entries, reply } => {
                let next_gen = self.shares.gen_id.wrapping_add(1);
                self.shares = SharesState {
                    latest: Some(entries),
                    sent: None,
                    ended: None,
                    gen_id: next_gen,
                };
                self.sub_gen_tx.send_modify(|cur| *cur = next_gen);
                if let Some(r) = reply {
                    r.send(next_gen);
                }
                self.flush_waiter();
            }
            QueueMsg::Publish { entries } => {
                if let Some(latest) = &mut self.shares.latest
                    && **latest != *entries
                {
                    *latest = entries;
                    self.flush_waiter();
                }
            }
            QueueMsg::Unsubscribe { reply } => {
                let next_gen = self.shares.gen_id.wrapping_add(1);
                self.shares = SharesState {
                    latest: None,
                    sent: None,
                    ended: None,
                    gen_id: next_gen,
                };
                self.sub_gen_tx.send_modify(|cur| *cur = next_gen);
                if let Some(r) = reply {
                    r.send(next_gen);
                }
            }
            QueueMsg::Finish { frame } => {
                let next_gen = self.shares.gen_id.wrapping_add(1);
                self.shares = SharesState {
                    latest: None,
                    sent: None,
                    ended: frame,
                    gen_id: next_gen,
                };
                self.sub_gen_tx.send_modify(|cur| *cur = next_gen);
                self.flush_waiter();
            }
            QueueMsg::Next { reply } => {
                if let Some(wake) = self.take_next() {
                    if let Err(unsent) = reply.send(wake) {
                        self.put_back(unsent);
                    }
                } else {
                    self.waiter = Some(reply);
                }
            }
        }
        std::future::ready(Control::Continue)
    }
}

#[derive(Clone, Debug)]
pub struct NotificationQueue {
    handle: ActorHandle<QueueMsg>,
    sub_gen_rx: watch::Receiver<u64>,
}

impl NotificationQueue {
    #[must_use]
    pub fn spawn() -> (Self, ActorRunner) {
        let (sub_gen_tx, sub_gen_rx) = watch::channel(0u64);
        let (handle, runner) = spawn_actor(QueueActor {
            recalls_owed: false,
            shares: SharesState::default(),
            names_owed: false,
            waiter: None,
            sub_gen_tx,
        });
        (Self { handle, sub_gen_rx }, runner)
    }

    pub fn owe_recalls(&self) {
        if self.handle.send(QueueMsg::OweRecalls).is_err() {
            tracing::trace!("notification queue stopped before owe_recalls");
        }
    }

    pub fn owe_names(&self) {
        if self.handle.send(QueueMsg::OweNames).is_err() {
            tracing::trace!("notification queue stopped before owe_names");
        }
    }

    pub fn open(&self, entries: Arc<ShareSet>) {
        if self
            .handle
            .send(QueueMsg::Open {
                entries,
                reply: None,
            })
            .is_err()
        {
            tracing::trace!("notification queue stopped before open");
        }
    }

    pub async fn subscribe(&self, entries: Arc<ShareSet>) -> Option<u64> {
        self.handle
            .ask(|reply| QueueMsg::Open {
                entries,
                reply: Some(reply),
            })
            .await
            .ok()
    }

    pub fn publish(&self, entries: Arc<ShareSet>) {
        if self.handle.send(QueueMsg::Publish { entries }).is_err() {
            tracing::trace!("notification queue stopped before publish");
        }
    }

    pub async fn unsubscribe(&self) -> Option<u64> {
        self.handle
            .ask(|reply| QueueMsg::Unsubscribe { reply: Some(reply) })
            .await
            .ok()
    }

    pub fn unsubscribe_now(&self) {
        if self
            .handle
            .send(QueueMsg::Unsubscribe { reply: None })
            .is_err()
        {
            tracing::trace!("notification queue stopped before unsubscribe_now");
        }
    }

    pub fn finish(&self, frame: Option<FixedFrame>) {
        if self.handle.send(QueueMsg::Finish { frame }).is_err() {
            tracing::trace!("notification queue stopped before finish");
        }
    }

    pub async fn next(&self) -> Option<Wake> {
        let (tx, rx) = oneshot::channel();
        self.handle.send(QueueMsg::Next { reply: tx }).ok()?;
        rx.await.ok()
    }

    #[must_use]
    pub fn subscription_gen(&self) -> watch::Receiver<u64> {
        self.sub_gen_rx.clone()
    }
}
