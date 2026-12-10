// SPDX-License-Identifier: AGPL-3.0-only

use std::io::{self, IoSlice};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::{Notify, mpsc, watch};
use voidport_linux_limits::LIMITS;
use voidport_proto::fixed::FixedFrame;
use voidport_proto::frame::{Frame, Parsed};
use voidport_proto::opcode::NotificationOpcode;
use voidport_proto::ops::recall::Grants;
use voidport_proto::ops::share::ShareEnded;
use zerocopy::byteorder::little_endian::U32;

use super::TestResult;
use crate::subscribe::{
    NoticeError, NoticeProvider, NoticeSink, NotificationQueue, RecallCovers, RecallNotice,
    RemovedName, ShareEntry, ShareKind, ShareMode, ShareSet, ShareUpdate, Wake, pump_notifications,
};
use crate::wire::Out;

struct ListProvider {
    recalls: Vec<RecallNotice>,
    names: Vec<RemovedName>,
    recall_idx: AtomicUsize,
    name_idx: AtomicUsize,
}

impl NoticeProvider for ListProvider {
    fn take_owed_recall(&self, _queue: &NotificationQueue) -> Option<RecallNotice> {
        let i = self.recall_idx.fetch_add(1, Ordering::SeqCst);
        self.recalls.get(i).copied()
    }

    fn take_removed_name(&self, _queue: &NotificationQueue) -> Option<RemovedName> {
        let i = self.name_idx.fetch_add(1, Ordering::SeqCst);
        self.names.get(i).cloned()
    }
}

struct RecordingOut {
    buf: Vec<u8>,
    tx: mpsc::UnboundedSender<Vec<u8>>,
}

impl Out for RecordingOut {
    fn put(&mut self, bytes: &[u8]) -> impl std::future::Future<Output = io::Result<()>> + Send {
        self.buf.extend_from_slice(bytes);
        std::future::ready(Ok(()))
    }

    fn put_vectored(
        &mut self,
        parts: &mut [IoSlice<'_>],
    ) -> impl std::future::Future<Output = io::Result<()>> + Send {
        for part in parts {
            self.buf.extend_from_slice(part);
        }
        std::future::ready(Ok(()))
    }

    fn flush(&mut self) -> impl std::future::Future<Output = io::Result<()>> + Send {
        let frame = std::mem::take(&mut self.buf);
        assert!(self.tx.send(frame).is_ok());
        std::future::ready(Ok(()))
    }
}

struct RecordingSink {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    max_bytes: Option<usize>,
}

impl NoticeSink for RecordingSink {
    type Writer<'a> = RecordingOut;

    fn acquire(
        &self,
    ) -> impl std::future::Future<Output = Option<(Self::Writer<'_>, Option<usize>)>> + Send {
        let out = RecordingOut {
            buf: Vec::new(),
            tx: self.tx.clone(),
        };
        std::future::ready(Some((out, self.max_bytes)))
    }
}

struct BlockingSink {
    entered: Arc<Notify>,
    release: Arc<Notify>,
}

impl NoticeSink for BlockingSink {
    type Writer<'a> = RecordingOut;

    async fn acquire(&self) -> Option<(Self::Writer<'_>, Option<usize>)> {
        self.entered.notify_one();
        self.release.notified().await;
        None
    }
}

fn single_share_set(path: &str) -> Arc<ShareSet> {
    let mut set = ShareSet::new();
    assert!(
        set.insert(
            path.to_owned(),
            ShareEntry {
                mode: ShareMode::Ro,
                kind: ShareKind::Directory,
            },
        )
        .is_none()
    );
    Arc::new(set)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn notification_queue_strict_priority_recalls_names_shares() -> TestResult {
    let (queue, runner) = NotificationQueue::spawn();
    let _gen = queue
        .subscribe(single_share_set("/a"))
        .await
        .ok_or("subscribe failed")?;

    queue.publish(Arc::new(ShareSet::new()));
    let ended_frame = FixedFrame::notification(&ShareEnded { reason: U32::ZERO })?;
    queue.finish(Some(ended_frame));
    queue.owe_names();
    queue.owe_recalls();

    let first = queue.next().await;
    assert!(matches!(first, Some(Wake::RecallsOwed)));

    let second = queue.next().await;
    assert!(matches!(second, Some(Wake::NamesOwed)));

    let third = queue.next().await;
    assert!(matches!(third, Some(Wake::Shares(ShareUpdate::Ended(_)))));

    runner.stop().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pump_drains_all_queued_recalls_and_names_per_wake() -> TestResult {
    let (queue, runner) = NotificationQueue::spawn();
    let provider = ListProvider {
        recalls: vec![
            RecallNotice {
                node_id: 1,
                recall: 10,
                covers: RecallCovers::Grants(Grants::PAGES),
            },
            RecallNotice {
                node_id: 2,
                recall: 20,
                covers: RecallCovers::WindowFrom(4096),
            },
        ],
        names: vec![
            RemovedName {
                parent: 1,
                name: b"a".to_vec(),
            },
            RemovedName {
                parent: 1,
                name: b"b".to_vec(),
            },
        ],
        recall_idx: AtomicUsize::new(0),
        name_idx: AtomicUsize::new(0),
    };
    queue.owe_names();
    queue.owe_recalls();

    let (tx, mut rx) = mpsc::unbounded_channel();
    let sink = RecordingSink {
        tx,
        max_bytes: None,
    };
    let (stop_tx, stopped) = watch::channel(false);
    let (_drain_tx, draining) = watch::channel(false);

    let pump_queue = queue.clone();
    let pump = tokio::spawn(async move {
        pump_notifications(&pump_queue, &sink, &provider, stopped, draining).await
    });

    for _ in 0..4 {
        let frame = rx.recv().await.ok_or("expected notification frame")?;
        assert_ne!(frame.len(), 0);
    }

    stop_tx.send_modify(|flag| *flag = true);
    pump.await??;
    runner.stop().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unsubscribe_and_resubscribe_deadlock_free_while_pump_parked() -> TestResult {
    let (queue, queue_runner) = NotificationQueue::spawn();
    let (stop_tx, stopped) = watch::channel(false);
    let (_drain_tx, draining) = watch::channel(false);

    let _gen = queue
        .subscribe(Arc::new(ShareSet::new()))
        .await
        .ok_or("subscribe failed")?;
    let provider = ListProvider {
        recalls: vec![RecallNotice {
            node_id: 7,
            recall: 11,
            covers: RecallCovers::Grants(Grants::PAGES),
        }],
        names: Vec::new(),
        recall_idx: AtomicUsize::new(0),
        name_idx: AtomicUsize::new(0),
    };
    queue.owe_recalls();

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let sink = BlockingSink {
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    };

    let pump_queue = queue.clone();
    let pump = tokio::spawn(async move {
        pump_notifications(&pump_queue, &sink, &provider, stopped, draining).await
    });

    entered.notified().await;

    let _unsub_gen = queue.unsubscribe().await.ok_or("unsubscribe failed")?;
    let _resub_gen = queue
        .subscribe(Arc::new(ShareSet::new()))
        .await
        .ok_or("re-subscribe failed")?;

    stop_tx.send_modify(|flag| *flag = true);
    release.notify_one();
    let pump_res = pump.await?;
    assert!(matches!(pump_res, Ok(()) | Err(NoticeError::Stopping)));

    queue_runner.stop().await?;
    Ok(())
}

fn parse_notification_opcode(
    bytes: &[u8],
) -> Result<NotificationOpcode, Box<dyn std::error::Error + Send + Sync>> {
    let Parsed::Frame(frame) = Frame::parse_prefix(bytes, &LIMITS)? else {
        return Err("incomplete notification frame".into());
    };
    Ok(frame.notification_opcode()?)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn room_36_skips_oversized_share_notices_and_delivers_recall() -> TestResult {
    let (queue, runner) = NotificationQueue::spawn();
    let _gen = queue
        .subscribe(single_share_set("/tree"))
        .await
        .ok_or("subscribe failed")?;

    let provider = ListProvider {
        recalls: vec![RecallNotice {
            node_id: 9,
            recall: 42,
            covers: RecallCovers::Grants(Grants::PAGES),
        }],
        names: Vec::new(),
        recall_idx: AtomicUsize::new(0),
        name_idx: AtomicUsize::new(0),
    };

    let (tx, mut rx) = mpsc::unbounded_channel();
    let sink = RecordingSink {
        tx,
        max_bytes: Some(36),
    };
    let (stop_tx, stopped) = watch::channel(false);
    let (_drain_tx, draining) = watch::channel(false);

    let pump_queue = queue.clone();
    let pump = tokio::spawn(async move {
        pump_notifications(&pump_queue, &sink, &provider, stopped, draining).await
    });

    let begin = rx.recv().await.ok_or("expected ShareSnapshotBegin")?;
    assert_eq!(
        parse_notification_opcode(&begin)?,
        NotificationOpcode::ShareSnapshotBegin
    );
    assert!(begin.len() <= 36);

    let end = rx.recv().await.ok_or("expected ShareSnapshotEnd")?;
    assert_eq!(
        parse_notification_opcode(&end)?,
        NotificationOpcode::ShareSnapshotEnd
    );
    assert!(end.len() <= 36);

    let mut next_shares = ShareSet::new();
    let entry = ShareEntry {
        mode: ShareMode::Ro,
        kind: ShareKind::Directory,
    };
    assert!(next_shares.insert("/tree".to_owned(), entry).is_none());
    assert!(
        next_shares
            .insert("/some/longer/share/path".to_owned(), entry)
            .is_none()
    );
    assert!(next_shares.insert("/z".to_owned(), entry).is_none());
    queue.publish(Arc::new(next_shares));

    let added = rx.recv().await.ok_or("expected fitting ShareAdded")?;
    assert_eq!(
        parse_notification_opcode(&added)?,
        NotificationOpcode::ShareAdded
    );
    assert!(added.len() <= 36);

    queue.owe_recalls();
    let recall = rx.recv().await.ok_or("expected Recall")?;
    assert_eq!(
        parse_notification_opcode(&recall)?,
        NotificationOpcode::Recall
    );
    assert_eq!(recall.len(), 36);

    stop_tx.send_modify(|flag| *flag = true);
    pump.await??;
    assert!(rx.try_recv().is_err());
    runner.stop().await?;
    Ok(())
}

struct CountingOut {
    inner: RecordingOut,
    finished: watch::Sender<usize>,
}

impl Out for CountingOut {
    fn put(&mut self, bytes: &[u8]) -> impl std::future::Future<Output = io::Result<()>> + Send {
        self.inner.put(bytes)
    }

    fn put_vectored(
        &mut self,
        parts: &mut [IoSlice<'_>],
    ) -> impl std::future::Future<Output = io::Result<()>> + Send {
        self.inner.put_vectored(parts)
    }

    fn flush(&mut self) -> impl std::future::Future<Output = io::Result<()>> + Send {
        self.inner.flush()
    }
}

impl Drop for CountingOut {
    fn drop(&mut self) {
        self.finished.send_modify(|count| *count += 1);
    }
}

struct CountingSink {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    max_bytes: Option<usize>,
    finished: watch::Sender<usize>,
}

impl NoticeSink for CountingSink {
    type Writer<'a> = CountingOut;

    fn acquire(
        &self,
    ) -> impl std::future::Future<Output = Option<(Self::Writer<'_>, Option<usize>)>> + Send {
        let out = CountingOut {
            inner: RecordingOut {
                buf: Vec::new(),
                tx: self.tx.clone(),
            },
            finished: self.finished.clone(),
        };
        std::future::ready(Some((out, self.max_bytes)))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oversized_snapshot_entries_and_tiny_chains_are_left_out_cleanly() -> TestResult {
    let (queue, runner) = NotificationQueue::spawn();
    let mut shares = ShareSet::new();
    let entry = ShareEntry {
        mode: ShareMode::Rw,
        kind: ShareKind::Directory,
    };
    assert!(
        shares
            .insert("/a/very/long/share/path".to_owned(), entry)
            .is_none()
    );
    assert!(shares.insert("/b".to_owned(), entry).is_none());
    let _gen = queue
        .subscribe(Arc::new(shares))
        .await
        .ok_or("subscribe failed")?;

    let provider = ListProvider {
        recalls: Vec::new(),
        names: Vec::new(),
        recall_idx: AtomicUsize::new(0),
        name_idx: AtomicUsize::new(0),
    };
    let (tx, mut rx) = mpsc::unbounded_channel();
    let sink = RecordingSink {
        tx,
        max_bytes: Some(40),
    };
    let (stop_tx, stopped) = watch::channel(false);
    let (_drain_tx, draining) = watch::channel(false);

    let pump_queue = queue.clone();
    let pump = tokio::spawn(async move {
        pump_notifications(&pump_queue, &sink, &provider, stopped, draining).await
    });

    let begin = rx.recv().await.ok_or("expected ShareSnapshotBegin")?;
    assert_eq!(
        parse_notification_opcode(&begin)?,
        NotificationOpcode::ShareSnapshotBegin
    );

    let part = rx.recv().await.ok_or("expected ShareSnapshotPart")?;
    assert_eq!(
        parse_notification_opcode(&part)?,
        NotificationOpcode::ShareSnapshotPart
    );
    assert!(part.len() <= 40);

    let end = rx.recv().await.ok_or("expected ShareSnapshotEnd")?;
    assert_eq!(
        parse_notification_opcode(&end)?,
        NotificationOpcode::ShareSnapshotEnd
    );

    stop_tx.send_modify(|flag| *flag = true);
    pump.await??;
    assert!(rx.try_recv().is_err());
    runner.stop().await?;

    let (queue, runner) = NotificationQueue::spawn();
    let _gen = queue
        .subscribe(single_share_set("/b"))
        .await
        .ok_or("subscribe failed")?;
    queue.owe_recalls();
    queue.owe_names();
    let provider = ListProvider {
        recalls: vec![RecallNotice {
            node_id: 1,
            recall: 2,
            covers: RecallCovers::Grants(Grants::PAGES),
        }],
        names: vec![RemovedName {
            parent: 1,
            name: b"gone-file".to_vec(),
        }],
        recall_idx: AtomicUsize::new(0),
        name_idx: AtomicUsize::new(0),
    };
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (finished_tx, mut finished_rx) = watch::channel(0usize);
    let sink = CountingSink {
        tx,
        max_bytes: Some(8),
        finished: finished_tx,
    };
    let (stop_tx, stopped) = watch::channel(false);
    let (_drain_tx, draining) = watch::channel(false);
    let pump_queue = queue.clone();
    let pump = tokio::spawn(async move {
        pump_notifications(&pump_queue, &sink, &provider, stopped, draining).await
    });
    drop(finished_rx.wait_for(|count| *count >= 5).await?);
    stop_tx.send_modify(|flag| *flag = true);
    pump.await??;
    assert_eq!(*finished_rx.borrow(), 5);
    assert!(rx.try_recv().is_err());
    runner.stop().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn encode_error_fails_explicitly() -> TestResult {
    let (tx, _rx) = mpsc::unbounded_channel();
    let (queue, runner) = NotificationQueue::spawn();
    queue.owe_names();
    let provider = ListProvider {
        recalls: Vec::new(),
        names: vec![RemovedName {
            parent: 1,
            name: vec![b'x'; LIMITS.name_max as usize + 16],
        }],
        recall_idx: AtomicUsize::new(0),
        name_idx: AtomicUsize::new(0),
    };
    let sink = RecordingSink {
        tx,
        max_bytes: None,
    };
    let (_stop_tx, stopped) = watch::channel(false);
    let (_drain_tx, draining) = watch::channel(false);
    let res = pump_notifications(&queue, &sink, &provider, stopped, draining).await;
    assert!(matches!(res, Err(NoticeError::Encode(_))));
    runner.stop().await?;
    Ok(())
}
