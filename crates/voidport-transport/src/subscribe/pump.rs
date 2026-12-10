// SPDX-License-Identifier: AGPL-3.0-only

use std::future::Future;
use std::io;

use thiserror::Error;
use tokio::sync::watch;
use voidport_actor::try_vec_with_capacity;
use voidport_linux_limits::LIMITS;
use voidport_proto::error::FramingError;
use voidport_proto::fixed::FixedFrame;
use voidport_proto::ops::share::{ShareEntryHeader, ShareSnapshotPart};
use voidport_proto::piece::{self, CLOSING_LEN, Closing, PIECE_LEN_LEN};

use super::encode::{
    NAME_REMOVED_LONGEST, SHARE_CHANGE_LONGEST, encode_entry, name_removed_frame, recall_frame,
};
use super::{Delta, NotificationQueue, RecallNotice, RemovedName, ShareUpdate, Snapshot, Wake};
use crate::wire::Out;

#[derive(Debug, Error)]
pub enum NoticeError {
    #[error("connection stopping")]
    Stopping,
    #[error("notification frame encoding failed")]
    Encode(#[from] FramingError),
    #[error("notification allocation failed")]
    Oom,
    #[error("notification I/O failed")]
    Io(#[from] io::Error),
}

pub trait NoticeSink: Send {
    type Writer<'a>: Out
    where
        Self: 'a;

    fn acquire(&self) -> impl Future<Output = Option<(Self::Writer<'_>, Option<usize>)>> + Send;
}

pub trait NoticeProvider: Send + Sync {
    fn take_owed_recall(&self, queue: &NotificationQueue) -> Option<RecallNotice>;
    fn take_removed_name(&self, queue: &NotificationQueue) -> Option<RemovedName>;
}

/// # Errors
/// Returns [`NoticeError`] if encoding, allocation, or writing fails, or if the
/// connection is stopping.
pub async fn pump_notifications<S: NoticeSink, P: NoticeProvider + ?Sized>(
    queue: &NotificationQueue,
    sink: &S,
    provider: &P,
    mut stopped: watch::Receiver<bool>,
    mut draining: watch::Receiver<bool>,
) -> Result<(), NoticeError> {
    let mut sub_gen = queue.subscription_gen();
    loop {
        let wake = tokio::select! {
            biased;
            _ = stopped.wait_for(|flag| *flag) => return Ok(()),
            _ = draining.wait_for(|flag| *flag) => return Ok(()),
            wake = queue.next() => match wake {
                Some(wake) => wake,
                None => return Ok(()),
            },
        };
        match wake {
            Wake::RecallsOwed => {
                while let Some(notice) = provider.take_owed_recall(queue) {
                    let frame = recall_frame(&notice)?;
                    write_frame(sink, &frame, &mut stopped, None).await?;
                }
            }
            Wake::NamesOwed => {
                let mut buf = [0u8; NAME_REMOVED_LONGEST];
                while let Some(removed) = provider.take_removed_name(queue) {
                    let len = name_removed_frame(removed.parent, &removed.name, &mut buf)?;
                    write_frame(sink, &buf[..len], &mut stopped, None).await?;
                }
            }
            Wake::Shares(ShareUpdate::Ended(frame)) => {
                write_frame(sink, &frame, &mut stopped, None).await?;
            }
            Wake::Shares(ShareUpdate::Snapshot { gen_id, snapshot }) => {
                write_snapshot(sink, &snapshot, gen_id, &mut stopped, &mut sub_gen).await?;
            }
            Wake::Shares(ShareUpdate::Delta { gen_id, delta }) => {
                write_delta(sink, &delta, gen_id, &mut stopped, &mut sub_gen).await?;
            }
        }
    }
}

async fn acquire_with_cancel<'a, S: NoticeSink>(
    sink: &'a S,
    stopped: &mut watch::Receiver<bool>,
    cancel_on_gen: Option<(u64, &mut watch::Receiver<u64>)>,
) -> Result<Option<(S::Writer<'a>, Option<usize>)>, NoticeError> {
    if let Some((expected_gen, sub_gen)) = cancel_on_gen {
        if *sub_gen.borrow() != expected_gen {
            return Ok(None);
        }
        tokio::select! {
            biased;
            _ = stopped.wait_for(|flag| *flag) => Err(NoticeError::Stopping),
            _ = sub_gen.wait_for(|cur| *cur != expected_gen) => Ok(None),
            acquired = sink.acquire() => Ok(acquired),
        }
    } else {
        tokio::select! {
            biased;
            _ = stopped.wait_for(|flag| *flag) => Err(NoticeError::Stopping),
            acquired = sink.acquire() => Ok(acquired),
        }
    }
}

async fn write_frame<S: NoticeSink>(
    sink: &S,
    frame: &[u8],
    stopped: &mut watch::Receiver<bool>,
    cancel_on_gen: Option<(u64, &mut watch::Receiver<u64>)>,
) -> Result<(), NoticeError> {
    let Some((mut writer, room)) = acquire_with_cancel(sink, stopped, cancel_on_gen).await? else {
        return Ok(());
    };
    if let Some(limit) = room
        && frame.len() > limit
    {
        tracing::debug!(
            len = frame.len(),
            room = limit,
            "a notification longer than the client takes is left out"
        );
        return Ok(());
    }
    writer.put(frame).await?;
    writer.flush().await?;
    Ok(())
}

async fn write_snapshot<S: NoticeSink>(
    sink: &S,
    snapshot: &Snapshot,
    gen_id: u64,
    stopped: &mut watch::Receiver<bool>,
    sub_gen: &mut watch::Receiver<u64>,
) -> Result<(), NoticeError> {
    let begin = snapshot.begin()?;
    write_frame(sink, &begin, stopped, Some((gen_id, sub_gen))).await?;
    if snapshot.count() > 0 {
        let max_entry = size_of::<ShareEntryHeader>() + LIMITS.path_max as usize;
        let mut entry_buf = try_vec_with_capacity::<u8>(max_entry).map_err(|_| NoticeError::Oom)?;
        entry_buf.resize(max_entry, 0);
        let head = FixedFrame::notification(&ShareSnapshotPart)?;
        let closing = Closing::done(false).encode();
        let part_overhead = head.len() + PIECE_LEN_LEN + CLOSING_LEN;

        let mut iter = snapshot.entries().peekable();
        while iter.peek().is_some() {
            let Some((mut writer, room)) =
                acquire_with_cancel(sink, stopped, Some((gen_id, sub_gen))).await?
            else {
                return Ok(());
            };
            let mut left = match room {
                None => None,
                Some(limit) => {
                    let Some(entries_room) = limit.checked_sub(part_overhead) else {
                        tracing::debug!(
                            room = limit,
                            "a snapshot part is left out, since the client takes no notification long enough for one"
                        );
                        break;
                    };
                    Some(entries_room)
                }
            };
            let mut wrote_any = false;
            while let Some(&(path, entry)) = iter.peek() {
                let len = encode_entry(path, entry, &mut entry_buf)?;
                let piece_total = PIECE_LEN_LEN + len;
                if left.is_some_and(|rem| piece_total > rem) {
                    if wrote_any {
                        break;
                    }
                    tracing::debug!(
                        path,
                        len = piece_total,
                        "a share entry longer than the client takes in one notification is left out"
                    );
                    if iter.next().is_none() {
                        break;
                    }
                    continue;
                }
                if !wrote_any {
                    writer.put(&head).await?;
                    wrote_any = true;
                }
                let length = piece::length(len)?;
                writer
                    .put_vectored(&mut [
                        io::IoSlice::new(&length),
                        io::IoSlice::new(&entry_buf[..len]),
                    ])
                    .await?;
                left = left.map(|rem| rem - piece_total);
                if iter.next().is_none() {
                    break;
                }
            }
            if wrote_any {
                writer.put(&closing).await?;
                writer.flush().await?;
            }
        }
    }
    let end = Snapshot::end()?;
    write_frame(sink, &end, stopped, Some((gen_id, sub_gen))).await?;
    Ok(())
}

async fn write_delta<S: NoticeSink>(
    sink: &S,
    delta: &Delta,
    gen_id: u64,
    stopped: &mut watch::Receiver<bool>,
    sub_gen: &mut watch::Receiver<u64>,
) -> Result<(), NoticeError> {
    let mut changes = delta.changes().peekable();
    if changes.peek().is_none() {
        return Ok(());
    }
    let mut buf =
        try_vec_with_capacity::<u8>(SHARE_CHANGE_LONGEST).map_err(|_| NoticeError::Oom)?;
    buf.resize(SHARE_CHANGE_LONGEST, 0);
    for change in changes {
        if *sub_gen.borrow() != gen_id {
            return Ok(());
        }
        let len = change.encode(&mut buf)?;
        write_frame(sink, &buf[..len], stopped, Some((gen_id, sub_gen))).await?;
    }
    Ok(())
}
