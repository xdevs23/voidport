use std::io::{self, IoSlice};
use std::ops::Deref;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::Poll;

use tokio::io::AsyncWrite;
use tokio::sync::{mpsc, oneshot};
use voidport_memory::Buffer;
use voidport_proto::fixed::FixedFrame;
use voidport_session::replay::Sent;

use super::Shared;
use crate::client::Death;

const MAX_IOV: usize = linux_raw_sys::general::UIO_MAXIOV as usize;

#[derive(Clone, Debug, Default)]
pub(crate) enum Payload {
    #[default]
    Empty,
    Shared {
        buffer: Arc<Buffer>,
        start: usize,
    },
}

impl Payload {
    pub(crate) fn slice_from(&self, offset: usize) -> Option<Self> {
        let len = self.len();
        if offset > len {
            return None;
        }
        if offset == len {
            return Some(Self::Empty);
        }
        match self {
            Self::Empty => Some(Self::Empty),
            Self::Shared { buffer, start } => Some(Self::Shared {
                buffer: Arc::clone(buffer),
                start: *start + offset,
            }),
        }
    }
}

impl From<Buffer> for Payload {
    fn from(buffer: Buffer) -> Self {
        if buffer.is_empty() {
            Self::Empty
        } else {
            Self::Shared {
                buffer: Arc::new(buffer),
                start: 0,
            }
        }
    }
}

impl Deref for Payload {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Empty => &[],
            Self::Shared { buffer, start } => &buffer[*start..],
        }
    }
}

#[derive(Debug)]
pub(crate) enum OutboundFrame {
    Buffer(Buffer),
    Fixed(FixedFrame),
}

impl From<Buffer> for OutboundFrame {
    fn from(buffer: Buffer) -> Self {
        Self::Buffer(buffer)
    }
}

impl From<FixedFrame> for OutboundFrame {
    fn from(frame: FixedFrame) -> Self {
        Self::Fixed(frame)
    }
}

impl Deref for OutboundFrame {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Buffer(buffer) => buffer,
            Self::Fixed(frame) => frame,
        }
    }
}

#[derive(Debug)]
pub(super) struct Outbound {
    pub(super) frame: OutboundFrame,
    pub(super) data: Payload,
    pub(super) done: oneshot::Sender<Sent>,
}

impl Outbound {
    fn byte_len(&self) -> usize {
        self.frame.len() + self.data.len()
    }

    fn slice_count(&self) -> usize {
        usize::from(!self.frame.is_empty()) + usize::from(!self.data.is_empty())
    }

    fn notify(self, sent: Sent) {
        if self.done.send(sent).is_err() {
            tracing::trace!("write caller dropped before completion");
        }
    }
}

pub(super) fn spawn<W: AsyncWrite + Unpin + Send + 'static>(
    writer: W,
    shared: Weak<Shared>,
) -> (mpsc::UnboundedSender<Outbound>, tokio::task::JoinHandle<()>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(run(writer, rx, shared));
    (tx, task)
}

async fn run<W: AsyncWrite + Unpin>(
    mut writer: W,
    mut rx: mpsc::UnboundedReceiver<Outbound>,
    shared: Weak<Shared>,
) {
    let mut batch = Vec::new();
    let mut next: Option<Outbound> = None;
    loop {
        let first = match next.take() {
            Some(item) => item,
            None => match rx.try_recv() {
                Ok(item) => item,
                Err(mpsc::error::TryRecvError::Empty) => {
                    batch.shrink_to(1);
                    match rx.recv().await {
                        Some(item) => item,
                        None => return,
                    }
                }
                Err(mpsc::error::TryRecvError::Disconnected) => return,
            },
        };
        if !connection_alive(&shared) {
            first.notify(Sent::Queued);
            return;
        }
        batch.clear();
        let mut slice_count = first.slice_count();
        batch.push(first);
        while batch.len() < MAX_IOV && slice_count < MAX_IOV {
            match rx.try_recv() {
                Ok(item) => {
                    let needed = item.slice_count();
                    if slice_count + needed > MAX_IOV {
                        next = Some(item);
                        break;
                    }
                    slice_count += needed;
                    batch.push(item);
                }
                Err(mpsc::error::TryRecvError::Empty | mpsc::error::TryRecvError::Disconnected) => {
                    break;
                }
            }
        }
        let batch_len = batch.len();
        let (written, result) = write_batch(&mut writer, &batch).await;
        if !finish_batch(&shared, &mut batch, written, result) {
            return;
        }
        if batch.capacity() > batch_len.saturating_mul(4) {
            batch.shrink_to(batch_len.saturating_mul(2));
        }
    }
}

fn connection_alive(shared: &Weak<Shared>) -> bool {
    shared.upgrade().is_some_and(|shared| !shared.is_dead())
}

fn bury_transport(shared: &Weak<Shared>, error: &io::Error) {
    if let Some(shared) = shared.upgrade() {
        shared.bury(Death::Transport(format!("the connection failed: {error}")));
    }
}

async fn write_batch<W: AsyncWrite + Unpin>(
    writer: &mut W,
    batch: &[Outbound],
) -> (usize, io::Result<()>) {
    let mut total = 0usize;
    let mut item_index = 0usize;
    let mut item_offset = 0usize;
    loop {
        while item_index < batch.len() && batch[item_index].byte_len() == 0 {
            item_index += 1;
            item_offset = 0;
        }
        if item_index == batch.len() {
            return (total, Ok(()));
        }
        let written = std::future::poll_fn(|cx| {
            let mut parts = [IoSlice::new(&[]); MAX_IOV];
            let count = fill_slices(&batch[item_index..], item_offset, &mut parts);
            if count == 0 {
                return Poll::Ready(Ok(0));
            }
            Pin::new(&mut *writer).poll_write_vectored(cx, &parts[..count])
        })
        .await;
        match written {
            Ok(0) => return (total, Err(io::ErrorKind::WriteZero.into())),
            Ok(mut wrote) => {
                total += wrote;
                while wrote > 0 && item_index < batch.len() {
                    let remaining = batch[item_index].byte_len() - item_offset;
                    if wrote >= remaining {
                        wrote -= remaining;
                        item_index += 1;
                        item_offset = 0;
                    } else {
                        item_offset += wrote;
                        wrote = 0;
                    }
                }
            }
            Err(error) => return (total, Err(error)),
        }
    }
}

fn fill_slices<'a>(
    batch: &'a [Outbound],
    mut skip: usize,
    parts: &mut [IoSlice<'a>; MAX_IOV],
) -> usize {
    let mut count = 0;
    for item in batch {
        for slice in [&*item.frame, &*item.data] {
            if skip >= slice.len() {
                skip -= slice.len();
                continue;
            }
            let tail = &slice[skip..];
            skip = 0;
            if !tail.is_empty()
                && let Some(slot) = parts.get_mut(count)
            {
                *slot = IoSlice::new(tail);
                count += 1;
            }
        }
    }
    count
}

fn classify_sent(written: &mut usize, len: usize) -> Sent {
    if *written >= len {
        *written -= len;
        Sent::Written
    } else {
        *written = 0;
        Sent::Queued
    }
}

fn finish_batch(
    shared: &Weak<Shared>,
    batch: &mut Vec<Outbound>,
    mut written: usize,
    result: io::Result<()>,
) -> bool {
    match result {
        Ok(()) => {
            for item in batch.drain(..) {
                item.notify(Sent::Written);
            }
            true
        }
        Err(error) => {
            bury_transport(shared, &error);
            for item in batch.drain(..) {
                let sent = classify_sent(&mut written, item.byte_len());
                item.notify(sent);
            }
            false
        }
    }
}
