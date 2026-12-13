// SPDX-License-Identifier: AGPL-3.0-only

mod io_ends;
mod reply;

use std::future::Future;
use std::io;
use std::ops::{Deref, DerefMut};

use rustix::io::Errno;
use voidport_actor::{OomError, try_vec_with_capacity};
pub use voidport_host::{FileOffset, Transfer};

pub use io_ends::{
    FileSink, FileSource, SocketSource, after_read, write_at, write_collected, write_collected_io,
    written_or_errno,
};
pub use reply::{Ended, Out, ReplySink, write_all_vectored};

pub const WRITE_CALL_PIECES: usize = libc::UIO_MAXIOV as usize;

#[must_use]
pub fn exceeds_write_call(data_len: u32) -> bool {
    let page_mask = rustix::param::page_size().saturating_sub(1);
    let max_rw = (i32::MAX as usize) & !page_mask;
    (data_len as usize) > max_rw
}

#[derive(Debug)]
pub struct PieceBuffer {
    storage: Vec<u8>,
    start: usize,
    len: usize,
}

impl PieceBuffer {
    pub fn try_aligned(len: usize, alignment: usize) -> Result<Self, OomError> {
        let align = alignment.max(1);
        let extra = align.saturating_sub(1);
        let total = len.checked_add(extra).ok_or_else(OomError::new)?;
        let mut storage = try_vec_with_capacity::<u8>(total)?;
        storage.resize(total, 0);
        let start = if align <= 1 {
            0
        } else {
            let rem = (storage.as_ptr() as usize) % align;
            if rem == 0 { 0 } else { align - rem }
        };
        Ok(Self {
            storage,
            start,
            len,
        })
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(crate) fn into_parts(self) -> (Vec<u8>, usize, usize) {
        (self.storage, self.start, self.len)
    }

    pub(crate) const fn from_parts(storage: Vec<u8>, start: usize, len: usize) -> Self {
        Self {
            storage,
            start,
            len,
        }
    }
}

impl Deref for PieceBuffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.storage[self.start..self.start + self.len]
    }
}

impl DerefMut for PieceBuffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.storage[self.start..self.start + self.len]
    }
}

#[derive(Debug)]
pub enum End {
    File(Errno),
    Socket(io::Error),
    Oom(OomError),
}

impl End {
    #[must_use]
    pub fn stopping() -> Self {
        Self::Socket(io::Error::other("connection stopping"))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Then {
    More,
    Exhausted,
    Stop,
}

#[derive(Debug)]
pub struct Filled {
    pub buffer: PieceBuffer,
    pub len: usize,
    pub then: Then,
}

#[derive(Debug)]
pub struct Taken {
    pub buffer: Option<PieceBuffer>,
    pub len: usize,
}

pub trait Source: Send {
    fn read(
        &mut self,
        buffer: PieceBuffer,
        len: usize,
    ) -> impl Future<Output = Result<Filled, End>> + Send;
}

pub trait Sink: Send {
    fn write(
        &mut self,
        buffer: PieceBuffer,
        len: usize,
    ) -> impl Future<Output = Result<Taken, End>> + Send;
}

pub trait Stage: Send {
    fn pass(&mut self, piece: &[u8]);
}

#[derive(Debug)]
pub enum Ending {
    Delivered,
    Exhausted,
    Stopped,
    Short,
    Failed(End),
}

#[derive(Debug)]
pub struct Carried {
    pub moved: u64,
    pub ending: Ending,
    pub buffer: Option<PieceBuffer>,
}

pub struct First {
    piece: Next,
    want: u64,
}

impl First {
    #[must_use]
    pub const fn is_end(&self) -> bool {
        matches!(self.piece, Next::End(..))
    }

    pub fn release_end_buffer(&mut self) {
        if let Next::End(_, buffer) = &mut self.piece {
            drop(buffer.take());
        }
    }
}

enum Next {
    Piece(Filled),
    End(Ending, Option<PieceBuffer>),
}

impl Next {
    fn into_buffer(self) -> Option<PieceBuffer> {
        match self {
            Self::Piece(filled) => Some(filled.buffer),
            Self::End(_, buffer) => buffer,
        }
    }
}

pub async fn carry<S: Source, K: Sink>(
    source: &mut S,
    stages: &mut [&mut dyn Stage],
    sink: &mut K,
    (buffer, spare): (PieceBuffer, Option<PieceBuffer>),
    want: u64,
    mut cut_fn: impl FnMut(u64, u64) -> usize + Send,
) -> Carried {
    let first = first_piece(source, stages, buffer, want, &mut cut_fn).await;
    carry_from(source, stages, sink, first, spare, cut_fn).await
}

pub async fn first_piece<S: Source>(
    source: &mut S,
    stages: &mut [&mut dyn Stage],
    buffer: PieceBuffer,
    want: u64,
    cut_fn: &mut (impl FnMut(u64, u64) -> usize + Send),
) -> First {
    First {
        piece: next_piece(source, stages, buffer, 0, want, cut_fn).await,
        want,
    }
}

pub async fn carry_from<S: Source, K: Sink>(
    source: &mut S,
    stages: &mut [&mut dyn Stage],
    sink: &mut K,
    First { piece: first, want }: First,
    mut spare: Option<PieceBuffer>,
    mut cut_fn: impl FnMut(u64, u64) -> usize + Send,
) -> Carried {
    let mut moved = 0u64;
    let mut piece = match first {
        Next::Piece(filled) => filled,
        Next::End(ending, buffer) => {
            return Carried {
                moved,
                ending,
                buffer: buffer.or(spare),
            };
        }
    };
    loop {
        let Filled {
            buffer: filled,
            len,
            then,
        } = piece;
        let after = moved.saturating_add(len as u64);
        let overlapped = if then == Then::More && after < want {
            spare.take()
        } else {
            None
        };
        let (written, following) = match overlapped {
            Some(spare_buf) => {
                let (written, following) = tokio::join!(
                    sink.write(filled, len),
                    next_piece(source, stages, spare_buf, after, want, &mut cut_fn)
                );
                (written, Some(following))
            }
            None => (sink.write(filled, len).await, None),
        };
        let Taken {
            buffer: taken_back,
            len: taken,
        } = match written {
            Ok(taken) => taken,
            Err(end) => {
                let (ending, buffer) = sink_ending(Ending::Failed(end), following);
                return Carried {
                    moved,
                    ending,
                    buffer: buffer.or(spare),
                };
            }
        };
        moved = moved.saturating_add(taken as u64);
        if taken < len {
            let (ending, read_ahead) = sink_ending(Ending::Short, following);
            return Carried {
                moved,
                ending,
                buffer: taken_back.or(read_ahead).or(spare),
            };
        }
        let next = match (following, then) {
            (Some(following), _) => {
                if let Some(buf) = taken_back {
                    spare = Some(buf);
                }
                following
            }
            (None, Then::More) => match taken_back {
                Some(buf) => next_piece(source, stages, buf, moved, want, &mut cut_fn).await,
                None => Next::End(Ending::Short, None),
            },
            (None, Then::Exhausted) => Next::End(Ending::Exhausted, taken_back),
            (None, Then::Stop) => Next::End(Ending::Stopped, taken_back),
        };
        piece = match next {
            Next::Piece(filled) => filled,
            Next::End(ending, buffer) => {
                return Carried {
                    moved,
                    ending,
                    buffer: buffer.or(spare),
                };
            }
        };
    }
}

fn sink_ending(ending: Ending, following: Option<Next>) -> (Ending, Option<PieceBuffer>) {
    match (ending, following) {
        (
            Ending::Failed(End::File(_)) | Ending::Short,
            Some(Next::End(Ending::Failed(End::Socket(error)), buffer)),
        ) => (Ending::Failed(End::Socket(error)), buffer),
        (ending, following) => (ending, following.and_then(Next::into_buffer)),
    }
}

async fn next_piece<S: Source>(
    source: &mut S,
    stages: &mut [&mut dyn Stage],
    buffer: PieceBuffer,
    moved: u64,
    want: u64,
    cut_fn: &mut (impl FnMut(u64, u64) -> usize + Send),
) -> Next {
    if moved >= want {
        return Next::End(Ending::Delivered, Some(buffer));
    }
    let len = cut_fn(moved, want - moved).clamp(1, buffer.len().max(1));
    match source.read(buffer, len).await {
        Err(end) => Next::End(Ending::Failed(end), None),
        Ok(Filled { buffer, len: 0, .. }) => Next::End(Ending::Exhausted, Some(buffer)),
        Ok(filled) => {
            for stage in stages.iter_mut() {
                stage.pass(&filled.buffer[..filled.len]);
            }
            Next::Piece(filled)
        }
    }
}

#[must_use]
pub fn cut(piece: usize, remaining: u64, alignment: Option<usize>) -> usize {
    let len = usize::try_from(remaining).unwrap_or(usize::MAX).min(piece);
    if let Some(alignment) = alignment {
        let tail = len % alignment.max(1);
        if tail != 0 && len > tail {
            return len - tail;
        }
    }
    len
}
