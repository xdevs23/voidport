// SPDX-License-Identifier: AGPL-3.0-only

use std::future::Future;
use std::io::{self, IoSlice};

use rustix::io::Errno;
use tokio::io::{AsyncWrite, AsyncWriteExt as _};
use voidport_proto::error::FramingError;
use voidport_proto::fixed::FixedFrame;
use voidport_proto::frame::FrameWriter;
use voidport_proto::message::ResponseBody;
use voidport_proto::opcode::Opcode;
use voidport_proto::piece::{self, Closing, PIECE_LEN_LEN};

use super::{End, Ending, PieceBuffer, Sink, Taken};

pub trait Out: Send {
    fn put_vectored(
        &mut self,
        parts: &mut [IoSlice<'_>],
    ) -> impl Future<Output = io::Result<()>> + Send;

    fn flush(&mut self) -> impl Future<Output = io::Result<()>> + Send;

    fn put(&mut self, bytes: &[u8]) -> impl Future<Output = io::Result<()>> + Send {
        async move { self.put_vectored(&mut [IoSlice::new(bytes)]).await }
    }
}

pub async fn write_all_vectored<W: AsyncWrite + Unpin + Send>(
    writer: &mut W,
    mut parts: &mut [IoSlice<'_>],
) -> io::Result<()> {
    IoSlice::advance_slices(&mut parts, 0);
    while !parts.is_empty() {
        match writer.write_vectored(parts).await? {
            0 => return Err(io::ErrorKind::WriteZero.into()),
            written => IoSlice::advance_slices(&mut parts, written),
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ended {
    Exhausted,
    Cut,
    Failed(Errno),
}

impl Ended {
    fn closing(self) -> Closing {
        match self {
            Self::Exhausted => Closing::done(true),
            Self::Cut => Closing::done(false),
            Self::Failed(errno) => Closing {
                status: -errno.raw_os_error(),
                exhausted: false,
            },
        }
    }
}

fn length_word(len: usize) -> io::Result<[u8; PIECE_LEN_LEN]> {
    piece::length(len).map_err(|error| io::Error::other(error.to_string()))
}

fn write_refusal(
    into: &mut [u8],
    request_id: u64,
    opcode: Opcode,
    errno: Errno,
) -> Result<&[u8], FramingError> {
    FrameWriter::error_response(into, request_id, opcode, -errno.raw_os_error())
}

#[derive(Debug)]
pub struct ReplySink<'o, O> {
    out: &'o mut O,
    head: FixedFrame,
    started: bool,
    request_id: u64,
    opcode: Opcode,
}

impl<'o, O: Out> ReplySink<'o, O> {
    pub fn new<M: ResponseBody + Default>(
        out: &'o mut O,
        request_id: u64,
    ) -> Result<Self, FramingError> {
        Ok(Self {
            out,
            head: FixedFrame::response(request_id, &M::default())?,
            started: false,
            request_id,
            opcode: M::OPCODE,
        })
    }

    #[must_use]
    pub const fn out_mut(&mut self) -> &mut O {
        self.out
    }

    pub async fn start(&mut self) -> io::Result<()> {
        if !self.started {
            self.out.put(&self.head).await?;
            self.started = true;
        }
        Ok(())
    }

    pub async fn piece(&mut self, piece: &[u8]) -> io::Result<()> {
        self.start().await?;
        let length = length_word(piece.len())?;
        self.out
            .put_vectored(&mut [IoSlice::new(&length), IoSlice::new(piece)])
            .await
    }

    pub async fn placed(&mut self, len: usize) -> io::Result<()> {
        self.start().await?;
        self.out.put(&length_word(len)?).await
    }

    pub async fn close(&mut self, ended: Ended) -> io::Result<()> {
        match ended {
            Ended::Failed(errno) if !self.started => {
                let mut bytes = [0u8; FrameWriter::ERROR_RESPONSE_LEN];
                let reply = write_refusal(&mut bytes, self.request_id, self.opcode, errno)
                    .map_err(|error| io::Error::other(error.to_string()))?;
                self.out.put(reply).await?;
                self.started = true;
                Ok(())
            }
            ended => {
                let closing = ended.closing().encode();
                if self.started {
                    self.out.put(&closing).await
                } else {
                    self.started = true;
                    self.out
                        .put_vectored(&mut [IoSlice::new(&self.head), IoSlice::new(&closing)])
                        .await
                }
            }
        }
    }

    pub async fn finish(&mut self, ending: Ending) -> io::Result<()> {
        self.finish_placed(0, ending).await
    }

    pub async fn finish_placed(&mut self, moved: usize, ending: Ending) -> io::Result<()> {
        let ended = match ending {
            Ending::Failed(End::Socket(error)) => return Err(error),
            Ending::Failed(End::Oom(_)) => Ended::Failed(Errno::NOMEM),
            Ending::Failed(End::File(errno)) => Ended::Failed(errno),
            Ending::Exhausted => Ended::Exhausted,
            Ending::Delivered | Ending::Stopped | Ending::Short => Ended::Cut,
        };
        if moved == 0 {
            return self.close(ended).await;
        }
        let (length, closing) = (length_word(moved)?, ended.closing().encode());
        if self.started {
            self.out
                .put_vectored(&mut [IoSlice::new(&length), IoSlice::new(&closing)])
                .await
        } else {
            self.started = true;
            self.out
                .put_vectored(&mut [
                    IoSlice::new(&self.head),
                    IoSlice::new(&length),
                    IoSlice::new(&closing),
                ])
                .await
        }
    }
}

impl<O: Out> Sink for ReplySink<'_, O> {
    async fn write(&mut self, buffer: PieceBuffer, len: usize) -> Result<Taken, End> {
        self.piece(&buffer[..len]).await.map_err(End::Socket)?;
        Ok(Taken {
            buffer: Some(buffer),
            len,
        })
    }
}
