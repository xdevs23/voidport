// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::VecDeque;
use std::io::{self, IoSlice};
use std::os::fd::BorrowedFd;
use std::pin::Pin;
use std::task::{Context, Poll};

use rustix::io::{Errno, ReadWriteFlags};
use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::oneshot;
use voidport_actor::{
    Actor, ActorContext, ActorHandle, ActorRunner, Control, Reply, spawn_actor, try_reserve_deque,
};
use voidport_proto::chain::CHAIN_HEAD_LEN;

use super::guest::{Areas, Chain, Failed, Unreached};
use crate::subscribe::NoticeSink;
use crate::wire::{self, Carried, End, Ending, FileOffset, Out, Then, Transfer, after_read};

#[derive(Debug)]
pub(crate) struct Framed {
    pub(crate) chain: Chain,
    pub(crate) reply: Areas,
    pub(crate) data: Areas,
}

impl Framed {
    pub(crate) fn split(chain: Chain, reply_len: u32) -> Option<Self> {
        let reply_len = usize::try_from(reply_len).ok()?;
        if !chain.accessible() || reply_len > chain.writable().len() {
            return None;
        }
        Some(Self {
            reply: chain.writable().slice(0, reply_len),
            data: chain.writable().starting_at(reply_len),
            chain,
        })
    }

    pub(crate) fn listen(chain: Chain, reply_len: u32) -> Option<Self> {
        Self::split(chain, reply_len).filter(|framed| {
            framed.chain.readable().len() == CHAIN_HEAD_LEN && framed.data.is_empty()
        })
    }

    pub(crate) fn put_reply(&self, mut at: usize, parts: &[IoSlice<'_>]) -> io::Result<usize> {
        for part in parts {
            self.chain
                .copy_in(&self.reply.starting_at(at), part)
                .map_err(io::Error::other)?;
            at += part.len();
        }
        Ok(at)
    }
}

pub(crate) struct ChainAnswer<'a> {
    framed: &'a Framed,
    at: usize,
}

impl<'a> ChainAnswer<'a> {
    pub(crate) const fn new(framed: &'a Framed) -> Self {
        Self { framed, at: 0 }
    }
}

impl Out for ChainAnswer<'_> {
    fn put_vectored(
        &mut self,
        parts: &mut [IoSlice<'_>],
    ) -> impl std::future::Future<Output = io::Result<()>> + Send {
        let res = self
            .framed
            .put_reply(self.at, parts)
            .map(|next| self.at = next);
        std::future::ready(res)
    }

    fn flush(&mut self) -> impl std::future::Future<Output = io::Result<()>> + Send {
        self.framed.chain.keep();
        std::future::ready(Ok(()))
    }
}

pub(crate) async fn answer_framed(framed: &Framed, bytes: &[u8]) -> io::Result<()> {
    let mut out = ChainAnswer::new(framed);
    out.put(bytes).await?;
    out.flush().await
}

pub(crate) struct ChainReader<'c> {
    chain: &'c Chain,
    pub(crate) at: usize,
}

impl<'c> ChainReader<'c> {
    pub(crate) const fn new(chain: &'c Chain) -> Self {
        Self {
            chain,
            at: CHAIN_HEAD_LEN,
        }
    }
}

impl AsyncRead for ChainReader<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let reader = self.get_mut();
        let readable = reader.chain.readable();
        let len = buffer
            .remaining()
            .min(readable.len().saturating_sub(reader.at));
        let into = buffer.initialize_unfilled_to(len);
        if let Err(unreached) = reader
            .chain
            .copy_out(&readable.starting_at(reader.at), into)
        {
            return Poll::Ready(Err(io::Error::other(unreached)));
        }
        buffer.advance(len);
        reader.at += len;
        Poll::Ready(Ok(()))
    }
}

enum ListensMsg {
    Park(Framed),
    Acquire { reply: oneshot::Sender<Framed> },
    Return(Framed),
    EndListening { reply: Reply<()> },
}

struct ListensActor {
    parked: VecDeque<Framed>,
    waiter: Option<oneshot::Sender<Framed>>,
    ended: bool,
}

impl ListensActor {
    fn try_deliver(&mut self) {
        let Some(tx) = self.waiter.take() else {
            return;
        };
        if tx.is_closed() {
            return;
        }
        let Some(framed) = self.parked.pop_front() else {
            self.waiter = Some(tx);
            return;
        };
        if let Err(returned) = tx.send(framed)
            && !self.ended
        {
            self.parked.push_front(returned);
        }
    }
}

impl Actor for ListensActor {
    type Message = ListensMsg;

    fn handle(
        &mut self,
        msg: Self::Message,
        _ctx: &mut ActorContext<Self::Message>,
    ) -> impl std::future::Future<Output = Control<Self::Message>> + Send {
        match msg {
            ListensMsg::Park(framed) => {
                if self.ended {
                    drop(framed);
                    return std::future::ready(Control::Continue);
                }
                if try_reserve_deque(&mut self.parked, 1).is_err() {
                    drop(framed);
                    return std::future::ready(Control::Continue);
                }
                self.parked.push_back(framed);
                self.try_deliver();
            }
            ListensMsg::Acquire { reply } => {
                if self.ended {
                    drop(reply);
                    return std::future::ready(Control::Continue);
                }
                if let Some(framed) = self.parked.pop_front() {
                    if let Err(returned) = reply.send(framed) {
                        self.parked.push_front(returned);
                    }
                } else {
                    self.waiter = Some(reply);
                }
            }
            ListensMsg::Return(framed) => {
                if !self.ended && try_reserve_deque(&mut self.parked, 1).is_ok() {
                    self.parked.push_front(framed);
                    self.try_deliver();
                } else {
                    drop(framed);
                }
            }
            ListensMsg::EndListening { reply } => {
                self.ended = true;
                self.parked.clear();
                drop(self.waiter.take());
                reply.send(());
                return std::future::ready(Control::Stop);
            }
        }
        std::future::ready(Control::Continue)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ListensHandle {
    handle: ActorHandle<ListensMsg>,
}

impl ListensHandle {
    pub(crate) fn spawn() -> (Self, ActorRunner) {
        let (handle, runner) = spawn_actor(ListensActor {
            parked: VecDeque::new(),
            waiter: None,
            ended: false,
        });
        (Self { handle }, runner)
    }

    pub(crate) fn park(&self, framed: Framed) {
        if self.handle.send(ListensMsg::Park(framed)).is_err() {
            tracing::trace!("listens actor stopped before parking chain");
        }
    }

    pub(crate) async fn end_listening(&self) {
        if self
            .handle
            .ask(|reply| ListensMsg::EndListening { reply })
            .await
            .is_err()
        {
            tracing::trace!("listens actor stopped before end_listening");
        }
    }
}

pub(crate) struct ListenWriter {
    listens: ListensHandle,
    framed: Option<Framed>,
    at: usize,
}

impl Out for ListenWriter {
    fn put_vectored(
        &mut self,
        parts: &mut [IoSlice<'_>],
    ) -> impl std::future::Future<Output = io::Result<()>> + Send {
        let res = match self.framed.as_ref() {
            Some(framed) => framed.put_reply(self.at, parts).map(|next| self.at = next),
            None => Err(io::Error::other("listen chain already flushed")),
        };
        std::future::ready(res)
    }

    fn flush(&mut self) -> impl std::future::Future<Output = io::Result<()>> + Send {
        if let Some(framed) = self.framed.take() {
            framed.chain.keep();
        }
        std::future::ready(Ok(()))
    }
}

impl Drop for ListenWriter {
    fn drop(&mut self) {
        if let Some(framed) = self.framed.take()
            && self.at == 0
            && self
                .listens
                .handle
                .send(ListensMsg::Return(framed))
                .is_err()
        {
            tracing::trace!("listens actor stopped before returning unused listen chain");
        }
    }
}

impl NoticeSink for ListensHandle {
    type Writer<'a> = ListenWriter;

    async fn acquire(&self) -> Option<(Self::Writer<'_>, Option<usize>)> {
        let (tx, rx) = oneshot::channel();
        self.handle.send(ListensMsg::Acquire { reply: tx }).ok()?;
        let framed = rx.await.ok()?;
        let room = framed.reply.len();
        Some((
            ListenWriter {
                listens: self.clone(),
                framed: Some(framed),
                at: 0,
            },
            Some(room),
        ))
    }
}

pub(crate) fn read_file_into_chain(
    chain: &Chain,
    fd: BorrowedFd<'_>,
    transfer: Transfer,
    offset: FileOffset,
    data: &Areas,
) -> Result<Carried, Unreached> {
    let want = data.len();
    let mut moved = 0usize;
    let ending = loop {
        if moved == want {
            break Ending::Delivered;
        }
        let rest = want - moved;
        let piece = wire::cut(rest, rest as u64, transfer.offset_alignment());
        let at = match offset.advanced(moved) {
            Ok(at) => at,
            Err(errno) => break Ending::Failed(End::File(errno)),
        };
        let area = data.slice(moved, piece);
        match chain.read_file(fd, at, &area) {
            Ok((read, asked)) => {
                moved += read;
                match after_read(fd, transfer.is_direct(), at, asked, read) {
                    Ok(Then::More) => {}
                    Ok(Then::Exhausted) => break Ending::Exhausted,
                    Ok(Then::Stop) => break Ending::Stopped,
                    Err(errno) => break Ending::Failed(End::File(errno)),
                }
            }
            Err(Failed::Host(errno)) => break Ending::Failed(End::File(errno)),
            Err(Failed::Guest(unreached)) => return Err(unreached),
        }
    };
    Ok(Carried {
        moved: moved as u64,
        ending,
        buffer: None,
    })
}

pub(crate) fn write_file_from_chain(
    chain: &Chain,
    fd: BorrowedFd<'_>,
    transfer: Transfer,
    flags: ReadWriteFlags,
    offset: FileOffset,
    data: &Areas,
) -> Result<Result<u64, Errno>, Unreached> {
    if flags.contains(ReadWriteFlags::APPEND) {
        return match chain.write_file(fd, offset, data, flags) {
            Ok((written, _)) => Ok(Ok(written as u64)),
            Err(Failed::Host(errno)) => Ok(Err(errno)),
            Err(Failed::Guest(unreached)) => Err(unreached),
        };
    }
    let mut moved = 0usize;
    while moved < data.len() {
        let rest = data.len() - moved;
        let piece = wire::cut(rest, rest as u64, transfer.offset_alignment());
        let written = offset
            .advanced(moved)
            .map_err(Failed::Host)
            .and_then(|start| {
                wire::write_at(transfer.is_direct(), piece, start, |done, at| {
                    chain.write_file(fd, at, &data.slice(moved + done, piece - done), flags)
                })
            });
        match written {
            Ok(written) => {
                moved += written;
                if written < piece {
                    break;
                }
            }
            Err(_) if moved > 0 => break,
            Err(Failed::Host(errno)) => return Ok(Err(errno)),
            Err(Failed::Guest(unreached)) => return Err(unreached),
        }
    }
    Ok(Ok(moved as u64))
}
