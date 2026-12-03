use std::collections::{HashMap, VecDeque};
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::Notify;
use voidport_memory::Memory;
use voidport_proto::chain::CHAIN_HEAD_LEN;

use super::super::{Replies, Room};
use crate::data::virtio::guest::{Areas, Chain};
use crate::data::wire::{Out, when_polled};

pub(super) struct Framed {
    pub(super) chain: Chain,
    reply: Areas,
    pub(super) data: Areas,
}

impl Framed {
    pub(super) fn split(chain: Chain, reply_len: u32) -> Option<Self> {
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

    /// A listen chain lists the head and the reply area, and nothing else.
    pub(super) fn listen(chain: Chain, reply_len: u32) -> Option<Self> {
        Self::split(chain, reply_len).filter(|framed| {
            framed.chain.readable().len() == CHAIN_HEAD_LEN && framed.data.len() == 0
        })
    }

    /// Writes `parts` into the reply area from `at` on, and returns where the
    /// next part goes.
    fn put_reply(&self, mut at: usize, parts: &[IoSlice<'_>]) -> io::Result<usize> {
        for part in parts {
            self.chain
                .copy_in(&self.reply.starting_at(at), part)
                .map_err(io::Error::other)?;
            at += part.len();
        }
        Ok(at)
    }
}

#[derive(Default)]
pub(super) struct Chains {
    requests: Mutex<HashMap<u64, Arc<Framed>>>,
    listens: Listens,
}

/// The listen chains of the channel, kept until a notification goes into one.
#[derive(Default)]
struct Listens {
    parked: Mutex<Parked>,
    arrived: Notify,
}

#[derive(Default)]
struct Parked {
    chains: VecDeque<Framed>,
    /// How many chains a [`Listen`] has taken out. The room of each stays
    /// reserved, so a chain that goes back unwritten never allocates.
    lent: usize,
    /// Once the channel has ended, a listen chain finishes at once with nothing
    /// written.
    ended: bool,
}

impl Chains {
    /// The room of the entry parks while the host refuses it, with the lock
    /// let go. `None` when `request_id` is registered already.
    pub(super) async fn register(
        &self,
        request_id: u64,
        framed: &Arc<Framed>,
        memory: &Arc<Memory>,
    ) -> Option<Registered<'_>> {
        let registered = memory
            .obtain(|attempt| {
                let mut requests = self.requests();
                if requests.contains_key(&request_id) {
                    return Ok(false);
                }
                attempt.reserve(&mut *requests, 1)?;
                let _vacant = requests.insert(request_id, Arc::clone(framed));
                Ok(true)
            })
            .await;
        registered.then_some(Registered {
            chains: self,
            request_id,
        })
    }

    /// Keeps `framed`, a listen chain, until a notification goes into it. The
    /// room parks while the host refuses it. A chain that arrives after the
    /// channel ended finishes with nothing written.
    pub(super) async fn park_listen(&self, framed: Framed, memory: &Arc<Memory>) {
        let mut arriving = Some(framed);
        let refused = memory
            .obtain(|attempt| {
                let mut parked = self.parked();
                if parked.ended {
                    return Ok(arriving.take());
                }
                let room = parked.lent + 1;
                attempt.reserve(&mut parked.chains, room)?;
                parked.chains.extend(arriving.take());
                Ok(None)
            })
            .await;
        match refused {
            Some(ended) => drop(ended),
            None => self.listens.arrived.notify_one(),
        }
    }

    /// Waits for a listen chain, which goes back to the others when it is
    /// dropped with nothing written into it.
    pub(super) async fn listen(&self) -> Listen<'_> {
        loop {
            let arrived = self.listens.arrived.notified();
            let taken = {
                let mut parked = self.parked();
                let taken = parked.chains.pop_front();
                parked.lent += usize::from(taken.is_some());
                taken
            };
            if let Some(framed) = taken {
                return Listen {
                    chains: self,
                    framed: Some(framed),
                    at: 0,
                };
            }
            arrived.await;
        }
    }

    /// The channel has ended: every listen chain kept finishes with nothing
    /// written, and so does every one that arrives from now on.
    pub(super) fn end_listening(&self) {
        let ended = {
            let mut parked = self.parked();
            parked.ended = true;
            std::mem::take(&mut parked.chains)
        };
        drop(ended);
    }

    fn give_back(&self, framed: Option<Framed>) {
        let mut parked = self.parked();
        parked.lent -= 1;
        let refused = if parked.ended {
            framed
        } else {
            // The room was reserved when the chain was parked.
            if let Some(framed) = framed {
                parked.chains.push_front(framed);
            }
            None
        };
        drop(parked);
        drop(refused);
    }

    fn requests(&self) -> MutexGuard<'_, HashMap<u64, Arc<Framed>>> {
        self.requests.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn parked(&self) -> MutexGuard<'_, Parked> {
        self.listens
            .parked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl Replies for Chains {
    type Reply<'a> = Answer;

    type Notices<'a> = Listen<'a>;

    fn reply(&self, request_id: u64) -> impl Future<Output = Option<Answer>> {
        when_polled(move || {
            let framed = self.requests().get(&request_id).map(Arc::clone);
            framed.map(Answer::new)
        })
    }

    fn room(_reply: &Answer) -> io::Result<Room> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn notices(&self) -> impl Future<Output = Listen<'_>> + Send {
        self.listen()
    }

    fn notice_room(notices: &Listen<'_>) -> Option<usize> {
        Some(notices.room())
    }
}

pub(super) struct Registered<'c> {
    chains: &'c Chains,
    request_id: u64,
}

impl Drop for Registered<'_> {
    fn drop(&mut self) {
        drop(self.chains.requests().remove(&self.request_id));
    }
}

pub(super) struct Answer {
    framed: Arc<Framed>,
    at: usize,
}

impl Answer {
    fn new(framed: Arc<Framed>) -> Self {
        Self { framed, at: 0 }
    }

    fn copy_in(&mut self, parts: &[IoSlice<'_>]) -> io::Result<()> {
        self.at = self.framed.put_reply(self.at, parts)?;
        Ok(())
    }
}

impl Out for Answer {
    fn put_vectored(&mut self, parts: &mut [IoSlice<'_>]) -> impl Future<Output = io::Result<()>> {
        when_polled(move || self.copy_in(parts))
    }

    fn flush(&mut self) -> impl Future<Output = io::Result<()>> {
        when_polled(move || {
            self.framed.chain.keep();
            Ok(())
        })
    }
}

/// One listen chain, into which one notification goes whole. The flush
/// finishes the chain with the notification in it. A chain dropped with
/// nothing written goes back to the others, and one dropped with part of a
/// notification finishes with nothing written.
pub(super) struct Listen<'c> {
    chains: &'c Chains,
    /// Until the flush.
    framed: Option<Framed>,
    at: usize,
}

impl Listen<'_> {
    /// How many bytes the notification may have.
    fn room(&self) -> usize {
        self.framed
            .as_ref()
            .map_or(0, |framed| framed.reply.len().saturating_sub(self.at))
    }

    fn copy_in(&mut self, parts: &[IoSlice<'_>]) -> io::Result<()> {
        let framed = self.framed.as_ref().ok_or_else(|| {
            io::Error::other("a listen chain carries one notification, and it has finished")
        })?;
        self.at = framed.put_reply(self.at, parts)?;
        Ok(())
    }
}

impl Out for Listen<'_> {
    fn put_vectored(&mut self, parts: &mut [IoSlice<'_>]) -> impl Future<Output = io::Result<()>> {
        when_polled(move || self.copy_in(parts))
    }

    fn flush(&mut self) -> impl Future<Output = io::Result<()>> {
        when_polled(move || {
            if let Some(framed) = self.framed.take() {
                framed.chain.keep();
                self.chains.give_back(None);
            }
            Ok(())
        })
    }
}

impl Drop for Listen<'_> {
    fn drop(&mut self) {
        let Some(framed) = self.framed.take() else {
            return;
        };
        let unwritten = (self.at == 0).then_some(framed);
        self.chains.give_back(unwritten);
    }
}

pub(super) async fn answer(framed: &Arc<Framed>, reply: &[u8]) -> io::Result<()> {
    let mut answer = Answer::new(Arc::clone(framed));
    answer.put(reply).await?;
    answer.flush().await
}

pub(super) struct Reader<'c> {
    chain: &'c Chain,
    pub(super) at: usize,
}

impl<'c> Reader<'c> {
    pub(super) fn new(chain: &'c Chain) -> Self {
        Self {
            chain,
            at: CHAIN_HEAD_LEN,
        }
    }

    pub(super) fn is_done(&self) -> bool {
        self.at == self.chain.readable().len()
    }
}

impl AsyncRead for Reader<'_> {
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
