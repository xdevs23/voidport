use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fmt;
use std::panic::resume_unwind;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::watch;
use voidport_memory::Buffer;
use voidport_proto::chain::{ChainHead, ChainKind, ChannelNumber};
use voidport_proto::error::FramingError;
use voidport_proto::frame::Frame;
use voidport_proto::length::wire_len;
use voidport_proto::limits::LIMITS;
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::file::WriteRequest;
use voidport_tasks::Tasks;
use zerocopy::IntoBytes as _;

use super::super::{
    Connection, Hello, dispatch, handshake, hello_reply, leave, notify, read_request,
};
use super::reply::{Chains, Framed, Reader, answer};
use super::transfer::ChainRequest;
use crate::data::ops;
use crate::data::server::DataPlane;
use crate::data::session::Peer;
use crate::data::virtio::dax::{ChannelDax, DaxShmem, Owner};
use crate::data::virtio::guest::{Areas, Chain};

pub(in crate::data) struct Channels {
    plane: Arc<DataPlane>,
    peer: Peer,
    window: Arc<DaxShmem>,
    slots: Mutex<HashMap<ChannelNumber, Slot>>,
    /// Counts the `Hello` requests being replied to, so one whose channel was
    /// ended meanwhile opens nothing.
    hellos: AtomicU64,
    tasks: Tasks,
}

enum Slot {
    Opening(u64),
    Open {
        connection: Arc<Connection<Chains>>,
        gone: watch::Receiver<bool>,
    },
}

impl fmt::Debug for Channels {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Channels")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

impl Channels {
    pub(in crate::data) fn new(plane: Arc<DataPlane>, peer: Peer, window: Arc<DaxShmem>) -> Self {
        Self {
            plane,
            peer,
            window,
            slots: Mutex::default(),
            hellos: AtomicU64::new(0),
            tasks: Tasks::new("a vhost-user connection"),
        }
    }

    pub(in crate::data) fn serve(self: &Arc<Self>, chain: Chain) {
        self.tasks.spawn(Arc::clone(self).serve_one(chain));
    }

    /// For the end of the device: no chain arrives any more, so every task
    /// ends once the channels are reset.
    pub(in crate::data) async fn close(&self) {
        self.reset().await;
        self.tasks.join().await;
    }

    pub(in crate::data) async fn reset(&self) {
        let slots: Vec<Slot> = self.slots().drain().map(|(_, slot)| slot).collect();
        let mut leaving = Vec::new();
        for slot in slots {
            if let Slot::Open { connection, gone } = slot {
                connection.stop();
                leaving.push(gone);
            }
        }
        for gone in leaving {
            left(gone).await;
        }
    }

    async fn serve_one(self: Arc<Self>, chain: Chain) {
        let mut head = ChainHead::default();
        if chain
            .copy_out(chain.readable(), head.as_mut_bytes())
            .is_err()
        {
            return;
        }
        let channel = head.channel();
        match head.kind() {
            Ok(ChainKind::Frame) => match Framed::split(chain, head.reply_len.get()) {
                Some(framed) => self.frame(channel, Arc::new(framed)).await,
                None => self.end(channel).await,
            },
            Ok(ChainKind::Listen) => match Framed::listen(chain, head.reply_len.get()) {
                Some(framed) => self.listen(channel, framed).await,
                None => self.end(channel).await,
            },
            Ok(ChainKind::Close) | Err(_) => self.end(channel).await,
            Ok(ChainKind::Reset) => self.reset().await,
        }
    }

    /// A listen chain of a channel that is not open, or that stops before the
    /// chain is kept, finishes with nothing written.
    async fn listen(&self, channel: ChannelNumber, framed: Framed) {
        let open = match self.slots().get(&channel) {
            Some(Slot::Open { connection, .. }) => Some(Arc::clone(connection)),
            Some(Slot::Opening(_)) | None => None,
        };
        let Some(connection) = open else {
            return;
        };
        let parking = connection
            .replies
            .park_listen(framed, connection.plane.memory());
        let _stopped_first = connection.unless_stopped(parking).await;
    }

    async fn frame(self: &Arc<Self>, channel: ChannelNumber, framed: Arc<Framed>) {
        let open = match self.slots().get(&channel) {
            None => None,
            Some(Slot::Opening(_)) => return,
            Some(Slot::Open { connection, .. }) => Some(Arc::clone(connection)),
        };
        match open {
            None => self.open(channel, framed).await,
            Some(connection) => self.request(channel, connection, framed).await,
        }
    }

    async fn open(self: &Arc<Self>, channel: ChannelNumber, framed: Arc<Framed>) {
        let hello = self.hellos.fetch_add(1, Ordering::Relaxed);
        {
            match self.slots().entry(channel) {
                Entry::Occupied(_) => return,
                Entry::Vacant(vacant) => {
                    let _opening = vacant.insert(Slot::Opening(hello));
                }
            }
        }
        let mut reader = Reader::new(&framed.chain);
        let judged = handshake(&mut reader, &self.plane, &self.peer, None).await;
        let whole = reader.is_done();
        let (request_id, session, link, pings) = match judged {
            Ok(Hello::Accepted {
                request_id,
                session,
                link,
                pings,
            }) if whole => (request_id, session, link, pings),
            Ok(Hello::Accepted { session, link, .. }) => {
                self.abandon(channel, hello);
                return leave(&self.plane, &session, &link).await;
            }
            Ok(Hello::Refused { request_id, errno }) => {
                self.abandon(channel, hello);
                if let Ok(reply) = ops::error_reply(request_id, Opcode::Hello, errno) {
                    drop(answer(&framed, &reply).await);
                }
                return;
            }
            Ok(Hello::Closed) | Err(_) => return self.abandon(channel, hello),
        };
        let Ok(reply) =
            hello_reply(self.plane.memory(), request_id, link.id(), &session, pings).await
        else {
            self.abandon(channel, hello);
            return leave(&self.plane, &session, &link).await;
        };
        let window = ChannelDax::new(&self.window, Owner::new(channel, link.stopped()));
        let connection = Connection::new(
            &self.plane,
            &session,
            &link,
            Chains::default(),
            Some(window),
        );
        let (gone_sender, gone) = watch::channel(false);
        let opened = {
            let mut slots = self.slots();
            let slot = slots.get_mut(&channel);
            match slot {
                Some(slot) if matches!(*slot, Slot::Opening(replying) if replying == hello) => {
                    *slot = Slot::Open {
                        connection: Arc::clone(&connection),
                        gone,
                    };
                    true
                }
                _ => false,
            }
        };
        if !opened {
            return leave(&self.plane, &session, &link).await;
        }
        self.tasks
            .spawn(Arc::clone(self).watch(channel, Arc::clone(&connection), gone_sender));
        connection.spawn(notify(Arc::clone(&connection)));
        if answer(&framed, &reply).await.is_err() {
            connection.stop();
        }
    }

    fn abandon(&self, channel: ChannelNumber, hello: u64) {
        let mut slots = self.slots();
        if matches!(slots.get(&channel), Some(Slot::Opening(replying)) if *replying == hello) {
            drop(slots.remove(&channel));
        }
    }

    /// The task is started while the channel still belongs to the connection,
    /// under the lock that the end of the connection takes to free the channel:
    /// a connection that has begun waiting for its tasks never starts another.
    async fn request(
        &self,
        channel: ChannelNumber,
        connection: Arc<Connection<Chains>>,
        framed: Arc<Framed>,
    ) {
        let (bytes, payload) = {
            let mut reader = Reader::new(&framed.chain);
            let mut stopped = connection.stopped();
            let read = tokio::select! {
                biased;
                _ = stopped.wait_for(|stopped| *stopped) => return,
                read = read_request(&mut reader, connection.plane.memory()) => read,
            };
            match read {
                Ok(Some(bytes)) => (bytes, framed.chain.readable().starting_at(reader.at)),
                Ok(None) => return connection.stop(),
                Err(error) => {
                    tracing::debug!(%error, "closing a channel on a chain it cannot read");
                    return connection.stop();
                }
            }
        };
        let slots = self.slots();
        if matches!(slots.get(&channel), Some(Slot::Open { connection: open, .. }) if Arc::ptr_eq(open, &connection))
        {
            connection.spawn(serve_request(
                Arc::clone(&connection),
                framed,
                bytes,
                payload,
            ));
        }
    }

    async fn end(&self, channel: ChannelNumber) {
        let open = match self.slots().get(&channel) {
            Some(Slot::Open { connection, gone }) => Some((Arc::clone(connection), gone.clone())),
            _ => None,
        };
        if let Some((connection, gone)) = open {
            connection.stop();
            left(gone).await;
        }
    }

    async fn watch(
        self: Arc<Self>,
        channel: ChannelNumber,
        connection: Arc<Connection<Chains>>,
        gone: watch::Sender<bool>,
    ) {
        let mut stopped = connection.stopped();
        drop(stopped.wait_for(|stopped| *stopped).await);
        connection.replies.end_listening();
        {
            let mut slots = self.slots();
            if matches!(slots.get(&channel), Some(Slot::Open { connection: open, .. }) if Arc::ptr_eq(open, &connection))
            {
                drop(slots.remove(&channel));
            }
        }
        connection.close().await;
        if let Some(window) = connection.window.clone() {
            unmap_all(window).await;
        }
        leave(&self.plane, &connection.session, &connection.link).await;
        gone.send_modify(|gone| *gone = true);
    }

    fn slots(&self) -> MutexGuard<'_, HashMap<ChannelNumber, Slot>> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

async fn left(mut gone: watch::Receiver<bool>) {
    drop(gone.wait_for(|gone| *gone).await);
}

/// The ranges of the channel are taken back before its end is reported, so a
/// guest that closed the channel finds them free.
async fn unmap_all(window: ChannelDax) {
    if let Err(failure) = tokio::task::spawn_blocking(move || window.unmap_all()).await
        && failure.is_panic()
    {
        resume_unwind(failure.into_panic());
    }
}

async fn serve_request(
    connection: Arc<Connection<Chains>>,
    framed: Arc<Framed>,
    bytes: Buffer,
    payload: Areas,
) {
    let (request_id, opcode) = match fitting(&bytes, &payload) {
        Ok(fitting) => fitting,
        Err(error) => return connection.poison(&error),
    };
    // A request without a reply, a `forget`, may share its id with a later
    // request.
    let _registered = if opcode.has_response() {
        let registering =
            connection
                .replies
                .register(request_id, &framed, connection.plane.memory());
        let Some(registered) = registering.await else {
            return connection.poison(&FramingError::DuplicateRequestId { request_id });
        };
        Some(registered)
    } else {
        None
    };
    let request = ChainRequest { framed, payload };
    match dispatch(&connection, request, bytes).await {
        Ok(true) => {}
        Ok(false) => connection.stop(),
        Err(error) => {
            tracing::debug!(%error, "closing a channel on a request it could not handle");
            connection.stop();
        }
    }
}

fn fitting(bytes: &[u8], payload: &Areas) -> Result<(u64, Opcode), FramingError> {
    let frame = Frame::parse(bytes, &LIMITS)?;
    let opcode = frame
        .opcode()
        .map_err(|unknown| FramingError::UnknownOpcode { opcode: unknown.0 })?;
    let declared = match opcode {
        Opcode::Write => frame.request::<WriteRequest>()?.body().data_len.get(),
        _ => 0,
    };
    if wire_len(payload.len()) != Ok(declared) {
        return Err(FramingError::PayloadLengthMismatch {
            declared,
            found: payload.len(),
        });
    }
    Ok((frame.request_id(), opcode))
}
