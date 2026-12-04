//! The serving side of the socket pair: it receives what the holder hands
//! over, sends bind and close requests to the holder and is told when to stop.

use std::convert::Infallible;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::Arc;

use tokio::sync::{mpsc, oneshot};
use voidport_control::Listener;

use super::HolderError;
use super::message::{
    Answer, HOLDER_MESSAGE_DESCRIPTORS, HandOver, Handing, Outgoing, PairEnd, ToHolder,
};
use crate::data::listener::{HeldId, HeldListener, ListenerSockets, SocketsError};
use crate::error::render;
use crate::socket::HandedUnixSocket;
use crate::state::InstanceLock;

/// What the holder hands a serving process.
#[derive(Debug)]
pub struct Handed {
    pub lock: InstanceLock,
    pub control: HandedUnixSocket,
    pub listeners: Vec<HeldListener>,
}

/// What a serving process gets once it has what the holder hands over.
#[derive(Debug)]
pub struct Serving {
    pub handed: Handed,
    pub holder: Holder,
    pub ready: Ready,
    pub stopped: Stopped,
}

/// Receives what the holder hands over on `pair` and runs `serve` with it.
/// The holder answers the requests of [`Holder`] until `serve` returns.
///
/// # Errors
///
/// A [`HolderError`] where the hand-over fails, or the error of `serve`.
pub async fn serve<E: From<HolderError>>(
    pair: OwnedFd,
    state_file: &Path,
    control_socket: &Path,
    serve: impl AsyncFnOnce(Serving) -> Result<(), E>,
) -> Result<(), E> {
    let pair = Arc::new(PairEnd::new(pair).map_err(HolderError::Exchange)?);
    let handed = receive_hand_over(&pair, state_file, control_socket).await?;
    let (holder, stopped, link) = link(Arc::clone(&pair));
    let serving = Serving {
        handed,
        holder,
        ready: Ready(pair),
        stopped,
    };
    tokio::select! {
        served = serve(serving) => served,
        never = link.run() => match never {},
    }
}

/// Receives the messages that the holder sends, in the order it sends them.
pub(super) async fn receive_hand_over(
    pair: &PairEnd,
    state_file: &Path,
    control_socket: &Path,
) -> Result<Handed, HolderError> {
    let lock = match receive_hand_over_message(pair).await? {
        (HandOver::Lock, descriptors) => {
            let mut descriptors = descriptors.into_iter();
            let sidecar = descriptors.next().ok_or(HolderError::Descriptors)?;
            InstanceLock::adopt(state_file, sidecar, descriptors.next())
        }
        _ => return Err(HolderError::OutOfOrder),
    };
    let control = match receive_hand_over_message(pair).await? {
        (HandOver::Control, descriptors) => HandedUnixSocket::new(
            control_socket.to_path_buf(),
            single_descriptor(descriptors)?.into(),
        ),
        _ => return Err(HolderError::OutOfOrder),
    };
    let mut listeners = Vec::new();
    loop {
        match receive_hand_over_message(pair).await? {
            (HandOver::Listener(Handing { id, config }), descriptors) => {
                let socket = single_descriptor(descriptors)?;
                listeners
                    .push(HeldListener::adopt(id, config, socket).map_err(HolderError::Adopt)?);
            }
            (HandOver::Handed, descriptors) if descriptors.is_empty() => {
                return Ok(Handed {
                    lock,
                    control,
                    listeners,
                });
            }
            _ => return Err(HolderError::OutOfOrder),
        }
    }
}

async fn receive_hand_over_message(
    pair: &PairEnd,
) -> Result<(HandOver, Vec<OwnedFd>), HolderError> {
    pair.receive(HOLDER_MESSAGE_DESCRIPTORS)
        .await
        .map_err(HolderError::Exchange)?
        .ok_or(HolderError::Ended)
}

fn single_descriptor(descriptors: Vec<OwnedFd>) -> Result<OwnedFd, HolderError> {
    let [descriptor] =
        <[OwnedFd; 1]>::try_from(descriptors).map_err(|_closed| HolderError::Descriptors)?;
    Ok(descriptor)
}

/// Reports to the holder that the serving process is ready.
#[derive(Debug)]
pub struct Ready(Arc<PairEnd>);

impl Ready {
    /// # Errors
    ///
    /// [`HolderError::Exchange`] where the message cannot be sent.
    pub async fn report(self) -> Result<(), HolderError> {
        let ready = Outgoing::new(&ToHolder::Ready, []).map_err(HolderError::Exchange)?;
        self.0.send(&ready).await.map_err(HolderError::Exchange)
    }
}

/// The serving process sends its requests through [`Holder`] while [`Link`]
/// runs, and [`Stopped`] resolves once it is to stop.
fn link(pair: Arc<PairEnd>) -> (Holder, Stopped, Link) {
    let (asks, asked) = mpsc::channel(1);
    let (stop, stopped) = oneshot::channel();
    (Holder(asks), Stopped(stopped), Link { pair, asked, stop })
}

#[derive(Debug)]
enum Ask {
    Bind {
        config: Listener,
        answer: oneshot::Sender<Result<(HeldId, OwnedFd), SocketsError>>,
    },
    Close {
        id: HeldId,
        answer: oneshot::Sender<Result<(), SocketsError>>,
    },
}

impl Ask {
    fn message(&self) -> ToHolder {
        match self {
            Self::Bind { config, .. } => ToHolder::Bind {
                config: config.clone(),
            },
            Self::Close { id, .. } => ToHolder::Close { id: *id },
        }
    }

    fn answer(self, message: Answer, descriptors: Vec<OwnedFd>) -> Result<(), HolderError> {
        match (self, message) {
            (Self::Bind { config, answer }, Answer::Listener(handing))
                if handing.config == config =>
            {
                settle(answer, Ok((handing.id, single_descriptor(descriptors)?)));
            }
            (Self::Bind { answer, .. }, Answer::BindFailed { failure }) => {
                settle(answer, Err(SocketsError::Bind(failure.into())));
            }
            (Self::Bind { answer, .. }, Answer::Stopping) => {
                settle(answer, Err(SocketsError::Stopping));
            }
            (Self::Close { id, answer }, Answer::Closed { id: closed }) if id == closed => {
                settle(answer, Ok(()));
            }
            _ => return Err(HolderError::OutOfOrder),
        }
        Ok(())
    }
}

/// The thread of the request is blocked until its answer arrives, so the
/// answer is unread only once that thread is gone.
fn settle<T>(answer: oneshot::Sender<T>, value: T) {
    let _asker_gone = answer.send(value);
}

/// Sends the holder process requests to bind and close listeners.
#[derive(Clone, Debug)]
pub struct Holder(mpsc::Sender<Ask>);

impl Holder {
    /// Once the link has ended, the request is dropped together with its
    /// answer.
    fn ask<T>(
        &self,
        ask: impl FnOnce(oneshot::Sender<Result<T, SocketsError>>) -> Ask,
    ) -> Result<T, SocketsError> {
        let gone = || SocketsError::Unanswered(HolderError::Gone);
        let (answer, answered) = oneshot::channel();
        self.0
            .blocking_send(ask(answer))
            .map_err(|_unsent| gone())?;
        answered
            .blocking_recv()
            .unwrap_or_else(|_unanswered| Err(gone()))
    }
}

impl ListenerSockets for Holder {
    fn bind(&self, config: &Listener) -> Result<HeldListener, SocketsError> {
        let (id, socket) = self.ask(|answer| Ask::Bind {
            config: config.clone(),
            answer,
        })?;
        HeldListener::adopt(id, config.clone(), socket).or_else(|error| {
            // The holder has open only the sockets that this process can run.
            self.close(id)?;
            Err(SocketsError::Bind(error))
        })
    }

    fn close(&self, id: HeldId) -> Result<(), SocketsError> {
        self.ask(|answer| Ask::Close { id, answer })
    }
}

#[derive(Debug)]
pub struct Stopped(oneshot::Receiver<Result<(), HolderError>>);

impl Stopped {
    /// Resolves once the holder sends this process a stop request or is gone.
    ///
    /// # Errors
    ///
    /// Returns the [`HolderError`] that broke the exchange with the holder.
    pub async fn asked(self) -> Result<(), HolderError> {
        self.0.await.unwrap_or(Err(HolderError::Gone))
    }
}

#[derive(Debug)]
struct Link {
    pair: Arc<PairEnd>,
    asked: mpsc::Receiver<Ask>,
    stop: oneshot::Sender<Result<(), HolderError>>,
}

impl Link {
    /// Returns the answer to every request of [`Holder`] while the pair lasts,
    /// and [`HolderError::Gone`] for every later one. It never returns, so the
    /// serving process runs it until the process stops.
    async fn run(self) -> Infallible {
        let Self {
            pair,
            mut asked,
            stop,
        } = self;
        let mut stop = Some(stop);
        let ended = exchange(&pair, &mut asked, &mut stop).await;
        drop(asked);
        resolve(&mut stop, ended);
        std::future::pending().await
    }
}

/// Returns at the end of the pair, or with the error that broke the exchange.
async fn exchange(
    pair: &PairEnd,
    asked: &mut mpsc::Receiver<Ask>,
    stop: &mut Option<oneshot::Sender<Result<(), HolderError>>>,
) -> Result<(), HolderError> {
    // The holder returns the answers in the order of the requests, so with
    // one request at a time each answer belongs to the request that is
    // pending.
    let mut waiting: Option<Ask> = None;
    loop {
        tokio::select! {
            Some(ask) = asked.recv(), if waiting.is_none() => {
                let message = Outgoing::new(&ask.message(), []).map_err(HolderError::Exchange)?;
                pair.send(&message).await.map_err(HolderError::Exchange)?;
                waiting = Some(ask);
            }
            received = pair.receive::<Answer>(HOLDER_MESSAGE_DESCRIPTORS) => {
                match received.map_err(HolderError::Exchange)? {
                    None => return Ok(()),
                    Some((Answer::Stop, _none_contained)) => resolve(stop, Ok(())),
                    Some((message, descriptors)) => waiting
                        .take()
                        .ok_or(HolderError::OutOfOrder)?
                        .answer(message, descriptors)?,
                }
            }
        }
    }
}

/// Only the first outcome stops the serving process, so a later failure is
/// logged.
fn resolve(
    stop: &mut Option<oneshot::Sender<Result<(), HolderError>>>,
    outcome: Result<(), HolderError>,
) {
    match stop.take() {
        Some(stop) => {
            let _serving_ended = stop.send(outcome);
        }
        None => {
            if let Err(error) = outcome {
                tracing::error!("{}", render(&error));
            }
        }
    }
}
