// SPDX-License-Identifier: AGPL-3.0-only

use std::convert::Infallible;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::Arc;

use tokio::sync::{mpsc, oneshot};
use voidport_control::Listener;

use super::HolderError;
use super::held::LockDescriptors;
use super::message::{
    Answer, HOLDER_MESSAGE_DESCRIPTORS, HandOver, Handing, Outgoing, PairEnd, ToHolder,
};
use crate::endpoint::{HandedUnixSocket, HeldId, HeldListener, ListenerSockets, SocketsError};

#[derive(Debug)]
pub struct Handed {
    pub lock: LockDescriptors,
    pub control: HandedUnixSocket,
    pub listeners: Vec<HeldListener>,
}

#[derive(Debug)]
pub struct Serving {
    pub handed: Handed,
    pub holder: Holder,
    pub ready: Ready,
    pub stopped: Stopped,
}

/// # Errors
/// Returns [`HolderError`] if hand-over fails, or the error returned by `serve_fn`.
pub async fn serve<E: From<HolderError>>(
    pair: OwnedFd,
    state_file: &Path,
    control_socket: &Path,
    serve_fn: impl AsyncFnOnce(Serving) -> Result<(), E>,
) -> Result<(), E> {
    let pair = Arc::new(PairEnd::new(pair).map_err(HolderError::Exchange)?);
    let handed = receive_hand_over(&pair, state_file, control_socket).await?;
    let (holder, stopped, link) = make_link(Arc::clone(&pair));
    let serving = Serving {
        handed,
        holder,
        ready: Ready(pair),
        stopped,
    };
    tokio::select! {
        served = serve_fn(serving) => served,
        never = link.run() => match never {},
    }
}

async fn receive_hand_over(
    pair: &PairEnd,
    state_file: &Path,
    control_socket: &Path,
) -> Result<Handed, HolderError> {
    let lock = match receive_hand_over_message(pair).await? {
        (HandOver::Lock, descriptors) => {
            let mut descriptors = descriptors.into_iter();
            let sidecar = descriptors.next().ok_or(HolderError::Descriptors)?;
            LockDescriptors::new(state_file.to_path_buf(), sidecar, descriptors.next())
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
        <[OwnedFd; 1]>::try_from(descriptors).map_err(|_| HolderError::Descriptors)?;
    Ok(descriptor)
}

fn require_no_descriptors(descriptors: &[OwnedFd]) -> Result<(), HolderError> {
    if descriptors.is_empty() {
        Ok(())
    } else {
        Err(HolderError::Descriptors)
    }
}

#[derive(Debug)]
pub struct Ready(Arc<PairEnd>);

impl Ready {
    /// # Errors
    /// Returns [`HolderError::Exchange`] if sending fails.
    pub async fn report(self) -> Result<(), HolderError> {
        let ready = Outgoing::new(&ToHolder::Ready, []).map_err(HolderError::Exchange)?;
        self.0.send(&ready).await.map_err(HolderError::Exchange)
    }
}

fn make_link(pair: Arc<PairEnd>) -> (Holder, Stopped, Link) {
    let (asks, asked) = mpsc::unbounded_channel();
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
    fn encode_outgoing(&self) -> Result<Outgoing, HolderError> {
        match self {
            Self::Bind { config, .. } => Outgoing::new(
                &ToHolder::Bind {
                    config: config.clone(),
                },
                [],
            ),
            Self::Close { id, .. } => Outgoing::new(&ToHolder::Close { id: *id }, []),
        }
        .map_err(HolderError::Exchange)
    }

    fn answer(self, message: Answer, descriptors: Vec<OwnedFd>) -> Result<(), HolderError> {
        match (self, message) {
            (Self::Bind { config, answer }, Answer::Listener(handing))
                if handing.config == config =>
            {
                let fd = single_descriptor(descriptors)?;
                if answer.send(Ok((handing.id, fd))).is_err() {
                    tracing::debug!(id = ?handing.id, "bind caller dropped before receiving socket");
                }
            }
            (Self::Bind { answer, .. }, Answer::BindFailed { failure }) => {
                require_no_descriptors(&descriptors)?;
                if answer
                    .send(Err(SocketsError::Bind(failure.into())))
                    .is_err()
                {
                    tracing::debug!("bind caller dropped before receiving bind error");
                }
            }
            (Self::Bind { answer, .. }, Answer::Stopping) => {
                require_no_descriptors(&descriptors)?;
                if answer.send(Err(SocketsError::Stopping)).is_err() {
                    tracing::debug!("bind caller dropped before receiving stopping notice");
                }
            }
            (Self::Close { id, answer }, Answer::Closed { id: closed }) if id == closed => {
                require_no_descriptors(&descriptors)?;
                if answer.send(Ok(())).is_err() {
                    tracing::debug!(?id, "close caller dropped before receiving confirmation");
                }
            }
            _ => return Err(HolderError::OutOfOrder),
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct Holder(mpsc::UnboundedSender<Ask>);

impl Holder {
    fn ask_blocking<T>(
        &self,
        build: impl FnOnce(oneshot::Sender<Result<T, SocketsError>>) -> Ask,
    ) -> Result<T, SocketsError> {
        let gone = || SocketsError::Unanswered(HolderError::Gone);
        let (answer, answered) = oneshot::channel();
        self.0.send(build(answer)).map_err(|_| gone())?;
        answered.blocking_recv().unwrap_or_else(|_| Err(gone()))
    }
}

impl ListenerSockets for Holder {
    fn bind(&self, config: &Listener) -> Result<HeldListener, SocketsError> {
        let (id, socket) = self.ask_blocking(|answer| Ask::Bind {
            config: config.clone(),
            answer,
        })?;
        HeldListener::adopt(id, config.clone(), socket).or_else(|error| {
            self.close(id)?;
            Err(SocketsError::Bind(error))
        })
    }

    fn close(&self, id: HeldId) -> Result<(), SocketsError> {
        self.ask_blocking(|answer| Ask::Close { id, answer })
    }
}

#[derive(Debug)]
pub struct Stopped(oneshot::Receiver<Result<(), HolderError>>);

impl Stopped {
    /// # Errors
    /// Returns [`HolderError`] if the holder IPC failed abnormally.
    pub async fn asked(self) -> Result<(), HolderError> {
        self.0.await.unwrap_or(Err(HolderError::Gone))
    }
}

#[derive(Debug)]
struct Link {
    pair: Arc<PairEnd>,
    asked: mpsc::UnboundedReceiver<Ask>,
    stop: oneshot::Sender<Result<(), HolderError>>,
}

impl Link {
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

async fn exchange(
    pair: &PairEnd,
    asked: &mut mpsc::UnboundedReceiver<Ask>,
    stop: &mut Option<oneshot::Sender<Result<(), HolderError>>>,
) -> Result<(), HolderError> {
    let mut waiting: Option<Ask> = None;
    loop {
        tokio::select! {
            Some(ask) = asked.recv(), if waiting.is_none() => {
                let message = ask.encode_outgoing()?;
                pair.send(&message).await.map_err(HolderError::Exchange)?;
                waiting = Some(ask);
            }
            received = pair.receive::<Answer>(HOLDER_MESSAGE_DESCRIPTORS) => {
                match received.map_err(HolderError::Exchange)? {
                    None => return Ok(()),
                    Some((Answer::Stop, descriptors)) => {
                        require_no_descriptors(&descriptors)?;
                        resolve(stop, Ok(()));
                    }
                    Some((message, descriptors)) => waiting
                        .take()
                        .ok_or(HolderError::OutOfOrder)?
                        .answer(message, descriptors)?,
                }
            }
        }
    }
}

fn resolve(
    stop: &mut Option<oneshot::Sender<Result<(), HolderError>>>,
    outcome: Result<(), HolderError>,
) {
    match stop.take() {
        Some(stop) => {
            if stop.send(outcome).is_err() {
                tracing::debug!("stopped receiver already dropped");
            }
        }
        None => {
            if let Err(error) = outcome {
                tracing::error!(%error, "holder IPC failed after stop");
            }
        }
    }
}
