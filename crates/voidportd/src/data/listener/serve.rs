//! Serving the listeners of the serving process, and adding and removing them
//! at runtime.

use std::os::fd::AsFd as _;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use voidport_control::{Listener, ListenerInfo};
use voidport_tasks::Tasks;

use super::super::conn;
use super::super::descriptor_budget::{ConnectionDescriptor, ConnectionRoom};
use super::super::server::DataPlane;
use super::super::session::Peer;
use super::super::virtio::{self, Conversation};
use super::super::vsock;
use super::{
    BoundListener, Endpoint, HeldId, HeldListener, ListenerSockets, SocketsError, Transport,
};
use crate::error::render;
use crate::socket::HandedUnixSocket;

impl BoundListener {
    /// A connection belongs to `connections`, not to this listener, since it
    /// continues after the listener is closed. An accept that finds no
    /// descriptor left makes room in the node cache ([`ConnectionRoom`]).
    async fn accept(
        self,
        plane: Arc<DataPlane>,
        connections: Arc<Connections>,
        mut stopped: watch::Receiver<bool>,
    ) {
        let mut room = ConnectionRoom::new(plane.descriptor_budget());
        match self {
            Self::Tcp { listener, .. } => {
                let Ok(listener) = tokio::net::TcpListener::from_std(listener) else {
                    tracing::error!("a tcp data listener could not be served");
                    return;
                };
                loop {
                    tokio::select! {
                        biased;
                        _ = stopped.wait_for(|stopped| *stopped) => return,
                        accepted = room.accept(listener.as_fd(), || listener.accept()) => match accepted {
                            Ok(((stream, address), connection)) => {
                                // Nagle would hold back a small reply until the
                                // peer acknowledges earlier data, so a delayed
                                // acknowledgement would add a wait to every
                                // request.
                                if let Err(error) = stream.set_nodelay(true) {
                                    tracing::warn!(%error, "a data connection could not disable Nagle");
                                }
                                let peer = Peer::new(Transport::Tcp, address.to_string());
                                connections.tasks.spawn(
                                    connection.held_while(conn::serve(stream, Arc::clone(&plane), peer)),
                                );
                            }
                            Err(error) => tracing::warn!(%error, "a data connection was not accepted"),
                        },
                    }
                }
            }
            Self::Unix(socket) => {
                accept_unix(
                    socket,
                    Transport::Unix,
                    stopped,
                    room,
                    |stream, peer, connection| {
                        connections.tasks.spawn(connection.held_while(conn::serve(
                            stream,
                            Arc::clone(&plane),
                            peer,
                        )));
                    },
                )
                .await;
            }
            Self::VhostUser(socket) => {
                accept_unix(
                    socket,
                    Transport::VhostUser,
                    stopped,
                    room,
                    |stream, peer, connection| {
                        if let Some(conversation) =
                            virtio::serve(stream, Arc::clone(&plane), peer, connection)
                        {
                            connections.converse(conversation);
                        }
                    },
                )
                .await;
            }
            Self::Vsock {
                listener,
                cid,
                port,
            } => {
                let acceptor = match vsock::Acceptor::new(listener) {
                    Ok(acceptor) => acceptor,
                    Err(error) => {
                        tracing::error!(%error, "a vsock data listener could not be served");
                        return;
                    }
                };
                loop {
                    tokio::select! {
                        biased;
                        _ = stopped.wait_for(|stopped| *stopped) => return,
                        accepted = room.accept(acceptor.as_fd(), || acceptor.accept()) => match accepted {
                            Ok(((stream, address), connection)) => {
                                let peer = Peer::new(
                                    Transport::Vsock,
                                    format!("{}:{}", address.cid(), address.port()),
                                );
                                connections.tasks.spawn(
                                    connection.held_while(conn::serve(stream, Arc::clone(&plane), peer)),
                                );
                            }
                            Err(error) => tracing::warn!(
                                %error,
                                cid,
                                port,
                                "a data connection was not accepted",
                            ),
                        },
                    }
                }
            }
        }
    }
}

async fn accept_unix(
    socket: HandedUnixSocket,
    transport: Transport,
    mut stopped: watch::Receiver<bool>,
    mut room: ConnectionRoom,
    serve: impl Fn(tokio::net::UnixStream, Peer, ConnectionDescriptor),
) {
    let path = socket.path().display().to_string();
    let Ok(listener) = tokio::net::UnixListener::from_std(socket.into_listener()) else {
        tracing::error!(%transport, "a data listener could not be served");
        return;
    };
    loop {
        tokio::select! {
            biased;
            _ = stopped.wait_for(|stopped| *stopped) => break,
            accepted = room.accept(listener.as_fd(), || listener.accept()) => match accepted {
                Ok(((stream, _), connection)) => {
                    serve(stream, Peer::new(transport, path.clone()), connection);
                }
                Err(error) => tracing::warn!(%error, "a data connection was not accepted"),
            },
        }
    }
}

/// The connections accepted by every listener, which end with the server.
#[derive(Debug)]
struct Connections {
    tasks: Tasks,
    conversations: Mutex<Vec<Conversation>>,
}

impl Connections {
    fn converse(&self, conversation: Conversation) {
        let mut conversations = self.conversations();
        for ended in conversations.extract_if(.., |conversation| conversation.is_finished()) {
            ended.end();
        }
        conversations.push(conversation);
    }

    /// A stream connection is waited for, not aborted: once the plane drains it
    /// ends by itself, after the replies to every request it received.
    async fn end(&self) {
        let conversations = std::mem::take(&mut *self.conversations());
        let ending = tokio::task::spawn_blocking(move || {
            for conversation in conversations {
                conversation.end();
            }
        });
        if let Err(error) = ending.await {
            tracing::error!(%error, "the vhost-user connections did not end");
        }
        self.tasks.join().await;
    }

    /// Ignores poisoning: a panicking holder leaves the list well-formed.
    fn conversations(&self) -> MutexGuard<'_, Vec<Conversation>> {
        self.conversations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// Behind a lock held only for list manipulation, never across an accept and
/// never across an await.
#[derive(Debug)]
pub struct DataListeners {
    plane: Arc<DataPlane>,
    sockets: Arc<dyn ListenerSockets>,
    connections: Arc<Connections>,
    /// A listener added at runtime joins the runtime of the server, not
    /// whichever runtime the control-plane handler is reachable from.
    runtime: OnceLock<Handle>,
    live: Mutex<Vec<Live>>,
}

#[derive(Debug)]
struct Live {
    id: HeldId,
    config: Listener,
    endpoint: Endpoint,
    state: State,
}

#[derive(Debug)]
enum State {
    Bound(BoundListener),
    Serving(Serving),
}

#[derive(Debug)]
struct Serving {
    stop: watch::Sender<bool>,
    /// Ends after `accept` has returned and with it dropped the socket, so
    /// `listener-remove` means closed by the time it returns.
    task: JoinHandle<()>,
    runtime: Handle,
}

impl Serving {
    /// Blocks the calling thread until its socket is closed. Only safe off the
    /// threads of the runtime: the control-plane handlers run on the blocking
    /// pool ([`crate::control::listener`]).
    fn close_blocking(self) {
        self.stop.send_modify(|stopped| *stopped = true);
        if let Err(error) = self.runtime.block_on(self.task) {
            tracing::error!(%error, "the accept loop of a data listener failed");
        }
    }
}

impl Live {
    fn bound(HeldListener { id, config, bound }: HeldListener) -> Self {
        Self {
            id,
            endpoint: bound.endpoint(),
            config,
            state: State::Bound(bound),
        }
    }

    fn serve(
        self,
        plane: &Arc<DataPlane>,
        connections: &Arc<Connections>,
        runtime: &Handle,
    ) -> Self {
        let Self {
            id,
            config,
            endpoint,
            state,
        } = self;
        let bound = match state {
            State::Bound(bound) => bound,
            serving @ State::Serving(_) => {
                return Self {
                    id,
                    config,
                    endpoint,
                    state: serving,
                };
            }
        };
        tracing::info!(
            transport = %endpoint.transport(),
            endpoint = endpoint.render(),
            "serving a data listener"
        );
        let (stop, stopped) = watch::channel(false);
        let task = runtime.spawn(bound.accept(Arc::clone(plane), Arc::clone(connections), stopped));
        Self {
            id,
            config,
            endpoint,
            state: State::Serving(Serving {
                stop,
                task,
                runtime: runtime.clone(),
            }),
        }
    }
}

impl DataListeners {
    #[must_use]
    pub fn new(
        plane: Arc<DataPlane>,
        listeners: Vec<HeldListener>,
        sockets: Arc<dyn ListenerSockets>,
    ) -> Arc<Self> {
        let live = listeners.into_iter().map(Live::bound).collect();
        Arc::new(Self {
            plane,
            sockets,
            connections: Arc::new(Connections {
                tasks: Tasks::new("the data listeners"),
                conversations: Mutex::default(),
            }),
            runtime: OnceLock::new(),
            live: Mutex::new(live),
        })
    }

    #[must_use]
    pub fn info(&self) -> Vec<ListenerInfo> {
        self.lock()
            .iter()
            .map(|listener| listener.endpoint.info())
            .collect()
    }

    /// Zero listeners is a legal state: such a server serves only its control
    /// socket.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    /// Compares source forms, because what the operator asked for identifies the
    /// request before anything is bound, and a duplicate is answered as a
    /// duplicate instead of as an `EADDRINUSE` against the socket of the server
    /// itself. It returns where the existing one bound, which is the endpoint the
    /// operator can act on.
    #[must_use]
    pub fn duplicate(&self, config: &Listener) -> Option<ListenerInfo> {
        self.lock()
            .iter()
            .find(|listener| &listener.config == config)
            .map(|listener| listener.endpoint.info())
    }

    /// An operator names a listener by where it bound, and the state file
    /// contains where it was asked to bind.
    #[must_use]
    pub fn configured(&self, endpoint: &str) -> Option<Listener> {
        self.lock()
            .iter()
            .find(|listener| listener.endpoint.render() == endpoint)
            .map(|listener| listener.config.clone())
    }

    /// `None` before serving starts, which `listener-add` reports as nothing to
    /// add a listener to yet.
    #[must_use]
    pub fn runtime(&self) -> Option<Handle> {
        self.runtime.get().cloned()
    }

    /// Binds `config`, runs `persist`, and serves the listener only once it is
    /// persisted, so a listener a restart would not serve never serves. A
    /// failed persist closes the socket in this process and in the holder
    /// process before it returns. It blocks the calling thread, so it belongs
    /// on the blocking pool.
    ///
    /// # Errors
    ///
    /// [`AddError::Bind`] where the listener cannot be bound, and
    /// [`AddError::Persist`] with the error of `persist`.
    pub(crate) fn add<E>(
        &self,
        runtime: &Handle,
        config: &Listener,
        persist: impl FnOnce() -> Result<(), E>,
    ) -> Result<ListenerInfo, AddError<E>> {
        let listener = self.sockets.bind(config).map_err(AddError::Bind)?;
        if let Err(error) = persist() {
            let id = listener.id;
            drop(listener);
            if let Err(source) = self.sockets.close(id) {
                tracing::error!("{}", render(&source));
            }
            return Err(AddError::Persist(error));
        }
        let listener = Live::bound(listener).serve(&self.plane, &self.connections, runtime);
        let info = listener.endpoint.info();
        self.lock().push(listener);
        Ok(info)
    }

    /// When it returns `Ok(true)`, no further connection can arrive at that
    /// endpoint, while every session already accepted on it continues.
    /// `Ok(false)` means nothing listens there. It blocks the calling thread,
    /// so it belongs on the blocking pool.
    pub(crate) fn close_blocking(&self, endpoint: &str) -> Result<bool, SocketsError> {
        let listener = {
            let mut live = self.lock();
            let index = live
                .iter()
                .position(|listener| listener.endpoint.render() == endpoint);
            match index {
                Some(index) => live.remove(index),
                None => return Ok(false),
            }
        };
        tracing::info!(
            transport = %listener.endpoint.transport(),
            endpoint = listener.endpoint.render(),
            "closing a data listener"
        );
        match listener.state {
            State::Bound(bound) => drop(bound),
            State::Serving(serving) => serving.close_blocking(),
        }
        self.sockets.close(listener.id)?;
        Ok(true)
    }

    /// Joining instead of detaching makes clean shutdown structural: when this
    /// returns, every connection it accepted has ended, every socket the server
    /// bound is closed and every unix path it created is unlinked.
    pub async fn serve(self: Arc<Self>, shutdown: impl Future<Output = ()> + Send) {
        let runtime = Handle::current();
        // Ignored if serving somehow started twice: the first runtime wins.
        drop(self.runtime.set(runtime.clone()));
        {
            let mut live = self.lock();
            let listeners = std::mem::take(&mut *live);
            *live = listeners
                .into_iter()
                .map(|listener| listener.serve(&self.plane, &self.connections, &runtime))
                .collect();
        }
        shutdown.await;
        self.stop_all().await;
    }

    /// Every lease and delegation is recalled while the connections are still
    /// up, so that no host call is left waiting for the break of one once the
    /// plane drains and no recall reaches a guest any more.
    async fn stop_all(&self) {
        let listeners = std::mem::take(&mut *self.lock());
        let mut accepting = Vec::new();
        for listener in listeners {
            match listener.state {
                State::Bound(bound) => drop(bound),
                State::Serving(serving) => {
                    serving.stop.send_modify(|stopped| *stopped = true);
                    // The task is awaited, not blocked on: this path runs on
                    // the runtime, where blocking would stop the very loops it
                    // waits for.
                    accepting.push(serving.task);
                }
            }
        }
        for task in accepting {
            if let Err(error) = task.await {
                tracing::error!(%error, "the accept loop of a data listener failed");
            }
        }
        self.plane.leases().recall_all().await;
        self.plane.drain();
        self.connections.end().await;
        self.plane.drained();
        self.plane.pool().close().await;
    }

    /// Ignores poisoning: a panicking holder leaves the list well-formed.
    fn lock(&self) -> MutexGuard<'_, Vec<Live>> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Why [`DataListeners::add`] added nothing.
#[derive(Debug)]
pub enum AddError<E> {
    Bind(SocketsError),
    Persist(E),
}

#[cfg(test)]
mod tests {
    use std::future::pending;

    use voidport_test_host::TempDir;

    use super::*;
    use crate::data::conn::tests::harness::Plane;
    use crate::data::listener::BoundSocket;
    use crate::holder::tests::{on_the_blocking_pool, served_in_process};

    #[tokio::test]
    async fn a_listener_whose_persist_fails_is_closed_in_both_processes() {
        let Plane { scratch, plane } = Plane::start("listener-add-persist-fails");
        let directory = TempDir::new("listener-add-holder");
        let path = scratch.join("data.sock");
        let config = Listener::Unix { path: path.clone() };
        served_in_process(&directory, &[], pending(), async |serving| {
            let listeners = DataListeners::new(plane, Vec::new(), Arc::new(serving.holder));
            let runtime = Handle::current();
            on_the_blocking_pool(move || {
                let added = listeners.add(&runtime, &config, || Err("not persisted"));
                assert!(
                    matches!(added, Err(AddError::Persist("not persisted"))),
                    "{added:?}"
                );
                assert!(listeners.is_empty());
                assert!(!path.exists(), "the holder unlinked the path");
                drop(BoundSocket::bind(&config).expect("the path is free again"));
            })
            .await;
        })
        .await;
    }
}
