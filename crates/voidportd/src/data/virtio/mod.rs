//! The vhost-user messages are read on a thread of their own, since the library
//! that reads them blocks. The connection ends at the first message that fails,
//! and its end stops every queue and ends every channel of the device.

pub(in crate::data) mod dax;
mod device;
pub(in crate::data) mod guest;
mod ring;

use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;

use tokio::runtime::Handle;
use vhost::vhost_user::BackendReqHandler;
use voidport_memory::Memory;
use voidport_vhost::backend::{ConnectionEnd, Handler};

use self::dax::DaxShmem;
use self::device::Device;
use self::ring::Serving;
use super::conn::Channels;
use super::descriptor_budget::ConnectionDescriptor;
use super::server::DataPlane;
use super::session::Peer;
use super::window_files::WindowFiles;

/// A vhost-user connection and the thread that reads its messages.
#[derive(Debug)]
pub(super) struct Conversation {
    /// A second handle on the socket, which the thread lets go of as it ends.
    /// Shutting it down ends the read the thread blocks in.
    socket: Arc<Mutex<Option<UnixStream>>>,
    thread: JoinHandle<()>,
}

impl Conversation {
    pub(super) fn is_finished(&self) -> bool {
        self.thread.is_finished()
    }

    /// Blocks until the thread has closed the connection, so it belongs off
    /// the threads of the runtime. Only the reading side is shut down: the
    /// frontend sees the connection end once the thread has stopped every
    /// queue and closed it, and only then accesses the queues itself.
    pub(super) fn end(self) {
        if let Some(socket) = taken(&self.socket)
            && let Err(error) = socket.shutdown(Shutdown::Read)
        {
            tracing::warn!(%error, "a vhost-user connection could not be shut down");
        }
        if self.thread.join().is_err() {
            tracing::error!("the thread of a vhost-user connection panicked");
        }
    }
}

/// `connection` is freed as the thread closes the socket, which wakes an accept
/// waiting for a descriptor.
pub(super) fn serve(
    stream: tokio::net::UnixStream,
    plane: Arc<DataPlane>,
    peer: Peer,
    connection: ConnectionDescriptor,
) -> Option<Conversation> {
    match start(stream, plane, peer, connection) {
        Ok(conversation) => Some(conversation),
        Err(error) => {
            tracing::warn!(%error, "a vhost-user connection could not be handled");
            None
        }
    }
}

fn start(
    stream: tokio::net::UnixStream,
    plane: Arc<DataPlane>,
    peer: Peer,
    connection: ConnectionDescriptor,
) -> std::io::Result<Conversation> {
    let stream = stream.into_std()?;
    stream.set_nonblocking(false)?;
    let socket = Arc::new(Mutex::new(Some(stream.try_clone()?)));
    let runtime = Handle::current();
    let open = plane.open_connections().open();
    let memory = Arc::clone(plane.memory());
    let window = Arc::new(DaxShmem::new(plane.descriptor_budget()));
    let files = Arc::clone(plane.leases().window_files());
    let channels = Arc::new(Channels::new(plane, peer, Arc::clone(&window)));
    let let_go = Arc::clone(&socket);
    let thread = std::thread::Builder::new()
        .name("voidport-vhost-user".to_owned())
        .spawn(move || {
            converse(stream, &channels, memory, window, files, &runtime);
            drop(taken(&let_go));
            drop(connection);
            runtime.block_on(channels.close());
            drop(open);
        })?;
    Ok(Conversation { socket, thread })
}

fn taken(socket: &Mutex<Option<UnixStream>>) -> Option<UnixStream> {
    socket.lock().unwrap_or_else(PoisonError::into_inner).take()
}

fn converse(
    stream: UnixStream,
    channels: &Arc<Channels>,
    memory: Arc<Memory>,
    window: Arc<DaxShmem>,
    window_files: Arc<WindowFiles>,
    runtime: &Handle,
) {
    let serving = Serving {
        channels: Arc::clone(channels),
        memory,
        runtime: runtime.clone(),
    };
    let device = Arc::new(Mutex::new(Handler::new(Device::new(
        serving,
        window,
        window_files,
    ))));
    let mut handler = BackendReqHandler::from_stream(stream, Arc::clone(&device));
    let ended = loop {
        if let Err(error) = handler.handle_request() {
            break error;
        }
    };
    let ended = ConnectionEnd::from(ended);
    tracing::debug!(
        error = &ended as &(dyn std::error::Error + 'static),
        "a vhost-user connection ended"
    );
    device
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .backend()
        .stop();
}
