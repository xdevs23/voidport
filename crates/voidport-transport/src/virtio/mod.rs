// SPDX-License-Identifier: AGPL-3.0-only

pub(crate) mod chain_io;
mod channel_ops;
pub(crate) mod channels;
pub mod dax;
pub(crate) mod device;
pub(crate) mod guest;
mod memory;
pub(crate) mod ring;
pub(crate) mod tracked;

use std::io;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::thread::JoinHandle;

use tokio::runtime::Handle;
use tokio::sync::watch;
use vhost::vhost_user::BackendReqHandler;
use voidport_actor::MemoryHandle;
use voidport_host::HostIo;
use voidport_vhost::backend::{ConnectionEnd, Handler};
use voidport_vhost::window_files::WindowFiles;

use self::channels::ChannelsHandle;
pub use self::dax::DaxShmemBackend;
use self::device::{Device, DeviceProxy};
use self::ring::Serving;
use crate::callback::{Peer, RequestHandler};

pub struct VhostUserConfig {
    pub host_io: HostIo,
    pub memory: Option<MemoryHandle>,
    pub draining: watch::Receiver<bool>,
    pub window_files: Arc<dyn WindowFiles + Send + Sync>,
    pub dax_window_len: u64,
}

#[derive(Debug)]
pub struct Conversation {
    shutdown_stream: Option<UnixStream>,
    thread: Option<JoinHandle<()>>,
}

impl Conversation {
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
    }

    pub fn end(mut self) {
        self.shutdown_read();
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            tracing::error!("vhost-user conversation thread panicked");
        }
    }

    fn shutdown_read(&mut self) {
        if let Some(stream) = self.shutdown_stream.take() {
            let running = self.thread.as_ref().is_some_and(|t| !t.is_finished());
            if running && let Err(error) = stream.shutdown(Shutdown::Read) {
                tracing::debug!(%error, "vhost-user socket read shutdown returned error");
            }
            drop(stream);
        }
    }
}

impl Drop for Conversation {
    fn drop(&mut self) {
        self.shutdown_read();
    }
}

struct OnCloseGuard<F: FnOnce()>(Option<F>);

impl<F: FnOnce()> OnCloseGuard<F> {
    fn finish(mut self) {
        if let Some(on_close) = self.0.take() {
            on_close();
        }
    }
}

impl<F: FnOnce()> Drop for OnCloseGuard<F> {
    fn drop(&mut self) {
        if let Some(on_close) = self.0.take() {
            on_close();
        }
    }
}

pub fn serve_vhost_user<H: RequestHandler>(
    stream: tokio::net::UnixStream,
    peer: Peer,
    handler: Arc<H>,
    config: VhostUserConfig,
    on_close: impl FnOnce() + Send + 'static,
) -> io::Result<Conversation> {
    let std_stream = stream.into_std()?;
    std_stream.set_nonblocking(false)?;
    let shutdown_stream = std_stream.try_clone()?;
    let eof_stream = std_stream.try_clone()?;
    let runtime = Handle::current();
    let (dax, dax_runner) = DaxShmemBackend::spawn(config.host_io.pool().clone());
    let (channels, channels_runner) = ChannelsHandle::spawn(
        handler,
        peer,
        config.host_io.pool().clone(),
        dax.clone(),
        config.draining,
    );
    let serving = Serving {
        channels: channels.clone(),
        memory: config.memory,
        runtime: runtime.clone(),
    };
    let device = Device::new(serving, dax, config.window_files, config.dax_window_len);
    let (proxy, proxy_join) = DeviceProxy::spawn(Handler::new(device), &runtime);

    let thread = std::thread::Builder::new()
        .name("voidport-vhost-user".to_owned())
        .spawn(move || {
            let on_close_guard = OnCloseGuard(Some(on_close));
            let mut req_handler = BackendReqHandler::from_stream(std_stream, Arc::clone(&proxy));
            let ended = loop {
                if let Err(error) = req_handler.handle_request() {
                    break error;
                }
            };
            let end_reason = ConnectionEnd::from(ended);
            tracing::debug!(error = %end_reason, "vhost-user connection ended");
            proxy.shutdown();
            drop(req_handler);
            drop(proxy);
            runtime.block_on(async move {
                if let Err(err) = proxy_join.await {
                    tracing::error!(error = %err, "vhost-user device actor panicked");
                }
                channels.reset().await;
                if let Err(err) = channels_runner.stop().await {
                    tracing::error!(error = %err, "virtio channels actor failed on shutdown");
                }
                if let Err(err) = dax_runner.stop().await {
                    tracing::error!(error = %err, "virtio DAX actor failed on shutdown");
                }
            });
            if let Err(error) = eof_stream.shutdown(Shutdown::Write) {
                tracing::trace!(%error, "vhost-user socket write shutdown returned error");
            }
            drop(eof_stream);
            on_close_guard.finish();
        })?;

    Ok(Conversation {
        shutdown_stream: Some(shutdown_stream),
        thread: Some(thread),
    })
}
