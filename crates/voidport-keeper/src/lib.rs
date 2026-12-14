// SPDX-License-Identifier: GPL-3.0-only

pub mod channel;
mod device;
mod memory;
mod record;
mod ring;
mod server;
mod window;

use std::io;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rustix::io::Errno;
use vhost::vhost_user::{BackendReqHandler, Error as VhostUserError};
use voidport_inotify::eventfd::Wake;
use voidport_inotify::{
    AppearanceWatchError, ReconnectError, ReconnectWait, WaitError, WaitStep, Woken,
};
use voidport_vhost::backend::{ConnectionEnd, Handler};
use voidport_vhost::device::FsConfig;

use self::device::Device;
use self::server::{HandOverError, Server};
use self::window::{StaleUnmapping, Window, WindowCleanup};

pub use self::window::{WindowLenError, check_window_len};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid DAX window configuration")]
    Window(#[source] WindowLenError),
    #[error("cannot prepare reconnect wait for voidportd")]
    Wake(#[source] WaitError),
    #[error("cannot start voidportd link thread")]
    LinkThread(#[source] io::Error),
    #[error("cannot start DAX stale-range unmap thread")]
    UnmapThread(#[source] io::Error),
    #[error("stopped reconnecting to voidportd because wait failed")]
    Wait(#[source] WaitError),
    #[error("cannot duplicate QEMU socket descriptor")]
    QemuDescriptor(#[source] io::Error),
    #[error("QEMU connection failed")]
    Qemu(#[source] ConnectionEnd),
}

#[derive(Clone, Debug, Default)]
pub struct Config {
    pub fs_config: Option<FsConfig>,
    pub dax_window: Option<u64>,
}

pub fn serve(qemu: UnixStream, server: &Path, config: Config) -> Result<(), Error> {
    let window = config
        .dax_window
        .map(|len| check_window_len(len).map(|()| Window::new(len)))
        .transpose()
        .map_err(Error::Window)?;
    let has_window = window.is_some();
    let unmapping = window
        .as_ref()
        .map(StaleUnmapping::spawn)
        .transpose()
        .map_err(Error::UnmapThread)?;
    let device = Arc::new(Mutex::new(Handler::new(Device::new(
        config.fs_config,
        window,
    ))));
    let qemu_closer = qemu.try_clone().map_err(Error::QemuDescriptor)?;
    let mut reconnect = ReconnectWait::new(server).map_err(Error::Wake)?;
    let wake = reconnect.wake();
    let ending = Arc::new(Ending::default());
    let link = {
        let (device, ending) = (Arc::clone(&device), Arc::clone(&ending));
        let server = server.to_path_buf();
        std::thread::Builder::new()
            .name("voidport-keeper-link".to_owned())
            .spawn(move || {
                let guard = CloseQemuOnAbort {
                    qemu: qemu_closer,
                    ending: &ending,
                };
                let outcome = stay_connected(&device, &server, has_window, &ending, &mut reconnect);
                drop(guard);
                outcome
            })
            .map_err(Error::LinkThread)?
    };
    let mut handler = BackendReqHandler::from_stream(qemu, Arc::clone(&device));
    let ended_by = loop {
        match handler.handle_request() {
            Ok(()) => signal(&wake),
            Err(VhostUserError::Disconnected) => break Ok(()),
            Err(error) => break Err(Error::Qemu(error.into())),
        }
    };
    ending.end();
    signal(&wake);
    let linked = link.join();
    let cleanup = lock(&device).backend().end();
    clean_up(cleanup);
    drop(unmapping);
    match linked {
        Ok(Ok(())) => ended_by,
        Ok(Err(error)) => Err(Error::Wait(error)),
        Err(_panic) => {
            tracing::error!("voidportd link thread panicked");
            ended_by
        }
    }
}

struct CloseQemuOnAbort<'a> {
    qemu: UnixStream,
    ending: &'a Ending,
}

impl Drop for CloseQemuOnAbort<'_> {
    fn drop(&mut self) {
        if !self.ending.ended()
            && let Err(error) = self.qemu.shutdown(Shutdown::Both)
            && error.kind() != io::ErrorKind::NotConnected
        {
            tracing::debug!(%error, "shutdown of QEMU socket after link exit failed");
        }
    }
}

fn clean_up(cleanup: Option<WindowCleanup>) {
    cleanup.into_iter().for_each(WindowCleanup::run);
}

fn stay_connected(
    device: &Mutex<Handler<Device>>,
    server: &Path,
    has_window: bool,
    ending: &Ending,
    reconnect: &mut ReconnectWait,
) -> Result<(), WaitError> {
    let mut watch_failures = WatchFailures::default();
    while !ending.ended() {
        let watched = lock(device).backend().watched();
        let woken = match reconnect.wait(&watched) {
            Ok(woken) => Some(woken),
            Err(ReconnectError::Appearance(error)) => {
                watch_failures.report(server, &error);
                None
            }
            Err(ReconnectError::Wait(error))
                if error.step == WaitStep::Poll && error.source == Errno::NOMEM =>
            {
                tracing::warn!(
                    error = &error as &(dyn std::error::Error + 'static),
                    "wait for voidportd hit memory shortage; retrying after pause"
                );
                let drawn = reconnect.wait_failed();
                if !ending.pause(drawn.pause.duration()) {
                    return Ok(());
                }
                continue;
            }
            Err(ReconnectError::Wait(error)) => {
                tracing::error!(
                    error = &error as &(dyn std::error::Error + 'static),
                    "wait for voidportd failed; stopping keeper"
                );
                return Err(error);
            }
        };
        let cleanup = {
            let mut locked = lock(device);
            let device = locked.backend();
            if woken == Some(Woken::Ready) {
                device.check();
            }
            device.serve();
            if !device.connected() {
                reconnect.lost();
            }
            device.take_cleanup()
        };
        clean_up(cleanup);
        if woken == Some(Woken::Dial) {
            if connect(device, server, has_window, ending) {
                reconnect.connected();
                watch_failures = WatchFailures::default();
            } else if !reconnect.failed() {
                tracing::debug!(
                    server = %server.display(),
                    "voidportd reconnect pause reached maximum width"
                );
            }
            let cleanup = lock(device).backend().take_cleanup();
            clean_up(cleanup);
        }
    }
    Ok(())
}

#[derive(Default)]
struct WatchFailures {
    reported: bool,
}

impl WatchFailures {
    fn report(&mut self, server: &Path, error: &AppearanceWatchError) {
        if !std::mem::replace(&mut self.reported, true) {
            tracing::warn!(
                server = %server.display(),
                error = error as &(dyn std::error::Error + 'static),
                "cannot watch for voidportd socket file; falling back to reconnect pauses"
            );
        }
    }
}

fn connect(
    device: &Mutex<Handler<Device>>,
    server: &Path,
    has_window: bool,
    ending: &Ending,
) -> bool {
    let stream = match UnixStream::connect(server) {
        Ok(stream) => stream,
        Err(error) => {
            tracing::debug!(%error, server = %server.display(), "cannot connect to voidportd");
            return false;
        }
    };
    let handed = ending.unless_ended(stream, |stream| {
        let server = Server::negotiate(stream, has_window)?;
        lock(device).backend().hand_over(server)
    });
    match handed {
        None => false,
        Some(Ok(())) => {
            tracing::info!(server = %server.display(), "handed device to voidportd");
            true
        }
        Some(Err(_shut_down)) if ending.ended() => false,
        Some(Err(error)) => {
            tracing::warn!(%error, server = %server.display(), "voidportd rejected device handoff");
            false
        }
    }
}

#[derive(Default)]
struct Ending {
    link: Mutex<Link>,
    changed: Condvar,
}

#[derive(Default)]
enum Link {
    #[default]
    Running,
    Dialing(UnixStream),
    Ended,
}

impl Ending {
    fn end(&self) {
        let link = std::mem::replace(&mut *self.link(), Link::Ended);
        self.changed.notify_all();
        if let Link::Dialing(stream) = link
            && let Err(error) = stream.shutdown(Shutdown::Both)
            && error.kind() != io::ErrorKind::NotConnected
        {
            tracing::debug!(%error, "shutdown of dialing stream failed");
        }
    }

    fn ended(&self) -> bool {
        matches!(*self.link(), Link::Ended)
    }

    fn pause(&self, duration: Duration) -> bool {
        let (link, _elapsed) = self
            .changed
            .wait_timeout_while(self.link(), duration, |link| !matches!(link, Link::Ended))
            .unwrap_or_else(PoisonError::into_inner);
        !matches!(*link, Link::Ended)
    }

    fn unless_ended(
        &self,
        stream: UnixStream,
        dial: impl FnOnce(UnixStream) -> Result<(), HandOverError>,
    ) -> Option<Result<(), HandOverError>> {
        {
            let mut link = self.link();
            if matches!(*link, Link::Ended) {
                return None;
            }
            match stream.try_clone() {
                Ok(duplicate) => *link = Link::Dialing(duplicate),
                Err(error) => return Some(Err(HandOverError::Descriptor(error))),
            }
        }
        let dialed = dial(stream);
        let mut link = self.link();
        if matches!(*link, Link::Dialing(_)) {
            *link = Link::Running;
        }
        Some(dialed)
    }

    fn link(&self) -> MutexGuard<'_, Link> {
        self.link.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn lock(device: &Mutex<Handler<Device>>) -> MutexGuard<'_, Handler<Device>> {
    device.lock().unwrap_or_else(PoisonError::into_inner)
}

fn signal(wake: &Wake) {
    if let Err(error) = wake.signal() {
        tracing::warn!(%error, "cannot wake voidportd link thread");
    }
}
