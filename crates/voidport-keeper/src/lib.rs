//! voidport-keeper: the voidport device of a virtual machine, kept connected
//! across restarts of voidportd.
//!
//! QEMU does not reconnect a device whose backend went away, so the keeper
//! accepts the connection of QEMU in place of voidportd and connects to
//! voidportd itself. While voidportd runs, the keeper hands on every setup
//! message QEMU sends, and the requests of the guest go straight to voidportd.
//! When voidportd goes away, the keeper puts back every chain voidportd had in
//! flight and every chain the driver makes available after that, with nothing
//! written into it, so the sessions end as over a lost connection. Meanwhile the
//! keeper tries to connect again, and hands voidportd the guest memory, each
//! queue at the position the keeper reached, and the eventfds.
//!
//! voidportd tells the keeper which chains it had in flight through the record
//! both of them map ([`voidport_vhost::inflight`]).

mod device;
mod memory;
mod record;
mod ring;
mod server;

use std::hash::{BuildHasher as _, Hasher as _, RandomState};
use std::io;
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use rustix::event::{EventfdFlags, PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use vhost::vhost_user::{BackendReqHandler, Error as VhostUserError};
use voidport_session::backoff::Pauses;
use voidport_vhost::backend::Handler;
use voidport_vhost::eventfd;

use self::device::Device;
use self::server::{HandOverError, Server};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the eventfd that wakes the connection to voidportd could not be made")]
    Wake(#[source] io::Error),
    #[error("the thread that connects to voidportd could not start")]
    Thread(#[source] io::Error),
    #[error("the connection to QEMU failed")]
    Qemu(#[source] VhostUserError),
}

/// # Errors
///
/// [`Error`] when the keeper cannot start, or QEMU breaks its connection.
/// QEMU closing its connection ends the keeper without an error.
pub fn serve(qemu: UnixStream, server: &Path) -> Result<(), Error> {
    let device = Arc::new(Mutex::new(Handler::new(Device::default())));
    let wake = Arc::new(
        rustix::event::eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)
            .map_err(|errno| Error::Wake(errno.into()))?,
    );
    let ending = Arc::new(Ending::default());
    let link = {
        let (device, wake, ending) = (Arc::clone(&device), Arc::clone(&wake), Arc::clone(&ending));
        let server = server.to_path_buf();
        std::thread::Builder::new()
            .name("voidport-keeper-link".to_owned())
            .spawn(move || stay_connected(&device, &server, &wake, &ending))
            .map_err(Error::Thread)?
    };
    let mut handler = BackendReqHandler::from_stream(qemu, Arc::clone(&device));
    let ended_by = loop {
        match handler.handle_request() {
            // A message can change what the connection to voidportd watches.
            Ok(()) => signal(&wake),
            Err(VhostUserError::Disconnected) => break Ok(()),
            Err(error) => break Err(Error::Qemu(error)),
        }
    };
    ending.end();
    signal(&wake);
    if link.join().is_err() {
        tracing::error!("the thread that connected to voidportd panicked");
    }
    lock(&device).backend().end();
    ended_by
}

/// Runs until QEMU has gone. `wake` is signalled whenever QEMU changed the
/// device.
fn stay_connected(device: &Mutex<Handler<Device>>, server: &Path, wake: &OwnedFd, ending: &Ending) {
    let mut pauses = Pauses::seeded(seed());
    let mut next_attempt = Some(Instant::now());
    while !ending.ended() {
        let watched = lock(device).backend().watched();
        let timeout = next_attempt.map(|at| {
            Timespec::try_from(at.saturating_duration_since(Instant::now())).unwrap_or(Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            })
        });
        let mut ready: Vec<PollFd<'_>> = std::iter::once(wake)
            .chain(&watched)
            .map(|descriptor| PollFd::new(descriptor, PollFlags::IN))
            .collect();
        if let Err(errno) = poll(&mut ready, timeout.as_ref())
            && errno != Errno::INTR
        {
            tracing::warn!(%errno, "the keeper cannot wait for the device");
        }
        let woken = ready
            .iter()
            .skip(1)
            .any(|ready| !ready.revents().is_empty());
        drop(ready);
        if let Err(error) = eventfd::drain(wake) {
            tracing::warn!(%error, "the wake-up of the connection to voidportd cannot be read");
        }
        {
            let mut locked = lock(device);
            let device = locked.backend();
            if woken {
                device.check();
            }
            device.serve();
            if !device.connected() && next_attempt.is_none() {
                pauses.restart();
                next_attempt = Some(Instant::now());
            }
        }
        if next_attempt.is_some_and(|at| at <= Instant::now()) {
            next_attempt = if connect(device, server, ending) {
                None
            } else {
                Some(Instant::now() + pauses.draw().pause.duration())
            };
        }
    }
}

fn connect(device: &Mutex<Handler<Device>>, server: &Path, ending: &Ending) -> bool {
    let stream = match UnixStream::connect(server) {
        Ok(stream) => stream,
        Err(error) => {
            tracing::debug!(%error, server = %server.display(), "voidportd cannot be connected to");
            return false;
        }
    };
    // A listener of voidportd accepts connections while no process runs
    // behind it, so the first reply can come late. QEMU waits for the device lock, so
    // the lock is taken only once voidportd has replied.
    let handed = ending.unless_ended(stream, |stream| {
        let server = Server::negotiate(stream)?;
        lock(device).backend().hand_over(server)
    });
    match handed {
        None => false,
        Some(Ok(())) => {
            tracing::info!(server = %server.display(), "voidportd runs the device");
            true
        }
        Some(Err(_shut_down_as_qemu_went_away)) if ending.ended() => false,
        Some(Err(error)) => {
            tracing::warn!(%error, server = %server.display(), "voidportd did not take the device over");
            false
        }
    }
}

/// QEMU going away, which ends the link thread and the connection on which
/// it waits for voidportd.
#[derive(Default)]
struct Ending(Mutex<Link>);

#[derive(Default)]
enum Link {
    #[default]
    Running,
    /// A duplicate of the connection to voidportd that is not handed the
    /// device yet.
    Dialing(UnixStream),
    Ended,
}

impl Ending {
    fn end(&self) {
        let link = std::mem::replace(&mut *self.link(), Link::Ended);
        if let Link::Dialing(stream) = link {
            // For a unix stream, a shutdown fails only under a security
            // policy, and the dial then has to wait for its reply.
            let _refused_by_policy = stream.shutdown(Shutdown::Both);
        }
    }

    fn ended(&self) -> bool {
        matches!(*self.link(), Link::Ended)
    }

    /// Hands `stream` to `dial` so that QEMU going away ends it, or returns
    /// `None` when QEMU has gone already.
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
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Locks the device, which the QEMU messages and the connection to voidportd
/// share. A thread that panicked while it had the lock left the device as
/// consistent as any message does.
fn lock(device: &Mutex<Handler<Device>>) -> MutexGuard<'_, Handler<Device>> {
    device.lock().unwrap_or_else(PoisonError::into_inner)
}

fn signal(wake: &OwnedFd) {
    if let Err(error) = eventfd::signal(wake) {
        tracing::warn!(%error, "the connection to voidportd could not be woken");
    }
}

fn seed() -> u64 {
    RandomState::new().build_hasher().finish()
}
