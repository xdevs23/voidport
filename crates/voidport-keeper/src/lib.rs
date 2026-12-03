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

pub mod channel;
mod device;
mod memory;
mod record;
mod ring;
mod server;
mod window;

use std::hash::{BuildHasher as _, Hasher as _, RandomState};
use std::io;
use std::net::Shutdown;
use std::ops::Range;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rustix::event::{EventfdFlags, PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use vhost::vhost_user::{BackendReqHandler, Error as VhostUserError};
use voidport_inotify::{SocketWatch, SocketWatchError};
use voidport_session::backoff::{Pause, Pauses};
use voidport_vhost::backend::Handler;
use voidport_vhost::device::FsConfig;
use voidport_vhost::eventfd;

use self::device::{Device, Lost};
use self::server::{HandOverError, Server};
use self::window::Window;

pub use self::window::{WindowLenError, check_window_len};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the DAX window cannot be given to QEMU")]
    Window(#[source] WindowLenError),
    #[error("the eventfd that wakes the connection to voidportd could not be made")]
    Wake(#[source] io::Error),
    #[error("the thread that connects to voidportd could not start")]
    Thread(#[source] io::Error),
    #[error("the connection to QEMU failed")]
    Qemu(#[source] VhostUserError),
}

/// What the device gives the guest beyond the queues.
#[derive(Clone, Debug, Default)]
pub struct Config {
    /// The configuration space of a virtio-fs device, which QEMU reads when
    /// it asks the device for it.
    pub fs_config: Option<FsConfig>,
    /// The length in bytes of the shared memory window QEMU maps file ranges
    /// into for voidportd, a multiple of the page size ([`check_window_len`]).
    pub dax_window: Option<u64>,
}

/// [`serve_with_config`] for a device that gives the guest nothing beyond the
/// queues.
///
/// # Errors
///
/// See [`serve_with_config`].
pub fn serve(
    qemu: UnixStream,
    server: &Path,
    pause: impl Fn(Pause) -> Duration + Send + 'static,
) -> Result<(), Error> {
    serve_with_config(qemu, server, pause, Config::default())
}

/// `pause` gives how long the keeper waits after a failed dial to voidportd,
/// unless the socket file of voidportd appears first.
///
/// # Errors
///
/// [`Error`] when the keeper cannot start, or QEMU breaks its connection.
/// QEMU closing its connection ends the keeper without an error.
pub fn serve_with_config(
    qemu: UnixStream,
    server: &Path,
    pause: impl Fn(Pause) -> Duration + Send + 'static,
    config: Config,
) -> Result<(), Error> {
    let window = config
        .dax_window
        .map(|len| check_window_len(len).map(|()| Window::new(len)))
        .transpose()
        .map_err(Error::Window)?;
    let has_window = window.is_some();
    let device = Arc::new(Mutex::new(Handler::new(Device::new(
        config.fs_config,
        window,
    ))));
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
            .spawn(move || stay_connected(&device, &server, has_window, &wake, &ending, &pause))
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
    let lost = lock(&device).backend().end();
    lost.release();
    ended_by
}

/// Lets go of what voidportd `lost` with the lock of the device released,
/// since voidportd and a relay may wait for QEMU, which waits meanwhile for
/// the answer to a message that needs the lock. The keeper then takes back
/// the queues voidportd let go of.
fn let_go(device: &Mutex<Handler<Device>>, lost: Lost) {
    let queues_let_go = lost.lets_go_of_queues();
    lost.release();
    if queues_let_go {
        lock(device).backend().take_back();
    }
}

/// Runs until QEMU has gone. `wake` is signalled whenever QEMU changed the
/// device.
fn stay_connected(
    device: &Mutex<Handler<Device>>,
    server: &Path,
    has_window: bool,
    wake: &OwnedFd,
    ending: &Ending,
    pause: &impl Fn(Pause) -> Duration,
) {
    let mut pauses = Pauses::seeded(seed());
    let mut next_dial = NextDial::At(Instant::now());
    // Set while a pause runs, where the directory can be watched. The socket
    // file appearing ends that pause.
    let mut appearing: Option<SocketWatch> = None;
    let mut watch_failures = WatchFailures::default();
    while !ending.ended() {
        let watched = lock(device).backend().watched();
        let (woken, signalled) = {
            let mut waiting = PollSet::new(wake, &watched, appearing.as_ref());
            if let Err(errno) = waiting.wait(next_dial.timeout())
                && errno != Errno::INTR
            {
                tracing::warn!(%errno, "the keeper cannot wait for the device");
            }
            (waiting.watched_ready(), waiting.appeared())
        };
        if signalled && let Some(watch) = &appearing {
            match watch.may_have_appeared() {
                Ok(true) => next_dial = NextDial::At(Instant::now()),
                Ok(false) => {}
                Err(error) => {
                    watch_failures.report(server, &error);
                    appearing = None;
                }
            }
        }
        if let Err(error) = eventfd::drain(wake) {
            tracing::warn!(%error, "the wake-up of the connection to voidportd cannot be read");
        }
        let lost = {
            let mut locked = lock(device);
            let device = locked.backend();
            if woken {
                device.check();
            }
            device.serve();
            if !device.connected() && matches!(next_dial, NextDial::OnLoss) {
                pauses.restart();
                next_dial = NextDial::At(Instant::now());
            }
            device.take_lost()
        };
        let_go(device, lost);
        if next_dial.due() {
            // Made before the dial, so a socket file that appears after a
            // refusal ends the pause that follows it.
            let watch = SocketWatch::new(server)
                .inspect_err(|error| watch_failures.report(server, error))
                .ok();
            (next_dial, appearing) = if connect(device, server, has_window, ending) {
                watch_failures = WatchFailures::default();
                (NextDial::OnLoss, None)
            } else {
                (NextDial::after(pause(pauses.draw().pause)), watch)
            };
            let lost = lock(device).backend().take_lost();
            let_go(device, lost);
        }
    }
}

/// When the link thread dials voidportd next.
#[derive(Clone, Copy)]
enum NextDial {
    /// Once voidportd lets go of the device it runs.
    OnLoss,
    At(Instant),
    /// Once the socket file appears, after a pause that ends later than the
    /// clock can count.
    OnAppearing,
}

impl NextDial {
    fn after(pause: Duration) -> Self {
        Instant::now()
            .checked_add(pause)
            .map_or(Self::OnAppearing, Self::At)
    }

    /// How long the link thread waits for a descriptor, or `None` until one
    /// is ready.
    fn timeout(self) -> Option<Timespec> {
        match self {
            Self::At(at) => Some(
                Timespec::try_from(at.saturating_duration_since(Instant::now())).unwrap_or(
                    Timespec {
                        tv_sec: 0,
                        tv_nsec: 0,
                    },
                ),
            ),
            Self::OnLoss | Self::OnAppearing => None,
        }
    }

    fn due(self) -> bool {
        matches!(self, Self::At(at) if at <= Instant::now())
    }
}

/// The descriptors the link thread waits on, with the role of each.
struct PollSet<'fd> {
    descriptors: Vec<PollFd<'fd>>,
    /// The descriptors of the device: the kicks of the queues the keeper
    /// serves, or the socket of voidportd.
    watched: Range<usize>,
    /// The watch of the socket file, while a pause runs.
    appearing: Option<usize>,
}

impl<'fd> PollSet<'fd> {
    /// The eventfd that wakes the link thread comes first, and needs no
    /// role: each turn reads it.
    fn new(
        wake: &'fd OwnedFd,
        watched: &'fd [OwnedFd],
        appearing: Option<&'fd SocketWatch>,
    ) -> Self {
        let watched_range = 1..1 + watched.len();
        let descriptors = std::iter::once(wake.as_fd())
            .chain(watched.iter().map(AsFd::as_fd))
            .chain(appearing.map(AsFd::as_fd))
            .map(|descriptor| PollFd::from_borrowed_fd(descriptor, PollFlags::IN))
            .collect();
        Self {
            descriptors,
            appearing: appearing.map(|_| watched_range.end),
            watched: watched_range,
        }
    }

    fn wait(&mut self, timeout: Option<Timespec>) -> Result<(), Errno> {
        poll(&mut self.descriptors, timeout.as_ref()).map(|_ready_count| ())
    }

    fn watched_ready(&self) -> bool {
        self.descriptors[self.watched.clone()].iter().any(ready)
    }

    fn appeared(&self) -> bool {
        self.appearing
            .is_some_and(|index| ready(&self.descriptors[index]))
    }
}

fn ready(descriptor: &PollFd<'_>) -> bool {
    !descriptor.revents().is_empty()
}

/// Logs the first watch of an outage that cannot be made or read. The ones
/// after it fail for the same cause.
#[derive(Default)]
struct WatchFailures {
    reported: bool,
}

impl WatchFailures {
    fn report(&mut self, server: &Path, error: &SocketWatchError) {
        if !std::mem::replace(&mut self.reported, true) {
            tracing::warn!(
                server = %server.display(),
                error = error as &(dyn std::error::Error + 'static),
                "The keeper cannot detect when the socket file for voidportd appears. It will try again after each full pause. Fix the reported error so the next attempt can start as soon as voidportd is available."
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
            tracing::debug!(%error, server = %server.display(), "voidportd cannot be connected to");
            return false;
        }
    };
    // A listener of voidportd accepts connections while no process runs
    // behind it, so the first reply can come late. QEMU waits for the device lock, so
    // the lock is taken only once voidportd has replied.
    let handed = ending.unless_ended(stream, |stream| {
        let server = Server::negotiate(stream, has_window)?;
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
