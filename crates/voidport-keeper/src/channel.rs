//! The backend channel of a vhost-user frontend, on which a backend sends
//! requests of its own, served on a thread of its own.

use std::io;
use std::net::Shutdown;
use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::thread::JoinHandle;

use vhost::vhost_user::{Error, FrontendReqHandler, VhostUserFrontendReqHandler};

pub struct BackendChannel {
    /// The end the thread reads, duplicated: shutting it down ends the read
    /// the thread blocks in. The library keeps the other end open itself, so
    /// the backend closing its end never ends that read.
    reading: UnixStream,
    thread: JoinHandle<()>,
}

impl BackendChannel {
    /// Serves the requests of the backend with `handler` on a thread named
    /// `name`, and returns the end of the channel to hand to the backend.
    /// `reply_ack` tells whether the frontend and the backend agreed on
    /// `VHOST_USER_PROTOCOL_F_REPLY_ACK`.
    ///
    /// # Errors
    ///
    /// The error of making the channel, duplicating its ends or starting the
    /// thread.
    pub fn serve<S>(handler: Arc<S>, reply_ack: bool, name: &str) -> io::Result<(Self, OwnedFd)>
    where
        S: VhostUserFrontendReqHandler + Send + Sync + 'static,
    {
        let mut requests = FrontendReqHandler::new(handler).map_err(io::Error::other)?;
        requests.set_reply_ack_flag(reply_ack);
        // SAFETY: unavoidable, since vhost 0.17.0 hands out the ends of the
        // channel only as raw descriptors, through `AsRawFd` and
        // `get_tx_raw_fd`, and has no form that lends or duplicates them
        // safely. `requests` owns both descriptors and is alive until the
        // thread starts below, so each stays open for as long as it is
        // borrowed here, which is all `borrow_raw` requires; each borrow ends
        // with the duplicate made from it.
        let (reading, handed) = unsafe {
            (
                BorrowedFd::borrow_raw(requests.as_raw_fd()),
                BorrowedFd::borrow_raw(requests.get_tx_raw_fd()),
            )
        };
        let reading = UnixStream::from(reading.try_clone_to_owned()?);
        let handed = handed.try_clone_to_owned()?;
        let thread = std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || serve(&mut requests))?;
        Ok((Self { reading, thread }, handed))
    }

    /// Ends the channel for the backend without waiting for the thread: a
    /// reply the backend waits for reads the end of the channel, and the
    /// thread serves no request after the one it serves. [`Self::stop`] waits
    /// for the thread.
    pub(crate) fn disconnect_peer(&self) {
        shut_down(&self.reading, Shutdown::Both);
    }

    /// Answers the request being served, serves no other, and waits for the
    /// thread to end.
    pub fn stop(self) {
        let Self { reading, thread } = self;
        shut_down(&reading, Shutdown::Read);
        if thread.join().is_err() {
            tracing::error!("the thread that served a backend channel panicked");
        }
    }
}

fn shut_down(reading: &UnixStream, how: Shutdown) {
    if let Err(error) = reading.shutdown(how) {
        tracing::debug!(%error, "the backend channel ended already");
    }
}

/// A request the handler refused was answered with the refusal, and the next
/// one is served. Anything else ends the channel.
fn serve<S: VhostUserFrontendReqHandler>(requests: &mut FrontendReqHandler<S>) {
    loop {
        match requests.handle_request() {
            Ok(_) | Err(Error::ReqHandlerError(_)) => {}
            Err(error) => {
                tracing::debug!(%error, "a backend channel ended");
                return;
            }
        }
    }
}
