use std::io;
use std::net::Shutdown;
use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::thread::JoinHandle;

use vhost::vhost_user::{Error, FrontendReqHandler, VhostUserFrontendReqHandler};

pub struct BackendChannel {
    reading: UnixStream,
    thread: JoinHandle<()>,
}

impl BackendChannel {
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

    pub(crate) fn disconnect_peer(&self) {
        shut_down(&self.reading, Shutdown::Both);
    }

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
