//! The guest sends `Release` for a handle after the open file description
//! closes. A lock request through that handle that the server still processes
//! then comes from a process that gave up, for example a killed process. A lock
//! granted to that request would stay until the session closes the last handle
//! on the file, since nobody unlocks it.

use tokio::sync::watch;

/// Records that the guest released a handle.
/// [`crate::data::handle::Handle::release`] calls [`Self::release`] before it
/// unlocks the locks placed through the handle. A lock set calls
/// [`Released::is_released`] under the set mutex before it records or unlocks
/// a lock, so a later request through the handle fails with `EBADF`, and a
/// request that waits through the handle ends with `EBADF`. A lock that the
/// set recorded before then stays until `Release` unlocks it, which happens
/// for the `flock(2)` lock of the handle and for the record locks of the lock
/// owner that `Release` carries.
#[derive(Debug)]
pub struct HandleRelease {
    sender: watch::Sender<bool>,
    observer: Released,
}

/// Reports whether the guest released a handle. A clone outlives the handle,
/// and reports a dropped handle as released.
#[derive(Clone, Debug)]
pub struct Released(watch::Receiver<bool>);

/// The holder id that the guest sends with a lock request, and the
/// [`Released`] observer of the handle that carried the request.
#[derive(Clone, Copy, Debug)]
pub struct LockRequester<'a> {
    pub holder: u64,
    pub released: &'a Released,
}

impl Default for HandleRelease {
    fn default() -> Self {
        let (sender, receiver) = watch::channel(false);
        Self {
            sender,
            observer: Released(receiver),
        }
    }
}

impl HandleRelease {
    pub fn release(&self) {
        self.sender.send_modify(|released| *released = true);
    }

    /// A lock request for `holder` through the handle.
    #[must_use]
    pub fn lock_requester(&self, holder: u64) -> LockRequester<'_> {
        LockRequester {
            holder,
            released: &self.observer,
        }
    }
}

impl Released {
    /// Returns `true` once the guest released the handle or the handle is
    /// dropped.
    #[must_use]
    pub fn is_released(&self) -> bool {
        *self.0.borrow() || self.0.has_changed().is_err()
    }

    /// Returns once the guest released the handle or the handle is dropped.
    pub async fn released(&self) {
        let mut receiver = self.0.clone();
        while !*receiver.borrow_and_update() {
            if let Err(watch::error::RecvError { .. }) = receiver.changed().await {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests;
