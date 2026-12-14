// SPDX-License-Identifier: GPL-3.0-only

use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;

use rustix::event::{EventfdFlags, eventfd};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::Errno;

pub fn read_without_blocking(descriptor: impl AsFd) -> io::Result<()> {
    let flags = fcntl_getfl(&descriptor)?;
    fcntl_setfl(&descriptor, flags | OFlags::NONBLOCK)?;
    Ok(())
}

pub fn signal(descriptor: impl AsFd) -> io::Result<()> {
    increment(descriptor).map_err(io::Error::from)
}

pub fn read(descriptor: impl AsFd) -> io::Result<u64> {
    read_counter(descriptor).map_err(io::Error::from)
}

pub fn drain(descriptor: impl AsFd) -> io::Result<()> {
    drain_counter(descriptor).map_err(io::Error::from)
}

fn increment(descriptor: impl AsFd) -> Result<(), Errno> {
    let written = rustix::io::write(descriptor, &1u64.to_ne_bytes())?;
    debug_assert_eq!(written, size_of::<u64>());
    Ok(())
}

fn read_counter(descriptor: impl AsFd) -> Result<u64, Errno> {
    let mut count = [0u8; size_of::<u64>()];
    let bytes = rustix::io::read(descriptor, &mut count)?;
    debug_assert_eq!(bytes, count.len());
    Ok(u64::from_ne_bytes(count))
}

fn drain_counter(descriptor: impl AsFd) -> Result<(), Errno> {
    match read_counter(descriptor) {
        Ok(_) | Err(Errno::AGAIN) => Ok(()),
        Err(errno) => Err(errno),
    }
}

#[derive(Clone, Debug)]
pub struct Wake(Arc<OwnedFd>);

impl Wake {
    pub fn new() -> Result<Self, Errno> {
        eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)
            .map(|descriptor| Self(Arc::new(descriptor)))
    }

    pub fn signal(&self) -> Result<(), Errno> {
        match increment(&self.0) {
            Ok(()) | Err(Errno::AGAIN) => Ok(()),
            Err(errno) => Err(errno),
        }
    }

    pub fn drain(&self) -> Result<(), Errno> {
        drain_counter(&self.0)
    }
}

impl AsFd for Wake {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signals_accumulate_until_read_clears_counter() {
        let descriptor = eventfd(0, EventfdFlags::CLOEXEC).expect("an eventfd");
        read_without_blocking(&descriptor).expect("nonblocking");
        drain(&descriptor).expect("empty drain");
        signal(&descriptor).expect("first signal");
        signal(&descriptor).expect("second signal");
        assert_eq!(read(&descriptor).expect("count"), 2);
        assert_eq!(
            read(&descriptor).map_err(|error| error.kind()),
            Err(io::ErrorKind::WouldBlock)
        );
        signal(&descriptor).expect("third signal");
        drain(&descriptor).expect("drain");
        drain(&descriptor).expect("drained again");
    }

    #[test]
    fn wake_becomes_readable_on_signal_until_drained() {
        let wake = Wake::new().expect("an eventfd");
        let readable = |wake: &Wake| {
            let mut descriptors = [rustix::event::PollFd::new(
                wake,
                rustix::event::PollFlags::IN,
            )];
            let zero = rustix::event::Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            rustix::event::poll(&mut descriptors, Some(&zero)).expect("poll") == 1
        };
        assert!(!readable(&wake));
        wake.clone().signal().expect("signalled");
        assert!(readable(&wake));
        wake.drain().expect("drained");
        assert!(!readable(&wake));
        wake.drain().expect("empty drain");
    }
}
