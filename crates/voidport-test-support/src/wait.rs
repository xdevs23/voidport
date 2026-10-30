use std::os::fd::AsFd;

use rustix::event::{PollFd, PollFlags, Timespec, poll};

/// # Panics
///
/// Panics where the descriptor cannot be polled.
#[must_use]
pub fn readable(descriptor: impl AsFd) -> bool {
    let mut events = [PollFd::new(&descriptor, PollFlags::IN)];
    let now = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    poll(&mut events, Some(&now)).expect("polling a descriptor") > 0
}
