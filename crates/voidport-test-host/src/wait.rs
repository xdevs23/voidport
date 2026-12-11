use std::io;
use std::os::fd::AsFd;
use std::sync::mpsc::{Receiver, TryRecvError};

use rustix::event::{PollFd, PollFlags, Timespec, poll};

pub fn readable(descriptor: impl AsFd) -> io::Result<bool> {
    let mut events = [PollFd::new(&descriptor, PollFlags::IN)];
    Ok(poll(&mut events, Some(&Timespec::default()))? > 0)
}

#[must_use]
pub fn until_or_ended(ended: impl Fn() -> bool, mut reached: impl FnMut() -> bool) -> bool {
    loop {
        if reached() {
            return true;
        }
        if ended() {
            return false;
        }
        std::thread::yield_now();
    }
}

pub fn until(ended: impl Fn() -> bool, condition: impl FnMut() -> bool) {
    assert_reached(until_or_ended(ended, condition));
}

pub(crate) fn assert_reached(reached: bool) {
    assert!(
        reached,
        "the server or program ended before the state the test waits for"
    );
}

pub fn recv_unless<T>(receiver: &Receiver<T>, ended: impl Fn() -> bool) -> Option<T> {
    let mut item = None;
    until(ended, || match receiver.try_recv() {
        Ok(value) => {
            item = Some(value);
            true
        }
        Err(TryRecvError::Empty) => false,
        Err(TryRecvError::Disconnected) => true,
    });
    item
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::sync::mpsc;

    use super::*;

    #[test]
    fn a_value_sent_is_received_and_a_closed_channel_is_none() {
        let (sender, receiver) = mpsc::channel();
        sender.send(7).expect("the receiver is alive");
        assert_eq!(recv_unless(&receiver, || false), Some(7));
        drop(sender);
        assert_eq!(recv_unless(&receiver, || false), None);
    }

    #[test]
    fn a_wait_reports_whether_the_state_came_before_the_end() {
        let checks = Cell::new(0);
        assert!(until_or_ended(
            || false,
            || {
                checks.set(checks.get() + 1);
                checks.get() == 3
            }
        ));
        assert_eq!(checks.get(), 3, "the state is checked until it is reached");
        assert!(
            until_or_ended(|| true, || true),
            "a state reached at the check that sees the end counts as reached"
        );
        assert!(!until_or_ended(|| true, || false));
    }

    #[test]
    #[should_panic(expected = "ended before")]
    fn a_wait_whose_other_program_ended_fails() {
        let (sender, receiver) = mpsc::channel::<u8>();
        assert_eq!(recv_unless(&receiver, || true), None);
        drop(sender);
    }
}
