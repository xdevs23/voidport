use super::*;
use std::pin::pin;
use std::task::{Context, Waker};

#[test]
fn released_completes_after_release_and_not_before() {
    let handle = HandleRelease::default();
    let observer = handle.lock_requester(1).released.clone();
    let mut released = pin!(observer.released());
    let mut context = Context::from_waker(Waker::noop());
    assert!(!observer.is_released());
    assert!(released.as_mut().poll(&mut context).is_pending());

    handle.release();
    assert!(observer.is_released());
    assert!(released.as_mut().poll(&mut context).is_ready());
    assert!(
        pin!(observer.released()).poll(&mut context).is_ready(),
        "`released` called after `release` completes at once"
    );
}

#[test]
fn an_observer_reports_a_dropped_handle_as_released() {
    let handle = HandleRelease::default();
    let observer = handle.lock_requester(1).released.clone();
    let mut released = pin!(observer.released());
    let mut context = Context::from_waker(Waker::noop());
    assert!(released.as_mut().poll(&mut context).is_pending());

    drop(handle);
    assert!(observer.is_released());
    assert!(released.as_mut().poll(&mut context).is_ready());
}
