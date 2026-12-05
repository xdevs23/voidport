use std::os::fd::AsFd;

/// # Panics
///
/// Panics where the descriptor cannot be polled.
#[must_use]
pub fn readable(descriptor: impl AsFd) -> bool {
    voidport_test_host::readable(descriptor).expect("polling a descriptor")
}
