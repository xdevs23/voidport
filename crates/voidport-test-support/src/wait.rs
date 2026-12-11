use std::os::fd::AsFd;

#[must_use]
pub fn readable(descriptor: impl AsFd) -> bool {
    voidport_test_host::readable(descriptor).expect("polling a descriptor")
}
