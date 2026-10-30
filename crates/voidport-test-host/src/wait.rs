/// Waits until `condition` is true. It describes a state that the sockets cannot
/// report, so it is checked again after every yield.
///
/// # Panics
///
/// Panics when `ended` reports that nothing can bring the state about any more.
pub fn until(ended: impl Fn() -> bool, mut condition: impl FnMut() -> bool) {
    while !condition() {
        assert!(
            !ended(),
            "the server or program ended before the state the test waits for"
        );
        std::thread::yield_now();
    }
}
