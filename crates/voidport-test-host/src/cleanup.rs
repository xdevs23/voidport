/// A panic in a drop that runs while the thread unwinds aborts the process,
/// so the failure is printed then and fails the test otherwise.
///
/// # Panics
///
/// Panics with the failure unless the thread is already panicking.
pub fn cleanup_failed(failure: impl std::fmt::Display) {
    if std::thread::panicking() {
        eprintln!("{failure}");
    } else {
        panic!("{failure}");
    }
}
