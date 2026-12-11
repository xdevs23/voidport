pub fn cleanup_failed(failure: impl std::fmt::Display) {
    if std::thread::panicking() {
        eprintln!("{failure}");
    } else {
        panic!("{failure}");
    }
}
