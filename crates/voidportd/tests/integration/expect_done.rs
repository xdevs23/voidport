#![forbid(unsafe_code)]

use std::fmt::Debug;

/// For a call whose success the test checks and whose value it does not need.
/// Such a value is often `Copy`, and `drop` rejects a `Copy` value.
pub trait ExpectDone {
    fn expect_done(self, message: &str);
}

impl<T, E: Debug> ExpectDone for Result<T, E> {
    #[track_caller]
    fn expect_done(self, message: &str) {
        self.map(|_| ()).expect(message);
    }
}
