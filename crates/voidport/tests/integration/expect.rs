use std::fmt::Debug;

/// Panics with `what` unless `result` is `Ok`. The value of a success, such as
/// the number of the connection a cut sprang on, is of no use to the caller.
#[track_caller]
pub fn ok<T, E: Debug>(result: Result<T, E>, what: &str) {
    result.map(drop).expect(what);
}
