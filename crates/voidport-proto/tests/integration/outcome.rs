//! Taking the response out of a parsed outcome.

use voidport_proto::message::{Response, ResponseBody, ResponseOutcome};

pub trait Success<'a, M: ResponseBody> {
    /// The response of a success, and `None` for an error status.
    fn success(self) -> Option<Response<'a, M>>;
}

impl<'a, M: ResponseBody> Success<'a, M> for ResponseOutcome<'a, M> {
    fn success(self) -> Option<Response<'a, M>> {
        match self {
            ResponseOutcome::Success(response) => Some(response),
            ResponseOutcome::Error(_) => None,
        }
    }
}
