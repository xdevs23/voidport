use std::path::PathBuf;

use voidport_session::probe::Report;

use super::{AttemptFailure, Death};
use crate::url::Endpoint;

/// The lines a client logs while its connection to the server ends and comes
/// back. A mount names voidportd and its mountpoint. A client that mounts
/// nothing has no mountpoint to name and logs plain lines.
#[derive(Debug)]
pub(crate) enum ConnectionLog {
    /// A mount at this mountpoint.
    Mount(PathBuf),
    Plain,
}

impl ConnectionLog {
    pub(super) fn interrupted(&self, endpoint: &Endpoint, reason: &Death) {
        match self {
            Self::Mount(mountpoint) => tracing::warn!(
                %reason,
                "Connection to voidportd at {endpoint} was interrupted. File operations under {} will wait while the client reconnects automatically.",
                mountpoint.display()
            ),
            Self::Plain => tracing::warn!(
                %reason,
                "the server connection ended; requests wait until it is back"
            ),
        }
    }

    pub(super) fn reconnected(&self, endpoint: &Endpoint) {
        match self {
            Self::Mount(mountpoint) => tracing::info!(
                "Reconnected to voidportd at {endpoint}. Paused file operations under {} have resumed.",
                mountpoint.display()
            ),
            Self::Plain => tracing::info!("the data connection is back"),
        }
    }

    /// A plain client reports a server that is not running as any other
    /// failure.
    pub(super) fn attempt_failed(
        &self,
        endpoint: &Endpoint,
        attempt: u32,
        report: Report,
        failure: Option<&AttemptFailure>,
    ) {
        let error = match failure {
            Some(AttemptFailure::Dial(error)) => Some(tracing::field::display(error)),
            Some(AttemptFailure::Unanswered) | None => None,
        };
        match (self, report) {
            (Self::Mount(mountpoint), Report::NothingListens) => tracing::warn!(
                attempts = attempt,
                error,
                "Reconnect attempt {attempt} was refused because voidportd is not running at {endpoint}. File operations under {} are waiting. No operation has failed and no data has been lost. The client will try again after a longer pause. Start voidportd on the host to restore the share.",
                mountpoint.display()
            ),
            (Self::Mount(mountpoint), Report::StillNothingListens) => tracing::info!(
                attempts = attempt,
                error,
                "The client is still waiting for voidportd at {endpoint} and retries automatically. File operations under {} continue to wait without data loss. Start voidportd on the host to end the wait.",
                mountpoint.display()
            ),
            (Self::Mount(_), Report::Failed) | (Self::Plain, _) => match failure {
                Some(AttemptFailure::Unanswered) => tracing::warn!(
                    attempts = attempt,
                    "a reconnect attempt got no answer within its bound; requests wait until the server is back"
                ),
                Some(AttemptFailure::Dial(_)) | None => tracing::warn!(
                    attempts = attempt,
                    error,
                    "a reconnect attempt failed; requests wait until the server is back"
                ),
            },
        }
    }
}
