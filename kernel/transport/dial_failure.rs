// SPDX-License-Identifier: GPL-2.0

//! Reads no kernel object: the host tests compile this file on its own.

use voidport_session::handshake::{Failure, Refusal, RefusalErrnos};

/// The errno codes that decide the class of a failed dial, as values of the
/// error type of the caller.
pub(crate) struct DialErrnos<E> {
    pub(crate) refusals: RefusalErrnos<E>,
    pub(crate) econnrefused: E,
    pub(crate) enoent: E,
}

impl<E: Copy + PartialEq> DialErrnos<E> {
    /// The class of the refusal a server answered with `error`.
    pub(crate) fn refusal(&self, error: E) -> Refusal {
        self.refusals.classify(&error)
    }

    /// The class of a connect that failed with `error`. A TCP connect and one
    /// to a stale unix socket file are refused where nothing listens, and
    /// nothing listens at a unix socket path that does not exist either. A
    /// reset that answers a TCP connect is reported as a refusal, and a unix
    /// connect is never reset.
    pub(crate) fn connect_failure(&self, error: E) -> Failure {
        if [self.econnrefused, self.enoent].contains(&error) {
            Failure::NothingListens
        } else {
            Failure::Transport
        }
    }
}
