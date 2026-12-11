// SPDX-License-Identifier: GPL-2.0

use voidport_session::handshake::{Failure, Refusal, RefusalErrnos};

pub(crate) struct DialErrnos<E> {
    pub(crate) refusals: RefusalErrnos<E>,
    pub(crate) econnrefused: E,
    pub(crate) enoent: E,
}

impl<E: Copy + PartialEq> DialErrnos<E> {
    pub(crate) fn refusal(&self, error: E) -> Refusal {
        self.refusals.classify(&error)
    }

    pub(crate) fn connect_failure(&self, error: E) -> Failure {
        if [self.econnrefused, self.enoent].contains(&error) {
            Failure::NothingListens
        } else {
            Failure::Transport
        }
    }
}
