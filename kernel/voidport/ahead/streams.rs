// SPDX-License-Identifier: GPL-2.0

use kernel::prelude::*;
use kernel::rbtree::{RBTree, RBTreeNode};
use kernel::sync::{new_mutex, Mutex};
use voidport_session::ahead::{Positioned, Read, Reads};

use crate::connection::ahead::AheadStream;

/// The streams of the handles of a node ([`voidport_session::ahead`]), by
/// handle.
#[pin_data]
pub(crate) struct Streams {
    #[pin]
    handles: Mutex<RBTree<u64, Reads<AheadStream>>>,
}

/// Which bytes of a node a change through this mount affects.
#[derive(Clone, Copy)]
pub(crate) enum Change {
    /// Its size, or every byte of it.
    WholeNode,
    Bytes {
        offset: u64,
        len: u64,
    },
}

impl Streams {
    pub(crate) fn new() -> impl PinInit<Self> {
        pin_init!(Self {
            handles <- new_mutex!(RBTree::new(), "voidport::streams"),
        })
    }

    /// An allocation that fails leaves the handle without a record, and the
    /// reads of that handle are sent as requests of their own.
    pub(crate) fn add_handle(&self, handle: u64) {
        if let Ok(record) = RBTreeNode::new(handle, Reads::default(), GFP_KERNEL) {
            // The server gives every open its own handle, so nothing is
            // replaced.
            drop(self.handles.lock().insert(record));
        }
    }

    pub(crate) fn remove_handle(&self, handle: u64) {
        let removed = self.handles.lock().remove(&handle);
        drop(removed);
    }

    pub(crate) fn end(&self, change: Change) {
        for reads in self.handles.lock().values_mut() {
            drop(match change {
                Change::WholeNode => reads.end(),
                Change::Bytes { offset, len } => reads.write(offset, len),
            });
        }
    }

    pub(super) fn plan_read(&self, handle: u64, offset: u64, len: u64) -> Read<AheadStream> {
        match self.handles.lock().get_mut(&handle) {
            Some(reads) => reads.read(offset, len),
            None => Read::Plain { ended: None },
        }
    }

    /// A stream returned to a handle whose record is gone ends.
    pub(super) fn return_stream(&self, handle: u64, returned: Returned) {
        let ended = match (self.handles.lock().get_mut(&handle), returned) {
            (Some(reads), Returned::Stream(open)) => reads.back(open),
            (Some(reads), Returned::Ended) => reads.end().or(reads.back(None)),
            (None, Returned::Stream(open)) => open.map(|open| open.stream),
            (None, Returned::Ended) => None,
        };
        drop(ended);
    }
}

/// What the read that started a stream or read from it gives back.
pub(super) enum Returned {
    /// The stream, or `None` once it closed or was lost.
    Stream(Option<Positioned<AheadStream>>),
    /// A signal ended the read while it filled its range: the bytes it took
    /// are lost to the stream, which ends like it does for any other event,
    /// so the next read is sent on its own.
    Ended,
}
