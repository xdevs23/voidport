// SPDX-License-Identifier: GPL-2.0

use kernel::prelude::*;
use kernel::rbtree::{RBTree, RBTreeNode};
use kernel::sync::{new_mutex, Mutex};
use voidport_session::ahead::{Positioned, Read, Reads};

use crate::connection::ahead::AheadStream;
use crate::node::WriteExtent;

#[pin_data]
pub(crate) struct Streams {
    #[pin]
    handles: Mutex<RBTree<u64, Reads<AheadStream>>>,
}

impl Streams {
    pub(crate) fn new() -> impl PinInit<Self> {
        pin_init!(Self {
            handles <- new_mutex!(RBTree::new(), "voidport::streams"),
        })
    }

    pub(crate) fn add_handle(&self, handle: u64) {
        if let Ok(record) = RBTreeNode::new(handle, Reads::default(), GFP_KERNEL) {
            drop(self.handles.lock().insert(record));
        }
    }

    pub(crate) fn remove_handle(&self, handle: u64) {
        let removed = self.handles.lock().remove(&handle);
        drop(removed);
    }

    pub(crate) fn end(&self) {
        for reads in self.handles.lock().values_mut() {
            drop(reads.end());
        }
    }

    pub(crate) fn write(&self, extent: WriteExtent) {
        for reads in self.handles.lock().values_mut() {
            drop(match extent {
                WriteExtent::WholeFile => reads.end(),
                WriteExtent::Bytes { offset, len } => reads.write(offset, len),
            });
        }
    }

    pub(super) fn plan_read(&self, handle: u64, offset: u64, len: u64) -> Read<AheadStream> {
        match self.handles.lock().get_mut(&handle) {
            Some(reads) => reads.read(offset, len),
            None => Read::Plain { ended: None },
        }
    }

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

pub(super) enum Returned {
    Stream(Option<Positioned<AheadStream>>),
    Ended,
}
