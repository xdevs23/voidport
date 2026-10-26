use voidport_proto::ops::recall::Granted;
use voidport_session::owed::{Lookups, Owed};

use super::pool::Counted;
use super::{Entry, Pages};

/// What a reply value of type `T` counts on the server. `OWED` is what the
/// session core owes for it, which `Client::call_on` checks against the
/// opcode of the reply when the crate is built.
pub(super) trait Counts<T> {
    const OWED: Owed;

    fn counted(value: &T) -> Counted;
}

pub(super) struct Nothing;

impl<T> Counts<T> for Nothing {
    const OWED: Owed = Owed::NOTHING;

    fn counted(_: &T) -> Counted {
        Counted::default()
    }
}

/// One lookup of the node the reply describes.
pub(super) struct Lookup;

impl Counts<Entry> for Lookup {
    const OWED: Owed = Owed {
        forget: Lookups::One,
        release: false,
    };

    fn counted(entry: &Entry) -> Counted {
        Counted {
            lookups: vec![entry.node_id],
            handle: None,
        }
    }
}

impl Counts<Granted<Entry>> for Lookup {
    const OWED: Owed = <Self as Counts<Entry>>::OWED;

    fn counted(granted: &Granted<Entry>) -> Counted {
        <Self as Counts<Entry>>::counted(&granted.value)
    }
}

/// The handle the reply opened.
pub(super) struct Handle;

impl Counts<(u64, Pages)> for Handle {
    const OWED: Owed = Owed {
        forget: Lookups::None,
        release: true,
    };

    fn counted(&(handle, _): &(u64, Pages)) -> Counted {
        Counted {
            lookups: Vec::new(),
            handle: Some(handle),
        }
    }
}

/// One lookup of the node the reply describes, and the handle it opened.
pub(super) struct LookupAndHandle;

impl Counts<(Entry, u64, Pages)> for LookupAndHandle {
    const OWED: Owed = Owed {
        forget: Lookups::One,
        release: true,
    };

    fn counted(&(entry, handle, _): &(Entry, u64, Pages)) -> Counted {
        Counted {
            lookups: vec![entry.node_id],
            handle: Some(handle),
        }
    }
}
