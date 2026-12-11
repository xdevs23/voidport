use voidport_memory::{Attempt, Refused, Reserved};
use voidport_proto::ops::recall::Granted;
use voidport_session::owed::{Lookups, Owed};

use super::pool::Counted;
use super::{Entry, Pages};

pub(super) trait Counts<T> {
    const OWED: Owed;

    fn counted(value: &T, attempt: &Attempt<'_>) -> Result<Counted, Refused>;
}

pub(super) struct Nothing;

impl<T> Counts<T> for Nothing {
    const OWED: Owed = Owed::NOTHING;

    fn counted(_: &T, _: &Attempt<'_>) -> Result<Counted, Refused> {
        Ok(Counted::default())
    }
}

pub(super) struct Lookup;

impl Counts<Entry> for Lookup {
    const OWED: Owed = Owed {
        forget: Lookups::One,
        release: false,
    };

    fn counted(entry: &Entry, attempt: &Attempt<'_>) -> Result<Counted, Refused> {
        one_lookup(attempt, entry.node_id, None)
    }
}

impl Counts<Granted<Entry>> for Lookup {
    const OWED: Owed = <Self as Counts<Entry>>::OWED;

    fn counted(granted: &Granted<Entry>, attempt: &Attempt<'_>) -> Result<Counted, Refused> {
        <Self as Counts<Entry>>::counted(&granted.value, attempt)
    }
}

pub(super) struct Handle;

impl Counts<(u64, Pages)> for Handle {
    const OWED: Owed = Owed {
        forget: Lookups::None,
        release: true,
    };

    fn counted(&(handle, _): &(u64, Pages), _: &Attempt<'_>) -> Result<Counted, Refused> {
        Ok(Counted {
            lookups: Reserved::default(),
            handle: Some(handle),
        })
    }
}

pub(super) struct LookupAndHandle;

impl Counts<(Entry, u64, Pages)> for LookupAndHandle {
    const OWED: Owed = Owed {
        forget: Lookups::One,
        release: true,
    };

    fn counted(
        &(entry, handle, _): &(Entry, u64, Pages),
        attempt: &Attempt<'_>,
    ) -> Result<Counted, Refused> {
        one_lookup(attempt, entry.node_id, Some(handle))
    }
}

fn one_lookup(
    attempt: &Attempt<'_>,
    node_id: u64,
    handle: Option<u64>,
) -> Result<Counted, Refused> {
    let mut lookups = attempt.reserved(1)?;
    lookups.push(node_id);
    Ok(Counted { lookups, handle })
}
