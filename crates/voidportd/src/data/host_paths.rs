use std::hash::Hash;

use indexmap::IndexSet;
use voidport_memory::{Attempt, Refused, Room};

/// The host paths at which a file has been seen, the most recent first. A hard
/// link gives a file several names, and the guest may remove any of them, so
/// the file can still exist under a path other than the most recent one. A
/// removed path is listed until a reopen of the node, or the revalidation of the
/// record, finds that it no longer leads to the file.
///
/// A node lists its paths as [`voidport_rules::HostBacking`], the record of the
/// privileged bits of a file as the absolute
/// [`HostLocator`](crate::records::HostLocator) a restarted server can stat.
#[derive(Clone, Debug)]
pub struct HostPaths<P>(IndexSet<P>);

impl<P: Hash + Eq> HostPaths<P> {
    #[must_use]
    pub fn new(first: P) -> Self {
        Self(IndexSet::from([first]))
    }

    #[must_use]
    pub fn first(&self) -> Option<&P> {
        self.0.first()
    }

    #[must_use]
    pub fn contains(&self, path: &P) -> bool {
        self.0.contains(path)
    }

    pub fn iter(&self) -> impl Iterator<Item = &P> {
        self.0.iter()
    }

    #[must_use]
    pub fn map<Q: Hash + Eq>(&self, convert: impl Fn(&P) -> Q) -> HostPaths<Q> {
        HostPaths(self.0.iter().map(convert).collect())
    }

    /// Adds `path` where it is not listed.
    pub fn put_first(&mut self, path: P) {
        let _added = self.0.shift_insert(0, path);
    }

    /// Adds `path` where it is not listed, and leaves a listed one in place.
    pub fn put_last(&mut self, path: P) {
        let _added = self.0.insert(path);
    }

    /// Only a path still listed, unlike [`Self::put_first`]: a rename may have
    /// rewritten it since the caller read it.
    pub fn promote(&mut self, path: &P) {
        if let Some(index) = self.0.get_index_of(path) {
            self.0.move_index(index, 0);
        }
    }

    pub fn remove(&mut self, path: &P) {
        let _removed = self.0.shift_remove(path);
    }

    /// Builds the set after `moved`, with every path from `put_first` promoted
    /// in iteration order. `additional` includes those promotions and any other
    /// new path the caller will insert. The original set is unchanged when the
    /// host fails a reservation.
    pub fn followed(
        &self,
        attempt: &Attempt<'_>,
        additional: usize,
        moved: impl Fn(&P) -> Option<P>,
        put_first: impl IntoIterator<Item = P>,
    ) -> Result<Self, Refused>
    where
        P: Clone,
    {
        let mut rewritten = HostPaths(IndexSet::new());
        attempt.reserve(
            &mut rewritten,
            self.0.len().checked_add(additional).ok_or(Refused)?,
        )?;
        for listed in &self.0 {
            // Cloning a path cannot return an allocation error, so a refusal
            // of the clone aborts the process.
            let path = moved(listed).unwrap_or_else(|| listed.clone());
            let _added = rewritten.0.insert(path);
        }
        for path in put_first {
            let _added = rewritten.0.shift_insert(0, path);
        }
        Ok(rewritten)
    }
}

impl<P: Hash + Eq> Room for HostPaths<P> {
    fn spare(&self) -> usize {
        self.0.capacity() - self.0.len()
    }

    fn try_grow(&mut self, additional: usize) -> Result<(), Refused> {
        self.0.try_reserve(additional).map_err(|_| Refused)
    }
}

/// The order counts: the first path is the one tried first.
impl<P: Hash + Eq> PartialEq for HostPaths<P> {
    fn eq(&self, other: &Self) -> bool {
        self.0.iter().eq(other.0.iter())
    }
}

impl<P: Hash + Eq> Eq for HostPaths<P> {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::ALLOC;
    use voidport_memory::Memory;
    use voidport_rules::{HostBacking, HostTarget, Name};
    use voidport_test_alloc::Allocations;

    fn path(name: &str) -> HostBacking {
        HostBacking::graft_root(HostTarget::new("/srv")).child(&Name::new(name).expect("valid"))
    }

    fn listed(paths: &HostPaths<HostBacking>) -> Vec<HostBacking> {
        paths.iter().cloned().collect()
    }

    #[test]
    fn a_path_put_first_again_moves_to_the_front_and_is_listed_once() {
        let mut paths = HostPaths::new(path("a"));
        paths.put_first(path("b"));
        paths.put_first(path("a"));
        assert_eq!(listed(&paths), [path("a"), path("b")]);
        paths.put_last(path("a"));
        paths.put_last(path("c"));
        assert_eq!(listed(&paths), [path("a"), path("b"), path("c")]);
        paths.remove(&path("a"));
        paths.remove(&path("c"));
        assert_eq!(paths.first(), Some(&path("b")));
        paths.remove(&path("b"));
        assert_eq!(
            paths.first(),
            None,
            "a file whose paths are all gone has none"
        );
    }

    #[test]
    fn a_promotion_never_adds_a_path_a_rename_rewrote() {
        let mut paths = HostPaths::new(path("a"));
        paths.put_first(path("b"));
        paths = Memory::host()
            .optional(|attempt| {
                paths.followed(
                    attempt,
                    0,
                    |listed| (*listed == path("a")).then(|| path("c")),
                    [],
                )
            })
            .expect("room for the rewritten paths");
        paths.promote(&path("a"));
        assert_eq!(listed(&paths), [path("b"), path("c")]);
        paths.promote(&path("c"));
        assert_eq!(listed(&paths), [path("c"), path("b")]);
    }

    #[test]
    fn a_rewrite_onto_a_listed_path_lists_it_once() {
        let mut paths = HostPaths::new(path("a"));
        paths.put_first(path("b"));
        paths = Memory::host()
            .optional(|attempt| {
                paths.followed(
                    attempt,
                    0,
                    |listed| (*listed == path("b")).then(|| path("a")),
                    [],
                )
            })
            .expect("room for the rewritten paths");
        assert_eq!(listed(&paths), [path("a")]);
    }

    #[test]
    fn a_failed_reservation_leaves_the_original_paths_unchanged() {
        voidport_test_host::alone(|| {
            let mut paths = HostPaths::new(path("a"));
            paths.put_first(path("b"));
            let before = listed(&paths);
            let refusal = ALLOC.refusal();
            let rewritten_room = refusal
                .layout_of(|| {
                    let mut room = IndexSet::<HostBacking>::new();
                    room.try_reserve(before.len() + 1).map(|()| room)
                })
                .expect("the room of the rewritten paths takes memory");
            refusal.refuse(&[Allocations::Exactly(rewritten_room)]);
            let rewritten = Memory::host().optional(|attempt| {
                paths.followed(
                    attempt,
                    1,
                    |listed| (*listed == path("a")).then(|| path("c")),
                    [path("d")],
                )
            });
            refusal.lift();
            assert!(rewritten.is_none());
            assert_eq!(refusal.refused(), 1, "the room of the rewritten paths");
            assert_eq!(listed(&paths), before);
        });
    }
}
