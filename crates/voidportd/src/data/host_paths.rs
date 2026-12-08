use std::alloc::{Layout, handle_alloc_error};
use std::hash::Hash;

use indexmap::IndexSet;
use voidport_memory::{Attempt, FallibleBox, Refused, Room};

/// The host paths at which a file has been seen, the most recent first. A hard
/// link gives a file several names, and the guest may remove any of them, so
/// the file can still exist under a path other than the most recent one. A
/// removed path is listed until a reopen of the node, or the revalidation of the
/// record, finds that the path no longer leads to the file.
///
/// A node stores paths as [`voidport_rules::HostBacking`], and the record of
/// privileged bits stores them as the absolute
/// [`HostLocator`](crate::records::HostLocator) a restarted server can stat.
#[derive(Debug)]
pub struct HostPaths<P>(Listed<P>);

/// Most files have one name, so a single path is stored without a set.
#[derive(Debug)]
enum Listed<P> {
    None,
    One(P),
    /// A set, made once room for more than one path is reserved, and used
    /// while more than one path is listed.
    Many(FallibleBox<IndexSet<P>>),
}

impl<P: Hash + Eq> Listed<P> {
    /// Drops the set once at most one path is left.
    fn fewer(mut paths: FallibleBox<IndexSet<P>>) -> Self {
        if paths.len() > 1 {
            return Self::Many(paths);
        }
        paths.pop().map_or(Self::None, Self::One)
    }

    /// A set of `listed` for a caller that cannot return an allocation
    /// error, so a refusal aborts the process through `handle_alloc_error`,
    /// as collecting `listed` into the set does.
    fn many_or_abort(listed: impl IntoIterator<Item = P>) -> Self {
        let paths = listed.into_iter().collect();
        Self::Many(
            FallibleBox::try_new(paths)
                .unwrap_or_else(|Refused| handle_alloc_error(Layout::new::<IndexSet<P>>())),
        )
    }
}

/// A record of privileged bits is cloned without a way to return an
/// allocation error, so a refusal aborts the process.
impl<P: Hash + Eq + Clone> Clone for HostPaths<P> {
    fn clone(&self) -> Self {
        self.map(P::clone)
    }
}

impl<P: Hash + Eq> HostPaths<P> {
    #[must_use]
    pub fn new(first: P) -> Self {
        Self(Listed::One(first))
    }

    #[must_use]
    pub fn first(&self) -> Option<&P> {
        match &self.0 {
            Listed::None => None,
            Listed::One(path) => Some(path),
            Listed::Many(paths) => paths.first(),
        }
    }

    #[must_use]
    pub fn contains(&self, path: &P) -> bool {
        match &self.0 {
            Listed::None => false,
            Listed::One(listed) => listed == path,
            Listed::Many(paths) => paths.contains(path),
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = &P> {
        let (one, many) = match &self.0 {
            Listed::None => (None, None),
            Listed::One(path) => (Some(path), None),
            Listed::Many(paths) => (None, Some(paths.iter())),
        };
        one.into_iter().chain(many.into_iter().flatten())
    }

    fn len(&self) -> usize {
        match &self.0 {
            Listed::None => 0,
            Listed::One(_) => 1,
            Listed::Many(paths) => paths.len(),
        }
    }

    /// A conversion of every path, which cannot return an allocation error,
    /// so a refusal aborts the process.
    #[must_use]
    pub fn map<Q: Hash + Eq>(&self, convert: impl Fn(&P) -> Q) -> HostPaths<Q> {
        HostPaths(match &self.0 {
            Listed::None => Listed::None,
            Listed::One(path) => Listed::One(convert(path)),
            Listed::Many(paths) => Listed::many_or_abort(paths.iter().map(convert)),
        })
    }

    /// Adds `path` first where it is not listed, and moves a listed `path`
    /// first.
    ///
    /// # Errors
    ///
    /// [`Refused`] when the host refuses the memory for one more path. The
    /// paths are then unchanged.
    pub fn put_first(&mut self, path: P) -> Result<(), Refused> {
        if self.contains(&path) {
            self.promote(&path);
            return Ok(());
        }
        self.put_last(path)?;
        if let Listed::Many(paths) = &mut self.0 {
            let last = paths.len() - 1;
            paths.move_index(last, 0);
        }
        Ok(())
    }

    /// Adds `path` last where it is not listed, and leaves a listed `path` in
    /// place.
    ///
    /// # Errors
    ///
    /// [`Refused`] when the host refuses the memory for one more path. The
    /// paths are then unchanged.
    pub fn put_last(&mut self, path: P) -> Result<(), Refused> {
        if self.contains(&path) {
            return Ok(());
        }
        self.try_grow(1)?;
        match &mut self.0 {
            Listed::Many(paths) => paths.extend([path]),
            Listed::None | Listed::One(_) => self.0 = Listed::One(path),
        }
        Ok(())
    }

    /// Only a path still listed, unlike [`Self::put_first`]: a rename may have
    /// rewritten the path since the caller read it.
    pub fn promote(&mut self, path: &P) {
        if let Listed::Many(paths) = &mut self.0
            && let Some(index) = paths.get_index_of(path)
        {
            paths.move_index(index, 0);
        }
    }

    pub fn remove(&mut self, path: &P) {
        self.0 = match std::mem::replace(&mut self.0, Listed::None) {
            Listed::One(listed) if listed == *path => Listed::None,
            Listed::Many(mut paths) => {
                if paths.shift_remove(path) {
                    Listed::fewer(paths)
                } else {
                    Listed::Many(paths)
                }
            }
            unchanged => unchanged,
        };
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
        let mut rewritten = HostPaths(Listed::None);
        attempt.reserve(
            &mut rewritten,
            self.len().checked_add(additional).ok_or(Refused)?,
        )?;
        for listed in self.iter() {
            // Cloning a path cannot return an allocation error, so a refusal
            // of the clone aborts the process.
            let path = moved(listed).unwrap_or_else(|| listed.clone());
            rewritten.put_last(path)?;
        }
        for path in put_first {
            rewritten.put_first(path)?;
        }
        if let Listed::Many(paths) = rewritten.0 {
            rewritten.0 = Listed::fewer(paths);
        }
        Ok(rewritten)
    }
}

/// One path is stored without a set. Where room for more is reserved, the set
/// is allocated with room for all of them, so adding them does not allocate.
impl<P: Hash + Eq> Room for HostPaths<P> {
    fn spare(&self) -> usize {
        match &self.0 {
            Listed::None => 1,
            Listed::One(_) => 0,
            Listed::Many(paths) => paths.capacity() - paths.len(),
        }
    }

    fn try_grow(&mut self, additional: usize) -> Result<(), Refused> {
        if let Listed::Many(paths) = &mut self.0 {
            return paths.try_reserve(additional).map_err(|_| Refused);
        }
        let wanted = self.len().checked_add(additional).ok_or(Refused)?;
        if wanted <= 1 {
            return Ok(());
        }
        let mut paths = IndexSet::new();
        paths.try_reserve(wanted).map_err(|_| Refused)?;
        let mut paths = FallibleBox::try_new(paths)?;
        if let Listed::One(listed) = std::mem::replace(&mut self.0, Listed::None) {
            paths.extend([listed]);
        }
        self.0 = Listed::Many(paths);
        Ok(())
    }
}

/// The order counts: the first path is the one tried first.
impl<P: Hash + Eq> PartialEq for HostPaths<P> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}

impl<P: Hash + Eq> Eq for HostPaths<P> {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::ALLOC;
    use std::alloc::Layout;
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
        paths.put_first(path("b")).expect("room for the path");
        paths.put_first(path("a")).expect("room for the path");
        assert_eq!(listed(&paths), [path("a"), path("b")]);
        paths.put_last(path("a")).expect("room for the path");
        paths.put_last(path("c")).expect("room for the path");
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
    fn a_file_with_one_path_lists_it_without_an_allocation() {
        voidport_test_host::alone(|| {
            let (first, moved, memory) = (path("a"), path("b"), Memory::host());
            let refusal = ALLOC.refusal();
            refusal.refuse(&[Allocations::Every]);
            let mut paths = HostPaths::new(first.clone());
            paths.put_first(first.clone()).expect("room for the path");
            paths.put_last(first.clone()).expect("room for the path");
            paths.promote(&first);
            let rewritten =
                memory.optional(|attempt| paths.followed(attempt, 0, |_| Some(moved.clone()), []));
            refusal.lift();
            assert_eq!(refusal.refused(), 0, "one path takes no allocation");
            assert_eq!(listed(&paths), [first]);
            assert_eq!(rewritten.as_ref().map(listed), Some(vec![moved]));
        });
    }

    #[test]
    fn a_hard_link_lists_both_paths_until_one_is_removed() {
        let mut paths = HostPaths::new(path("a"));
        paths.put_last(path("b")).expect("room for the path");
        assert_eq!(listed(&paths), [path("a"), path("b")]);
        assert!(paths.contains(&path("b")));
        paths.remove(&path("a"));
        assert_eq!(listed(&paths), [path("b")]);
        assert_eq!(paths, HostPaths::new(path("b")));
        paths.put_first(path("c")).expect("room for the path");
        assert_eq!(listed(&paths), [path("c"), path("b")]);
    }

    #[test]
    fn a_promotion_never_adds_a_path_a_rename_rewrote() {
        let mut paths = HostPaths::new(path("a"));
        paths.put_first(path("b")).expect("room for the path");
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
        paths.put_first(path("b")).expect("room for the path");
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
            paths.put_first(path("b")).expect("room for the path");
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

    /// A second path needs a set, which the host may refuse.
    #[test]
    fn a_path_refused_room_for_a_set_leaves_the_lone_path_listed() {
        voidport_test_host::alone(|| {
            let mut paths = HostPaths::new(path("a"));
            let refusal = ALLOC.refusal();
            refusal.refuse(&[Allocations::Exactly(Layout::new::<
                [IndexSet<HostBacking>; 1],
            >())]);
            let first = paths.put_first(path("b"));
            let last = paths.put_last(path("c"));
            refusal.lift();
            assert_eq!((first, last), (Err(Refused), Err(Refused)));
            assert_eq!(refusal.refused(), 2, "the box of the set, once per path");
            assert_eq!(listed(&paths), [path("a")]);
        });
    }

    #[test]
    fn a_refused_box_of_the_set_keeps_the_lone_path() {
        voidport_test_host::alone(|| {
            let (mut paths, memory) = (HostPaths::new(path("a")), Memory::host());
            let refusal = ALLOC.refusal();
            refusal.refuse(&[Allocations::Exactly(Layout::new::<
                [IndexSet<HostBacking>; 1],
            >())]);
            let grown = memory.optional(|attempt| attempt.reserve(&mut paths, 2));
            refusal.lift();
            assert_eq!(grown, None);
            assert_eq!(refusal.refused(), 1, "the box of the set");
            assert_eq!(listed(&paths), [path("a")]);
        });
    }
}
