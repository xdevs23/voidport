use indexmap::IndexSet;
use voidport_rules::HostBacking;

/// The host paths at which the session has seen a file, the most recent first.
/// A hard link gives a file several names, and the guest may remove any of them,
/// so the file can still exist under a path other than the most recent one. A
/// removed path is listed until a reopen finds that it no longer leads to the
/// file.
#[derive(Clone, Debug)]
pub struct HostPaths(IndexSet<HostBacking>);

impl HostPaths {
    #[must_use]
    pub fn new(first: HostBacking) -> Self {
        Self(IndexSet::from([first]))
    }

    #[must_use]
    pub fn first(&self) -> Option<&HostBacking> {
        self.0.first()
    }

    #[must_use]
    pub fn contains(&self, path: &HostBacking) -> bool {
        self.0.contains(path)
    }

    pub fn iter(&self) -> impl Iterator<Item = &HostBacking> {
        self.0.iter()
    }

    /// Adds `path` where it is not listed.
    pub fn put_first(&mut self, path: HostBacking) {
        let _added = self.0.shift_insert(0, path);
    }

    /// Only a path still listed, unlike [`Self::put_first`]: a rename may have
    /// rewritten it since the caller read it.
    pub fn promote(&mut self, path: &HostBacking) {
        if let Some(index) = self.0.get_index_of(path) {
            self.0.move_index(index, 0);
        }
    }

    pub fn remove(&mut self, path: &HostBacking) {
        let _removed = self.0.shift_remove(path);
    }

    /// Two paths that become one are listed once, at the place of the first.
    pub fn rewrite(&mut self, moved: impl Fn(&HostBacking) -> Option<HostBacking>) {
        self.0 = self
            .0
            .drain(..)
            .map(|path| moved(&path).unwrap_or(path))
            .collect();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use voidport_rules::{HostTarget, Name};

    fn path(name: &str) -> HostBacking {
        HostBacking::graft_root(HostTarget::new("/srv")).child(&Name::new(name).expect("valid"))
    }

    fn listed(paths: &HostPaths) -> Vec<HostBacking> {
        paths.iter().cloned().collect()
    }

    #[test]
    fn a_path_put_first_again_moves_to_the_front_and_is_listed_once() {
        let mut paths = HostPaths::new(path("a"));
        paths.put_first(path("b"));
        paths.put_first(path("a"));
        assert_eq!(listed(&paths), [path("a"), path("b")]);
        paths.remove(&path("a"));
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
        paths.rewrite(|listed| (*listed == path("a")).then(|| path("c")));
        paths.promote(&path("a"));
        assert_eq!(listed(&paths), [path("b"), path("c")]);
        paths.promote(&path("c"));
        assert_eq!(listed(&paths), [path("c"), path("b")]);
    }

    #[test]
    fn a_rewrite_onto_a_listed_path_lists_it_once() {
        let mut paths = HostPaths::new(path("a"));
        paths.put_first(path("b"));
        paths.rewrite(|listed| (*listed == path("b")).then(|| path("a")));
        assert_eq!(listed(&paths), [path("a")]);
    }
}
