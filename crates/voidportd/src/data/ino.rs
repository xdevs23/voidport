use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use voidport_control::NamespaceName;

use crate::data::ids::{Generations, IdSpace};
use crate::host::HostIdentity;
use crate::rules::NamespacePath;

/// Server-global: a table in a namespace snapshot would renumber every
/// unchanged directory on each mutation.
///
/// Every ino is taken from one [`IdSpace`] of the generations of the server, as
/// node ids are. A host entry and a synthesized directory therefore never share
/// an ino, and a restarted server hands out none of the inos of the previous
/// lifetime, so an ino that a guest cached before a restart never names a
/// different file after it. A host `(dev, ino)` reused after a deletion maps to
/// the ino of the deleted entry.
#[derive(Debug)]
pub struct InoAllocator {
    state: Mutex<State>,
}

#[derive(Debug)]
struct State {
    space: IdSpace,
    host: HashMap<(u64, u64), u64>,
    synthesized: HashMap<(NamespaceName, NamespacePath), u64>,
}

impl InoAllocator {
    #[must_use]
    pub fn new(generations: &Arc<Generations>) -> Self {
        Self {
            state: Mutex::new(State {
                space: generations.space(),
                host: HashMap::new(),
                synthesized: HashMap::new(),
            }),
        }
    }

    #[must_use]
    pub fn host(&self, entry: HostIdentity) -> u64 {
        let key = (entry.device, entry.inode);
        let mut state = self.locked();
        if let Some(ino) = state.host.get(&key) {
            return *ino;
        }
        let ino = state.space.take();
        state.host.insert(key, ino);
        ino
    }

    /// Keyed by namespace and path: one host directory grafted at two
    /// namespace paths is two directories with different children.
    #[must_use]
    pub fn synthesized(&self, namespace: &NamespaceName, path: &NamespacePath) -> u64 {
        let mut state = self.locked();
        let key = (namespace.clone(), path.clone());
        if let Some(ino) = state.synthesized.get(&key) {
            return *ino;
        }
        let ino = state.space.take();
        state.synthesized.insert(key, ino);
        ino
    }

    /// Ignores poisoning: a panicking caller can only have left the counter
    /// unincremented.
    fn locked(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::FileKind;

    fn namespace(raw: &str) -> NamespaceName {
        NamespaceName::new(raw).expect("valid namespace name")
    }

    fn path(raw: &str) -> NamespacePath {
        NamespacePath::parse(raw).expect("valid namespace path")
    }

    fn entry(device: u64, inode: u64) -> HostIdentity {
        HostIdentity {
            device,
            inode,
            kind: FileKind::Regular,
        }
    }

    #[test]
    fn a_host_inode_keeps_its_number() {
        let allocator = InoAllocator::new(&Generations::shared());
        let first = allocator.host(entry(7, 11));
        assert_eq!(allocator.host(entry(7, 11)), first);
        assert_eq!(allocator.host(entry(7, 11)), first);
        assert_ne!(allocator.host(entry(8, 11)), first);
    }

    #[test]
    fn host_entries_and_synthesized_directories_never_share_an_ino() {
        let allocator = InoAllocator::new(&Generations::shared());
        let host = allocator.host(entry(7, 11));
        let synthetic = allocator.synthesized(&namespace("p"), &path("/a"));
        assert_ne!(host, synthetic);
        assert_eq!(
            allocator.synthesized(&namespace("p"), &path("/a")),
            synthetic
        );
        assert_ne!(
            allocator.synthesized(&namespace("other"), &path("/a")),
            synthetic
        );
        assert_ne!(
            allocator.synthesized(&namespace("p"), &path("/b")),
            synthetic
        );
    }

    #[test]
    fn allocation_is_monotonic_across_host_entries_and_synthesized_directories() {
        let allocator = InoAllocator::new(&Generations::shared());
        let mut seen = Vec::new();
        for index in 0..4u64 {
            seen.push(allocator.host(entry(1, index)));
            seen.push(allocator.synthesized(&namespace("p"), &path(&format!("/{index}"))));
        }
        assert!(
            seen.is_sorted_by(|earlier, later| earlier < later),
            "{seen:?}"
        );
    }

    /// The server numbers host inodes in the order a guest looks them up, so
    /// two lifetimes would give one ino to two files if they took the same
    /// numbers.
    #[test]
    fn a_restarted_server_hands_out_none_of_the_previous_lifetimes_inos() {
        let number = |allocator: &InoAllocator| {
            (0..100u64)
                .map(|inode| allocator.host(entry(1, inode)))
                .collect::<Vec<u64>>()
        };
        let before = number(&InoAllocator::new(&Generations::shared()));
        let after = number(&InoAllocator::new(&Generations::shared()));
        for ino in after {
            assert!(
                !before.contains(&ino),
                "a restarted server handed out {ino}, which the previous lifetime had used"
            );
        }
    }
}
