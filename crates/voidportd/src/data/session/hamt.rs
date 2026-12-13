// SPDX-License-Identifier: AGPL-3.0-only

use std::borrow::Borrow;
use std::sync::Arc;

use voidport_actor::{OomError, try_vec_with_capacity};

const BITS: u32 = u32::BITS.trailing_zeros();
const MASK: u64 = (u32::BITS - 1) as u64;

const fn bit_for(hash: u64, shift: u32) -> u32 {
    let chunk = ((hash >> shift) & MASK) as u32;
    1u32 << chunk
}

const fn index_for(bitmap: u32, bit: u32) -> usize {
    (bitmap & (bit - 1)).count_ones() as usize
}

#[derive(Debug)]
struct Leaf<K, V> {
    hash: u64,
    key: K,
    value: V,
}

#[derive(Debug)]
struct Collision<K, V> {
    hash: u64,
    entries: Box<[(K, V)]>,
}

#[derive(Debug)]
struct Branch<K, V> {
    bitmap: u32,
    children: Box<[Entry<K, V>]>,
}

#[derive(Debug)]
enum Entry<K, V> {
    Leaf(Arc<Leaf<K, V>>),
    Collision(Arc<Collision<K, V>>),
    Branch(Arc<Branch<K, V>>),
}

impl<K, V> Clone for Entry<K, V> {
    fn clone(&self) -> Self {
        match self {
            Self::Leaf(leaf) => Self::Leaf(Arc::clone(leaf)),
            Self::Collision(col) => Self::Collision(Arc::clone(col)),
            Self::Branch(branch) => Self::Branch(Arc::clone(branch)),
        }
    }
}

#[derive(Debug)]
pub(super) struct Hamt<K, V> {
    root: Option<Entry<K, V>>,
}

impl<K, V> Clone for Hamt<K, V> {
    fn clone(&self) -> Self {
        Self {
            root: self.root.clone(),
        }
    }
}

impl<K, V> Default for Hamt<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> Hamt<K, V> {
    #[must_use]
    pub(super) const fn new() -> Self {
        Self { root: None }
    }

    pub(super) fn clear(&mut self) {
        self.root = None;
    }

    #[must_use]
    pub(super) fn get<Q>(&self, hash: u64, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Eq + ?Sized,
    {
        let mut cur = self.root.as_ref()?;
        let mut shift = 0u32;
        loop {
            match cur {
                Entry::Leaf(leaf) => {
                    return (leaf.hash == hash && leaf.key.borrow() == key).then_some(&leaf.value);
                }
                Entry::Collision(col) => {
                    if col.hash != hash {
                        return None;
                    }
                    return col
                        .entries
                        .iter()
                        .find(|(k, _)| k.borrow() == key)
                        .map(|(_, v)| v);
                }
                Entry::Branch(branch) => {
                    let bit = bit_for(hash, shift);
                    if branch.bitmap & bit == 0 {
                        return None;
                    }
                    let idx = index_for(branch.bitmap, bit);
                    cur = branch.children.get(idx)?;
                    shift += BITS;
                }
            }
        }
    }

    pub(super) fn for_each(&self, f: &mut impl FnMut(&K, &V)) {
        if let Some(root) = &self.root {
            visit_entry(root, f);
        }
    }
}

impl<K: Eq + Clone, V: Clone> Hamt<K, V> {
    pub(super) fn insert(&mut self, hash: u64, key: K, value: V) -> Result<(), OomError> {
        let next = insert_entry(self.root.as_ref(), hash, 0, key, value)?;
        self.root = Some(next);
        Ok(())
    }

    pub(super) fn remove<Q>(&mut self, hash: u64, key: &Q) -> Result<Option<V>, OomError>
    where
        K: Borrow<Q>,
        Q: Eq + ?Sized,
    {
        let Some(root) = self.root.as_ref() else {
            return Ok(None);
        };
        let Some((next, removed)) = remove_entry(root, hash, 0, key)? else {
            return Ok(None);
        };
        self.root = next;
        Ok(Some(removed))
    }
}

fn visit_entry<K, V>(entry: &Entry<K, V>, f: &mut impl FnMut(&K, &V)) {
    match entry {
        Entry::Leaf(leaf) => f(&leaf.key, &leaf.value),
        Entry::Collision(col) => {
            for (key, value) in &col.entries {
                f(key, value);
            }
        }
        Entry::Branch(branch) => {
            for child in &branch.children {
                visit_entry(child, f);
            }
        }
    }
}

fn make_branch<K, V>(
    left_hash: u64,
    left: Entry<K, V>,
    right_hash: u64,
    right: Entry<K, V>,
    shift: u32,
) -> Result<Entry<K, V>, OomError> {
    let left_bit = bit_for(left_hash, shift);
    let right_bit = bit_for(right_hash, shift);
    if left_bit == right_bit {
        let child = make_branch(left_hash, left, right_hash, right, shift + BITS)?;
        let mut children = try_vec_with_capacity(1)?;
        children.push(child);
        return Ok(Entry::Branch(Arc::new(Branch {
            bitmap: left_bit,
            children: children.into_boxed_slice(),
        })));
    }
    let mut children = try_vec_with_capacity(2)?;
    if left_bit < right_bit {
        children.push(left);
        children.push(right);
    } else {
        children.push(right);
        children.push(left);
    }
    Ok(Entry::Branch(Arc::new(Branch {
        bitmap: left_bit | right_bit,
        children: children.into_boxed_slice(),
    })))
}

fn insert_entry<K: Eq + Clone, V: Clone>(
    current: Option<&Entry<K, V>>,
    hash: u64,
    shift: u32,
    key: K,
    value: V,
) -> Result<Entry<K, V>, OomError> {
    let Some(entry) = current else {
        return Ok(Entry::Leaf(Arc::new(Leaf { hash, key, value })));
    };
    match entry {
        Entry::Leaf(leaf) => {
            if leaf.hash == hash {
                if leaf.key == key {
                    return Ok(Entry::Leaf(Arc::new(Leaf { hash, key, value })));
                }
                let mut entries = try_vec_with_capacity(2)?;
                entries.push((leaf.key.clone(), leaf.value.clone()));
                entries.push((key, value));
                return Ok(Entry::Collision(Arc::new(Collision {
                    hash,
                    entries: entries.into_boxed_slice(),
                })));
            }
            let added = Entry::Leaf(Arc::new(Leaf { hash, key, value }));
            make_branch(leaf.hash, Entry::Leaf(Arc::clone(leaf)), hash, added, shift)
        }
        Entry::Collision(col) => {
            if col.hash == hash {
                if let Some(pos) = col.entries.iter().position(|(k, _)| k == &key) {
                    let mut entries = try_vec_with_capacity(col.entries.len())?;
                    entries.extend_from_slice(&col.entries);
                    if let Some(slot) = entries.get_mut(pos) {
                        *slot = (key, value);
                    }
                    return Ok(Entry::Collision(Arc::new(Collision {
                        hash,
                        entries: entries.into_boxed_slice(),
                    })));
                }
                let mut entries = try_vec_with_capacity(col.entries.len() + 1)?;
                entries.extend_from_slice(&col.entries);
                entries.push((key, value));
                return Ok(Entry::Collision(Arc::new(Collision {
                    hash,
                    entries: entries.into_boxed_slice(),
                })));
            }
            let added = Entry::Leaf(Arc::new(Leaf { hash, key, value }));
            make_branch(
                col.hash,
                Entry::Collision(Arc::clone(col)),
                hash,
                added,
                shift,
            )
        }
        Entry::Branch(branch) => {
            let bit = bit_for(hash, shift);
            let idx = index_for(branch.bitmap, bit);
            if branch.bitmap & bit != 0 {
                let updated =
                    insert_entry(branch.children.get(idx), hash, shift + BITS, key, value)?;
                let mut children = try_vec_with_capacity(branch.children.len())?;
                children.extend_from_slice(&branch.children);
                if let Some(slot) = children.get_mut(idx) {
                    *slot = updated;
                }
                Ok(Entry::Branch(Arc::new(Branch {
                    bitmap: branch.bitmap,
                    children: children.into_boxed_slice(),
                })))
            } else {
                let added = Entry::Leaf(Arc::new(Leaf { hash, key, value }));
                let mut children = try_vec_with_capacity(branch.children.len() + 1)?;
                children.extend_from_slice(&branch.children[..idx]);
                children.push(added);
                children.extend_from_slice(&branch.children[idx..]);
                Ok(Entry::Branch(Arc::new(Branch {
                    bitmap: branch.bitmap | bit,
                    children: children.into_boxed_slice(),
                })))
            }
        }
    }
}

type RemovedEntry<K, V> = Option<(Option<Entry<K, V>>, V)>;

fn remove_entry<K, V, Q>(
    entry: &Entry<K, V>,
    hash: u64,
    shift: u32,
    key: &Q,
) -> Result<RemovedEntry<K, V>, OomError>
where
    K: Borrow<Q> + Eq + Clone,
    V: Clone,
    Q: Eq + ?Sized,
{
    match entry {
        Entry::Leaf(leaf) => {
            if leaf.hash == hash && leaf.key.borrow() == key {
                Ok(Some((None, leaf.value.clone())))
            } else {
                Ok(None)
            }
        }
        Entry::Collision(col) => {
            if col.hash != hash {
                return Ok(None);
            }
            let Some(pos) = col.entries.iter().position(|(k, _)| k.borrow() == key) else {
                return Ok(None);
            };
            let Some((_, removed)) = col.entries.get(pos) else {
                return Ok(None);
            };
            let removed = removed.clone();
            if col.entries.len() == 2 {
                let Some((other_key, other_val)) = col.entries.get(1 - pos) else {
                    return Ok(None);
                };
                let leaf = Entry::Leaf(Arc::new(Leaf {
                    hash,
                    key: other_key.clone(),
                    value: other_val.clone(),
                }));
                return Ok(Some((Some(leaf), removed)));
            }
            debug_assert!(col.entries.len() > 2);
            let mut remaining = try_vec_with_capacity(col.entries.len() - 1)?;
            remaining.extend_from_slice(&col.entries[..pos]);
            remaining.extend_from_slice(&col.entries[pos + 1..]);
            Ok(Some((
                Some(Entry::Collision(Arc::new(Collision {
                    hash,
                    entries: remaining.into_boxed_slice(),
                }))),
                removed,
            )))
        }
        Entry::Branch(branch) => {
            let bit = bit_for(hash, shift);
            if branch.bitmap & bit == 0 {
                return Ok(None);
            }
            let idx = index_for(branch.bitmap, bit);
            let Some(child) = branch.children.get(idx) else {
                return Ok(None);
            };
            let Some((updated_child, removed)) = remove_entry(child, hash, shift + BITS, key)?
            else {
                return Ok(None);
            };
            if let Some(new_child) = updated_child {
                if branch.children.len() == 1
                    && matches!(new_child, Entry::Leaf(_) | Entry::Collision(_))
                {
                    return Ok(Some((Some(new_child), removed)));
                }
                let mut children = try_vec_with_capacity(branch.children.len())?;
                children.extend_from_slice(&branch.children);
                if let Some(slot) = children.get_mut(idx) {
                    *slot = new_child;
                }
                return Ok(Some((
                    Some(Entry::Branch(Arc::new(Branch {
                        bitmap: branch.bitmap,
                        children: children.into_boxed_slice(),
                    }))),
                    removed,
                )));
            }
            let new_bitmap = branch.bitmap & !bit;
            if new_bitmap == 0 {
                return Ok(Some((None, removed)));
            }
            if branch.children.len() == 2
                && let Some(other) = branch.children.get(1 - idx)
                && matches!(other, Entry::Leaf(_) | Entry::Collision(_))
            {
                return Ok(Some((Some(other.clone()), removed)));
            }
            debug_assert!(branch.children.len() > 1);
            let mut children = try_vec_with_capacity(branch.children.len() - 1)?;
            children.extend_from_slice(&branch.children[..idx]);
            children.extend_from_slice(&branch.children[idx + 1..]);
            Ok(Some((
                Some(Entry::Branch(Arc::new(Branch {
                    bitmap: new_bitmap,
                    children: children.into_boxed_slice(),
                }))),
                removed,
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::hash_map::RandomState;
    use std::hash::BuildHasher as _;

    use super::*;

    fn count_entries<K, V>(map: &Hamt<K, V>) -> usize {
        let mut count = 0usize;
        map.for_each(&mut |_, _| count += 1);
        count
    }

    #[test]
    fn insert_lookup_overwrite_remove_and_structural_sharing() -> Result<(), OomError> {
        let hasher = RandomState::new();
        let mut map = Hamt::new();
        assert_eq!(count_entries(&map), 0);
        for i in 0u64..2000 {
            map.insert(hasher.hash_one(i), i, i * 10)?;
        }
        assert_eq!(count_entries(&map), 2000);
        let snapshot = map.clone();
        for i in 0u64..2000 {
            assert_eq!(map.get(hasher.hash_one(i), &i), Some(&(i * 10)));
        }
        for i in (0u64..2000).step_by(2) {
            map.insert(hasher.hash_one(i), i, i * 100)?;
        }
        assert_eq!(count_entries(&map), 2000);
        for i in (1u64..2000).step_by(2) {
            assert_eq!(map.remove(hasher.hash_one(i), &i)?, Some(i * 10));
            assert_eq!(map.remove(hasher.hash_one(i), &i)?, None);
        }
        assert_eq!(count_entries(&snapshot), 2000);
        assert_eq!(count_entries(&map), 1000);
        for i in 0u64..2000 {
            assert_eq!(snapshot.get(hasher.hash_one(i), &i), Some(&(i * 10)));
            if i % 2 == 0 {
                assert_eq!(map.get(hasher.hash_one(i), &i), Some(&(i * 100)));
            } else {
                assert_eq!(map.get(hasher.hash_one(i), &i), None);
            }
        }
        map.clear();
        assert_eq!(count_entries(&map), 0);
        assert_eq!(count_entries(&snapshot), 2000);
        Ok(())
    }

    #[test]
    fn full_hash_collisions_insert_overwrite_and_remove() -> Result<(), OomError> {
        let mut map = Hamt::new();
        let colliding_hash = 0xdead_beef_cafe_babe;
        map.insert(colliding_hash, "alpha".to_owned(), 1u64)?;
        map.insert(colliding_hash, "beta".to_owned(), 2u64)?;
        map.insert(colliding_hash, "gamma".to_owned(), 3u64)?;
        map.insert(colliding_hash, "beta".to_owned(), 22u64)?;
        assert_eq!(count_entries(&map), 3);

        assert_eq!(map.get(colliding_hash, "alpha"), Some(&1));
        assert_eq!(map.get(colliding_hash, "beta"), Some(&22));
        assert_eq!(map.get(colliding_hash, "gamma"), Some(&3));
        assert_eq!(map.get(colliding_hash, "delta"), None);

        assert_eq!(map.remove(colliding_hash, "beta")?, Some(22));
        assert_eq!(count_entries(&map), 2);
        assert_eq!(map.get(colliding_hash, "beta"), None);
        assert_eq!(map.remove(colliding_hash, "alpha")?, Some(1));
        assert_eq!(count_entries(&map), 1);
        assert_eq!(map.get(colliding_hash, "gamma"), Some(&3));
        assert_eq!(map.remove(colliding_hash, "gamma")?, Some(3));
        assert_eq!(count_entries(&map), 0);
        assert_eq!(map.get(colliding_hash, "gamma"), None);
        Ok(())
    }

    #[test]
    fn remove_collapses_single_child_branch_chains() -> Result<(), OomError> {
        let mut map = Hamt::new();
        let hash_a = 0x0000_0001_000a_bcde;
        let hash_b = 0x0000_0002_000a_bcde;
        map.insert(hash_a, 1u64, 10u64)?;
        map.insert(hash_b, 2u64, 20u64)?;
        assert!(matches!(map.root, Some(Entry::Branch(_))));

        assert_eq!(map.remove(hash_b, &2)?, Some(20));
        assert!(matches!(map.root, Some(Entry::Leaf(_))));
        assert_eq!(map.get(hash_a, &1), Some(&10));
        assert_eq!(map.get(hash_b, &2), None);
        Ok(())
    }
}
