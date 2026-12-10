// SPDX-License-Identifier: AGPL-3.0-only

pub(crate) mod dax;
pub mod descriptor_budget;
pub(crate) mod ids;
pub(crate) mod ino;
pub(crate) mod metadata;
pub(crate) mod node;
pub(crate) mod ops;
pub(crate) mod plane;
pub(crate) mod session;
pub(crate) mod sessions;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Display;
use std::hash::Hash;

pub use descriptor_budget::DescriptorLimit;
pub use voidport_transport::{Endpoint, SocketTransport, Transport};

pub(crate) fn put_map<K: Eq + Hash, V>(map: &mut HashMap<K, V>, key: K, val: V) {
    if map.insert(key, val).is_some() {
        tracing::trace!("replaced map entry");
    }
}

pub(crate) fn del_map<K: Eq + Hash, V>(map: &mut HashMap<K, V>, key: &K) {
    if map.remove(key).is_some() {
        tracing::trace!("removed map entry");
    }
}

pub(crate) fn put_set<T: Eq + Hash>(set: &mut HashSet<T>, val: T) {
    if !set.insert(val) {
        tracing::trace!("set entry already present");
    }
}

pub(crate) fn del_set<T: Eq + Hash>(set: &mut HashSet<T>, val: &T) {
    if set.remove(val) {
        tracing::trace!("removed set entry");
    }
}

pub(crate) fn put_btree<K: Ord, V>(map: &mut BTreeMap<K, V>, key: K, val: V) {
    if map.insert(key, val).is_some() {
        tracing::trace!("replaced btree entry");
    }
}

pub(crate) fn del_btree<K: Ord, V>(map: &mut BTreeMap<K, V>, key: &K) {
    if map.remove(key).is_some() {
        tracing::trace!("removed btree entry");
    }
}

pub(crate) trait ResultTraceExt {
    fn or_trace(self, context: &'static str);
}

impl<T, E: Display> ResultTraceExt for Result<T, E> {
    fn or_trace(self, context: &'static str) {
        if let Err(error) = self {
            tracing::trace!(%error, context);
        }
    }
}

pub(crate) fn shrink_map_if_sparse<K: Eq + std::hash::Hash, V>(map: &mut HashMap<K, V>) {
    if map.capacity() > 0 && map.len().saturating_mul(4) <= map.capacity() {
        map.shrink_to_fit();
    }
}

pub(crate) fn shrink_set_if_sparse<T: Eq + std::hash::Hash>(set: &mut HashSet<T>) {
    if set.capacity() > 0 && set.len().saturating_mul(4) <= set.capacity() {
        set.shrink_to_fit();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ManyList<T>(Vec<T>);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum SmallSet<T> {
    #[default]
    Empty,
    One(T),
    Many(Box<ManyList<T>>),
}

impl<T> SmallSet<T> {
    #[must_use]
    pub(crate) const fn one(value: T) -> Self {
        Self::One(value)
    }

    #[must_use]
    pub(crate) const fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    #[must_use]
    pub(crate) fn as_slice(&self) -> &[T] {
        match self {
            Self::Empty => &[],
            Self::One(v) => std::slice::from_ref(v),
            Self::Many(list) => list.0.as_slice(),
        }
    }

    pub(crate) fn iter(&self) -> std::slice::Iter<'_, T> {
        self.as_slice().iter()
    }

    fn compact_many(&mut self) {
        if let Self::Many(list) = self {
            if list.0.is_empty() {
                *self = Self::Empty;
            } else if list.0.len() == 1
                && let Some(sole) = list.0.pop()
            {
                *self = Self::One(sole);
            }
        }
    }

    pub(crate) fn extract_if<R>(&mut self, mut pred: impl FnMut(&T) -> Option<R>) -> Vec<R> {
        let mut out = Vec::new();
        match self {
            Self::Empty => {}
            Self::One(v) => {
                if let Some(hit) = pred(v) {
                    out.push(hit);
                    *self = Self::Empty;
                }
            }
            Self::Many(list) => {
                list.0.retain(|v| match pred(v) {
                    Some(hit) => {
                        out.push(hit);
                        false
                    }
                    None => true,
                });
                self.compact_many();
            }
        }
        out
    }

    pub(crate) fn drain_all(&mut self) -> Vec<T> {
        match std::mem::take(self) {
            Self::Empty => Vec::new(),
            Self::One(v) => vec![v],
            Self::Many(list) => list.0,
        }
    }
}

impl<T: PartialEq> SmallSet<T> {
    pub(crate) fn push(&mut self, value: T) {
        match self {
            Self::Empty => *self = Self::One(value),
            Self::One(existing) => {
                if existing != &value {
                    let prev = std::mem::replace(self, Self::Empty);
                    if let Self::One(prev_val) = prev {
                        *self = Self::Many(Box::new(ManyList(vec![prev_val, value])));
                    }
                }
            }
            Self::Many(list) => {
                if !list.0.contains(&value) {
                    list.0.push(value);
                }
            }
        }
    }

    pub(crate) fn remove(&mut self, value: &T) -> bool {
        match self {
            Self::Empty => false,
            Self::One(v) => {
                if v == value {
                    *self = Self::Empty;
                    true
                } else {
                    false
                }
            }
            Self::Many(list) => {
                let before = list.0.len();
                list.0.retain(|v| v != value);
                let removed = list.0.len() != before;
                if removed {
                    self.compact_many();
                }
                removed
            }
        }
    }
}

impl<T: Clone> SmallSet<T> {
    #[must_use]
    pub(crate) fn to_vec(&self) -> Vec<T> {
        self.as_slice().to_vec()
    }
}
