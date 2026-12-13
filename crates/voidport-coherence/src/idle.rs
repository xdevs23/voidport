// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, HashMap};

use voidport_actor::{OomError, try_reserve_map};

use crate::msg::Key;
use crate::store::{del_btree, del_map, put_btree, put_map, shrink_map_if_sparse};
use crate::types::IdleLeaseKind;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum IdleKey {
    Lease(Key),
    Delegation(Key),
}

#[derive(Debug, Default)]
pub(crate) struct IdleIndex {
    seq: u64,
    ordered: BTreeMap<(IdleLeaseKind, u64), IdleKey>,
    reverse: HashMap<IdleKey, (IdleLeaseKind, u64)>,
}

impl IdleIndex {
    pub(crate) fn insert(&mut self, key: IdleKey, kind: IdleLeaseKind) -> Result<(), OomError> {
        if let Some(&(old_kind, old_seq)) = self.reverse.get(&key) {
            if old_kind == kind {
                return Ok(());
            }
            del_btree(&mut self.ordered, &(old_kind, old_seq));
        } else {
            try_reserve_map(&mut self.reverse, 1)?;
        }
        self.seq = self.seq.wrapping_add(1);
        put_map(&mut self.reverse, key, (kind, self.seq));
        put_btree(&mut self.ordered, (kind, self.seq), key);
        Ok(())
    }

    pub(crate) fn remove(&mut self, key: IdleKey) {
        if let Some(order_key) = self.reverse.remove(&key) {
            del_btree(&mut self.ordered, &order_key);
        }
    }

    pub(crate) fn pop_oldest(&mut self) -> Option<(IdleKey, IdleLeaseKind)> {
        let ((kind, _), key) = self.ordered.pop_first()?;
        del_map(&mut self.reverse, &key);
        Some((key, kind))
    }

    pub(crate) fn pop_oldest_up_to(
        &mut self,
        max_kind: IdleLeaseKind,
    ) -> Option<(IdleKey, IdleLeaseKind)> {
        let (&(kind, _), _) = self.ordered.first_key_value()?;
        if kind > max_kind {
            return None;
        }
        self.pop_oldest()
    }

    #[must_use]
    pub(crate) fn count_up_to(&self, max_kind: IdleLeaseKind) -> usize {
        self.ordered.range(..=(max_kind, u64::MAX)).count()
    }

    #[must_use]
    pub(crate) fn len(&self) -> usize {
        self.reverse.len()
    }

    pub(crate) fn shrink_if_sparse(&mut self) {
        shrink_map_if_sparse(&mut self.reverse);
    }
}
