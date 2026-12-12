// SPDX-License-Identifier: GPL-2.0

use kernel::prelude::*;
use kernel::rbtree::{RBTree, RBTreeNode};
use voidport_proto::ops::dax::WindowAccess;
use voidport_session::dax_admission::{FileExtent, Neighbors};

use super::{Cover, InodeMapping};
use crate::session::window::Mapped;

pub(super) type ExtentId = u64;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    Mapping,
    Ready,
    Zapping,
    Unmapping,
}

pub(super) struct Extent {
    pub(super) node_id: u64,
    pub(super) file: FileExtent,
    pub(super) mapping: Option<InodeMapping>,
    pub(super) access: WindowAccess,
    pub(super) writable_vma: bool,
    pub(super) cover: Cover,
    pub(super) phase: Phase,
    pub(super) mapped: Option<Mapped>,
    pub(super) active_io: usize,
    pub(super) pending_faults: usize,
    pub(super) referenced: bool,
    pub(super) cancelled: bool,
}

impl Extent {
    pub(super) fn grants(&self, access: WindowAccess) -> bool {
        self.access == WindowAccess::ReadWrite || access == WindowAccess::Read
    }

    pub(super) fn idle(&self) -> bool {
        self.phase == Phase::Ready && self.active_io == 0
    }
}

#[derive(Clone, Copy)]
pub(super) enum Scope {
    File(u64),
    Every,
}

pub(super) struct Walk {
    scope: Scope,
    from: Option<u64>,
}

impl Walk {
    pub(super) fn new(scope: Scope) -> Self {
        Self {
            scope,
            from: Some(0),
        }
    }
}

pub(super) struct ExtentTable {
    by_id: RBTree<ExtentId, Extent>,
    by_file: RBTree<(u64, u64), ExtentId>,
    count: usize,
    last_id: ExtentId,
    hand: ExtentId,
}

impl ExtentTable {
    pub(super) fn new() -> Self {
        Self {
            by_id: RBTree::new(),
            by_file: RBTree::new(),
            count: 0,
            last_id: 0,
            hand: 0,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub(super) fn get(&self, id: ExtentId) -> Option<&Extent> {
        self.by_id.get(&id)
    }

    pub(super) fn get_mut(&mut self, id: ExtentId) -> Option<&mut Extent> {
        self.by_id.get_mut(&id)
    }

    pub(super) fn insert(&mut self, extent: Extent) -> Result<ExtentId> {
        if extent.file.length() == 0 {
            return Err(EINVAL);
        }
        if let Some((_, existing_id)) = self.first_ending_past(extent.node_id, extent.file.offset())
        {
            if self
                .get(existing_id)
                .is_some_and(|existing| existing.file.offset() < extent.file.end())
            {
                return Err(EEXIST);
            }
        }
        let id = self.last_id.checked_add(1).ok_or(EOVERFLOW)?;
        let file_key = (extent.node_id, extent.file.end());
        if self.by_file.get(&file_key).is_some() || self.by_id.get(&id).is_some() {
            return Err(EEXIST);
        }
        let by_file = RBTreeNode::new(file_key, id, GFP_KERNEL)?;
        let by_id = RBTreeNode::new(id, extent, GFP_KERNEL)?;
        let filed_before = self.by_file.insert(by_file);
        let made_before = self.by_id.insert(by_id);
        drop((filed_before, made_before));
        self.last_id = id;
        self.count += 1;
        Ok(id)
    }

    pub(super) fn remove(&mut self, id: ExtentId) -> Option<Extent> {
        let extent = self.by_id.remove(&id)?;
        let indexed = self.by_file.remove(&(extent.node_id, extent.file.end()));
        if indexed != Some(id) {
            pr_err!("DAX extent index mismatch for id {id}\n");
        }
        self.count -= 1;
        Some(extent)
    }

    fn first_ending_past(&mut self, node_id: u64, offset: u64) -> Option<(u64, ExtentId)> {
        let cursor = self
            .by_file
            .cursor_lower_bound(&(node_id, offset.checked_add(1)?))?;
        let (&(found, end), &id) = cursor.current();
        (found == node_id).then_some((end, id))
    }

    pub(super) fn covering(&mut self, node_id: u64, offset: u64) -> Option<ExtentId> {
        let (_, id) = self.first_ending_past(node_id, offset)?;
        let extent = self.get(id)?;
        (extent.file.offset() <= offset).then_some(id)
    }

    pub(super) fn first_reaching_past(&mut self, node_id: u64, offset: u64) -> Option<ExtentId> {
        self.first_ending_past(node_id, offset).map(|(_, id)| id)
    }

    pub(super) fn neighbors(&mut self, node_id: u64, offset: u64) -> Neighbors {
        let (left, right) = self.ids_around(node_id, offset);
        let range_of = |id: Option<ExtentId>| Some(self.get(id?)?.file);
        Neighbors {
            left: range_of(left),
            right: range_of(right).filter(|right| right.offset() > offset),
        }
    }

    fn ids_around(&mut self, node_id: u64, offset: u64) -> (Option<ExtentId>, Option<ExtentId>) {
        let of_file = |key: &(u64, u64), id: &ExtentId| (key.0 == node_id).then_some(*id);
        if let Some(cursor) = self
            .by_file
            .cursor_lower_bound(&(node_id, offset.saturating_add(1)))
        {
            let (key, id) = cursor.current();
            let left = cursor.peek_prev().and_then(|(key, id)| of_file(key, id));
            return (left, of_file(key, id));
        }
        let left = self.by_file.cursor_back().and_then(|cursor| {
            let (key, id) = cursor.current();
            of_file(key, id)
        });
        (left, None)
    }

    pub(super) fn next(&mut self, walk: &mut Walk) -> Option<ExtentId> {
        let from = walk.from?;
        let (key_part, id) = match walk.scope {
            Scope::File(node_id) => {
                let cursor = self.by_file.cursor_lower_bound(&(node_id, from))?;
                let (&(found, end), &id) = cursor.current();
                if found != node_id {
                    walk.from = None;
                    return None;
                }
                (end, id)
            }
            Scope::Every => {
                let cursor = self.by_id.cursor_lower_bound(&from)?;
                let (&id, _) = cursor.current();
                (id, id)
            }
        };
        walk.from = key_part.checked_add(1);
        Some(id)
    }

    pub(super) fn clock_victim(&mut self) -> Option<ExtentId> {
        self.clock_victim_matching(false)
            .or_else(|| self.clock_victim_matching(true))
    }

    fn clock_victim_matching(&mut self, allow_pending: bool) -> Option<ExtentId> {
        let mut from = self.hand;
        for _ in 0..self.count.saturating_mul(2) {
            let id = self.at_or_after(from)?;
            from = id.wrapping_add(1);
            let Some(extent) = self.by_id.get_mut(&id) else {
                continue;
            };
            if !extent.idle() || (!allow_pending && extent.pending_faults != 0) {
                continue;
            }
            if extent.referenced {
                extent.referenced = false;
                continue;
            }
            self.hand = from;
            return Some(id);
        }
        None
    }

    fn at_or_after(&mut self, id: ExtentId) -> Option<ExtentId> {
        if let Some(cursor) = self.by_id.cursor_lower_bound(&id) {
            let (&found, _) = cursor.current();
            return Some(found);
        }
        self.by_id.keys().next().copied()
    }

    pub(super) fn pop_first(&mut self) -> Option<Extent> {
        let first = self.by_id.cursor_front_mut()?.remove_current().1;
        let (id, extent) = first.to_key_value();
        let indexed = self.by_file.remove(&(extent.node_id, extent.file.end()));
        if indexed != Some(id) {
            pr_err!("DAX extent index mismatch for id {id}\n");
        }
        self.count -= 1;
        Some(extent)
    }
}
