// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::prelude::*;
use kernel::sync::atomic::Acquire;
use voidport_proto::ops::recall::Grants;
use voidport_session::cache::{self, Attributes, Contents, Presented};
use voidport_transport::wire::Caller;

use super::{raise, UncachedInvalidation, VoidportInode};
use crate::attr::ValidatedAttr;
use crate::grants::kept::AttrSnapshot;
use crate::mapping::Tag;

impl VoidportInode<'_> {
    pub(crate) fn apply_attr(self, attr: &ValidatedAttr, sent_at: u64) -> Result {
        self.show_attr(attr, sent_at).map(|_shown| ())
    }

    pub(crate) fn show_attr(self, attr: &ValidatedAttr, sent_at: u64) -> Result<bool> {
        let node = self.node();
        if attr.kind != node.kind {
            return Err(voidport_transport::errno::estale());
        }
        let reply = attr.contents();
        let presented_inode = self.vfs();
        let raw = self.raw();
        let mask_privileged = self.mount().mask_privileged();
        let read_presented = || -> Result<Presented> {
            // SAFETY: `raw` is a live, initialised voidport inode for `self`.
            let (mtime_sec, mtime_nsec) = unsafe { ((*raw).i_mtime_sec, (*raw).i_mtime_nsec) };
            Ok(Presented {
                contents: Contents {
                    size: u64::try_from(presented_inode.size()).map_err(|_| EOVERFLOW)?,
                    mtime_sec,
                    mtime_nsec,
                },
                written_at: node.written_at.load(Acquire),
                writing: presented_inode.mapping().is_tagged(Tag::Writeback),
            })
        };
        let write_fields = || {
            // SAFETY: `raw` is a live, initialised voidport inode, and the
            // caller holds `node.attr_lock`.
            unsafe {
                (*raw).i_ino = attr.ino;
                (*raw).i_mode = attr.presented_mode(mask_privileged);
                (*raw).i_uid = attr.uid;
                (*raw).i_gid = attr.gid;
                (*raw).i_rdev = attr.rdev;
                bindings::set_nlink(raw, attr.nlink);
                (*raw).i_blocks = attr.blocks;
            }
            presented_inode.set_size(attr.size);
            presented_inode.set_times(attr.atime, attr.mtime, attr.ctime);
            raise(&node.size_confirmed_at, sent_at);
        };
        {
            let _shared = self.invalidate_shared()?;
            let _attr = node.attr_lock.lock();
            match cache::after_attributes(read_presented()?, reply, sent_at) {
                Attributes::Ignore => return Ok(false),
                Attributes::Apply => {
                    write_fields();
                    return Ok(true);
                }
                Attributes::ApplyAndDrop => {}
            }
        }
        let exclusive = self.invalidate_exclusive()?;
        let presented = read_presented()?;
        match cache::after_attributes(presented, reply, sent_at) {
            Attributes::Ignore => return Ok(false),
            Attributes::Apply => {}
            Attributes::ApplyAndDrop => {
                let lease_epoch = node.pages_leased_epoch.load(Acquire);
                let own_leased_mtime = lease_epoch != 0
                    && reply.size == presented.contents.size
                    && presented.written_at != 0
                    && !self.has_uncached_mappings()
                    && self.may_fill_since(lease_epoch);
                if !own_leased_mtime {
                    self.invalidate_uncached(
                        &exclusive,
                        UncachedInvalidation::All {
                            old_size: presented.contents.size,
                            new_size: reply.size,
                        },
                    );
                    self.invalidate_pages(&exclusive)?;
                }
            }
        }
        let _attr = node.attr_lock.lock();
        write_fields();
        Ok(true)
    }

    pub(crate) fn keep_attr(
        self,
        shown: bool,
        attr_grant: Option<(Grants, AttrSnapshot)>,
        is_new: bool,
    ) {
        if let (true, Some((grants, snapshot))) = (shown, attr_grant) {
            self.mount().kept().keep_attributes(
                self.node().kept_attributes(),
                grants,
                snapshot,
                is_new,
            );
        }
    }

    pub(crate) fn refresh(self, caller: Caller) -> Result {
        self.refresh_with(caller, false)
    }

    pub(crate) fn refresh_killable(self, caller: Caller) -> Result {
        self.refresh_with(caller, true)
    }

    fn refresh_with(self, caller: Caller, fatal_only: bool) -> Result {
        let node = self.node();
        let mount = self.mount();
        let kept = mount.kept();
        let sent_at = mount.writes();
        if kept.keeps_attributes(node.kept_attributes()) {
            raise(&node.size_confirmed_at, sent_at);
            return Ok(());
        }
        let snapshot = kept.attr_snapshot_for_node(node.kept_attributes());
        let granted = if fatal_only {
            mount.session().getattr_killable(caller, self.id(), None)?
        } else {
            mount.session().getattr(caller, self.id(), None)?
        };
        if self.show_attr(&granted.value, sent_at)? {
            kept.keep_attributes(node.kept_attributes(), granted.grants, snapshot, false);
        }
        Ok(())
    }
}
