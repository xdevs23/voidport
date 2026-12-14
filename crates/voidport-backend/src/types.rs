// SPDX-License-Identifier: AGPL-3.0-only

use bitflags::bitflags;
use voidport_meta::XattrSetMode;

use crate::attr::BackendAttr;

bitflags! {
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub struct RenameFlags: u32 {
        const NOREPLACE = 1 << 0;
        const EXCHANGE = 1 << 1;
    }
}

bitflags! {
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub struct XattrFlags: u32 {
        const CREATE = 1 << 0;
        const REPLACE = 1 << 1;
    }
}

impl XattrFlags {
    #[must_use]
    pub const fn set_mode(self) -> XattrSetMode {
        match (self.contains(Self::CREATE), self.contains(Self::REPLACE)) {
            (false, false) => XattrSetMode::Upsert,
            (true, false) => XattrSetMode::Create,
            (false, true) => XattrSetMode::Replace,
            (true, true) => XattrSetMode::CreateAndReplace,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TimeUpdate {
    #[default]
    Omit,
    Now,
    Set {
        sec: i64,
        nsec: u32,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SetTimestamps {
    pub atime: TimeUpdate,
    pub mtime: TimeUpdate,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackendStatFs {
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub bsize: u64,
    pub namelen: u64,
    pub frsize: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirChild {
    pub name: Vec<u8>,
    pub attr: BackendAttr,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xattr_flags_map_to_set_mode() {
        assert_eq!(XattrFlags::empty().set_mode(), XattrSetMode::Upsert);
        assert_eq!(XattrFlags::CREATE.set_mode(), XattrSetMode::Create);
        assert_eq!(XattrFlags::REPLACE.set_mode(), XattrSetMode::Replace);
        assert_eq!(
            (XattrFlags::CREATE | XattrFlags::REPLACE).set_mode(),
            XattrSetMode::CreateAndReplace
        );
    }
}
