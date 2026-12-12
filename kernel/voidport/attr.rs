// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::prelude::*;
use voidport_proto::attr::{Attr, Timespec};
use voidport_proto::error::FramingError;
use voidport_session::cache::Contents;
use voidport_session::metadata;

use crate::inode::Timestamp;
use crate::inode_kind::SupportedKind;

pub(crate) enum AttrError {
    Framing(FramingError),
    Local(Error),
}

impl From<FramingError> for AttrError {
    fn from(error: FramingError) -> Self {
        Self::Framing(error)
    }
}

#[derive(Clone, Copy)]
struct Mode {
    bits: bindings::umode_t,
}

impl Mode {
    fn parse(mode: u32) -> core::result::Result<(Self, SupportedKind), AttrError> {
        let bits = bindings::umode_t::try_from(mode).map_err(|_| AttrError::Local(EOVERFLOW))?;
        let kind = SupportedKind::of_mode(mode)
            .ok_or_else(|| AttrError::Local(voidport_transport::errno::eopnotsupp()))?;
        Ok((Self { bits }, kind))
    }

    fn presented(self, mask_privileged: bool) -> bindings::umode_t {
        const PRIVILEGED: bindings::umode_t = metadata::PRIVILEGED as bindings::umode_t;
        if mask_privileged {
            self.bits & !PRIVILEGED
        } else {
            self.bits
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ValidatedAttr {
    pub(crate) ino: u64,
    pub(crate) kind: SupportedKind,
    mode: Mode,
    pub(crate) uid: bindings::kuid_t,
    pub(crate) gid: bindings::kgid_t,
    pub(crate) rdev: bindings::dev_t,
    pub(crate) nlink: u32,
    pub(crate) blocks: u64,
    pub(crate) size: bindings::loff_t,
    pub(crate) atime: Timestamp,
    pub(crate) mtime: Timestamp,
    pub(crate) ctime: Timestamp,
}

impl ValidatedAttr {
    pub(crate) fn parse(attr: &Attr) -> core::result::Result<Self, AttrError> {
        let (uid, gid) = validate_times_and_ids(attr)?;
        let (mode, kind) = Mode::parse(attr.mode.get())?;
        let size =
            bindings::loff_t::try_from(attr.size.get()).map_err(|_| AttrError::Local(EOVERFLOW))?;
        Ok(Self {
            ino: attr.ino.get(),
            kind,
            mode,
            uid,
            gid,
            rdev: crate::device_number::decode(attr.rdev.get()),
            nlink: attr.nlink.get(),
            blocks: attr.blocks.get(),
            size,
            atime: timestamp(&attr.atime),
            mtime: timestamp(&attr.mtime),
            ctime: timestamp(&attr.ctime),
        })
    }

    pub(crate) fn presented_mode(&self, mask_privileged: bool) -> bindings::umode_t {
        self.mode.presented(mask_privileged)
    }

    pub(crate) fn raw_mode(&self) -> u32 {
        u32::from(self.mode.bits)
    }

    pub(crate) fn size_u64(&self) -> u64 {
        u64::try_from(self.size).unwrap_or(0)
    }

    pub(crate) fn contents(&self) -> Contents {
        Contents {
            size: self.size_u64(),
            mtime_sec: self.mtime.sec,
            mtime_nsec: self.mtime.nsec,
        }
    }
}

pub(crate) fn validate_listed_attr(attr: &Attr) -> core::result::Result<(), AttrError> {
    validate_times_and_ids(attr)?;
    bindings::umode_t::try_from(attr.mode.get()).map_err(|_| AttrError::Local(EOVERFLOW))?;
    Ok(())
}

fn validate_times_and_ids(
    attr: &Attr,
) -> core::result::Result<(bindings::kuid_t, bindings::kgid_t), AttrError> {
    attr.atime.validate()?;
    attr.mtime.validate()?;
    attr.ctime.validate()?;
    // SAFETY: the initial namespace has kernel lifetime; conversion only reads
    // its identity mappings and does not change inode or namespace state.
    let (uid, gid) = unsafe {
        (
            bindings::make_kuid(&raw mut bindings::init_user_ns, attr.uid.get()),
            bindings::make_kgid(&raw mut bindings::init_user_ns, attr.gid.get()),
        )
    };
    if uid.val == u32::MAX || gid.val == u32::MAX {
        return Err(AttrError::Local(EOVERFLOW));
    }
    Ok((uid, gid))
}

fn timestamp(time: &Timespec) -> Timestamp {
    Timestamp {
        sec: time.sec.get(),
        nsec: time.nsec.get(),
    }
}
