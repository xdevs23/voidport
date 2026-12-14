// SPDX-License-Identifier: AGPL-3.0-only

use std::ffi::CStr;

const SETUID: u32 = 0o4000;
const SETGID: u32 = 0o2000;
const GROUP_EXECUTE: u32 = 0o0010;
pub const PRIVILEGED_BITS: u32 = SETUID | SETGID;
pub const MODE_PERM_MASK: u32 = 0o7777;
pub const VIRTUAL_MODE_MASK: u32 = MODE_PERM_MASK & !PRIVILEGED_BITS;
pub const LEGACY_MODE_XATTR_NAME: &CStr = c"user.voidport.mode";

#[must_use]
pub fn decode_legacy_mode(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || bytes.len() > 4 || !bytes.iter().all(|b| matches!(b, b'0'..=b'7')) {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let parsed = u32::from_str_radix(text, 8).ok()?;
    (parsed & !VIRTUAL_MODE_MASK == 0).then_some(parsed)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrivilegedBits(u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StripReason {
    Write,
    Truncate,
    OpenTrunc,
    Chown { is_dir: bool },
}

impl PrivilegedBits {
    pub const NONE: Self = Self(0);

    #[must_use]
    pub const fn of(mode: u32) -> Self {
        Self(mode & PRIVILEGED_BITS)
    }

    #[must_use]
    pub const fn from_stored(bits: u32) -> Option<Self> {
        if bits & !PRIVILEGED_BITS == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    #[must_use]
    pub const fn new(setuid: bool, setgid: bool) -> Self {
        let uid_bit = if setuid { SETUID } else { 0 };
        let gid_bit = if setgid { SETGID } else { 0 };
        Self(uid_bit | gid_bit)
    }

    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[must_use]
    pub const fn to_u16(self) -> u16 {
        match (self.setuid(), self.setgid()) {
            (false, false) => 0,
            (true, false) => 0o4000,
            (false, true) => 0o2000,
            (true, true) => 0o6000,
        }
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[must_use]
    pub const fn setuid(self) -> bool {
        self.0 & SETUID != 0
    }

    #[must_use]
    pub const fn setgid(self) -> bool {
        self.0 & SETGID != 0
    }

    #[must_use]
    pub const fn stripped_for_write(self, mode: u32) -> Self {
        let mut left = self.0 & !SETUID;
        if mode & GROUP_EXECUTE != 0 {
            left &= !SETGID;
        }
        Self(left)
    }

    #[must_use]
    pub const fn stripped_for_chown(self, is_dir: bool) -> Self {
        if is_dir { self } else { Self::NONE }
    }

    #[must_use]
    pub const fn stripped_for(self, reason: StripReason, mode: u32) -> Self {
        match reason {
            StripReason::Write | StripReason::Truncate | StripReason::OpenTrunc => {
                self.stripped_for_write(mode)
            }
            StripReason::Chown { is_dir } => self.stripped_for_chown(is_dir),
        }
    }
}

#[must_use]
pub const fn host_mode(delivered: u32) -> u32 {
    delivered & !PRIVILEGED_BITS
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Privileged {
    Recorded(PrivilegedBits),
    #[default]
    Masked,
}

impl Privileged {
    #[must_use]
    pub const fn apply(self, mode: u32) -> u32 {
        match self {
            Self::Recorded(bits) => mode | bits.bits(),
            Self::Masked => mode & !PRIVILEGED_BITS,
        }
    }

    #[must_use]
    pub const fn is_masked(self) -> bool {
        matches!(self, Self::Masked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_mode_clears_only_privileged_bits() {
        assert_eq!(host_mode(0o6755), 0o0755);
        assert_eq!(host_mode(0o4644), 0o0644);
        assert_eq!(host_mode(0o2755), 0o0755);
        for mode in 0..=0o7777u32 {
            assert_eq!(host_mode(mode) & PRIVILEGED_BITS, 0, "{mode:o}");
            assert_eq!(host_mode(mode) & !PRIVILEGED_BITS, mode & !PRIVILEGED_BITS);
        }
    }

    #[test]
    fn privileged_bits_constructors_and_predicates() {
        assert_eq!(VIRTUAL_MODE_MASK, 0o1777);
        assert_eq!(VIRTUAL_MODE_MASK & PRIVILEGED_BITS, 0);
        assert_eq!(PrivilegedBits::of(0o6755).bits(), 0o6000);
        assert_eq!(PrivilegedBits::of(0o6755).to_u16(), 0o6000);
        assert_eq!(PrivilegedBits::of(0o4755), PrivilegedBits::new(true, false));
        assert_eq!(PrivilegedBits::of(0o4755).to_u16(), 0o4000);
        assert_eq!(PrivilegedBits::of(0o2755), PrivilegedBits::new(false, true));
        assert_eq!(PrivilegedBits::of(0o2755).to_u16(), 0o2000);
        assert_eq!(PrivilegedBits::of(0o0755), PrivilegedBits::NONE);
        assert_eq!(PrivilegedBits::NONE.to_u16(), 0);
        assert!(PrivilegedBits::NONE.is_empty());
        assert!(PrivilegedBits::of(0o4000).setuid());
        assert!(!PrivilegedBits::of(0o4000).setgid());
        assert!(PrivilegedBits::of(0o2000).setgid());
    }

    #[test]
    fn from_stored_accepts_only_privileged_bits() {
        for bits in [0, 0o2000, 0o4000, 0o6000] {
            assert_eq!(
                PrivilegedBits::from_stored(bits).map(PrivilegedBits::bits),
                Some(bits)
            );
        }
        for bits in [0o1000, 0o0755, 0o10_000, 0o6001, u32::MAX] {
            assert_eq!(PrivilegedBits::from_stored(bits), None, "{bits:o}");
        }
    }

    #[test]
    fn strip_rules_for_write_and_chown() {
        let both = PrivilegedBits::of(0o6000);
        assert_eq!(
            both.stripped_for(StripReason::Write, 0o6755),
            PrivilegedBits::NONE
        );
        assert_eq!(
            both.stripped_for(StripReason::Truncate, 0o6745),
            PrivilegedBits::new(false, true)
        );
        assert_eq!(
            both.stripped_for(StripReason::OpenTrunc, 0o6755),
            PrivilegedBits::NONE
        );
        assert_eq!(
            both.stripped_for(StripReason::Chown { is_dir: false }, 0o6755),
            PrivilegedBits::NONE
        );
        assert_eq!(
            both.stripped_for(StripReason::Chown { is_dir: true }, 0o6755),
            both
        );
    }

    #[test]
    fn privileged_apply_sets_or_masks_bits() {
        let recorded = Privileged::Recorded(PrivilegedBits::of(0o4000));
        assert_eq!(recorded.apply(0o100_755), 0o104_755);
        assert_eq!(
            Privileged::Recorded(PrivilegedBits::NONE).apply(0o102_755),
            0o102_755
        );
        assert_eq!(Privileged::Masked.apply(0o106_755), 0o100_755);
        assert!(Privileged::Masked.is_masked());
        assert!(!recorded.is_masked());
    }
}
