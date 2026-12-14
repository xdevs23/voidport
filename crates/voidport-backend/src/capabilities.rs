// SPDX-License-Identifier: AGPL-3.0-only

use bitflags::bitflags;

bitflags! {
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub struct BackendCapabilities: u32 {
        const NATIVE_USER_XATTRS = 1 << 0;
        const NATIVE_CHOWN = 1 << 1;
    }
}

impl BackendCapabilities {
    #[must_use]
    pub const fn posix_linux() -> Self {
        Self::all()
    }

    #[must_use]
    pub const fn supports_native_user_xattrs(self) -> bool {
        self.contains(Self::NATIVE_USER_XATTRS)
    }

    #[must_use]
    pub const fn supports_native_chown(self) -> bool {
        self.contains(Self::NATIVE_CHOWN)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posix_linux_supports_all_capabilities_and_predicates_match_bits() {
        let all = BackendCapabilities::posix_linux();
        assert!(all.supports_native_user_xattrs());
        assert!(all.supports_native_chown());

        let none = BackendCapabilities::empty();
        assert!(!none.supports_native_user_xattrs());
        assert!(!none.supports_native_chown());
    }
}
