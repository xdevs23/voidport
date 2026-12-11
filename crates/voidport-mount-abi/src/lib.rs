#![forbid(unsafe_code)]
#![no_std]

use core::ffi::CStr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MountOption {
    Source,
    Namespace,
    Addr,
    Port,
    Unix,
    Path,
    NoPrivilegedBits,
    DirectIo,
    Tag,
    Immutable,
}

impl MountOption {
    pub const ALL: [Self; 10] = [
        Self::Source,
        Self::Namespace,
        Self::Addr,
        Self::Port,
        Self::Unix,
        Self::Path,
        Self::NoPrivilegedBits,
        Self::DirectIo,
        Self::Tag,
        Self::Immutable,
    ];

    #[must_use]
    pub const fn name(self) -> &'static CStr {
        match self {
            Self::Source => c"source",
            Self::Namespace => c"namespace",
            Self::Addr => c"addr",
            Self::Port => c"port",
            Self::Unix => c"unix",
            Self::Path => c"path",
            Self::NoPrivilegedBits => c"no_privileged_bits",
            Self::DirectIo => c"direct_io",
            Self::Tag => c"tag",
            Self::Immutable => c"immutable",
        }
    }

    #[must_use]
    pub fn named(name: &[u8]) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|option| option.name().to_bytes() == name)
    }

    #[must_use]
    pub const fn value_kind(self) -> ValueKind {
        match self {
            Self::Source | Self::Namespace | Self::Path => ValueKind::Bytes,
            Self::Port => ValueKind::U32,
            Self::Addr | Self::Unix | Self::Tag => ValueKind::String,
            Self::NoPrivilegedBits | Self::DirectIo | Self::Immutable => ValueKind::Flag,
        }
    }

    #[must_use]
    pub const fn selects_the_share(self) -> bool {
        matches!(
            self,
            Self::Source
                | Self::Namespace
                | Self::Addr
                | Self::Port
                | Self::Unix
                | Self::Tag
                | Self::Path
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValueKind {
    Bytes,
    String,
    U32,
    Flag,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_option_is_found_by_its_name() {
        for option in MountOption::ALL {
            assert_eq!(MountOption::named(option.name().to_bytes()), Some(option));
        }
        assert_eq!(MountOption::named(b"ro"), None);
    }
}
