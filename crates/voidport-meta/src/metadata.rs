// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;

use crate::bits::{PrivilegedBits, StripReason, VIRTUAL_MODE_MASK};
use crate::error::MetadataError;

pub const SECURITY_CAPABILITY_XATTR: &[u8] = b"security.capability";

pub fn validate_xattr_name(name: &[u8]) -> Result<(), MetadataError> {
    if name.is_empty() || name.contains(&0) {
        return Err(MetadataError::InvalidValue {
            detail: "xattr name must be non-empty and contain no NUL bytes",
        });
    }
    Ok(())
}

const fn clears_capabilities(reason: StripReason) -> bool {
    !matches!(reason, StripReason::Chown { is_dir: true })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VirtualOwner {
    pub uid: u32,
    pub gid: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoredMetadata {
    pub privileged_bits: PrivilegedBits,
    pub virtual_mode: Option<u32>,
    pub virtual_owner: Option<VirtualOwner>,
    pub xattrs: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl StoredMetadata {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.privileged_bits.is_empty()
            && self.virtual_mode.is_none()
            && self.virtual_owner.is_none()
            && self.xattrs.is_empty()
    }

    pub fn validate(&self) -> Result<(), MetadataError> {
        if let Some(mode) = self.virtual_mode
            && mode & !VIRTUAL_MODE_MASK != 0
        {
            return Err(MetadataError::InvalidValue {
                detail: "virtual mode contains privileged or non-permission bits",
            });
        }
        for name in self.xattrs.keys() {
            validate_xattr_name(name)?;
        }
        Ok(())
    }

    #[must_use]
    pub fn has_privileged_to_strip(
        &self,
        reason: StripReason,
        mode: u32,
        strip_bits: bool,
    ) -> bool {
        let bits_would_change =
            strip_bits && self.privileged_bits.stripped_for(reason, mode) != self.privileged_bits;
        let cap_would_clear =
            clears_capabilities(reason) && self.xattrs.contains_key(SECURITY_CAPABILITY_XATTR);
        bits_would_change || cap_would_clear
    }

    pub fn strip_privileged(&mut self, reason: StripReason, mode: u32, strip_bits: bool) {
        if strip_bits {
            self.privileged_bits = self.privileged_bits.stripped_for(reason, mode);
        }
        if clears_capabilities(reason) {
            drop(self.xattrs.remove(SECURITY_CAPABILITY_XATTR));
        }
    }

    pub fn clear_security_capability(&mut self) {
        drop(self.xattrs.remove(SECURITY_CAPABILITY_XATTR));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_metadata_is_empty_only_when_all_fields_are_absent() {
        assert!(StoredMetadata::default().is_empty());
        for filled in [
            StoredMetadata {
                privileged_bits: PrivilegedBits::of(0o4000),
                ..StoredMetadata::default()
            },
            StoredMetadata {
                virtual_mode: Some(0o1777),
                ..StoredMetadata::default()
            },
            StoredMetadata {
                virtual_owner: Some(VirtualOwner { uid: 0, gid: 0 }),
                ..StoredMetadata::default()
            },
            StoredMetadata {
                xattrs: BTreeMap::from([(b"trusted.overlay.opaque".to_vec(), b"y".to_vec())]),
                ..StoredMetadata::default()
            },
        ] {
            assert!(!filled.is_empty(), "{filled:?}");
            assert!(filled.validate().is_ok(), "{filled:?}");
        }
    }

    #[test]
    fn validate_rejects_privileged_or_non_permission_virtual_mode_and_empty_xattr_name() {
        for bad_mode in [0o2000, 0o4000, 0o4755, 0o6755, 0o7777, 0o100_644] {
            let metadata = StoredMetadata {
                virtual_mode: Some(bad_mode),
                ..StoredMetadata::default()
            };
            assert!(
                matches!(metadata.validate(), Err(MetadataError::InvalidValue { .. })),
                "{bad_mode:o}"
            );
        }

        let bad_xattr = StoredMetadata {
            xattrs: BTreeMap::from([(Vec::new(), b"value".to_vec())]),
            ..StoredMetadata::default()
        };
        assert!(matches!(
            bad_xattr.validate(),
            Err(MetadataError::InvalidValue { .. })
        ));

        let nul_xattr = StoredMetadata {
            xattrs: BTreeMap::from([(b"trusted.a\0b".to_vec(), b"value".to_vec())]),
            ..StoredMetadata::default()
        };
        assert!(matches!(
            nul_xattr.validate(),
            Err(MetadataError::InvalidValue { .. })
        ));
    }

    #[test]
    fn strip_privileged_clears_security_capability_for_write_truncate_and_non_dir_chown() {
        let base = || StoredMetadata {
            privileged_bits: PrivilegedBits::of(0o6000),
            xattrs: BTreeMap::from([
                (SECURITY_CAPABILITY_XATTR.to_vec(), b"cap-v2".to_vec()),
                (b"security.selinux".to_vec(), b"label".to_vec()),
            ]),
            ..StoredMetadata::default()
        };

        for reason in [
            StripReason::Write,
            StripReason::Truncate,
            StripReason::OpenTrunc,
            StripReason::Chown { is_dir: false },
        ] {
            let mut meta = base();
            assert!(meta.has_privileged_to_strip(reason, 0o6755, true));
            assert!(meta.has_privileged_to_strip(reason, 0o6755, false));
            meta.strip_privileged(reason, 0o6755, true);
            assert!(meta.privileged_bits.is_empty(), "{reason:?}");
            assert!(!meta.xattrs.contains_key(SECURITY_CAPABILITY_XATTR));
            assert!(!meta.has_privileged_to_strip(reason, 0o6755, true));
            assert_eq!(
                meta.xattrs.get(b"security.selinux".as_slice()),
                Some(&b"label".to_vec())
            );

            let mut keep_bits = base();
            keep_bits.strip_privileged(reason, 0o6755, false);
            assert_eq!(keep_bits.privileged_bits, PrivilegedBits::of(0o6000));
            assert!(!keep_bits.xattrs.contains_key(SECURITY_CAPABILITY_XATTR));
            assert!(!keep_bits.has_privileged_to_strip(reason, 0o6755, false));
        }

        let mut dir_meta = base();
        assert!(!dir_meta.has_privileged_to_strip(
            StripReason::Chown { is_dir: true },
            0o6755,
            true
        ));
        assert!(!dir_meta.has_privileged_to_strip(
            StripReason::Chown { is_dir: true },
            0o6755,
            false,
        ));
        dir_meta.strip_privileged(StripReason::Chown { is_dir: true }, 0o6755, true);
        assert_eq!(dir_meta.privileged_bits, PrivilegedBits::of(0o6000));
        assert!(dir_meta.xattrs.contains_key(SECURITY_CAPABILITY_XATTR));

        let mut caps_only = base();
        caps_only.clear_security_capability();
        assert_eq!(caps_only.privileged_bits, PrivilegedBits::of(0o6000));
        assert!(!caps_only.xattrs.contains_key(SECURITY_CAPABILITY_XATTR));
        assert!(
            caps_only
                .xattrs
                .contains_key(b"security.selinux".as_slice())
        );
    }
}
