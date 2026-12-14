// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;

use crate::bits::{PrivilegedBits, VIRTUAL_MODE_MASK};
use crate::error::MetadataError;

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
        if self.xattrs.keys().any(Vec::is_empty) {
            return Err(MetadataError::InvalidValue {
                detail: "xattr name must not be empty",
            });
        }
        Ok(())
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
    }
}
