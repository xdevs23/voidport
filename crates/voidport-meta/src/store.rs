// SPDX-License-Identifier: AGPL-3.0-only

use std::fmt;
use std::ops::BitOr;

use crate::error::MetadataError;
use crate::metadata::StoredMetadata;
use crate::object::{FileFingerprint, MetadataTarget, ObjectId};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MetadataCapabilities(u8);

impl MetadataCapabilities {
    pub const NONE: Self = Self(0);
    pub const WRITES: Self = Self(1 << 0);
    pub const PRIVILEGED_BITS: Self = Self(1 << 1);
    pub const VIRTUAL_MODE: Self = Self(1 << 2);
    pub const VIRTUAL_OWNER: Self = Self(1 << 3);
    pub const XATTRS: Self = Self(1 << 4);
    pub const NON_REGULAR_FILES: Self = Self(1 << 5);

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[must_use]
    pub const fn supports_writes(self) -> bool {
        self.contains(Self::WRITES)
    }

    #[must_use]
    pub const fn supports_privileged_bits(self) -> bool {
        self.contains(Self::PRIVILEGED_BITS)
    }

    #[must_use]
    pub const fn supports_virtual_mode(self) -> bool {
        self.contains(Self::VIRTUAL_MODE)
    }

    #[must_use]
    pub const fn supports_virtual_owner(self) -> bool {
        self.contains(Self::VIRTUAL_OWNER)
    }

    #[must_use]
    pub const fn supports_xattrs(self) -> bool {
        self.contains(Self::XATTRS)
    }

    #[must_use]
    pub const fn supports_non_regular_files(self) -> bool {
        self.contains(Self::NON_REGULAR_FILES)
    }

    #[must_use]
    pub const fn is_noop(self) -> bool {
        !self.supports_writes()
    }
}

impl BitOr for MetadataCapabilities {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiveStatus {
    Live,
    Missing,
    Indeterminate,
}

pub trait MetadataStore: Send + Sync + fmt::Debug {
    fn capabilities(&self) -> MetadataCapabilities;

    fn is_noop(&self) -> bool {
        self.capabilities().is_noop()
    }

    fn get(&self, target: &MetadataTarget<'_>) -> Result<Option<StoredMetadata>, MetadataError>;

    fn put(
        &self,
        target: &MetadataTarget<'_>,
        metadata: &StoredMetadata,
    ) -> Result<(), MetadataError>;

    fn remove(&self, target: &MetadataTarget<'_>) -> Result<(), MetadataError>;

    fn update(
        &self,
        target: &MetadataTarget<'_>,
        apply: &mut dyn FnMut(Option<StoredMetadata>) -> Option<StoredMetadata>,
    ) -> Result<Option<StoredMetadata>, MetadataError>;

    fn rekey(
        &self,
        target: &MetadataTarget<'_>,
        previous_fingerprint: FileFingerprint,
        apply: &mut dyn FnMut(StoredMetadata) -> Option<StoredMetadata>,
    ) -> Result<Option<StoredMetadata>, MetadataError>;

    fn get_xattr(
        &self,
        target: &MetadataTarget<'_>,
        name: &[u8],
    ) -> Result<Option<Vec<u8>>, MetadataError> {
        Ok(self
            .get(target)?
            .and_then(|mut meta| meta.xattrs.remove(name)))
    }

    fn set_xattr(
        &self,
        target: &MetadataTarget<'_>,
        name: &[u8],
        value: &[u8],
    ) -> Result<(), MetadataError> {
        if name.is_empty() {
            return Err(MetadataError::InvalidValue {
                detail: "xattr name must not be empty",
            });
        }
        self.update(target, &mut |current| {
            let mut meta = current.unwrap_or_default();
            drop(meta.xattrs.insert(name.to_vec(), value.to_vec()));
            Some(meta)
        })
        .map(|_| ())
    }

    fn remove_xattr(
        &self,
        target: &MetadataTarget<'_>,
        name: &[u8],
    ) -> Result<bool, MetadataError> {
        if name.is_empty() {
            return Ok(false);
        }
        let mut removed = false;
        self.update(target, &mut |current| {
            let mut meta = current?;
            if meta.xattrs.remove(name).is_some() {
                removed = true;
            }
            (!meta.is_empty()).then_some(meta)
        })
        .map(|_| removed)
    }

    fn list_xattrs(&self, target: &MetadataTarget<'_>) -> Result<Vec<Vec<u8>>, MetadataError> {
        Ok(self
            .get(target)?
            .map(|meta| meta.xattrs.into_keys().collect())
            .unwrap_or_default())
    }

    fn scrub_orphans(
        &self,
        check_live: &dyn Fn(ObjectId, &FileFingerprint) -> LiveStatus,
    ) -> Result<u64, MetadataError>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct NullMetadataStore;

impl MetadataStore for NullMetadataStore {
    fn capabilities(&self) -> MetadataCapabilities {
        MetadataCapabilities::default()
    }

    fn get(&self, _target: &MetadataTarget<'_>) -> Result<Option<StoredMetadata>, MetadataError> {
        Ok(None)
    }

    fn put(
        &self,
        _target: &MetadataTarget<'_>,
        metadata: &StoredMetadata,
    ) -> Result<(), MetadataError> {
        metadata.validate()?;
        if metadata.is_empty() {
            Ok(())
        } else {
            Err(MetadataError::Unsupported)
        }
    }

    fn remove(&self, _target: &MetadataTarget<'_>) -> Result<(), MetadataError> {
        Ok(())
    }

    fn update(
        &self,
        _target: &MetadataTarget<'_>,
        apply: &mut dyn FnMut(Option<StoredMetadata>) -> Option<StoredMetadata>,
    ) -> Result<Option<StoredMetadata>, MetadataError> {
        match apply(None) {
            Some(meta) if !meta.is_empty() => {
                meta.validate()?;
                Err(MetadataError::Unsupported)
            }
            Some(_) | None => Ok(None),
        }
    }

    fn rekey(
        &self,
        _target: &MetadataTarget<'_>,
        _previous_fingerprint: FileFingerprint,
        _apply: &mut dyn FnMut(StoredMetadata) -> Option<StoredMetadata>,
    ) -> Result<Option<StoredMetadata>, MetadataError> {
        Ok(None)
    }

    fn scrub_orphans(
        &self,
        _check_live: &dyn Fn(ObjectId, &FileFingerprint) -> LiveStatus,
    ) -> Result<u64, MetadataError> {
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::bits::PrivilegedBits;
    use crate::object::{FileKind, Timestamp};

    fn sample_target() -> MetadataTarget<'static> {
        let ts = Timestamp::new(1_700_000_000, 4).unwrap_or_else(|| panic!("valid timestamp"));
        MetadataTarget::new(
            ObjectId::new(1, 2),
            FileFingerprint::new(FileKind::Regular, 10, ts, Some(ts)),
        )
    }

    #[test]
    fn null_store_is_noop_and_refuses_non_empty_writes() -> Result<(), MetadataError> {
        let store: Arc<dyn MetadataStore> = Arc::new(NullMetadataStore);
        assert_eq!(store.capabilities(), MetadataCapabilities::default());
        assert!(store.is_noop());

        let target = sample_target();
        assert_eq!(store.get(&target)?, None);
        assert_eq!(store.get_xattr(&target, b"trusted.a")?, None);
        assert_eq!(store.list_xattrs(&target)?, Vec::<Vec<u8>>::new());
        assert!(!store.remove_xattr(&target, b"trusted.a")?);
        store.put(&target, &StoredMetadata::default())?;
        assert_eq!(store.update(&target, &mut |_| None)?, None);
        assert_eq!(
            store.update(&target, &mut |_| Some(StoredMetadata::default()))?,
            None
        );
        store.remove(&target)?;
        assert_eq!(store.rekey(&target, target.fingerprint, &mut Some)?, None);
        assert_eq!(store.scrub_orphans(&|_, _| LiveStatus::Missing)?, 0);

        let non_empty = StoredMetadata {
            privileged_bits: PrivilegedBits::of(0o4000),
            ..StoredMetadata::default()
        };
        assert!(matches!(
            store.put(&target, &non_empty),
            Err(MetadataError::Unsupported)
        ));
        assert!(matches!(
            store.update(&target, &mut |_| Some(non_empty.clone())),
            Err(MetadataError::Unsupported)
        ));
        assert!(matches!(
            store.set_xattr(&target, b"trusted.a", b"1"),
            Err(MetadataError::Unsupported)
        ));
        Ok(())
    }
}
