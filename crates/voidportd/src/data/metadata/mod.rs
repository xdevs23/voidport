// SPDX-License-Identifier: AGPL-3.0-only

pub mod scrub;
pub mod xattr;

use std::ffi::CStr;

use voidport_backend::{
    BackendAttr, BackendObject, StorageBackend, StorageError, host_mode_with_owner_floor,
    needs_virtual_mode,
};
use voidport_host::{PresentOutcome, present_backend_attr};
use voidport_meta::{
    FileFingerprint, FileKind, LEGACY_MODE_XATTR_NAME, MODE_PERM_MASK, MetadataError,
    MetadataTarget, Privileged, PrivilegedBits, StoredMetadata, StripReason, VirtualOwner, XattrIo,
    decode_legacy_mode, host_mode,
};
use voidport_proto::attr::Attr;
use voidport_rules::{GuestIds, HostIds, OwnerPresentation};
use voidport_state::{Namespace, ResolvedMetadataBackend};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivilegeStrip {
    None,
    CapabilitiesOnly,
    All {
        reason: StripReason,
        mode_before: u32,
    },
}

impl PrivilegeStrip {
    #[must_use]
    const fn is_none(self) -> bool {
        matches!(self, Self::None)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestedOwner {
    pub host_uid: Option<u32>,
    pub host_gid: Option<u32>,
    pub guest_uid: Option<u32>,
    pub guest_gid: Option<u32>,
}

fn apply_privilege_strip(meta: &mut StoredMetadata, strip_bits: bool, strip: PrivilegeStrip) {
    match strip {
        PrivilegeStrip::None => {}
        PrivilegeStrip::CapabilitiesOnly => meta.clear_security_capability(),
        PrivilegeStrip::All {
            reason,
            mode_before,
        } => meta.strip_privileged(reason, mode_before, strip_bits),
    }
}

pub(super) fn resolve_volume_id(
    ns: &Namespace,
    backend: &dyn StorageBackend,
    obj: &dyn BackendObject,
    device: u64,
) -> Result<u64, StorageError> {
    if let Some(id) = ns.grafts().cached_volume_id(device) {
        return Ok(id);
    }
    backend.volume_id(obj, device)
}

pub(super) fn resolve_child_volume_id(
    ns: &Namespace,
    backend: &dyn StorageBackend,
    parent: &dyn BackendObject,
    name: &[u8],
    device: u64,
) -> Result<u64, StorageError> {
    if let Some(id) = ns.grafts().cached_volume_id(device) {
        return Ok(id);
    }
    backend.volume_id_child(parent, name, device)
}

#[must_use]
pub fn needs_attr_metadata(ns: &Namespace, attr: &BackendAttr, is_immutable: bool) -> bool {
    let caps = ns.metadata().capabilities();
    if caps.is_noop() || !caps.supports_file_kind(attr.kind()) {
        return false;
    }
    (ns.privileged_bits() && caps.supports_privileged_bits())
        || (caps.supports_virtual_mode() && needs_virtual_mode(attr.kind(), attr.mode()))
        || (!is_immutable && !ns.ownership().is_static() && caps.supports_virtual_owner())
}

pub(crate) fn target_for_object<'a>(
    ns: &Namespace,
    backend: &dyn StorageBackend,
    obj: &'a dyn BackendObject,
    attr: &BackendAttr,
) -> Result<MetadataTarget<'a>, StorageError> {
    let volume_id = resolve_volume_id(ns, backend, obj, attr.device())?;
    let id = attr.object_id(volume_id);
    Ok(match obj.xattr_io() {
        Some(io) => MetadataTarget::with_xattr_io(id, attr.fingerprint(), io),
        None => MetadataTarget::new(id, attr.fingerprint()),
    })
}

fn read_legacy_mode_fallback(
    ns: &Namespace,
    attr: &BackendAttr,
    io: Option<&dyn XattrIo>,
) -> Option<StoredMetadata> {
    if !needs_virtual_mode(attr.kind(), attr.mode())
        || !ns.metadata().capabilities().supports_virtual_mode()
        || matches!(ns.metadata_backend(), ResolvedMetadataBackend::Xattr)
    {
        return None;
    }
    let raw = io?.get_xattr(LEGACY_MODE_XATTR_NAME).ok().flatten()?;
    let mode = decode_legacy_mode(&raw)?;
    Some(StoredMetadata {
        virtual_mode: Some(mode),
        ..StoredMetadata::default()
    })
}

fn clear_legacy_mode_xattr(ns: &Namespace, io: Option<&dyn XattrIo>) {
    if matches!(ns.metadata_backend(), ResolvedMetadataBackend::Xattr) {
        return;
    }
    let Some(io) = io else {
        return;
    };
    if let Err(err) = io.remove_xattr(LEGACY_MODE_XATTR_NAME)
        && !matches!(
            err,
            MetadataError::Unsupported | MetadataError::PermissionDenied | MetadataError::ReadOnly
        )
    {
        tracing::debug!(%err, "failed to clear legacy user.voidport.mode xattr");
    }
}

pub fn read_for_object(
    ns: &Namespace,
    backend: &dyn StorageBackend,
    obj: &dyn BackendObject,
    attr: &BackendAttr,
    is_immutable: bool,
) -> Result<Option<StoredMetadata>, StorageError> {
    if !needs_attr_metadata(ns, attr, is_immutable) {
        return Ok(None);
    }
    let target = target_for_object(ns, backend, obj, attr)?;
    let stored = ns
        .metadata()
        .get(&target)
        .map_err(|err| StorageError::from_metadata_error(&err))?;
    if stored.is_some() {
        return Ok(stored);
    }
    Ok(read_legacy_mode_fallback(ns, attr, obj.xattr_io()))
}

struct BackendChildXattrIo<'a> {
    backend: &'a dyn StorageBackend,
    parent: &'a dyn BackendObject,
    name: &'a [u8],
}

impl XattrIo for BackendChildXattrIo<'_> {
    fn get_xattr(&self, name: &CStr) -> Result<Option<Vec<u8>>, MetadataError> {
        self.backend
            .read_child_xattr(self.parent, self.name, name)
            .map_err(|err| err.to_metadata_error("read child extended attribute"))
    }

    fn set_xattr(&self, _name: &CStr, _value: &[u8]) -> Result<(), MetadataError> {
        Err(MetadataError::Unsupported)
    }

    fn remove_xattr(&self, _name: &CStr) -> Result<(), MetadataError> {
        Err(MetadataError::Unsupported)
    }
}

pub fn read_for_child(
    ns: &Namespace,
    backend: &dyn StorageBackend,
    parent: &dyn BackendObject,
    name: &[u8],
    attr: &BackendAttr,
    is_immutable: bool,
) -> Result<Option<StoredMetadata>, StorageError> {
    if !needs_attr_metadata(ns, attr, is_immutable) {
        return Ok(None);
    }
    let volume_id = resolve_child_volume_id(ns, backend, parent, name, attr.device())?;
    let io = BackendChildXattrIo {
        backend,
        parent,
        name,
    };
    let target = MetadataTarget::with_xattr_io(attr.object_id(volume_id), attr.fingerprint(), &io);
    let stored = ns
        .metadata()
        .get(&target)
        .map_err(|err| StorageError::from_metadata_error(&err))?;
    if stored.is_some() {
        return Ok(stored);
    }
    Ok(read_legacy_mode_fallback(ns, attr, Some(&io)))
}

pub fn present_attr(
    attr: &BackendAttr,
    ino: u64,
    ns: &Namespace,
    stored: Option<&StoredMetadata>,
) -> Result<Attr, StorageError> {
    let privileged = if ns.privileged_bits() {
        Privileged::Recorded(stored.map_or(PrivilegedBits::NONE, |meta| meta.privileged_bits))
    } else {
        Privileged::Masked
    };
    let virtual_mode = stored.and_then(|meta| meta.virtual_mode);
    let virtual_owner = stored.and_then(|meta| meta.virtual_owner);
    match present_backend_attr(
        attr,
        ino,
        ns.ownership(),
        privileged,
        virtual_mode,
        virtual_owner,
    ) {
        PresentOutcome::Visible(presented) => Ok(presented),
        PresentOutcome::HiddenOwner => Err(StorageError::NOENT),
        PresentOutcome::DeviceNumberTooWide => Err(StorageError::OVERFLOW),
    }
}

pub fn check_privileged_writable(
    ns: &Namespace,
    kind: FileKind,
    delivered: u32,
    for_create: bool,
) -> Result<(), StorageError> {
    if PrivilegedBits::of(delivered).is_empty() {
        return Ok(());
    }
    if !ns.privileged_bits() {
        return if for_create {
            Ok(())
        } else {
            Err(StorageError::PERM)
        };
    }
    let caps = ns.metadata().capabilities();
    if !caps.supports_privileged_bits() {
        return Err(StorageError::OPNOTSUPP);
    }
    if !caps.supports_file_kind(kind) {
        return Err(StorageError::PERM);
    }
    Ok(())
}

pub fn apply_mode_and_metadata(
    ns: &Namespace,
    backend: &dyn StorageBackend,
    obj: &dyn BackendObject,
    kind: FileKind,
    delivered: u32,
) -> Result<(BackendAttr, Option<StoredMetadata>), StorageError> {
    check_privileged_writable(ns, kind, delivered, false)?;
    let priv_bits = PrivilegedBits::of(delivered);
    let record_priv = ns.privileged_bits();
    let caps = ns.metadata().capabilities();
    let (actual_host, needed_vmode) = host_mode_with_owner_floor(kind, delivered);

    if needed_vmode.is_some() && !caps.supports_virtual_mode() {
        backend.chmod(obj, host_mode(delivered))?;
        let attr = backend.stat(obj)?;
        return Ok((attr, None));
    }

    backend.chmod(obj, actual_host)?;
    let attr = backend.stat(obj)?;
    if ns.metadata().is_noop() {
        return Ok((attr, None));
    }

    let target = target_for_object(ns, backend, obj, &attr)?;
    let updated = ns.metadata().update(&target, &mut |current| {
        let mut next = current.unwrap_or_default();
        if record_priv {
            next.privileged_bits = priv_bits;
        }
        next.virtual_mode = needed_vmode;
        Ok((!next.is_empty()).then_some(next))
    });
    match updated {
        Ok(stored) => {
            clear_legacy_mode_xattr(ns, obj.xattr_io());
            Ok((attr, stored))
        }
        Err(MetadataError::Unsupported)
            if needed_vmode.is_some() && (!record_priv || priv_bits.is_empty()) =>
        {
            backend.chmod(obj, host_mode(delivered))?;
            let fallback_attr = backend.stat(obj)?;
            Ok((fallback_attr, None))
        }
        Err(err) => Err(StorageError::from_metadata_error(&err)),
    }
}

pub fn created_virtual_owner(
    ns: &Namespace,
    backend: &dyn StorageBackend,
    obj: &dyn BackendObject,
    attr: &BackendAttr,
    requested_host_ids: HostIds,
) -> Result<Option<VirtualOwner>, StorageError> {
    let caps = ns.metadata().capabilities();
    if ns.ownership().is_static()
        || !caps.supports_virtual_owner()
        || !caps.supports_file_kind(attr.kind())
        || backend.is_immutable_or_append_only(obj)?
    {
        return Ok(None);
    }
    let OwnerPresentation::Visible(wanted) = ns.ownership().forward(requested_host_ids) else {
        return Ok(None);
    };
    if ns.ownership().forward(HostIds::new(attr.uid, attr.gid))
        == OwnerPresentation::Visible(wanted)
    {
        return Ok(None);
    }
    Ok(Some(VirtualOwner {
        uid: wanted.uid,
        gid: wanted.gid,
    }))
}

pub fn record_created_metadata(
    ns: &Namespace,
    backend: &dyn StorageBackend,
    obj: &dyn BackendObject,
    found: &mut BackendAttr,
    requested_mode: Option<(FileKind, u32)>,
    virtual_owner: Option<VirtualOwner>,
) -> Result<Option<StoredMetadata>, StorageError> {
    let caps = ns.metadata().capabilities();
    let (priv_bits, vmode, fallback_mode) = if let Some((kind, mode)) = requested_mode {
        check_privileged_writable(ns, kind, mode, true)?;
        let (actual_host, needed_vmode) = host_mode_with_owner_floor(kind, mode);
        let desired_host = if needed_vmode.is_some() && !caps.supports_virtual_mode() {
            host_mode(mode)
        } else {
            actual_host
        };
        if (found.mode() & MODE_PERM_MASK) != desired_host {
            backend.chmod(obj, desired_host)?;
            *found = backend.stat(obj)?;
        }
        let priv_bits = if ns.privileged_bits() {
            PrivilegedBits::of(mode)
        } else {
            PrivilegedBits::NONE
        };
        let vmode = needed_vmode.filter(|_| caps.supports_virtual_mode());
        (priv_bits, vmode, Some(host_mode(mode)))
    } else {
        (PrivilegedBits::NONE, None, None)
    };
    if ns.metadata().is_noop() {
        return Ok(None);
    }
    if priv_bits.is_empty() && vmode.is_none() && virtual_owner.is_none() {
        remove_for_object(ns, backend, obj, found);
        return Ok(None);
    }
    let metadata = StoredMetadata {
        privileged_bits: priv_bits,
        virtual_mode: vmode,
        virtual_owner,
        ..StoredMetadata::default()
    };
    let target = target_for_object(ns, backend, obj, found)?;
    match ns.metadata().put(&target, &metadata) {
        Ok(()) => Ok(Some(metadata)),
        Err(MetadataError::Unsupported) if priv_bits.is_empty() => {
            if vmode.is_some()
                && let Some(raw_host) = fallback_mode
            {
                backend.chmod(obj, raw_host)?;
                *found = backend.stat(obj)?;
            }
            Ok(None)
        }
        Err(err) => Err(StorageError::from_metadata_error(&err)),
    }
}

#[must_use]
pub fn fingerprint_before_mutation(ns: &Namespace, attr: &BackendAttr) -> Option<FileFingerprint> {
    if ns.metadata().is_noop() {
        return None;
    }
    Some(attr.fingerprint())
}

pub fn rekey_after_mutation(
    ns: &Namespace,
    backend: &dyn StorageBackend,
    obj: &dyn BackendObject,
    previous: FileFingerprint,
    strip: PrivilegeStrip,
) -> Result<(), StorageError> {
    rekey_and_read_fingerprint(ns, backend, obj, previous, strip).map(|_| ())
}

pub fn rekey_and_read_fingerprint(
    ns: &Namespace,
    backend: &dyn StorageBackend,
    obj: &dyn BackendObject,
    previous: FileFingerprint,
    strip: PrivilegeStrip,
) -> Result<FileFingerprint, StorageError> {
    let after_attr = backend.stat(obj)?;
    let after_fp = after_attr.fingerprint();
    if ns.metadata().is_noop() {
        return Ok(after_fp);
    }
    if after_fp == previous && strip.is_none() {
        return Ok(after_fp);
    }
    let target = target_for_object(ns, backend, obj, &after_attr)?;
    let strip_bits = ns.privileged_bits();
    drop(
        ns.metadata()
            .rekey(&target, previous, &mut |mut meta| {
                apply_privilege_strip(&mut meta, strip_bits, strip);
                (!meta.is_empty()).then_some(meta)
            })
            .map_err(|err| StorageError::from_metadata_error(&err))?,
    );
    Ok(after_fp)
}

pub fn strip_privileged_in_place(
    ns: &Namespace,
    backend: &dyn StorageBackend,
    obj: &dyn BackendObject,
    attr: &BackendAttr,
    reason: StripReason,
    mode_before: u32,
) -> Result<Option<StoredMetadata>, StorageError> {
    let caps = ns.metadata().capabilities();
    if caps.is_noop() || !caps.supports_file_kind(attr.kind()) {
        return Ok(None);
    }
    let strip_bits = ns.privileged_bits();
    let target = target_for_object(ns, backend, obj, attr)?;
    let existing = ns
        .metadata()
        .get(&target)
        .map_err(|err| StorageError::from_metadata_error(&err))?;
    let Some(meta) = existing else {
        return Ok(None);
    };
    if !meta.has_privileged_to_strip(reason, mode_before, strip_bits) {
        return Ok(Some(meta));
    }
    let strip = PrivilegeStrip::All {
        reason,
        mode_before,
    };
    ns.metadata()
        .update(&target, &mut |current| {
            let Some(mut meta) = current else {
                return Ok(None);
            };
            apply_privilege_strip(&mut meta, strip_bits, strip);
            Ok((!meta.is_empty()).then_some(meta))
        })
        .map_err(|err| StorageError::from_metadata_error(&err))
}

fn reconcile_native_chown(
    ns: &Namespace,
    backend: &dyn StorageBackend,
    obj: &dyn BackendObject,
    before_attr: &BackendAttr,
    owner: RequestedOwner,
    reason: StripReason,
) -> Result<(), StorageError> {
    let caps = ns.metadata().capabilities();
    if caps.is_noop() || !caps.supports_file_kind(before_attr.kind()) {
        return Ok(());
    }
    let before_mode = before_attr.mode();
    let strip_bits = ns.privileged_bits();
    let after_attr = backend.stat(obj)?;
    let target = target_for_object(ns, backend, obj, &after_attr)?;
    let existing = ns
        .metadata()
        .get(&target)
        .map_err(|err| StorageError::from_metadata_error(&err))?;
    let Some(existing) = existing else {
        return Ok(());
    };
    if existing.virtual_owner.is_none()
        && !existing.has_privileged_to_strip(reason, before_mode, strip_bits)
    {
        return Ok(());
    }
    let native_guest = match ns
        .ownership()
        .forward(HostIds::new(after_attr.uid, after_attr.gid))
    {
        OwnerPresentation::Visible(guest) => Some(guest),
        OwnerPresentation::Hidden => None,
    };
    let strip = PrivilegeStrip::All {
        reason,
        mode_before: before_mode,
    };
    drop(
        ns.metadata()
            .update(&target, &mut |current| {
                let Some(mut meta) = current else {
                    return Ok(None);
                };
                if let Some(existing) = meta.virtual_owner {
                    let next = VirtualOwner {
                        uid: owner.guest_uid.unwrap_or(existing.uid),
                        gid: owner.guest_gid.unwrap_or(existing.gid),
                    };
                    meta.virtual_owner = if native_guest == Some(GuestIds::new(next.uid, next.gid))
                    {
                        None
                    } else {
                        Some(next)
                    };
                }
                apply_privilege_strip(&mut meta, strip_bits, strip);
                Ok((!meta.is_empty()).then_some(meta))
            })
            .map_err(|err| StorageError::from_metadata_error(&err))?,
    );
    Ok(())
}

fn spill_chown_owner(
    ns: &Namespace,
    backend: &dyn StorageBackend,
    obj: &dyn BackendObject,
    before_attr: &BackendAttr,
    owner: RequestedOwner,
    reason: StripReason,
) -> Result<(), StorageError> {
    let caps = ns.metadata().capabilities();
    if ns.ownership().is_static()
        || !caps.supports_virtual_owner()
        || !caps.supports_file_kind(before_attr.kind())
        || backend.is_immutable_or_append_only(obj)?
    {
        return Err(StorageError::PERM);
    }
    let OwnerPresentation::Visible(native_guest) = ns
        .ownership()
        .forward(HostIds::new(before_attr.uid, before_attr.gid))
    else {
        return Err(StorageError::NOENT);
    };
    let strip_bits = ns.privileged_bits();
    let strip = PrivilegeStrip::All {
        reason,
        mode_before: before_attr.mode(),
    };
    let target = target_for_object(ns, backend, obj, before_attr)?;
    drop(
        ns.metadata()
            .update(&target, &mut |current| {
                let mut meta = current.unwrap_or_default();
                let effective = meta.virtual_owner.unwrap_or(VirtualOwner {
                    uid: native_guest.uid,
                    gid: native_guest.gid,
                });
                let next = VirtualOwner {
                    uid: owner.guest_uid.unwrap_or(effective.uid),
                    gid: owner.guest_gid.unwrap_or(effective.gid),
                };
                meta.virtual_owner = if next.uid == native_guest.uid && next.gid == native_guest.gid
                {
                    None
                } else {
                    Some(next)
                };
                apply_privilege_strip(&mut meta, strip_bits, strip);
                Ok((!meta.is_empty()).then_some(meta))
            })
            .map_err(|err| StorageError::from_metadata_error(&err))?,
    );
    Ok(())
}

pub fn apply_chown_and_metadata(
    ns: &Namespace,
    backend: &dyn StorageBackend,
    obj: &dyn BackendObject,
    owner: RequestedOwner,
    is_dir: bool,
) -> Result<(), StorageError> {
    let before_attr = backend.stat(obj)?;
    let reason = StripReason::Chown { is_dir };
    if !backend.capabilities().supports_native_chown() {
        return spill_chown_owner(ns, backend, obj, &before_attr, owner, reason);
    }
    match backend.chown(obj, owner.host_uid, owner.host_gid) {
        Ok(()) => reconcile_native_chown(ns, backend, obj, &before_attr, owner, reason),
        Err(err) if err == StorageError::PERM || err.is_not_supported() => {
            spill_chown_owner(ns, backend, obj, &before_attr, owner, reason)
        }
        Err(err) => Err(err),
    }
}

pub fn remove_for_object(
    ns: &Namespace,
    backend: &dyn StorageBackend,
    obj: &dyn BackendObject,
    attr: &BackendAttr,
) {
    if ns.metadata().is_noop() {
        return;
    }
    let target = match target_for_object(ns, backend, obj, attr) {
        Ok(target) => target,
        Err(err) => {
            tracing::debug!(%err, "failed to resolve metadata target for removal");
            return;
        }
    };
    if let Err(err) = ns.metadata().remove(&target) {
        tracing::debug!(%err, "failed to remove metadata record");
    }
}

#[cfg(test)]
pub(super) mod test_support {
    use std::any::Any;
    use std::ffi::CStr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use voidport_backend::{
        BackendAttr, BackendCapabilities, BackendObject, BackendStatFs, DirChild, RenameFlags,
        SetTimestamps, StorageBackend, StorageError, XattrFlags, mode_bits,
    };
    use voidport_meta::{FileKind, Timestamp, XattrIo};

    #[derive(Debug)]
    pub struct StubObject;

    impl BackendObject for StubObject {
        fn xattr_io(&self) -> Option<&dyn XattrIo> {
            None
        }

        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    #[derive(Debug)]
    pub struct StubBackend {
        pub capabilities: BackendCapabilities,
        pub attr: BackendAttr,
        pub volume_id: u64,
        pub immutable_result: Result<bool, StorageError>,
        pub native_size_xattr: Result<usize, StorageError>,
        pub native_list_xattrs: Result<Vec<Vec<u8>>, StorageError>,
        pub chown_calls: AtomicUsize,
        pub xattr_calls: AtomicUsize,
        pub list_xattr_calls: AtomicUsize,
    }

    impl StubBackend {
        pub fn regular(volume_id: u64, device: u64, inode: u64) -> Self {
            let ts = Timestamp::new(1_700_000_000, 0).unwrap_or_else(|| unreachable!());
            Self {
                capabilities: BackendCapabilities::empty(),
                attr: BackendAttr {
                    device,
                    inode,
                    kind: FileKind::Regular,
                    mode: mode_bits::S_IFREG | 0o644,
                    nlink: 1,
                    uid: 1000,
                    gid: 1000,
                    rdev: 0,
                    size: 16,
                    blocks: 1,
                    blksize: 4096,
                    atime: ts,
                    mtime: ts,
                    ctime: ts,
                    birth: Some(ts),
                },
                volume_id,
                immutable_result: Ok(false),
                native_size_xattr: Err(StorageError::OPNOTSUPP),
                native_list_xattrs: Err(StorageError::OPNOTSUPP),
                chown_calls: AtomicUsize::new(0),
                xattr_calls: AtomicUsize::new(0),
                list_xattr_calls: AtomicUsize::new(0),
            }
        }
    }

    impl StorageBackend for StubBackend {
        fn capabilities(&self) -> BackendCapabilities {
            self.capabilities
        }

        fn stat(&self, _obj: &dyn BackendObject) -> Result<BackendAttr, StorageError> {
            Ok(self.attr)
        }

        fn stat_child(
            &self,
            _dir: &dyn BackendObject,
            _name: &[u8],
        ) -> Result<BackendAttr, StorageError> {
            Err(StorageError::OPNOTSUPP)
        }

        fn statfs(&self, _obj: &dyn BackendObject) -> Result<BackendStatFs, StorageError> {
            Err(StorageError::OPNOTSUPP)
        }

        fn volume_id(&self, _obj: &dyn BackendObject, _device: u64) -> Result<u64, StorageError> {
            Ok(self.volume_id)
        }

        fn volume_id_child(
            &self,
            _dir: &dyn BackendObject,
            _name: &[u8],
            _device: u64,
        ) -> Result<u64, StorageError> {
            Ok(self.volume_id)
        }

        fn is_immutable_or_append_only(
            &self,
            _obj: &dyn BackendObject,
        ) -> Result<bool, StorageError> {
            self.immutable_result
        }

        fn readlink(&self, _obj: &dyn BackendObject) -> Result<Vec<u8>, StorageError> {
            Err(StorageError::OPNOTSUPP)
        }

        fn chmod(&self, _obj: &dyn BackendObject, _mode: u32) -> Result<(), StorageError> {
            Err(StorageError::OPNOTSUPP)
        }

        fn chown(
            &self,
            _obj: &dyn BackendObject,
            _uid: Option<u32>,
            _gid: Option<u32>,
        ) -> Result<(), StorageError> {
            assert_ne!(self.chown_calls.fetch_add(1, Ordering::SeqCst), usize::MAX);
            Err(StorageError::OPNOTSUPP)
        }

        fn utimens(
            &self,
            _obj: &dyn BackendObject,
            _times: SetTimestamps,
        ) -> Result<(), StorageError> {
            Err(StorageError::OPNOTSUPP)
        }

        fn truncate(&self, _obj: &dyn BackendObject, _size: u64) -> Result<(), StorageError> {
            Err(StorageError::OPNOTSUPP)
        }

        fn mkdir(
            &self,
            _dir: &dyn BackendObject,
            _name: &[u8],
            _mode: u32,
        ) -> Result<(), StorageError> {
            Err(StorageError::OPNOTSUPP)
        }

        fn mknod(
            &self,
            _dir: &dyn BackendObject,
            _name: &[u8],
            _mode: u32,
            _rdev: u64,
        ) -> Result<(), StorageError> {
            Err(StorageError::OPNOTSUPP)
        }

        fn symlink(
            &self,
            _dir: &dyn BackendObject,
            _name: &[u8],
            _target: &[u8],
        ) -> Result<(), StorageError> {
            Err(StorageError::OPNOTSUPP)
        }

        fn link(
            &self,
            _obj: &dyn BackendObject,
            _dir: &dyn BackendObject,
            _name: &[u8],
        ) -> Result<(), StorageError> {
            Err(StorageError::OPNOTSUPP)
        }

        fn unlink(
            &self,
            _dir: &dyn BackendObject,
            _name: &[u8],
            _is_dir: bool,
        ) -> Result<(), StorageError> {
            Err(StorageError::OPNOTSUPP)
        }

        fn rename(
            &self,
            _old_dir: &dyn BackendObject,
            _old_name: &[u8],
            _new_dir: &dyn BackendObject,
            _new_name: &[u8],
            _flags: RenameFlags,
        ) -> Result<(), StorageError> {
            Err(StorageError::OPNOTSUPP)
        }

        fn size_xattr(
            &self,
            _obj: &dyn BackendObject,
            _name: &[u8],
        ) -> Result<usize, StorageError> {
            assert_ne!(self.xattr_calls.fetch_add(1, Ordering::SeqCst), usize::MAX);
            self.native_size_xattr
        }

        fn get_xattr(
            &self,
            _obj: &dyn BackendObject,
            _name: &[u8],
            _buf: &mut [u8],
        ) -> Result<usize, StorageError> {
            assert_ne!(self.xattr_calls.fetch_add(1, Ordering::SeqCst), usize::MAX);
            Err(StorageError::OPNOTSUPP)
        }

        fn set_xattr(
            &self,
            _obj: &dyn BackendObject,
            _name: &[u8],
            _value: &[u8],
            _flags: XattrFlags,
        ) -> Result<(), StorageError> {
            assert_ne!(self.xattr_calls.fetch_add(1, Ordering::SeqCst), usize::MAX);
            Err(StorageError::OPNOTSUPP)
        }

        fn remove_xattr(&self, _obj: &dyn BackendObject, _name: &[u8]) -> Result<(), StorageError> {
            assert_ne!(self.xattr_calls.fetch_add(1, Ordering::SeqCst), usize::MAX);
            Err(StorageError::OPNOTSUPP)
        }

        fn list_xattr(&self, _obj: &dyn BackendObject) -> Result<Vec<Vec<u8>>, StorageError> {
            assert_ne!(
                self.list_xattr_calls.fetch_add(1, Ordering::SeqCst),
                usize::MAX
            );
            self.native_list_xattrs.clone()
        }

        fn read_child_xattr(
            &self,
            _dir: &dyn BackendObject,
            _name: &[u8],
            _xattr: &CStr,
        ) -> Result<Option<Vec<u8>>, StorageError> {
            Ok(None)
        }

        fn list_dir_children(
            &self,
            _dir: &dyn BackendObject,
        ) -> Result<Vec<DirChild>, StorageError> {
            Ok(Vec::new())
        }

        fn open_child_dir(
            &self,
            _dir: &dyn BackendObject,
            _name: &[u8],
        ) -> Result<Arc<dyn BackendObject>, StorageError> {
            Err(StorageError::OPNOTSUPP)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    use rustix::fs::{CWD, Mode, openat};
    use voidport_backend_posix::{PosixBackend, PosixObject};
    use voidport_control::{
        MetadataSpec, NamespaceName, NamespaceSpec, OwnershipSpec, Rule, ShareMode,
    };
    use voidport_host::PIN_FLAGS;
    use voidport_state::{Environment, build_namespace};
    use voidport_test_server::TempDir;

    use super::test_support::{StubBackend, StubObject};
    use super::*;

    fn build_test_ns(
        root: &Path,
        metadata: MetadataSpec,
        privileged_bits: bool,
        ownership: OwnershipSpec,
    ) -> Result<Namespace, Box<dyn std::error::Error>> {
        let mut spec = NamespaceSpec::new(NamespaceName::new("meta-test")?);
        spec.privileged_bits = privileged_bits;
        spec.ownership = ownership;
        spec.metadata = metadata;
        spec.rules.push(Rule {
            path: "/tree".to_string(),
            mode: ShareMode::Rw,
            target: Some(root.to_string_lossy().into_owned()),
            r#match: None,
            names_file: None,
        });
        let env = Environment::new(
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
            root,
        );
        Ok(build_namespace(&spec, &env)?)
    }

    fn sqlite_spec(path: &Path) -> MetadataSpec {
        MetadataSpec::Sqlite {
            path: Some(path.to_string_lossy().into_owned()),
        }
    }

    #[test]
    fn needs_attr_metadata_skips_immutable_and_static_when_only_virtual_owner_applies()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new("needs-attr-meta");
        let tree = dir.directory("tree");
        let readonly_file = tree.join("store-file");
        let writable_file = tree.join("rw-file");
        fs::write(&readonly_file, b"nix-store")?;
        fs::set_permissions(&readonly_file, fs::Permissions::from_mode(0o444))?;
        fs::write(&writable_file, b"writable")?;
        fs::set_permissions(&writable_file, fs::Permissions::from_mode(0o644))?;

        let backend = PosixBackend::new();
        let readonly_obj = PosixObject::new(Arc::new(openat(
            CWD,
            &readonly_file,
            PIN_FLAGS,
            Mode::empty(),
        )?));
        let writable_obj = PosixObject::new(Arc::new(openat(
            CWD,
            &writable_file,
            PIN_FLAGS,
            Mode::empty(),
        )?));
        let readonly_attr = backend.stat(&readonly_obj)?;
        let writable_attr = backend.stat(&writable_obj)?;

        let passthrough = build_test_ns(
            &tree,
            sqlite_spec(&dir.join("passthrough.db")),
            false,
            OwnershipSpec::default(),
        )?;
        assert!(
            !needs_attr_metadata(&passthrough, &readonly_attr, true),
            "immutable 0444 file without privileged_bits must skip metadata store"
        );
        assert!(
            needs_attr_metadata(&passthrough, &writable_attr, true),
            "immutable 0644 file still needs virtual_mode check when floor bits are set"
        );
        assert!(
            needs_attr_metadata(&passthrough, &readonly_attr, false),
            "writable non-static namespace checks virtual_owner"
        );

        let static_ns = build_test_ns(
            &tree,
            sqlite_spec(&dir.join("static.db")),
            false,
            OwnershipSpec::Static { uid: 0, gid: 0 },
        )?;
        assert!(
            !needs_attr_metadata(&static_ns, &readonly_attr, false),
            "static ownership ignores virtual_owner so 0444 file skips metadata store"
        );
        assert!(
            needs_attr_metadata(&static_ns, &writable_attr, false),
            "static ownership still checks virtual_mode when owner floor bits are set"
        );

        let priv_ns = build_test_ns(
            &tree,
            sqlite_spec(&dir.join("priv.db")),
            true,
            OwnershipSpec::default(),
        )?;
        assert!(
            needs_attr_metadata(&priv_ns, &readonly_attr, true),
            "privileged_bits = true still queries metadata store on immutable entries"
        );
        Ok(())
    }

    #[test]
    fn backend_without_native_chown_spills_directly_to_virtual_owner()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new("cap-route-chown");
        let tree = dir.directory("tree");
        let ns = build_test_ns(
            &tree,
            sqlite_spec(&dir.join("meta.db")),
            false,
            OwnershipSpec::default(),
        )?;
        let backend = StubBackend::regular(42, 7, 1001);
        let obj = StubObject;

        apply_chown_and_metadata(
            &ns,
            &backend,
            &obj,
            RequestedOwner {
                host_uid: Some(2000),
                host_gid: Some(2001),
                guest_uid: Some(2000),
                guest_gid: Some(2001),
            },
            false,
        )?;
        assert_eq!(
            backend.chown_calls.load(Ordering::SeqCst),
            0,
            "backend without NATIVE_CHOWN must never invoke backend.chown"
        );
        let stored = read_for_object(&ns, &backend, &obj, &backend.attr, false)?;
        assert_eq!(
            stored.and_then(|m| m.virtual_owner),
            Some(VirtualOwner {
                uid: 2000,
                gid: 2001,
            })
        );
        Ok(())
    }

    #[test]
    fn capability_less_backend_with_null_metadata_store_returns_perm_on_chown()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new("cap-null-chown");
        let tree = dir.directory("tree");
        let ns = build_test_ns(
            &tree,
            MetadataSpec::None {},
            false,
            OwnershipSpec::default(),
        )?;
        let backend = StubBackend::regular(42, 7, 1001);
        let obj = StubObject;

        assert_eq!(
            apply_chown_and_metadata(
                &ns,
                &backend,
                &obj,
                RequestedOwner {
                    host_uid: Some(2000),
                    host_gid: None,
                    guest_uid: Some(2000),
                    guest_gid: None,
                },
                false,
            ),
            Err(StorageError::PERM)
        );
        assert_eq!(backend.chown_calls.load(Ordering::SeqCst), 0);
        Ok(())
    }

    #[test]
    fn created_virtual_owner_propagates_immutable_probe_io_errors()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new("created-vowner-err");
        let tree = dir.directory("tree");
        let ns = build_test_ns(
            &tree,
            sqlite_spec(&dir.join("meta.db")),
            false,
            OwnershipSpec::default(),
        )?;
        let mut backend = StubBackend::regular(42, 7, 1001);
        backend.immutable_result = Err(StorageError::IO);
        let obj = StubObject;

        assert_eq!(
            created_virtual_owner(&ns, &backend, &obj, &backend.attr, HostIds::new(2000, 2001)),
            Err(StorageError::IO)
        );
        backend.immutable_result = Ok(true);
        assert_eq!(
            created_virtual_owner(&ns, &backend, &obj, &backend.attr, HostIds::new(2000, 2001)),
            Ok(None)
        );
        Ok(())
    }
}
