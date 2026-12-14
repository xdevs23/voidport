// SPDX-License-Identifier: AGPL-3.0-only

pub mod scrub;
pub mod xattr;

use std::os::fd::BorrowedFd;

use rustix::fs::Mode;
use rustix::io::Errno;
use voidport_host::{
    ChildXattrIo, ChildXattrProbe, FdXattrIo, FileKind, HostAttr, PresentOutcome, chmod_fd,
    chown_fd, errno_of_metadata_error, fingerprint_of, host_mode_with_owner_floor,
    is_immutable_or_append_only, needs_virtual_mode, object_id_of,
};
use voidport_meta::{
    FileFingerprint, LEGACY_MODE_XATTR_NAME, MODE_PERM_MASK, MetadataError, MetadataTarget,
    Privileged, PrivilegedBits, StoredMetadata, StripReason, VirtualOwner, XattrIo,
    decode_legacy_mode, host_mode,
};
use voidport_proto::attr::Attr;
use voidport_rules::{GuestIds, HostIds, Name, OwnerPresentation};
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

#[must_use]
pub fn needs_attr_metadata(ns: &Namespace, attr: &HostAttr, is_immutable: bool) -> bool {
    let caps = ns.metadata().capabilities();
    if caps.is_noop() || !caps.supports_file_kind(attr.kind().into()) {
        return false;
    }
    (ns.privileged_bits() && caps.supports_privileged_bits())
        || (caps.supports_virtual_mode() && needs_virtual_mode(attr))
        || (!is_immutable && !ns.ownership().is_static() && caps.supports_virtual_owner())
}

pub(crate) fn target_for_fd<'a>(
    ns: &Namespace,
    fd: BorrowedFd<'a>,
    attr: &HostAttr,
    io: &'a FdXattrIo<'a>,
) -> Result<MetadataTarget<'a>, Errno> {
    let volume_id = ns.grafts().volume_id_of(attr.host_identity().device, fd)?;
    let id = object_id_of(attr, volume_id);
    let fingerprint = fingerprint_of(attr)?;
    Ok(MetadataTarget::with_xattr_io(id, fingerprint, io))
}

fn read_legacy_mode_fallback(
    ns: &Namespace,
    attr: &HostAttr,
    io: &dyn XattrIo,
) -> Option<StoredMetadata> {
    if !needs_virtual_mode(attr)
        || !ns.metadata().capabilities().supports_virtual_mode()
        || matches!(ns.metadata_backend(), ResolvedMetadataBackend::Xattr)
    {
        return None;
    }
    let raw = io.get_xattr(LEGACY_MODE_XATTR_NAME).ok().flatten()?;
    let mode = decode_legacy_mode(&raw)?;
    Some(StoredMetadata {
        virtual_mode: Some(mode),
        ..StoredMetadata::default()
    })
}

fn clear_legacy_mode_xattr(ns: &Namespace, io: &dyn XattrIo) {
    if matches!(ns.metadata_backend(), ResolvedMetadataBackend::Xattr) {
        return;
    }
    if let Err(err) = io.remove_xattr(LEGACY_MODE_XATTR_NAME)
        && !matches!(
            err,
            MetadataError::Unsupported | MetadataError::PermissionDenied | MetadataError::ReadOnly
        )
    {
        tracing::debug!(%err, "failed to clear legacy user.voidport.mode xattr");
    }
}

pub fn read_for_fd(
    ns: &Namespace,
    fd: BorrowedFd<'_>,
    attr: &HostAttr,
    is_immutable: bool,
) -> Result<Option<StoredMetadata>, Errno> {
    if !needs_attr_metadata(ns, attr, is_immutable) {
        return Ok(None);
    }
    let io = FdXattrIo::new(fd);
    let target = target_for_fd(ns, fd, attr, &io)?;
    let stored = ns
        .metadata()
        .get(&target)
        .map_err(|err| errno_of_metadata_error(&err))?;
    if stored.is_some() {
        return Ok(stored);
    }
    Ok(read_legacy_mode_fallback(ns, attr, &io))
}

pub fn read_for_child(
    ns: &Namespace,
    parent_fd: BorrowedFd<'_>,
    name: &Name,
    attr: &HostAttr,
    probe: ChildXattrProbe,
    is_immutable: bool,
) -> Result<Option<StoredMetadata>, Errno> {
    if !needs_attr_metadata(ns, attr, is_immutable) {
        return Ok(None);
    }
    let volume_id = ns
        .grafts()
        .volume_id_of_child(attr.host_identity().device, parent_fd, name)?;
    let id = object_id_of(attr, volume_id);
    let fingerprint = fingerprint_of(attr)?;
    let io = ChildXattrIo::new(parent_fd, name.as_bytes(), probe);
    let target = MetadataTarget::with_xattr_io(id, fingerprint, &io);
    let stored = ns
        .metadata()
        .get(&target)
        .map_err(|err| errno_of_metadata_error(&err))?;
    if stored.is_some() {
        return Ok(stored);
    }
    Ok(read_legacy_mode_fallback(ns, attr, &io))
}

pub fn present_attr(
    attr: &HostAttr,
    ino: u64,
    ns: &Namespace,
    stored: Option<&StoredMetadata>,
) -> Result<Attr, Errno> {
    let privileged = if ns.privileged_bits() {
        Privileged::Recorded(stored.map_or(PrivilegedBits::NONE, |meta| meta.privileged_bits))
    } else {
        Privileged::Masked
    };
    let virtual_mode = stored.and_then(|meta| meta.virtual_mode);
    let virtual_owner = stored.and_then(|meta| meta.virtual_owner);
    match attr.present(ino, ns.ownership(), privileged, virtual_mode, virtual_owner) {
        PresentOutcome::Visible(presented) => Ok(presented),
        PresentOutcome::HiddenOwner => Err(Errno::NOENT),
        PresentOutcome::DeviceNumberTooWide => Err(Errno::OVERFLOW),
    }
}

pub fn check_privileged_writable(
    ns: &Namespace,
    kind: FileKind,
    delivered: u32,
    for_create: bool,
) -> Result<(), Errno> {
    if PrivilegedBits::of(delivered).is_empty() {
        return Ok(());
    }
    if !ns.privileged_bits() {
        return if for_create { Ok(()) } else { Err(Errno::PERM) };
    }
    let caps = ns.metadata().capabilities();
    if !caps.supports_privileged_bits() {
        return Err(Errno::OPNOTSUPP);
    }
    if !caps.supports_file_kind(kind.into()) {
        return Err(Errno::PERM);
    }
    Ok(())
}

pub fn apply_mode_and_metadata(
    ns: &Namespace,
    fd: BorrowedFd<'_>,
    kind: FileKind,
    delivered: u32,
) -> Result<(HostAttr, Option<StoredMetadata>), Errno> {
    check_privileged_writable(ns, kind, delivered, false)?;
    let priv_bits = PrivilegedBits::of(delivered);
    let record_priv = ns.privileged_bits();
    let caps = ns.metadata().capabilities();
    let (actual_host, needed_vmode) = host_mode_with_owner_floor(kind, delivered);

    if needed_vmode.is_some() && !caps.supports_virtual_mode() {
        chmod_fd(fd, Mode::from_bits_truncate(host_mode(delivered)))?;
        let attr = HostAttr::of(fd)?;
        return Ok((attr, None));
    }

    chmod_fd(fd, Mode::from_bits_truncate(actual_host))?;
    let attr = HostAttr::of(fd)?;
    if ns.metadata().is_noop() {
        return Ok((attr, None));
    }

    let io = FdXattrIo::new(fd);
    let target = target_for_fd(ns, fd, &attr, &io)?;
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
            clear_legacy_mode_xattr(ns, &io);
            Ok((attr, stored))
        }
        Err(MetadataError::Unsupported)
            if needed_vmode.is_some() && (!record_priv || priv_bits.is_empty()) =>
        {
            chmod_fd(fd, Mode::from_bits_truncate(host_mode(delivered)))?;
            let fallback_attr = HostAttr::of(fd)?;
            Ok((fallback_attr, None))
        }
        Err(err) => Err(errno_of_metadata_error(&err)),
    }
}

#[must_use]
pub fn created_virtual_owner(
    ns: &Namespace,
    fd: BorrowedFd<'_>,
    attr: &HostAttr,
    requested_host_ids: HostIds,
) -> Option<VirtualOwner> {
    let caps = ns.metadata().capabilities();
    if ns.ownership().is_static()
        || !caps.supports_virtual_owner()
        || !caps.supports_file_kind(attr.kind().into())
        || is_immutable_or_append_only(fd)
    {
        return None;
    }
    let OwnerPresentation::Visible(wanted) = ns.ownership().forward(requested_host_ids) else {
        return None;
    };
    if ns.ownership().forward(attr.owner()) == OwnerPresentation::Visible(wanted) {
        return None;
    }
    Some(VirtualOwner {
        uid: wanted.uid,
        gid: wanted.gid,
    })
}

pub fn record_created_metadata(
    ns: &Namespace,
    fd: BorrowedFd<'_>,
    found: &mut HostAttr,
    requested_mode: Option<(FileKind, u32)>,
    virtual_owner: Option<VirtualOwner>,
) -> Result<Option<StoredMetadata>, Errno> {
    let caps = ns.metadata().capabilities();
    let (priv_bits, vmode, fallback_mode) = if let Some((kind, mode)) = requested_mode {
        check_privileged_writable(ns, kind, mode, true)?;
        let (actual_host, needed_vmode) = host_mode_with_owner_floor(kind, mode);
        let desired_host = if needed_vmode.is_some() && !caps.supports_virtual_mode() {
            host_mode(mode)
        } else {
            actual_host
        };
        if (found.host_mode() & MODE_PERM_MASK) != desired_host {
            chmod_fd(fd, Mode::from_bits_truncate(desired_host))?;
            *found = HostAttr::of(fd)?;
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
        remove_for_fd(ns, fd, found);
        return Ok(None);
    }
    let metadata = StoredMetadata {
        privileged_bits: priv_bits,
        virtual_mode: vmode,
        virtual_owner,
        ..StoredMetadata::default()
    };
    let io = FdXattrIo::new(fd);
    let target = target_for_fd(ns, fd, found, &io)?;
    match ns.metadata().put(&target, &metadata) {
        Ok(()) => Ok(Some(metadata)),
        Err(MetadataError::Unsupported) if priv_bits.is_empty() => {
            if vmode.is_some()
                && let Some(raw_host) = fallback_mode
            {
                chmod_fd(fd, Mode::from_bits_truncate(raw_host))?;
                *found = HostAttr::of(fd)?;
            }
            Ok(None)
        }
        Err(err) => Err(errno_of_metadata_error(&err)),
    }
}

pub fn fingerprint_before_mutation(
    ns: &Namespace,
    attr: &HostAttr,
) -> Result<Option<FileFingerprint>, Errno> {
    if ns.metadata().is_noop() {
        return Ok(None);
    }
    fingerprint_of(attr).map(Some)
}

pub fn rekey_after_mutation(
    ns: &Namespace,
    fd: BorrowedFd<'_>,
    previous: FileFingerprint,
    strip: PrivilegeStrip,
) -> Result<(), Errno> {
    rekey_and_read_fingerprint(ns, fd, previous, strip).map(|_| ())
}

pub fn rekey_and_read_fingerprint(
    ns: &Namespace,
    fd: BorrowedFd<'_>,
    previous: FileFingerprint,
    strip: PrivilegeStrip,
) -> Result<FileFingerprint, Errno> {
    let after_attr = HostAttr::of(fd)?;
    let after_fp = fingerprint_of(&after_attr)?;
    if ns.metadata().is_noop() {
        return Ok(after_fp);
    }
    if after_fp == previous && strip.is_none() {
        return Ok(after_fp);
    }
    let io = FdXattrIo::new(fd);
    let volume_id = ns
        .grafts()
        .volume_id_of(after_attr.host_identity().device, fd)?;
    let id = object_id_of(&after_attr, volume_id);
    let target = MetadataTarget::with_xattr_io(id, after_fp, &io);
    let strip_bits = ns.privileged_bits();
    drop(
        ns.metadata()
            .rekey(&target, previous, &mut |mut meta| {
                apply_privilege_strip(&mut meta, strip_bits, strip);
                (!meta.is_empty()).then_some(meta)
            })
            .map_err(|err| errno_of_metadata_error(&err))?,
    );
    Ok(after_fp)
}

pub fn strip_privileged_in_place(
    ns: &Namespace,
    fd: BorrowedFd<'_>,
    attr: &HostAttr,
    reason: StripReason,
    mode_before: u32,
) -> Result<Option<StoredMetadata>, Errno> {
    let caps = ns.metadata().capabilities();
    if caps.is_noop() || !caps.supports_file_kind(attr.kind().into()) {
        return Ok(None);
    }
    let strip_bits = ns.privileged_bits();
    let io = FdXattrIo::new(fd);
    let target = target_for_fd(ns, fd, attr, &io)?;
    let existing = ns
        .metadata()
        .get(&target)
        .map_err(|err| errno_of_metadata_error(&err))?;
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
        .map_err(|err| errno_of_metadata_error(&err))
}

fn reconcile_native_chown(
    ns: &Namespace,
    fd: BorrowedFd<'_>,
    before_attr: &HostAttr,
    owner: RequestedOwner,
    reason: StripReason,
) -> Result<(), Errno> {
    let caps = ns.metadata().capabilities();
    if caps.is_noop() || !caps.supports_file_kind(before_attr.kind().into()) {
        return Ok(());
    }
    let before_mode = before_attr.host_mode();
    let strip_bits = ns.privileged_bits();
    let after_attr = HostAttr::of(fd)?;
    let io = FdXattrIo::new(fd);
    let target = target_for_fd(ns, fd, &after_attr, &io)?;
    let existing = ns
        .metadata()
        .get(&target)
        .map_err(|err| errno_of_metadata_error(&err))?;
    let Some(existing) = existing else {
        return Ok(());
    };
    if existing.virtual_owner.is_none()
        && !existing.has_privileged_to_strip(reason, before_mode, strip_bits)
    {
        return Ok(());
    }
    let native_guest = match ns.ownership().forward(after_attr.owner()) {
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
            .map_err(|err| errno_of_metadata_error(&err))?,
    );
    Ok(())
}

fn spill_chown_owner(
    ns: &Namespace,
    fd: BorrowedFd<'_>,
    before_attr: &HostAttr,
    owner: RequestedOwner,
    reason: StripReason,
) -> Result<(), Errno> {
    let caps = ns.metadata().capabilities();
    if ns.ownership().is_static()
        || !caps.supports_virtual_owner()
        || !caps.supports_file_kind(before_attr.kind().into())
        || is_immutable_or_append_only(fd)
    {
        return Err(Errno::PERM);
    }
    let OwnerPresentation::Visible(native_guest) = ns.ownership().forward(before_attr.owner())
    else {
        return Err(Errno::NOENT);
    };
    let strip_bits = ns.privileged_bits();
    let strip = PrivilegeStrip::All {
        reason,
        mode_before: before_attr.host_mode(),
    };
    let io = FdXattrIo::new(fd);
    let target = target_for_fd(ns, fd, before_attr, &io)?;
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
            .map_err(|err| errno_of_metadata_error(&err))?,
    );
    Ok(())
}

pub fn apply_chown_and_metadata(
    ns: &Namespace,
    fd: BorrowedFd<'_>,
    owner: RequestedOwner,
    is_dir: bool,
) -> Result<(), Errno> {
    let before_attr = HostAttr::of(fd)?;
    let reason = StripReason::Chown { is_dir };
    match chown_fd(fd, owner.host_uid, owner.host_gid) {
        Ok(()) => reconcile_native_chown(ns, fd, &before_attr, owner, reason),
        Err(Errno::PERM) => spill_chown_owner(ns, fd, &before_attr, owner, reason),
        Err(err) => Err(err),
    }
}

pub fn remove_for_fd(ns: &Namespace, fd: BorrowedFd<'_>, attr: &HostAttr) {
    if ns.metadata().is_noop() {
        return;
    }
    let io = FdXattrIo::new(fd);
    let Ok(target) = target_for_fd(ns, fd, attr, &io) else {
        return;
    };
    if let Err(err) = ns.metadata().remove(&target) {
        tracing::debug!(%err, "failed to remove metadata record");
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    use voidport_control::{
        MetadataSpec, NamespaceName, NamespaceSpec, OwnershipSpec, Rule, ShareMode,
    };
    use voidport_state::{Environment, build_namespace};
    use voidport_test_server::TempDir;

    use super::*;

    fn build_test_ns(
        root: &Path,
        db_path: &Path,
        privileged_bits: bool,
        ownership: OwnershipSpec,
    ) -> Result<Namespace, Box<dyn std::error::Error>> {
        let mut spec = NamespaceSpec::new(NamespaceName::new("meta-test")?);
        spec.privileged_bits = privileged_bits;
        spec.ownership = ownership;
        spec.metadata = MetadataSpec::Sqlite {
            path: Some(db_path.to_string_lossy().into_owned()),
        };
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

        let readonly_attr = HostAttr::of_host_path(&readonly_file)?;
        let writable_attr = HostAttr::of_host_path(&writable_file)?;

        let passthrough = build_test_ns(
            &tree,
            &dir.join("passthrough.db"),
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
            &dir.join("static.db"),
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

        let priv_ns = build_test_ns(&tree, &dir.join("priv.db"), true, OwnershipSpec::default())?;
        assert!(
            needs_attr_metadata(&priv_ns, &readonly_attr, true),
            "privileged_bits = true still queries metadata store on immutable entries"
        );
        Ok(())
    }
}
