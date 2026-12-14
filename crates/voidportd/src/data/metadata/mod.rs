// SPDX-License-Identifier: AGPL-3.0-only

pub mod scrub;

use std::os::fd::BorrowedFd;

use rustix::fs::Mode;
use rustix::io::Errno;
use voidport_host::{
    ChildXattrIo, ChildXattrProbe, FdXattrIo, FileKind, HostAttr, PresentOutcome, chmod_fd,
    errno_of_metadata_error, fingerprint_of, host_mode_with_owner_floor, needs_virtual_mode,
    object_id_of,
};
use voidport_meta::{
    FileFingerprint, LEGACY_MODE_XATTR_NAME, MetadataError, MetadataTarget, Privileged,
    PrivilegedBits, StoredMetadata, StripReason, XattrIo, decode_legacy_mode, host_mode,
};
use voidport_proto::attr::Attr;
use voidport_rules::Name;
use voidport_state::{Namespace, ResolvedMetadataBackend};

fn target_for_fd<'a>(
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
) -> Result<Option<StoredMetadata>, Errno> {
    if ns.metadata().is_noop() {
        return Ok(None);
    }
    if !ns.privileged_bits() && !needs_virtual_mode(attr) {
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
) -> Result<Option<StoredMetadata>, Errno> {
    if ns.metadata().is_noop() {
        return Ok(None);
    }
    if !ns.privileged_bits() && !needs_virtual_mode(attr) {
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
    match attr.present(ino, ns.ownership(), privileged, virtual_mode) {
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
    if !matches!(kind, FileKind::Regular | FileKind::Directory)
        && !caps.supports_non_regular_files()
    {
        return Err(Errno::PERM);
    }
    Ok(())
}

pub fn apply_mode_and_metadata(
    ns: &Namespace,
    fd: BorrowedFd<'_>,
    kind: FileKind,
    delivered: u32,
    for_create: bool,
) -> Result<(HostAttr, Option<StoredMetadata>), Errno> {
    check_privileged_writable(ns, kind, delivered, for_create)?;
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
    if for_create && needed_vmode.is_none() && (!record_priv || priv_bits.is_empty()) {
        remove_for_fd(ns, fd, &attr);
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
        (!next.is_empty()).then_some(next)
    });
    match updated {
        Ok(stored) => {
            if !for_create {
                clear_legacy_mode_xattr(ns, &io);
            }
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

pub fn record_created_metadata(
    ns: &Namespace,
    fd: BorrowedFd<'_>,
    attr: &HostAttr,
    delivered: u32,
) -> Result<Option<StoredMetadata>, Errno> {
    if ns.metadata().is_noop() {
        return Ok(None);
    }
    let priv_bits = if ns.privileged_bits() {
        PrivilegedBits::of(delivered)
    } else {
        PrivilegedBits::NONE
    };
    let (_, needed_vmode) = host_mode_with_owner_floor(attr.kind(), delivered);
    let vmode = needed_vmode.filter(|_| ns.metadata().capabilities().supports_virtual_mode());
    if priv_bits.is_empty() && vmode.is_none() {
        remove_for_fd(ns, fd, attr);
        return Ok(None);
    }
    let metadata = StoredMetadata {
        privileged_bits: priv_bits,
        virtual_mode: vmode,
        ..StoredMetadata::default()
    };
    let io = FdXattrIo::new(fd);
    let target = target_for_fd(ns, fd, attr, &io)?;
    match ns.metadata().put(&target, &metadata) {
        Ok(()) => Ok(Some(metadata)),
        Err(MetadataError::Unsupported) if priv_bits.is_empty() && vmode.is_some() => {
            chmod_fd(fd, Mode::from_bits_truncate(host_mode(delivered)))?;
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
    strip: Option<(StripReason, u32)>,
) -> Result<(), Errno> {
    rekey_and_read_fingerprint(ns, fd, previous, strip).map(|_| ())
}

pub fn rekey_and_read_fingerprint(
    ns: &Namespace,
    fd: BorrowedFd<'_>,
    previous: FileFingerprint,
    strip: Option<(StripReason, u32)>,
) -> Result<FileFingerprint, Errno> {
    let after_attr = HostAttr::of(fd)?;
    let after_fp = fingerprint_of(&after_attr)?;
    if ns.metadata().is_noop() {
        return Ok(after_fp);
    }
    let strip = strip.filter(|_| ns.privileged_bits());
    if after_fp == previous && strip.is_none() {
        return Ok(after_fp);
    }
    let io = FdXattrIo::new(fd);
    let volume_id = ns
        .grafts()
        .volume_id_of(after_attr.host_identity().device, fd)?;
    let id = object_id_of(&after_attr, volume_id);
    let target = MetadataTarget::with_xattr_io(id, after_fp, &io);
    drop(
        ns.metadata()
            .rekey(&target, previous, &mut |mut meta| {
                if let Some((reason, mode_before)) = strip {
                    meta.privileged_bits = meta.privileged_bits.stripped_for(reason, mode_before);
                }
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
    if ns.metadata().is_noop() || !ns.privileged_bits() {
        return Ok(None);
    }
    let io = FdXattrIo::new(fd);
    let target = target_for_fd(ns, fd, attr, &io)?;
    ns.metadata()
        .update(&target, &mut |current| {
            let mut meta = current?;
            meta.privileged_bits = meta.privileged_bits.stripped_for(reason, mode_before);
            (!meta.is_empty()).then_some(meta)
        })
        .map_err(|err| errno_of_metadata_error(&err))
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
