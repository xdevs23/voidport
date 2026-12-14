// SPDX-License-Identifier: AGPL-3.0-only

use std::cell::OnceCell;
use std::collections::BTreeSet;

use voidport_actor::try_vec_with_capacity;
use voidport_backend::xattr::{
    is_host_unsafe_xattr, is_internal_xattr, is_posix_acl, is_user_xattr,
};
use voidport_backend::{BackendAttr, BackendObject, StorageBackend, StorageError, XattrFlags};
use voidport_meta::{
    MetadataCapabilities, MetadataError, MetadataStore, MetadataTarget, XattrSetMode,
    validate_xattr_name,
};
use voidport_rules::XattrRules;
use voidport_state::Namespace;

use super::target_for_object;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum XattrRoute {
    InternalDenied,
    RuleDenied,
    HostUnsafeSpill,
    UserSpillOnly,
    NativeWithUserSpill,
    NativeOnly,
}

fn classify_read(rules: &XattrRules, name: &[u8], native_user_xattrs: bool) -> XattrRoute {
    if is_internal_xattr(name) {
        return XattrRoute::InternalDenied;
    }
    if !rules.readable(name) {
        return XattrRoute::RuleDenied;
    }
    if is_host_unsafe_xattr(name) {
        XattrRoute::HostUnsafeSpill
    } else if is_user_xattr(name) {
        if native_user_xattrs {
            XattrRoute::NativeWithUserSpill
        } else {
            XattrRoute::UserSpillOnly
        }
    } else {
        XattrRoute::NativeOnly
    }
}

fn classify_write(rules: &XattrRules, name: &[u8], native_user_xattrs: bool) -> XattrRoute {
    if is_internal_xattr(name) {
        return XattrRoute::InternalDenied;
    }
    if !rules.writable(name) {
        return XattrRoute::RuleDenied;
    }
    if is_host_unsafe_xattr(name) {
        XattrRoute::HostUnsafeSpill
    } else if is_user_xattr(name) {
        if native_user_xattrs {
            XattrRoute::NativeWithUserSpill
        } else {
            XattrRoute::UserSpillOnly
        }
    } else {
        XattrRoute::NativeOnly
    }
}

fn merge_xattr_lists(
    native: Vec<Vec<u8>>,
    spilled: Vec<Vec<u8>>,
    rules: &XattrRules,
) -> Vec<Vec<u8>> {
    let mut merged = BTreeSet::new();
    merged.extend(native.into_iter().filter(|name| {
        !name.is_empty()
            && !is_internal_xattr(name)
            && !is_host_unsafe_xattr(name)
            && rules.readable(name)
    }));
    merged.extend(
        spilled
            .into_iter()
            .filter(|name| !name.is_empty() && !is_internal_xattr(name) && rules.readable(name)),
    );
    merged.into_iter().collect()
}

struct SpillContext<'a> {
    ns: &'a Namespace,
    backend: &'a dyn StorageBackend,
    obj: &'a dyn BackendObject,
    attr: OnceCell<BackendAttr>,
}

impl<'a> SpillContext<'a> {
    fn new(ns: &'a Namespace, backend: &'a dyn StorageBackend, obj: &'a dyn BackendObject) -> Self {
        Self {
            ns,
            backend,
            obj,
            attr: OnceCell::new(),
        }
    }

    fn caps(&self) -> MetadataCapabilities {
        self.ns.metadata().capabilities()
    }

    fn attr(&self) -> Result<&BackendAttr, StorageError> {
        if let Some(attr) = self.attr.get() {
            return Ok(attr);
        }
        let attr = self.backend.stat(self.obj)?;
        Ok(self.attr.get_or_init(|| attr))
    }

    fn supports_spill(&self) -> Result<bool, StorageError> {
        let caps = self.caps();
        if !caps.supports_xattrs() {
            return Ok(false);
        }
        Ok(caps.supports_file_kind(self.attr()?.kind()))
    }

    fn check_spill_writable(&self) -> Result<(), StorageError> {
        let caps = self.caps();
        if !caps.supports_xattrs() {
            return Err(StorageError::OPNOTSUPP);
        }
        if !caps.supports_file_kind(self.attr()?.kind()) {
            return Err(StorageError::PERM);
        }
        Ok(())
    }

    fn with_target<T>(
        &self,
        op: impl FnOnce(&dyn MetadataStore, &MetadataTarget<'_>) -> Result<T, MetadataError>,
    ) -> Result<T, StorageError> {
        let attr = self.attr()?;
        let target = target_for_object(self.ns, self.backend, self.obj, attr)?;
        op(self.ns.metadata(), &target).map_err(|err| StorageError::from_metadata_error(&err))
    }

    fn get(&self, name: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.with_target(|store, target| store.get_xattr(target, name))
    }

    fn set(&self, name: &[u8], value: &[u8], mode: XattrSetMode) -> Result<(), StorageError> {
        self.with_target(|store, target| store.set_xattr_with_mode(target, name, value, mode))
    }

    fn remove(&self, name: &[u8]) -> Result<bool, StorageError> {
        self.with_target(|store, target| store.remove_xattr(target, name))
    }

    fn list(&self) -> Result<Vec<Vec<u8>>, StorageError> {
        self.with_target(|store, target| store.list_xattrs(target))
    }

    fn clear_stale_best_effort(&self, name: &[u8]) {
        let supported = match self.supports_spill() {
            Ok(supported) => supported,
            Err(err) => {
                tracing::warn!(
                    ?err,
                    "failed to check spill support while clearing stale xattr"
                );
                return;
            }
        };
        if !supported {
            return;
        }
        match self.get(name) {
            Ok(Some(_)) => {
                if let Err(err) = self.remove(name) {
                    tracing::warn!(?err, "failed to clear stale spilled xattr");
                }
            }
            Ok(None) | Err(StorageError::OPNOTSUPP) => {}
            Err(err) => {
                tracing::warn!(?err, "failed to inspect stale spilled xattr");
            }
        }
    }
}

fn read_spilled_only(spill: &SpillContext<'_>, name: &[u8]) -> Result<Vec<u8>, StorageError> {
    validate_xattr_name(name).map_err(|err| StorageError::from_metadata_error(&err))?;
    let caps = spill.caps();
    if !caps.supports_xattrs() {
        return Err(StorageError::OPNOTSUPP);
    }
    if !caps.supports_file_kind(spill.attr()?.kind()) {
        return Err(StorageError::NODATA);
    }
    spill.get(name)?.ok_or(StorageError::NODATA)
}

fn read_user_spill(
    spill: &SpillContext<'_>,
    name: &[u8],
    native_err: StorageError,
) -> Result<Vec<u8>, StorageError> {
    if !spill.supports_spill()? {
        return Err(native_err);
    }
    match spill.get(name) {
        Ok(Some(val)) => Ok(val),
        Ok(None) => Err(StorageError::NODATA),
        Err(err) if err.is_not_supported() => Err(native_err),
        Err(err) => Err(err),
    }
}

pub fn size_xattr(
    ns: &Namespace,
    backend: &dyn StorageBackend,
    obj: &dyn BackendObject,
    name: &[u8],
) -> Result<usize, StorageError> {
    let rules = ns.xattr();
    let spill = SpillContext::new(ns, backend, obj);
    let native_user = backend.capabilities().supports_native_user_xattrs();
    match classify_read(rules, name, native_user) {
        XattrRoute::InternalDenied | XattrRoute::RuleDenied => Err(StorageError::NODATA),
        XattrRoute::HostUnsafeSpill | XattrRoute::UserSpillOnly => {
            read_spilled_only(&spill, name).map(|val| val.len())
        }
        XattrRoute::NativeWithUserSpill => match backend.size_xattr(obj, name) {
            Ok(len) => Ok(len),
            Err(native_err) if native_err.is_no_data() || native_err.is_not_supported() => {
                read_user_spill(&spill, name, native_err).map(|val| val.len())
            }
            Err(err) => Err(err),
        },
        XattrRoute::NativeOnly => backend.size_xattr(obj, name),
    }
}

pub fn get_xattr(
    ns: &Namespace,
    backend: &dyn StorageBackend,
    obj: &dyn BackendObject,
    name: &[u8],
    want: usize,
    cap: usize,
) -> Result<Vec<u8>, StorageError> {
    let rules = ns.xattr();
    let spill = SpillContext::new(ns, backend, obj);
    let native_user = backend.capabilities().supports_native_user_xattrs();
    let route = classify_read(rules, name, native_user);
    match route {
        XattrRoute::InternalDenied | XattrRoute::RuleDenied => return Err(StorageError::NODATA),
        XattrRoute::HostUnsafeSpill | XattrRoute::UserSpillOnly => {
            let val = read_spilled_only(&spill, name)?;
            if val.len() > want {
                return Err(StorageError::RANGE);
            }
            return Ok(val);
        }
        XattrRoute::NativeWithUserSpill | XattrRoute::NativeOnly => {}
    }

    let native_err = match backend.size_xattr(obj, name) {
        Ok(actual) => {
            if actual > want {
                return Err(StorageError::RANGE);
            }
            let alloc = actual.min(cap);
            let mut buf = try_vec_with_capacity::<u8>(alloc).map_err(|_| StorageError::NOMEM)?;
            buf.resize(alloc, 0);
            match backend.get_xattr(obj, name, &mut buf) {
                Ok(read) => {
                    buf.truncate(read);
                    return Ok(buf);
                }
                Err(err) if err.is_no_data() || err.is_not_supported() => err,
                Err(err) => return Err(err),
            }
        }
        Err(err) if err.is_no_data() || err.is_not_supported() => err,
        Err(err) => return Err(err),
    };
    if route != XattrRoute::NativeWithUserSpill {
        return Err(native_err);
    }
    let val = read_user_spill(&spill, name, native_err)?;
    if val.len() > want {
        return Err(StorageError::RANGE);
    }
    Ok(val)
}

fn set_user_xattr(
    backend: &dyn StorageBackend,
    obj: &dyn BackendObject,
    spill: &SpillContext<'_>,
    name: &[u8],
    value: &[u8],
    flags: XattrFlags,
) -> Result<(), StorageError> {
    let mode = flags.set_mode();
    if matches!(mode, XattrSetMode::Create | XattrSetMode::CreateAndReplace)
        && spill.supports_spill()?
        && match spill.get(name) {
            Ok(Some(_)) => true,
            Ok(None) | Err(StorageError::OPNOTSUPP) => false,
            Err(err) => return Err(err),
        }
    {
        return Err(StorageError::EXIST);
    }
    match backend.set_xattr(obj, name, value, flags) {
        Ok(()) => {
            spill.clear_stale_best_effort(name);
            Ok(())
        }
        Err(StorageError::NODATA) if mode == XattrSetMode::Replace => {
            if !spill.supports_spill()? {
                return Err(StorageError::NODATA);
            }
            match spill.get(name) {
                Ok(Some(_)) => {}
                Ok(None) | Err(StorageError::OPNOTSUPP) => return Err(StorageError::NODATA),
                Err(err) => return Err(err),
            }
            match backend.set_xattr(obj, name, value, XattrFlags::empty()) {
                Ok(()) => {
                    spill.clear_stale_best_effort(name);
                    Ok(())
                }
                Err(err) if err.is_not_supported() => spill.set(name, value, XattrSetMode::Replace),
                Err(err) => Err(err),
            }
        }
        Err(err) if err.is_not_supported() => {
            if spill.supports_spill()? {
                spill.set(name, value, mode)
            } else {
                Err(StorageError::OPNOTSUPP)
            }
        }
        Err(err) => Err(err),
    }
}

pub fn set_xattr(
    ns: &Namespace,
    backend: &dyn StorageBackend,
    obj: &dyn BackendObject,
    name: &[u8],
    value: &[u8],
    flags: XattrFlags,
) -> Result<(), StorageError> {
    let rules = ns.xattr();
    let spill = SpillContext::new(ns, backend, obj);
    let native_user = backend.capabilities().supports_native_user_xattrs();
    match classify_write(rules, name, native_user) {
        XattrRoute::InternalDenied | XattrRoute::RuleDenied => Err(StorageError::PERM),
        XattrRoute::HostUnsafeSpill | XattrRoute::UserSpillOnly => {
            validate_xattr_name(name).map_err(|err| StorageError::from_metadata_error(&err))?;
            spill.check_spill_writable()?;
            spill.set(name, value, flags.set_mode())
        }
        XattrRoute::NativeWithUserSpill => set_user_xattr(backend, obj, &spill, name, value, flags),
        XattrRoute::NativeOnly => backend.set_xattr(obj, name, value, flags),
    }
}

pub fn remove_xattr(
    ns: &Namespace,
    backend: &dyn StorageBackend,
    obj: &dyn BackendObject,
    name: &[u8],
) -> Result<(), StorageError> {
    let rules = ns.xattr();
    if is_internal_xattr(name) {
        return Err(StorageError::NODATA);
    }
    if !rules.writable(name) {
        if is_posix_acl(name) {
            if !rules.readable(name) {
                return Err(StorageError::NODATA);
            }
            return backend.size_xattr(obj, name).and(Err(StorageError::PERM));
        }
        return Err(StorageError::PERM);
    }
    let spill = SpillContext::new(ns, backend, obj);
    let native_user = backend.capabilities().supports_native_user_xattrs();
    if is_host_unsafe_xattr(name) || (is_user_xattr(name) && !native_user) {
        validate_xattr_name(name).map_err(|err| StorageError::from_metadata_error(&err))?;
        spill.check_spill_writable()?;
        return if spill.remove(name)? {
            Ok(())
        } else {
            Err(StorageError::NODATA)
        };
    }
    match backend.remove_xattr(obj, name) {
        Ok(()) if is_user_xattr(name) => {
            spill.clear_stale_best_effort(name);
            Ok(())
        }
        Ok(()) => Ok(()),
        Err(native_err)
            if (native_err.is_no_data() || native_err.is_not_supported())
                && is_user_xattr(name) =>
        {
            if !spill.supports_spill()? {
                return Err(native_err);
            }
            match spill.remove(name) {
                Ok(true) => Ok(()),
                Ok(false) => Err(StorageError::NODATA),
                Err(err) if err.is_not_supported() => Err(native_err),
                Err(err) => Err(err),
            }
        }
        Err(err) => Err(err),
    }
}

pub fn list_xattr(
    ns: &Namespace,
    backend: &dyn StorageBackend,
    obj: &dyn BackendObject,
) -> Result<Vec<Vec<u8>>, StorageError> {
    let rules = ns.xattr();
    let spill = SpillContext::new(ns, backend, obj);
    let spill_supported = spill.supports_spill()?;
    let native_user = backend.capabilities().supports_native_user_xattrs();
    let (native, native_unsupported) = match backend.list_xattr(obj) {
        Ok(names) if native_user => (names, false),
        Ok(names) => (
            names
                .into_iter()
                .filter(|name| !is_user_xattr(name))
                .collect(),
            false,
        ),
        Err(err) if err.is_not_supported() && spill_supported => (Vec::new(), true),
        Err(err) => return Err(err),
    };
    let spilled = if spill_supported {
        match spill.list() {
            Ok(names) => names,
            Err(err) if err.is_not_supported() && !native_unsupported => Vec::new(),
            Err(err) => return Err(err),
        }
    } else {
        Vec::new()
    };
    Ok(merge_xattr_lists(native, spilled, rules))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    use rustix::fs::{CWD, Mode, openat};
    use voidport_backend::xattr::{
        POSIX_ACL_ACCESS, POSIX_ACL_DEFAULT, USER_VOIDPORT_META, USER_VOIDPORT_MODE,
    };
    use voidport_backend_posix::{PosixBackend, PosixObject};
    use voidport_control::{
        MetadataSpec, NamespaceName, NamespaceSpec, Rule, ShareMode, XattrRule,
        XattrVerdict as ControlVerdict,
    };
    use voidport_host::PIN_FLAGS;
    use voidport_rules::{XattrSpec, XattrVerdict};
    use voidport_state::{Environment, build_namespace};
    use voidport_test_server::TempDir;

    use super::super::test_support::{StubBackend, StubObject};
    use super::*;

    fn test_namespace(
        root: &Path,
        metadata: MetadataSpec,
        xattr: Vec<XattrRule>,
    ) -> Result<Namespace, Box<dyn std::error::Error>> {
        let mut spec = NamespaceSpec::new(NamespaceName::new("test")?);
        spec.metadata = metadata;
        spec.xattr = xattr;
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
    fn pure_routing_flags_and_list_merging_enforce_rules() -> Result<(), Box<dyn std::error::Error>>
    {
        let rules = XattrRules::build([
            XattrSpec::new("user.hidden.*").with_read(XattrVerdict::Deny),
            XattrSpec::new("trusted.*")
                .with_read(XattrVerdict::Allow)
                .with_write(XattrVerdict::Allow),
        ])?;

        assert_eq!(
            classify_read(&rules, b"user.voidport.meta", true),
            XattrRoute::InternalDenied
        );
        assert_eq!(
            classify_write(&rules, b"user.voidport.mode", true),
            XattrRoute::InternalDenied
        );
        assert_eq!(
            classify_read(&rules, b"user.hidden.secret", true),
            XattrRoute::RuleDenied
        );
        assert_eq!(
            classify_read(&rules, b"trusted.overlay.opaque", true),
            XattrRoute::HostUnsafeSpill
        );
        assert_eq!(
            classify_write(&rules, b"trusted.overlay.opaque", true),
            XattrRoute::HostUnsafeSpill
        );
        assert_eq!(
            classify_read(&rules, b"user.tag", true),
            XattrRoute::NativeWithUserSpill
        );
        assert_eq!(
            classify_write(&rules, b"user.tag", true),
            XattrRoute::NativeWithUserSpill
        );
        assert_eq!(
            classify_read(&rules, b"user.tag", false),
            XattrRoute::UserSpillOnly
        );
        assert_eq!(
            classify_write(&rules, b"user.tag", false),
            XattrRoute::UserSpillOnly
        );
        assert_eq!(
            classify_read(&rules, b"system.posix_acl_access", true),
            XattrRoute::NativeOnly
        );

        assert_eq!(XattrFlags::empty().set_mode(), XattrSetMode::Upsert);
        assert_eq!(XattrFlags::CREATE.set_mode(), XattrSetMode::Create);
        assert_eq!(XattrFlags::REPLACE.set_mode(), XattrSetMode::Replace);
        assert_eq!(
            (XattrFlags::CREATE | XattrFlags::REPLACE).set_mode(),
            XattrSetMode::CreateAndReplace
        );

        let merged = merge_xattr_lists(
            vec![
                b"user.b".to_vec(),
                b"user.a".to_vec(),
                b"user.hidden.x".to_vec(),
                b"user.voidport.meta".to_vec(),
                b"trusted.host_ignored".to_vec(),
            ],
            vec![
                b"trusted.overlay.opaque".to_vec(),
                b"user.a".to_vec(),
                b"user.spilled".to_vec(),
                b"user.voidport.mode".to_vec(),
            ],
            &rules,
        );
        assert_eq!(
            merged,
            vec![
                b"trusted.overlay.opaque".to_vec(),
                b"user.a".to_vec(),
                b"user.b".to_vec(),
                b"user.spilled".to_vec(),
            ]
        );
        Ok(())
    }

    fn assert_absent_and_trusted_flag_conflicts(
        ns: &Namespace,
        backend: &dyn StorageBackend,
        obj: &dyn BackendObject,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let both_flags = XattrFlags::CREATE | XattrFlags::REPLACE;
        assert_eq!(
            set_xattr(ns, backend, obj, b"user.absent", b"v", XattrFlags::REPLACE),
            Err(StorageError::NODATA)
        );
        assert_eq!(
            set_xattr(ns, backend, obj, b"user.absent", b"v", both_flags),
            Err(StorageError::NODATA)
        );
        assert_eq!(
            set_xattr(ns, backend, obj, b"trusted.both", b"v", both_flags),
            Err(StorageError::NODATA)
        );
        set_xattr(ns, backend, obj, b"trusted.both", b"v1", XattrFlags::CREATE)?;
        assert_eq!(
            set_xattr(ns, backend, obj, b"trusted.both", b"v2", both_flags),
            Err(StorageError::EXIST)
        );
        assert_eq!(
            get_xattr(ns, backend, obj, b"trusted.both", 32, 32),
            Ok(b"v1".to_vec())
        );
        Ok(())
    }

    #[test]
    fn user_xattr_create_replace_and_stale_spill_clearing_work_against_real_store()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new("xattr-spill-real");
        let tree = dir.directory("tree");
        let file_path = tree.join("entry.bin");
        fs::write(&file_path, b"hello")?;

        let ns = test_namespace(
            &tree,
            MetadataSpec::Sqlite {
                path: Some(dir.join("meta.db").to_string_lossy().into_owned()),
            },
            vec![XattrRule {
                r#match: "trusted.*".to_string(),
                read: Some(ControlVerdict::Allow),
                write: Some(ControlVerdict::Allow),
            }],
        )?;
        let backend = PosixBackend::new();
        let fd = Arc::new(openat(CWD, &file_path, PIN_FLAGS, Mode::empty())?);
        let obj = PosixObject::new(fd);
        let attr = backend.stat(&obj)?;
        let target = target_for_object(&ns, &backend, &obj, &attr)?;

        ns.metadata()
            .set_xattr(&target, b"user.spilled", b"old-spill")?;

        assert_eq!(
            get_xattr(&ns, &backend, &obj, b"user.spilled", 32, 32),
            Ok(b"old-spill".to_vec())
        );
        assert_eq!(
            set_xattr(
                &ns,
                &backend,
                &obj,
                b"user.spilled",
                b"dup",
                XattrFlags::CREATE
            ),
            Err(StorageError::EXIST),
            "XATTR_CREATE must fail with EEXIST when a spilled user.* copy exists"
        );
        let both_flags = XattrFlags::CREATE | XattrFlags::REPLACE;
        assert_eq!(
            set_xattr(&ns, &backend, &obj, b"user.spilled", b"dup", both_flags),
            Err(StorageError::EXIST),
            "XATTR_CREATE | XATTR_REPLACE must fail with EEXIST when a spilled user.* copy exists"
        );
        assert_eq!(
            get_xattr(&ns, &backend, &obj, b"user.spilled", 32, 32),
            Ok(b"old-spill".to_vec())
        );

        set_xattr(
            &ns,
            &backend,
            &obj,
            b"user.spilled",
            b"replaced",
            XattrFlags::REPLACE,
        )?;
        assert_eq!(
            get_xattr(&ns, &backend, &obj, b"user.spilled", 32, 32),
            Ok(b"replaced".to_vec())
        );
        assert_eq!(
            set_xattr(&ns, &backend, &obj, b"user.spilled", b"dup", both_flags),
            Err(StorageError::EXIST),
            "XATTR_CREATE | XATTR_REPLACE must fail with EEXIST when a native user.* xattr exists"
        );
        assert_eq!(
            ns.metadata().get_xattr(&target, b"user.spilled")?,
            None,
            "native write clears stale spilled copy"
        );

        ns.metadata()
            .set_xattr(&target, b"user.spilled", b"zombie")?;
        remove_xattr(&ns, &backend, &obj, b"user.spilled")?;
        assert_eq!(ns.metadata().get_xattr(&target, b"user.spilled")?, None);
        assert_eq!(
            size_xattr(&ns, &backend, &obj, b"user.spilled"),
            Err(StorageError::NODATA)
        );

        assert_absent_and_trusted_flag_conflicts(&ns, &backend, &obj)
    }

    #[test]
    fn backend_without_native_user_xattrs_routes_user_xattrs_and_preserves_system_list()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new("cap-route-xattr");
        let tree = dir.directory("tree");
        let ns = test_namespace(
            &tree,
            MetadataSpec::Sqlite {
                path: Some(dir.join("meta.db").to_string_lossy().into_owned()),
            },
            vec![XattrRule {
                r#match: "system.*".to_string(),
                read: Some(ControlVerdict::Allow),
                write: Some(ControlVerdict::Deny),
            }],
        )?;
        let mut backend = StubBackend::regular(99, 11, 777);
        let obj = StubObject;

        set_xattr(
            &ns,
            &backend,
            &obj,
            b"user.smb_tag",
            b"v1",
            XattrFlags::CREATE,
        )?;
        assert_eq!(
            set_xattr(
                &ns,
                &backend,
                &obj,
                b"user.smb_tag",
                b"dup",
                XattrFlags::CREATE
            ),
            Err(StorageError::EXIST)
        );
        set_xattr(
            &ns,
            &backend,
            &obj,
            b"user.smb_tag",
            b"v2",
            XattrFlags::REPLACE,
        )?;
        assert_eq!(size_xattr(&ns, &backend, &obj, b"user.smb_tag"), Ok(2));
        assert_eq!(
            get_xattr(&ns, &backend, &obj, b"user.smb_tag", 16, 16),
            Ok(b"v2".to_vec())
        );
        assert_eq!(
            list_xattr(&ns, &backend, &obj),
            Ok(vec![b"user.smb_tag".to_vec()])
        );

        backend.native_list_xattrs = Ok(vec![
            b"system.posix_acl_access".to_vec(),
            b"user.ignored_native".to_vec(),
            b"trusted.ignored_native".to_vec(),
        ]);
        assert_eq!(
            list_xattr(&ns, &backend, &obj),
            Ok(vec![
                b"system.posix_acl_access".to_vec(),
                b"user.smb_tag".to_vec(),
            ])
        );

        remove_xattr(&ns, &backend, &obj, b"user.smb_tag")?;
        assert_eq!(
            size_xattr(&ns, &backend, &obj, b"user.smb_tag"),
            Err(StorageError::NODATA)
        );
        assert_eq!(
            backend.xattr_calls.load(Ordering::SeqCst),
            0,
            "backend without NATIVE_USER_XATTRS must never receive user.* xattr read/write/remove calls"
        );
        Ok(())
    }

    #[test]
    fn capability_less_backend_with_null_metadata_store_returns_opnotsupp()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new("cap-null-xattr");
        let tree = dir.directory("tree");
        let ns = test_namespace(&tree, MetadataSpec::None {}, Vec::new())?;
        let backend = StubBackend::regular(99, 11, 777);
        let obj = StubObject;

        assert_eq!(
            set_xattr(&ns, &backend, &obj, b"user.tag", b"v", XattrFlags::empty()),
            Err(StorageError::OPNOTSUPP)
        );
        assert_eq!(
            size_xattr(&ns, &backend, &obj, b"user.tag"),
            Err(StorageError::OPNOTSUPP)
        );
        assert_eq!(
            get_xattr(&ns, &backend, &obj, b"user.tag", 16, 16),
            Err(StorageError::OPNOTSUPP)
        );
        assert_eq!(
            list_xattr(&ns, &backend, &obj),
            Err(StorageError::OPNOTSUPP)
        );
        Ok(())
    }

    #[test]
    fn remove_xattr_returns_nodata_or_perm_for_write_denied_posix_acls()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new("posix-acl-remove");
        let tree = dir.directory("tree");
        let file = tree.join("acl-target");
        fs::write(&file, b"x")?;

        let ns = test_namespace(
            &tree,
            MetadataSpec::None {},
            vec![
                XattrRule {
                    r#match: "system.posix_acl_*".to_string(),
                    read: Some(ControlVerdict::Allow),
                    write: Some(ControlVerdict::Deny),
                },
                XattrRule {
                    r#match: "user.*".to_string(),
                    read: Some(ControlVerdict::Allow),
                    write: Some(ControlVerdict::Deny),
                },
            ],
        )?;
        let backend = PosixBackend::new();
        let obj = PosixObject::new(Arc::new(openat(CWD, &file, PIN_FLAGS, Mode::empty())?));

        assert_eq!(
            remove_xattr(&ns, &backend, &obj, POSIX_ACL_ACCESS),
            Err(StorageError::NODATA)
        );
        assert_eq!(
            remove_xattr(&ns, &backend, &obj, POSIX_ACL_DEFAULT),
            Err(StorageError::NODATA)
        );
        assert_eq!(
            remove_xattr(&ns, &backend, &obj, b"user.absent"),
            Err(StorageError::PERM)
        );

        let mut stub = StubBackend::regular(99, 11, 777);
        stub.native_size_xattr = Ok(16);
        assert_eq!(
            remove_xattr(&ns, &stub, &StubObject, POSIX_ACL_ACCESS),
            Err(StorageError::PERM)
        );

        let deny_read_ns = test_namespace(
            &tree,
            MetadataSpec::None {},
            vec![XattrRule {
                r#match: "system.posix_acl_*".to_string(),
                read: Some(ControlVerdict::Deny),
                write: Some(ControlVerdict::Deny),
            }],
        )?;
        assert_eq!(
            remove_xattr(&deny_read_ns, &stub, &StubObject, POSIX_ACL_ACCESS),
            Err(StorageError::NODATA)
        );
        Ok(())
    }

    #[test]
    fn internal_voidport_xattrs_stay_hidden_for_meta_and_mode()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new("internal-xattr-hidden");
        let tree = dir.directory("tree");
        let file = tree.join("xattr-file");
        fs::write(&file, b"x")?;

        let ns = test_namespace(
            &tree,
            MetadataSpec::None {},
            vec![XattrRule {
                r#match: "user.*".to_string(),
                read: Some(ControlVerdict::Allow),
                write: Some(ControlVerdict::Allow),
            }],
        )?;
        let backend = PosixBackend::new();
        let obj = PosixObject::new(Arc::new(openat(CWD, &file, PIN_FLAGS, Mode::empty())?));

        backend.set_xattr(&obj, USER_VOIDPORT_MODE, b"0444", XattrFlags::empty())?;
        backend.set_xattr(&obj, USER_VOIDPORT_META, b"blob", XattrFlags::empty())?;
        backend.set_xattr(&obj, b"user.visible", b"yes", XattrFlags::empty())?;

        for internal in [USER_VOIDPORT_MODE, USER_VOIDPORT_META] {
            assert_eq!(
                get_xattr(&ns, &backend, &obj, internal, 16, 16),
                Err(StorageError::NODATA)
            );
            assert_eq!(
                size_xattr(&ns, &backend, &obj, internal),
                Err(StorageError::NODATA)
            );
            assert_eq!(
                set_xattr(&ns, &backend, &obj, internal, b"0777", XattrFlags::empty()),
                Err(StorageError::PERM)
            );
            assert_eq!(
                remove_xattr(&ns, &backend, &obj, internal),
                Err(StorageError::NODATA)
            );
        }
        let listed = list_xattr(&ns, &backend, &obj)?;
        assert!(listed.contains(&b"user.visible".to_vec()));
        assert!(!listed.iter().any(|n| n.starts_with(b"user.voidport.")));
        Ok(())
    }
}
