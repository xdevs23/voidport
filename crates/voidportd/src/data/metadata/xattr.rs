// SPDX-License-Identifier: AGPL-3.0-only

use std::cell::OnceCell;
use std::collections::BTreeSet;
use std::os::fd::BorrowedFd;

use rustix::fs::XattrFlags;
use rustix::io::Errno;
use voidport_actor::try_vec_with_capacity;
use voidport_host::xattr::{
    get_xattr_checked, is_host_unsafe_xattr, is_internal_xattr, is_user_xattr, list_xattr_checked,
    remove_xattr_checked, set_xattr_checked, size_xattr_checked,
};
use voidport_host::{FdXattrIo, HostAttr, errno_of_metadata_error};
use voidport_meta::{
    MetadataCapabilities, MetadataError, MetadataStore, MetadataTarget, XattrSetMode,
    validate_xattr_name,
};
use voidport_rules::XattrRules;
use voidport_state::Namespace;

use super::target_for_fd;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum XattrRoute {
    InternalDenied,
    RuleDenied,
    HostUnsafeSpill,
    NativeWithUserSpill,
    NativeOnly,
}

fn classify_read(rules: &XattrRules, name: &[u8]) -> XattrRoute {
    if is_internal_xattr(name) {
        return XattrRoute::InternalDenied;
    }
    if !rules.readable(name) {
        return XattrRoute::RuleDenied;
    }
    if is_host_unsafe_xattr(name) {
        XattrRoute::HostUnsafeSpill
    } else if is_user_xattr(name) {
        XattrRoute::NativeWithUserSpill
    } else {
        XattrRoute::NativeOnly
    }
}

fn classify_write(rules: &XattrRules, name: &[u8]) -> XattrRoute {
    if is_internal_xattr(name) {
        return XattrRoute::InternalDenied;
    }
    if !rules.writable(name) {
        return XattrRoute::RuleDenied;
    }
    if is_host_unsafe_xattr(name) {
        XattrRoute::HostUnsafeSpill
    } else if is_user_xattr(name) {
        XattrRoute::NativeWithUserSpill
    } else {
        XattrRoute::NativeOnly
    }
}

fn xattr_set_mode(flags: XattrFlags) -> XattrSetMode {
    match (
        flags.contains(XattrFlags::CREATE),
        flags.contains(XattrFlags::REPLACE),
    ) {
        (false, false) => XattrSetMode::Upsert,
        (true, false) => XattrSetMode::Create,
        (false, true) => XattrSetMode::Replace,
        (true, true) => XattrSetMode::CreateAndReplace,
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
    fd: BorrowedFd<'a>,
    attr: OnceCell<HostAttr>,
}

impl<'a> SpillContext<'a> {
    fn new(ns: &'a Namespace, fd: BorrowedFd<'a>) -> Self {
        Self {
            ns,
            fd,
            attr: OnceCell::new(),
        }
    }

    fn caps(&self) -> MetadataCapabilities {
        self.ns.metadata().capabilities()
    }

    fn host_attr(&self) -> Result<&HostAttr, Errno> {
        if let Some(attr) = self.attr.get() {
            return Ok(attr);
        }
        let attr = HostAttr::of(self.fd)?;
        Ok(self.attr.get_or_init(|| attr))
    }

    fn supports_spill(&self) -> Result<bool, Errno> {
        let caps = self.caps();
        if !caps.supports_xattrs() {
            return Ok(false);
        }
        Ok(caps.supports_file_kind(self.host_attr()?.kind().into()))
    }

    fn check_host_unsafe_writable(&self) -> Result<(), Errno> {
        let caps = self.caps();
        if !caps.supports_xattrs() {
            return Err(Errno::OPNOTSUPP);
        }
        if !caps.supports_file_kind(self.host_attr()?.kind().into()) {
            return Err(Errno::PERM);
        }
        Ok(())
    }

    fn with_target<T>(
        &self,
        op: impl FnOnce(&dyn MetadataStore, &MetadataTarget<'_>) -> Result<T, MetadataError>,
    ) -> Result<T, Errno> {
        let attr = self.host_attr()?;
        let io = FdXattrIo::new(self.fd);
        let target = target_for_fd(self.ns, self.fd, attr, &io)?;
        op(self.ns.metadata(), &target).map_err(|err| errno_of_metadata_error(&err))
    }

    fn get(&self, name: &[u8]) -> Result<Option<Vec<u8>>, Errno> {
        self.with_target(|store, target| store.get_xattr(target, name))
    }

    fn set(&self, name: &[u8], value: &[u8], mode: XattrSetMode) -> Result<(), Errno> {
        self.with_target(|store, target| store.set_xattr_with_mode(target, name, value, mode))
    }

    fn remove(&self, name: &[u8]) -> Result<bool, Errno> {
        self.with_target(|store, target| store.remove_xattr(target, name))
    }

    fn list(&self) -> Result<Vec<Vec<u8>>, Errno> {
        self.with_target(|store, target| store.list_xattrs(target))
    }

    fn clear_stale_best_effort(&self, name: &[u8]) {
        let supported = match self.supports_spill() {
            Ok(supported) => supported,
            Err(errno) => {
                tracing::warn!(
                    ?errno,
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
                if let Err(errno) = self.remove(name) {
                    tracing::warn!(?errno, "failed to clear stale spilled xattr");
                }
            }
            Ok(None) | Err(Errno::OPNOTSUPP) => {}
            Err(errno) => {
                tracing::warn!(?errno, "failed to inspect stale spilled xattr");
            }
        }
    }
}

fn read_host_unsafe(spill: &SpillContext<'_>, name: &[u8]) -> Result<Vec<u8>, Errno> {
    validate_xattr_name(name).map_err(|err| errno_of_metadata_error(&err))?;
    let caps = spill.caps();
    if !caps.supports_xattrs() {
        return Err(Errno::OPNOTSUPP);
    }
    if !caps.supports_file_kind(spill.host_attr()?.kind().into()) {
        return Err(Errno::NODATA);
    }
    spill.get(name)?.ok_or(Errno::NODATA)
}

fn read_user_spill(
    spill: &SpillContext<'_>,
    name: &[u8],
    native_err: Errno,
) -> Result<Vec<u8>, Errno> {
    if !spill.supports_spill()? {
        return Err(native_err);
    }
    match spill.get(name) {
        Ok(Some(val)) => Ok(val),
        Ok(None) => Err(Errno::NODATA),
        Err(Errno::OPNOTSUPP) => Err(native_err),
        Err(err) => Err(err),
    }
}

pub fn size_xattr(ns: &Namespace, fd: BorrowedFd<'_>, name: &[u8]) -> Result<usize, Errno> {
    let rules = ns.xattr();
    let spill = SpillContext::new(ns, fd);
    match classify_read(rules, name) {
        XattrRoute::InternalDenied | XattrRoute::RuleDenied => Err(Errno::NODATA),
        XattrRoute::HostUnsafeSpill => read_host_unsafe(&spill, name).map(|val| val.len()),
        XattrRoute::NativeWithUserSpill => match size_xattr_checked(fd, rules, name) {
            Ok(len) => Ok(len),
            Err(native_err @ (Errno::NODATA | Errno::OPNOTSUPP)) => {
                read_user_spill(&spill, name, native_err).map(|val| val.len())
            }
            Err(err) => Err(err),
        },
        XattrRoute::NativeOnly => size_xattr_checked(fd, rules, name),
    }
}

pub fn get_xattr(
    ns: &Namespace,
    fd: BorrowedFd<'_>,
    name: &[u8],
    want: usize,
    cap: usize,
) -> Result<Vec<u8>, Errno> {
    let rules = ns.xattr();
    let spill = SpillContext::new(ns, fd);
    let route = classify_read(rules, name);
    match route {
        XattrRoute::InternalDenied | XattrRoute::RuleDenied => return Err(Errno::NODATA),
        XattrRoute::HostUnsafeSpill => {
            let val = read_host_unsafe(&spill, name)?;
            if val.len() > want {
                return Err(Errno::RANGE);
            }
            return Ok(val);
        }
        XattrRoute::NativeWithUserSpill | XattrRoute::NativeOnly => {}
    }

    let native_err = match size_xattr_checked(fd, rules, name) {
        Ok(actual) => {
            if actual > want {
                return Err(Errno::RANGE);
            }
            let alloc = actual.min(cap);
            let mut buf = try_vec_with_capacity::<u8>(alloc).map_err(|_| Errno::NOMEM)?;
            buf.resize(alloc, 0);
            match get_xattr_checked(fd, rules, name, &mut buf) {
                Ok(read) => {
                    buf.truncate(read);
                    return Ok(buf);
                }
                Err(err @ (Errno::NODATA | Errno::OPNOTSUPP)) => err,
                Err(err) => return Err(err),
            }
        }
        Err(err @ (Errno::NODATA | Errno::OPNOTSUPP)) => err,
        Err(err) => return Err(err),
    };
    if route != XattrRoute::NativeWithUserSpill {
        return Err(native_err);
    }
    let val = read_user_spill(&spill, name, native_err)?;
    if val.len() > want {
        return Err(Errno::RANGE);
    }
    Ok(val)
}

fn set_user_xattr(
    fd: BorrowedFd<'_>,
    spill: &SpillContext<'_>,
    rules: &XattrRules,
    name: &[u8],
    value: &[u8],
    flags: XattrFlags,
) -> Result<(), Errno> {
    let mode = xattr_set_mode(flags);
    if matches!(mode, XattrSetMode::Create | XattrSetMode::CreateAndReplace)
        && spill.supports_spill()?
        && match spill.get(name) {
            Ok(Some(_)) => true,
            Ok(None) | Err(Errno::OPNOTSUPP) => false,
            Err(err) => return Err(err),
        }
    {
        return Err(Errno::EXIST);
    }
    match set_xattr_checked(fd, rules, name, value, flags) {
        Ok(()) => {
            spill.clear_stale_best_effort(name);
            Ok(())
        }
        Err(Errno::NODATA) if mode == XattrSetMode::Replace => {
            if !spill.supports_spill()? {
                return Err(Errno::NODATA);
            }
            match spill.get(name) {
                Ok(Some(_)) => {}
                Ok(None) | Err(Errno::OPNOTSUPP) => return Err(Errno::NODATA),
                Err(err) => return Err(err),
            }
            match set_xattr_checked(fd, rules, name, value, XattrFlags::empty()) {
                Ok(()) => {
                    spill.clear_stale_best_effort(name);
                    Ok(())
                }
                Err(Errno::OPNOTSUPP) => spill.set(name, value, XattrSetMode::Replace),
                Err(err) => Err(err),
            }
        }
        Err(Errno::OPNOTSUPP) => {
            if spill.supports_spill()? {
                spill.set(name, value, mode)
            } else {
                Err(Errno::OPNOTSUPP)
            }
        }
        Err(err) => Err(err),
    }
}

pub fn set_xattr(
    ns: &Namespace,
    fd: BorrowedFd<'_>,
    name: &[u8],
    value: &[u8],
    flags: XattrFlags,
) -> Result<(), Errno> {
    let rules = ns.xattr();
    let spill = SpillContext::new(ns, fd);
    match classify_write(rules, name) {
        XattrRoute::InternalDenied | XattrRoute::RuleDenied => Err(Errno::PERM),
        XattrRoute::HostUnsafeSpill => {
            validate_xattr_name(name).map_err(|err| errno_of_metadata_error(&err))?;
            spill.check_host_unsafe_writable()?;
            let mode = xattr_set_mode(flags);
            spill.set(name, value, mode)
        }
        XattrRoute::NativeWithUserSpill => set_user_xattr(fd, &spill, rules, name, value, flags),
        XattrRoute::NativeOnly => set_xattr_checked(fd, rules, name, value, flags),
    }
}

pub fn remove_xattr(ns: &Namespace, fd: BorrowedFd<'_>, name: &[u8]) -> Result<(), Errno> {
    let rules = ns.xattr();
    if is_internal_xattr(name) {
        return Err(Errno::NODATA);
    }
    let spill = SpillContext::new(ns, fd);
    if is_host_unsafe_xattr(name) {
        if !rules.writable(name) {
            return Err(Errno::PERM);
        }
        validate_xattr_name(name).map_err(|err| errno_of_metadata_error(&err))?;
        spill.check_host_unsafe_writable()?;
        return if spill.remove(name)? {
            Ok(())
        } else {
            Err(Errno::NODATA)
        };
    }
    match remove_xattr_checked(fd, rules, name) {
        Ok(()) if is_user_xattr(name) => {
            spill.clear_stale_best_effort(name);
            Ok(())
        }
        Ok(()) => Ok(()),
        Err(native_err @ (Errno::NODATA | Errno::OPNOTSUPP)) if is_user_xattr(name) => {
            if !spill.supports_spill()? {
                return Err(native_err);
            }
            match spill.remove(name) {
                Ok(true) => Ok(()),
                Ok(false) => Err(Errno::NODATA),
                Err(Errno::OPNOTSUPP) => Err(native_err),
                Err(err) => Err(err),
            }
        }
        Err(err) => Err(err),
    }
}

pub fn list_xattr(ns: &Namespace, fd: BorrowedFd<'_>) -> Result<Vec<Vec<u8>>, Errno> {
    let rules = ns.xattr();
    let spill = SpillContext::new(ns, fd);
    let spill_supported = spill.supports_spill()?;
    let (native, native_unsupported) = match list_xattr_checked(fd, rules) {
        Ok(names) => (names, false),
        Err(Errno::OPNOTSUPP) if spill_supported => (Vec::new(), true),
        Err(err) => return Err(err),
    };
    let spilled = if spill_supported {
        match spill.list() {
            Ok(names) => names,
            Err(Errno::OPNOTSUPP) if !native_unsupported => Vec::new(),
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
    use std::os::fd::AsFd as _;
    use std::path::Path;

    use rustix::fs::{CWD, Mode, openat};
    use voidport_control::{
        MetadataSpec, NamespaceName, NamespaceSpec, Rule, ShareMode, XattrRule,
        XattrVerdict as ControlVerdict,
    };
    use voidport_host::PIN_FLAGS;
    use voidport_rules::{XattrSpec, XattrVerdict};
    use voidport_state::{Environment, build_namespace};
    use voidport_test_server::TempDir;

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
            classify_read(&rules, b"user.voidport.meta"),
            XattrRoute::InternalDenied
        );
        assert_eq!(
            classify_write(&rules, b"user.voidport.mode"),
            XattrRoute::InternalDenied
        );
        assert_eq!(
            classify_read(&rules, b"user.hidden.secret"),
            XattrRoute::RuleDenied
        );
        assert_eq!(
            classify_read(&rules, b"trusted.overlay.opaque"),
            XattrRoute::HostUnsafeSpill
        );
        assert_eq!(
            classify_write(&rules, b"trusted.overlay.opaque"),
            XattrRoute::HostUnsafeSpill
        );
        assert_eq!(
            classify_read(&rules, b"user.tag"),
            XattrRoute::NativeWithUserSpill
        );
        assert_eq!(
            classify_write(&rules, b"user.tag"),
            XattrRoute::NativeWithUserSpill
        );
        assert_eq!(
            classify_read(&rules, b"system.posix_acl_access"),
            XattrRoute::NativeOnly
        );

        assert_eq!(xattr_set_mode(XattrFlags::empty()), XattrSetMode::Upsert);
        assert_eq!(xattr_set_mode(XattrFlags::CREATE), XattrSetMode::Create);
        assert_eq!(xattr_set_mode(XattrFlags::REPLACE), XattrSetMode::Replace);
        assert_eq!(
            xattr_set_mode(XattrFlags::CREATE | XattrFlags::REPLACE),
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
        let fd = openat(CWD, &file_path, PIN_FLAGS, Mode::empty())?;
        let attr = HostAttr::of(fd.as_fd())?;
        let io = FdXattrIo::new(fd.as_fd());
        let target = target_for_fd(&ns, fd.as_fd(), &attr, &io)?;

        ns.metadata()
            .set_xattr(&target, b"user.spilled", b"old-spill")?;

        assert_eq!(
            get_xattr(&ns, fd.as_fd(), b"user.spilled", 32, 32),
            Ok(b"old-spill".to_vec())
        );
        assert_eq!(
            set_xattr(&ns, fd.as_fd(), b"user.spilled", b"dup", XattrFlags::CREATE),
            Err(Errno::EXIST),
            "XATTR_CREATE must fail with EEXIST when a spilled user.* copy exists"
        );
        let both_flags = XattrFlags::CREATE | XattrFlags::REPLACE;
        assert_eq!(
            set_xattr(&ns, fd.as_fd(), b"user.spilled", b"dup", both_flags),
            Err(Errno::EXIST),
            "XATTR_CREATE | XATTR_REPLACE must fail with EEXIST when a spilled user.* copy exists"
        );
        assert_eq!(
            get_xattr(&ns, fd.as_fd(), b"user.spilled", 32, 32),
            Ok(b"old-spill".to_vec())
        );

        set_xattr(
            &ns,
            fd.as_fd(),
            b"user.spilled",
            b"replaced",
            XattrFlags::REPLACE,
        )?;
        assert_eq!(
            get_xattr(&ns, fd.as_fd(), b"user.spilled", 32, 32),
            Ok(b"replaced".to_vec())
        );
        assert_eq!(
            set_xattr(&ns, fd.as_fd(), b"user.spilled", b"dup", both_flags),
            Err(Errno::EXIST),
            "XATTR_CREATE | XATTR_REPLACE must fail with EEXIST when a native user.* xattr exists"
        );
        assert_eq!(
            ns.metadata().get_xattr(&target, b"user.spilled")?,
            None,
            "native write clears stale spilled copy"
        );

        ns.metadata()
            .set_xattr(&target, b"user.spilled", b"zombie")?;
        remove_xattr(&ns, fd.as_fd(), b"user.spilled")?;
        assert_eq!(ns.metadata().get_xattr(&target, b"user.spilled")?, None);
        assert_eq!(
            size_xattr(&ns, fd.as_fd(), b"user.spilled"),
            Err(Errno::NODATA)
        );

        assert_eq!(
            set_xattr(&ns, fd.as_fd(), b"user.absent", b"v", XattrFlags::REPLACE),
            Err(Errno::NODATA)
        );
        assert_eq!(
            set_xattr(&ns, fd.as_fd(), b"user.absent", b"v", both_flags),
            Err(Errno::NODATA)
        );
        assert_eq!(
            set_xattr(&ns, fd.as_fd(), b"trusted.both", b"v", both_flags),
            Err(Errno::NODATA)
        );
        set_xattr(&ns, fd.as_fd(), b"trusted.both", b"v1", XattrFlags::CREATE)?;
        assert_eq!(
            set_xattr(&ns, fd.as_fd(), b"trusted.both", b"v2", both_flags),
            Err(Errno::EXIST)
        );
        assert_eq!(
            get_xattr(&ns, fd.as_fd(), b"trusted.both", 32, 32),
            Ok(b"v1".to_vec())
        );
        Ok(())
    }
}
