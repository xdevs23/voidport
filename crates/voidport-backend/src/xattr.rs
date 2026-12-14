// SPDX-License-Identifier: AGPL-3.0-only

pub const USER_PREFIX: &[u8] = b"user.";
pub const USER_VOIDPORT_PREFIX: &[u8] = b"user.voidport.";
pub const USER_VOIDPORT_META: &[u8] = b"user.voidport.meta";
pub const USER_VOIDPORT_MODE: &[u8] = b"user.voidport.mode";
pub const TRUSTED_PREFIX: &[u8] = b"trusted.";
pub const SECURITY_PREFIX: &[u8] = b"security.";
pub const POSIX_ACL_ACCESS: &[u8] = b"system.posix_acl_access";
pub const POSIX_ACL_DEFAULT: &[u8] = b"system.posix_acl_default";

#[must_use]
pub fn is_internal_xattr(name: &[u8]) -> bool {
    name.starts_with(USER_VOIDPORT_PREFIX)
}

#[must_use]
pub fn is_user_xattr(name: &[u8]) -> bool {
    name.starts_with(USER_PREFIX)
}

#[must_use]
pub fn is_host_unsafe_xattr(name: &[u8]) -> bool {
    name.starts_with(TRUSTED_PREFIX) || name.starts_with(SECURITY_PREFIX)
}

#[must_use]
pub fn is_posix_acl(name: &[u8]) -> bool {
    matches!(name, POSIX_ACL_ACCESS | POSIX_ACL_DEFAULT)
}
