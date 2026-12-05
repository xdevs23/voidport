#![forbid(unsafe_code)]
#![no_std]

use linux_raw_sys::general as uapi;
use voidport_proto::limits::Limits;

pub const LIMITS: Limits = Limits {
    name_max: uapi::NAME_MAX,
    path_max: uapi::PATH_MAX,
    xattr_name_max: uapi::XATTR_NAME_MAX,
    xattr_size_max: uapi::XATTR_SIZE_MAX,
    xattr_list_max: uapi::XATTR_LIST_MAX,
};
