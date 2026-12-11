// SPDX-License-Identifier: GPL-2.0

#![no_std]

use kernel::bindings::*;

include!(env!("VOIDPORT_VFS_BINDINGS"));

// SAFETY: these records contain only integers, nullable pointers and nullable
// callbacks, all of which permit an all-zero representation.
unsafe impl pin_init::Zeroable for fs_parameter_spec {}
// SAFETY: every operations field is a nullable function pointer.
unsafe impl pin_init::Zeroable for fs_context_operations {}
// SAFETY: parser output is a boolean plus a union of integer representations.
unsafe impl pin_init::Zeroable for fs_parse_result {}
// SAFETY: every field is a nullable string, an integer or a nullable callback.
unsafe impl pin_init::Zeroable for xattr_handler {}
