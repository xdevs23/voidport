// SPDX-License-Identifier: GPL-2.0

#[cfg(voidport_const_idmap)]
pub(crate) type Idmap = *const kernel::bindings::mnt_idmap;
#[cfg(not(voidport_const_idmap))]
pub(crate) type Idmap = *mut kernel::bindings::mnt_idmap;
