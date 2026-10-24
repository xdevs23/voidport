// SPDX-License-Identifier: GPL-2.0

/// A random number from the random source of the kernel.
pub(crate) fn seed() -> u64 {
    // SAFETY: a call into the random source of the kernel, which needs no
    // context.
    unsafe { kernel::bindings::get_random_u64() }
}
