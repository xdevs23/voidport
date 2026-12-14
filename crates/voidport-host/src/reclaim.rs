// SPDX-License-Identifier: AGPL-3.0-only

#[cfg(target_env = "gnu")]
#[must_use]
pub fn trim_heap() -> bool {
    // SAFETY: glibc `malloc_trim(0)` is thread-safe and receives only an integer pad argument.
    let returned = unsafe { libc::malloc_trim(0) } == 1;
    tracing::debug!(returned, "trimmed glibc allocator heap");
    returned
}

#[cfg(not(target_env = "gnu"))]
#[must_use]
pub const fn trim_heap() -> bool {
    false
}
