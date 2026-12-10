// SPDX-License-Identifier: AGPL-3.0-only

#[cfg(target_env = "gnu")]
fn arena_limit() -> Option<libc::c_int> {
    let cpus = std::thread::available_parallelism().ok()?.get();
    Some(libc::c_int::try_from(cpus).unwrap_or(libc::c_int::MAX))
}

#[cfg(target_env = "gnu")]
fn threads_started() -> std::io::Result<bool> {
    Ok(std::fs::read_dir("/proc/self/task")?.count() > 1)
}

#[cfg(target_env = "gnu")]
pub fn confine_arenas() {
    match threads_started() {
        Ok(false) => {}
        Ok(true) => tracing::warn!(
            "arena bound requested after additional threads started and may not apply"
        ),
        Err(error) => tracing::warn!(
            %error,
            "cannot count process threads; arena bound may come too late"
        ),
    }
    let Some(arenas) = arena_limit() else {
        tracing::warn!("cannot query available parallelism; leaving glibc arena limit at default");
        return;
    };
    // SAFETY: glibc `mallopt(M_ARENA_MAX, arenas)` is thread-safe and receives only integer values.
    let accepted = unsafe { libc::mallopt(libc::M_ARENA_MAX, arenas) };
    if accepted == 0 {
        tracing::warn!(
            "glibc mallopt did not accept arena bound; freed memory may not return to the OS"
        );
        return;
    }
    tracing::debug!(arenas, "confined glibc allocator arenas");
}

#[cfg(target_env = "gnu")]
#[must_use]
pub fn trim_heap() -> bool {
    // SAFETY: glibc `malloc_trim(0)` is thread-safe and receives only an integer pad argument.
    let returned = unsafe { libc::malloc_trim(0) } == 1;
    tracing::debug!(returned, "trimmed glibc allocator heap");
    returned
}

#[cfg(not(target_env = "gnu"))]
pub fn confine_arenas() {}

#[cfg(not(target_env = "gnu"))]
#[must_use]
pub const fn trim_heap() -> bool {
    false
}
