// SPDX-License-Identifier: AGPL-3.0-only

#[cfg(target_env = "gnu")]
use std::os::unix::ffi::OsStrExt;

#[cfg(target_env = "gnu")]
fn parse_positive_arena_bound(raw: &[u8]) -> Option<usize> {
    let text = std::str::from_utf8(raw).ok()?;
    let value = if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        usize::from_str_radix(hex, 16).ok()?
    } else {
        text.parse::<usize>().ok()?
    };
    (value > 0).then_some(value)
}

#[cfg(target_env = "gnu")]
fn env_arena_max(glibc_tunables: Option<&[u8]>, malloc_arena_max: Option<&[u8]>) -> Option<usize> {
    if let Some(tunables) = glibc_tunables {
        let mut found = None;
        for entry in tunables.split(|&b| b == b':') {
            if let Some(val) = entry.strip_prefix(b"glibc.malloc.arena_max=") {
                found = parse_positive_arena_bound(val);
            }
        }
        if found.is_some() {
            return found;
        }
    }
    malloc_arena_max.and_then(parse_positive_arena_bound)
}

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
    let tunables = std::env::var_os("GLIBC_TUNABLES");
    let legacy = std::env::var_os("MALLOC_ARENA_MAX");
    if let Some(arenas) = env_arena_max(
        tunables.as_deref().map(OsStrExt::as_bytes),
        legacy.as_deref().map(OsStrExt::as_bytes),
    ) {
        tracing::debug!(arenas, "respecting environment glibc arena bound");
        return;
    }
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

#[cfg(test)]
mod tests {
    #[cfg(target_env = "gnu")]
    #[test]
    fn env_arena_max_detects_glibc_tunables_and_legacy_override() {
        use super::env_arena_max;

        assert_eq!(env_arena_max(None, None), None);
        assert_eq!(
            env_arena_max(Some(b"glibc.malloc.arena_max=2"), None),
            Some(2)
        );
        assert_eq!(
            env_arena_max(
                Some(b"glibc.malloc.mmap_threshold=131072:glibc.malloc.arena_max=4:foo=1"),
                None
            ),
            Some(4)
        );
        assert_eq!(
            env_arena_max(
                Some(b"glibc.malloc.arena_max=2:glibc.malloc.arena_max=6"),
                None
            ),
            Some(6)
        );
        assert_eq!(
            env_arena_max(Some(b"glibc.malloc.arena_max=0"), Some(b"3")),
            Some(3)
        );
        assert_eq!(env_arena_max(None, Some(b"2")), Some(2));
        assert_eq!(env_arena_max(None, Some(b"0")), None);
        assert_eq!(env_arena_max(None, Some(b"invalid")), None);
        assert_eq!(
            env_arena_max(Some(b"glibc.malloc.arena_max=0x2"), None),
            Some(2)
        );
        assert_eq!(
            env_arena_max(Some(b"glibc.malloc.arena_max=0X10"), None),
            Some(16)
        );
        assert_eq!(
            env_arena_max(Some(b"glibc.malloc.arena_max=0x0"), Some(b"3")),
            Some(3)
        );
        assert_eq!(
            env_arena_max(Some(b"glibc.malloc.arena_max=0x"), None),
            None
        );
        assert_eq!(
            env_arena_max(Some(b"glibc.malloc.arena_max=0x+2"), None),
            None
        );
    }
}
