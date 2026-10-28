//! Reading inotify events, for the watches of the voidport clients.

#![forbid(unsafe_code)]

mod socket_file;

pub use socket_file::{SocketWatch, SocketWatchError};

/// Room for one inotify event with the longest name Linux allows (`NAME_MAX`,
/// 255, `include/uapi/linux/limits.h`, checked 2026-10-28), after the bytes
/// that [`rustix::fs::inotify::Reader`] skips to align it.
pub const EVENT_ROOM: usize =
    size_of::<libc::inotify_event>() + 255 + 1 + align_of::<libc::inotify_event>();
