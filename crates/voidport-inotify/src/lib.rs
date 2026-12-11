#![forbid(unsafe_code)]

mod socket_file;

pub use socket_file::{SocketWatch, SocketWatchError};

pub const EVENT_ROOM: usize =
    size_of::<libc::inotify_event>() + 255 + 1 + align_of::<libc::inotify_event>();
