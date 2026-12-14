// SPDX-License-Identifier: GPL-3.0-only

#![forbid(unsafe_code)]

mod appearance;
pub mod eventfd;
mod reconnect;

pub use appearance::{AppearanceWatch, AppearanceWatchError};
pub use reconnect::{DrawnPause, ReconnectError, ReconnectWait, WaitError, WaitStep, Woken};

pub const EVENT_ROOM: usize =
    size_of::<libc::inotify_event>() + 255 + 1 + align_of::<libc::inotify_event>();
