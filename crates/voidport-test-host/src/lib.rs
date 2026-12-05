#![forbid(unsafe_code)]

mod alone;
mod cleanup;
mod process;
mod readiness;
mod scratch;
pub mod tcp;
mod test_name;
pub mod vsock;
mod wait;

pub use alone::{alone, alone_on_a_runtime};
pub use cleanup::cleanup_failed;
pub use process::{
    KilledOnDrop, Pidfd, children_of, kill_and_reap, kill_with_children, only_child,
    try_kill_with_children,
};
pub use readiness::{ReadinessSocket, Startup};
pub use scratch::{TempDir, create_directory, is_in_temp_dir, remove_directory, scratch_root};
#[doc(hidden)]
pub use test_name::test_name_in;
pub use wait::{readable, recv_unless, until, until_or_ended};
