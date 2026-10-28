#![forbid(unsafe_code)]

mod control;
mod leases;
mod loop_mount;
mod readiness;
mod reported;
mod server;
pub mod tui;
mod wait;
mod watch;

pub use control::ControlClient;
pub use leases::grants_leases;
pub use loop_mount::{ImageFilesystem, LoopMount, run, stdout_of};
pub use readiness::{ReadinessSocket, Startup};
pub use reported::{bound_vsock_port, vsock_port};
pub use server::{
    RunningServer, daemon_config, descriptor_flags, invoking_environment, open_descriptors,
};
pub use voidport_test_host::{
    KilledOnDrop, Pidfd, TempDir, children_of, cleanup_failed, create_directory, is_in_temp_dir,
    kill_and_reap, kill_with_children, only_child, remove_directory, scratch_root, test_name,
    vsock,
};
pub use voidportd::daemon::DaemonConfig;
pub use wait::{readable, until};
pub use watch::{DirectoryEvent, DirectoryWatch};
