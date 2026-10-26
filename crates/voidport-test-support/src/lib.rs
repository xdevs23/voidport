#![forbid(unsafe_code)]

mod cleanup;
mod control;
mod leases;
mod loop_mount;
mod readiness;
mod reported;
mod server;
pub mod tui;
mod wait;

pub use cleanup::cleanup_failed;
pub use control::ControlClient;
pub use leases::grants_leases;
pub use loop_mount::{ImageFilesystem, LoopMount, run};
pub use readiness::{ReadinessSocket, Startup};
pub use reported::{bound_vsock_port, vsock_port};
pub use server::{
    RunningServer, daemon_config, descriptor_flags, invoking_environment, open_descriptors,
};
pub use voidport_test_host::{
    Scratch, create_directory, remove_directory, scratch_root, test_name, vsock,
};
pub use voidportd::daemon::DaemonConfig;
pub use wait::{readable, until};
