#![forbid(unsafe_code)]

mod control;
mod direct_io;
mod leases;
mod loop_mount;
mod parked;
mod reported;
mod server;
pub mod tui;
mod wait;
mod watch;

pub use control::ControlClient;
pub use direct_io::{AlignedBuffer, DirectIoAlignment, open_direct, serves_direct_io};
pub use leases::grants_leases;
pub use loop_mount::{
    ImageFilesystem, LoopMount, LoopMountUnavailable, for_each_filesystem, run, stdout_of,
};
pub use parked::until_parked;
pub use reported::{bound_vsock_port, vsock_port};
pub use server::{
    RunningServer, daemon_config, descriptor_flags, invoking_environment, open_descriptors,
};
pub use voidport_test_host::{
    KilledOnDrop, Pidfd, ReadinessSocket, Startup, TempDir, children_of, cleanup_failed,
    create_directory, is_in_temp_dir, kill_and_reap, kill_with_children, only_child, recv_unless,
    remove_directory, scratch_root, test_name, until, vsock,
};
pub use voidportd::daemon::DaemonConfig;
pub use wait::readable;
pub use watch::{DirectoryEvent, DirectoryWatch};
