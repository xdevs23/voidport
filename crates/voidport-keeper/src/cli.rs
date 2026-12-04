use std::num::NonZeroU32;
use std::path::PathBuf;

/// Connects the voidport device of a virtual machine to voidportd across
/// restarts of voidportd.
//
// The fields are public because the build script compiles this module too and
// reads none of them.
#[derive(Debug, clap::Parser)]
#[command(name = "voidport-keeper", version, about)]
pub struct Args {
    /// The socket QEMU connects to: the path of the `-chardev socket` used by
    /// the `vhost-user-fs-pci` device of the machine. It is created readable
    /// and writable only by the current user. An abandoned socket is replaced;
    /// any other entry at the path (including symlinks) is left untouched and
    /// startup fails. An exclusive lock on `PATH.lock` prevents a second keeper
    /// from binding the same path.
    #[arg(long, value_name = "PATH")]
    pub vm: PathBuf,
    /// The vhost-user listener of voidportd, as added by `voidport-ctl
    /// listener add --vhost-user PATH`.
    #[arg(long, value_name = "PATH")]
    pub server: PathBuf,
    /// Virtio-fs device tag served in virtio config space (for QEMU devices
    /// that query config space from the backend, such as
    /// `vhost-user-test-device-pci`).
    #[arg(long, value_name = "TAG")]
    pub tag: Option<String>,
    /// Request queue count advertised in virtio config space alongside `--tag`
    /// (defaults to 1).
    #[arg(long, value_name = "N", requires = "tag")]
    pub queues: Option<NonZeroU32>,
    /// DAX shared-memory window size in bytes (must be a non-zero multiple of
    /// the host page size).
    #[arg(long, value_name = "BYTES")]
    pub dax_window: Option<u64>,
}
