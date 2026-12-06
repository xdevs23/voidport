//! Compiled by `build.rs` as well, so it cannot use the library. The name of
//! the hidden guardian command, which it shares with the library, comes from
//! the defaults module, which `build.rs` compiles too.

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::defaults;

/// The voidport guest client: mounts a namespace through the voidport kernel
/// module or over FUSE.
#[derive(Debug, Parser)]
#[command(name = "voidport", version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Mount a namespace.
    ///
    /// When the voidport kernel module is loaded and this process may mount,
    /// TCP, unix, and virtio URLs mount through the kernel module and return
    /// immediately. Otherwise (and for vsock URLs), the FUSE client mounts it
    /// and runs until unmounted. Virtio URLs always require the kernel module
    /// and fail without it or without mount privileges. `mount -t voidport URL
    /// DIR` and fstab entries of type voidport take the same URL through
    /// mount.voidport.
    Mount {
        /// `voidport://host:port/@namespace[/subpath]`,
        /// `voidport+unix://<percent-encoded socket path>/@namespace[/subpath]`,
        /// `voidport+vsock://cid:port/@namespace[/subpath]` (host is cid 2), or
        /// `voidport+virtio://<tag>/@namespace[/subpath]` (device tag starting
        /// with `voidport-`).
        url: String,
        /// Where to mount it.
        mountpoint: PathBuf,
        /// Let users other than the mounting one reach the mount. A mount
        /// through the kernel module is reachable by every user already.
        #[arg(long)]
        allow_other: bool,
        /// Have the kernel refuse write-class operations as well, in addition
        /// to the server's own share modes.
        #[arg(long)]
        read_only: bool,
        /// Do not ask the kernel to release this mountpoint if the client is
        /// killed. Auto-unmount is opportunistic anyway: it needs the
        /// fusermount helper and --allow-other, and the mount logs which way it
        /// went. A mount through the kernel module remains until it is
        /// unmounted, whichever way the command ends.
        #[arg(long)]
        no_auto_unmount: bool,
        /// Show no setuid or setgid bits on this mount, and refuse a chmod that
        /// would set one. Stronger than the classic nosuid, which honors
        /// nothing but still shows the bits: this masks them, so nothing on
        /// this mount can read that a file carries one. Recorded bits are
        /// untouched: other mounts of the same namespace still show them, and
        /// a chmod through this mount cannot clear them.
        #[arg(long)]
        no_privileged_bits: bool,
        /// Read and write file data past the page cache of this guest, so
        /// guests that read the same host file no longer each have a copy of
        /// it. Reads and writes go to the server, which costs re-read
        /// throughput. Only a mapping of a file still uses the page cache, and
        /// it works as on a mount without the option. Over FUSE a splice, a
        /// sendfile and a readahead hint use the page cache too, and the pages
        /// of a file are dropped once no descriptor or mapping of the file is
        /// left open. On a mount over FUSE, each new mapping of a file drops
        /// the cached pages of that file for every process. A guest kernel
        /// that cannot map such a file (before Linux 6.6) keeps the option
        /// off, and the mount logs a warning.
        #[arg(long)]
        direct_io: bool,
        /// Mount a tree that nothing changes while it is mounted, such as a
        /// store of build outputs or the lower layer of an overlay. The server
        /// accepts it only where every rule at and beneath the mounted path is
        /// immutable, and ends the session when such a rule changes. The guest
        /// keeps every name, attribute and extended attribute it read without
        /// asking again, and the mount is read-only. Needs the kernel module.
        #[arg(long)]
        immutable: bool,
    },
    /// Unmount a voidport mountpoint, made through the kernel module or over
    /// FUSE. A busy mountpoint remains mounted.
    Umount {
        /// The mountpoint.
        mountpoint: PathBuf,
    },
    /// Print what the namespace shares, and keep printing as it changes.
    ///
    /// One JSON object per line on stdout, flushed as it is written, so a shell
    /// pipeline can mount and unmount from it. Diagnostics go to
    /// stderr. The stream starts with a full snapshot and follows it with
    /// changes, so a consumer reconciles instead of replaying; a reconnect
    /// brackets the outage and resumes with a fresh snapshot.
    Subscribe {
        /// `voidport://host:port/@namespace[/subpath]`,
        /// `voidport+unix://<percent-encoded socket path>/@namespace[/subpath]`,
        /// or `voidport+vsock://cid:port/@namespace[/subpath]` (host is cid 2).
        /// Virtio URLs cannot be subscribed to; use a socket URL for the same
        /// server alongside virtio mounts.
        url: String,
    },
    /// Runs the guardian of a mount, which `voidport mount` starts with its
    /// end of a socket pair as standard input.
    #[command(name = defaults::GUARDIAN_COMMAND, hide = true)]
    Guardian,
}
