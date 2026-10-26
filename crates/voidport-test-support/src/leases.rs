use std::fs::{self, File};
use std::os::fd::AsFd as _;
use std::path::Path;

use voidportd::host::lease;

/// Whether the filesystem of `directory` grants a read lease, asked on a probe
/// file written there and removed again.
///
/// # Panics
///
/// Panics where the probe file cannot be written, opened or removed.
#[must_use]
pub fn grants_leases(directory: &Path) -> bool {
    let probe = directory.join("lease-probe");
    fs::write(&probe, b"probe").expect("writable");
    let file = File::open(&probe).expect("readable");
    let granted = lease::take(file.as_fd(), lease::Kind::Read, rustix::thread::gettid()).is_ok();
    if granted {
        lease::give_up(file.as_fd());
    }
    drop(file);
    fs::remove_file(&probe).expect("removable");
    granted
}
