use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Output;

use voidport_spawn::{Program, SpawnError, Stream};

use crate::{TempDir, cleanup_failed};

#[derive(Clone, Copy, Debug)]
pub enum ImageFilesystem {
    Ext4,
    Btrfs,
}

impl ImageFilesystem {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Ext4 => "ext4",
            Self::Btrfs => "btrfs",
        }
    }

    fn format(self, image: &str) {
        match self {
            Self::Ext4 => run("mkfs.ext4", &["-q", "-F", image]),
            Self::Btrfs => run("mkfs.btrfs", &["-f", "--nodiscard", image]),
        }
    }
}

/// The image lives in a scratch directory of its own, so removing the
/// directory of a fixture never recurses into the mounted filesystem.
#[derive(Debug)]
pub struct LoopMount {
    /// `None` after a failed unmount, where removing it would recurse into the
    /// filesystem that is still mounted.
    directory: Option<TempDir>,
    mountpoint: PathBuf,
}

impl LoopMount {
    /// # Errors
    ///
    /// Returns why `/dev/loop-control` does not open, so no loop device can
    /// hold the image.
    ///
    /// # Panics
    ///
    /// Panics on the failure of every later step, so a missing tool is never
    /// reported as a missing loop device.
    pub fn create(filesystem: ImageFilesystem, label: &str, mib: u64) -> io::Result<Self> {
        drop(
            fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/loop-control")?,
        );
        let directory = TempDir::new(label);
        let image = directory.join("image.bin");
        fs::File::create(&image)
            .and_then(|file| file.set_len(mib * 1024 * 1024))
            .expect("the image is creatable");
        let image = image.display().to_string();
        filesystem.format(&image);
        let mountpoint = directory.directory("mnt");
        // Named, because mount would otherwise read the filesystem type from
        // the udev database. The udev entry can still show the image attached
        // before.
        run(
            "mount",
            &[
                "-t",
                filesystem.name(),
                "-o",
                "loop",
                &image,
                &mountpoint.display().to_string(),
            ],
        );
        Ok(Self {
            directory: Some(directory),
            mountpoint,
        })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.mountpoint
    }
}

impl Drop for LoopMount {
    /// Every user of the filesystem is dropped before it, so a mount that is
    /// still busy fails the test.
    fn drop(&mut self) {
        let status = Program::new("umount")
            .arg(&self.mountpoint)
            .stderr(Stream::Inherit)
            .status();
        match status {
            Ok(status) if status.success() => {}
            other => {
                std::mem::forget(self.directory.take());
                cleanup_failed(format_args!(
                    "{} is still mounted: {other:?}; its directory is kept so that no \
                     removal recurses into the mounted filesystem",
                    self.mountpoint.display()
                ));
            }
        }
    }
}

/// # Panics
///
/// Panics where the program cannot be started or exits unsuccessfully.
pub fn run(program: &str, arguments: &[&str]) {
    let output = Program::new(program)
        .args(arguments)
        .stderr(Stream::Piped)
        .spawn()
        .and_then(|child| child.wait_with_output().map_err(SpawnError::Wait))
        .unwrap_or_else(|error| unavailable(program, &error));
    check_success(program, arguments, &output);
}

/// Returns what the program wrote to its standard output.
///
/// # Panics
///
/// Panics where the program cannot be started or exits unsuccessfully.
#[must_use]
pub fn stdout_of(program: &str, arguments: &[&str]) -> String {
    let output = Program::new(program)
        .args(arguments)
        .output()
        .unwrap_or_else(|error| unavailable(program, &error));
    check_success(program, arguments, &output);
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn check_success(program: &str, arguments: &[&str], output: &Output) {
    assert!(
        output.status.success(),
        "{program} {arguments:?} failed ({}):\n{}{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn unavailable(program: &str, error: &SpawnError) -> ! {
    panic!(
        "{program} could not be run ({error:?}); the development shell \
         (`./check`, or `nix develop`) provides the tools this test needs"
    )
}
