use std::error::Error;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Output;

use voidport_spawn::{Program, SpawnError, Stream};

use crate::{TempDir, cleanup_failed};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageFilesystem {
    Ext4,
    Btrfs,
}

impl ImageFilesystem {
    /// Every filesystem a policy test runs on: ext4 and btrfs differ in
    /// `O_DIRECT` alignment, extended attribute sizes and inode reuse.
    pub const ALL: [Self; 2] = [Self::Ext4, Self::Btrfs];

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Ext4 => "ext4",
            Self::Btrfs => "btrfs",
        }
    }

    /// `mkfs.btrfs` refuses a device below the minimum of its default
    /// profiles, 109 MiB in btrfs-progs 6, and ext4 formats a smaller image.
    fn image_mib(self) -> u64 {
        match self {
            Self::Ext4 => 64,
            Self::Btrfs => 256,
        }
    }

    fn formatter(self) -> &'static str {
        match self {
            Self::Ext4 => "mkfs.ext4",
            Self::Btrfs => "mkfs.btrfs",
        }
    }

    fn format(self, image: &str) -> Result<(), LoopMountUnavailable> {
        let program = self.formatter();
        let arguments = match self {
            Self::Ext4 => ["-q", "-F", image],
            Self::Btrfs => ["-f", "--nodiscard", image],
        };
        match output_of(program, &arguments) {
            Ok(output) => {
                check_success(program, &arguments, &output);
                Ok(())
            }
            Err(SpawnError::Program(error)) if error.kind() == io::ErrorKind::NotFound => {
                Err(LoopMountUnavailable::FormatterMissing { program, error })
            }
            Err(error) => unavailable(program, &error),
        }
    }
}

/// Why this environment cannot loop-mount an image, as an unprivileged build
/// sandbox cannot. Every other failure of [`LoopMount::create`] panics.
#[derive(Debug)]
pub enum LoopMountUnavailable {
    NotRoot,
    LoopControlUnusable(io::Error),
    FormatterMissing {
        program: &'static str,
        error: io::Error,
    },
}

impl fmt::Display for LoopMountUnavailable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRoot => formatter.write_str("not root, so nothing can be mounted"),
            Self::LoopControlUnusable(_) => formatter.write_str("/dev/loop-control is unusable"),
            Self::FormatterMissing { program, .. } => write!(formatter, "{program} is missing"),
        }
    }
}

impl Error for LoopMountUnavailable {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::NotRoot => None,
            Self::LoopControlUnusable(error) | Self::FormatterMissing { error, .. } => Some(error),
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
    /// Returns why this environment cannot loop-mount an image: the process is
    /// not root, `/dev/loop-control` does not open, or the formatter of the
    /// filesystem is not installed.
    ///
    /// # Panics
    ///
    /// Panics on every other failure, so a broken step is never reported as an
    /// environment without loop devices.
    pub fn create(filesystem: ImageFilesystem, label: &str) -> Result<Self, LoopMountUnavailable> {
        if !rustix::process::geteuid().is_root() {
            return Err(LoopMountUnavailable::NotRoot);
        }
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/loop-control")
            .map(drop)
            .map_err(LoopMountUnavailable::LoopControlUnusable)?;
        let directory = TempDir::new(label);
        let image = directory.join("image.bin");
        fs::File::create(&image)
            .and_then(|file| file.set_len(filesystem.image_mib() * 1024 * 1024))
            .expect("the image is creatable");
        let image = image.display().to_string();
        filesystem.format(&image)?;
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

    /// `None` where this environment cannot loop-mount an image, after a line
    /// on stderr that names the check `label` left undone on `filesystem`.
    ///
    /// # Panics
    ///
    /// Panics where [`LoopMount::create`] does.
    #[must_use]
    pub fn create_or_skip(filesystem: ImageFilesystem, label: &str) -> Option<Self> {
        let kind = filesystem.name();
        Self::create(filesystem, &format!("{label}-{kind}"))
            .inspect_err(|reason| {
                let cause = reason
                    .source()
                    .map_or_else(String::new, |cause| format!(" ({cause})"));
                eprintln!("skipping {label} on {kind}: {reason}{cause}; {kind} was not checked");
            })
            .ok()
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

/// Runs `check` on a fresh image of every filesystem of
/// [`ImageFilesystem::ALL`]. The image is unmounted after `check` returns, so
/// everything `check` started on it, such as a server grafting it, ends inside
/// `check`.
///
/// # Panics
///
/// Panics where [`LoopMount::create`] does, or where `check` does.
pub fn for_each_filesystem(label: &str, mut check: impl FnMut(ImageFilesystem, &LoopMount)) {
    for filesystem in ImageFilesystem::ALL {
        if let Some(image) = LoopMount::create_or_skip(filesystem, label) {
            check(filesystem, &image);
        }
    }
}

fn output_of(program: &str, arguments: &[&str]) -> Result<Output, SpawnError> {
    Program::new(program)
        .args(arguments)
        .stderr(Stream::Piped)
        .spawn()
        .and_then(|child| child.wait_with_output().map_err(SpawnError::Wait))
}

/// # Panics
///
/// Panics where the program cannot be started or exits unsuccessfully.
pub fn run(program: &str, arguments: &[&str]) {
    match output_of(program, arguments) {
        Ok(output) => check_success(program, arguments, &output),
        Err(error) => unavailable(program, &error),
    }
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
