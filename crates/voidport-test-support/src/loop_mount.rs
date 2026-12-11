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
    pub const ALL: [Self; 2] = [Self::Ext4, Self::Btrfs];

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Ext4 => "ext4",
            Self::Btrfs => "btrfs",
        }
    }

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

#[derive(Debug)]
pub struct LoopMount {
    directory: Option<TempDir>,
    mountpoint: PathBuf,
}

impl LoopMount {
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

pub fn run(program: &str, arguments: &[&str]) {
    match output_of(program, arguments) {
        Ok(output) => check_success(program, arguments, &output),
        Err(error) => unavailable(program, &error),
    }
}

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
