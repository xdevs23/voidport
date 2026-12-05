use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use procfs::process::{MountInfo, Process};
use rustix::fs::Dev;
use rustix::io::retry_on_intr;
use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, kill_process, waitid};
use rustix::thread::CapabilitySet;
use voidport_spawn::{Program, Stream};
use voidport_test_support::is_in_temp_dir;

use crate::KilledOnDrop;
use crate::mount_table::ReachableMounts;
use crate::own_namespace::started_in_namespace;

const STOP_BEFORE_PROGRAM: &str = r#"kill -STOP "$$"; exec "$@""#;

const COPY_STOPPED: [&str; 7] = [
    "--mount",
    "--propagation",
    "private",
    "sh",
    "-c",
    STOP_BEFORE_PROGRAM,
    "sh",
];

/// The copy has a mount of every filesystem mounted at that moment, and the
/// kernel does not end a FUSE connection while any mount of it exists, so the
/// mounts of other tests that a path resolves to are detached in the copy
/// before `program` starts. A hidden mount of another test stays, because no
/// path resolves to it. The mounts below `kept` are not detached.
///
/// # Panics
///
/// Panics where `unshare` does not run, does not stop before the program or
/// does not copy the mount namespace, or where the copy cannot be continued.
#[must_use]
pub fn spawn_in_copy(program: Program<'_>, kept: &[&Path]) -> KilledOnDrop {
    spawn_in_copy_of(program, None, |copy| detach_other_tests(copy, kept))
}

/// Starts `program` in a copy of the namespace at `namespace`, or of the
/// namespace of the test, and runs `while_stopped` in between.
fn spawn_in_copy_of(
    program: Program<'_>,
    namespace: Option<&Path>,
    while_stopped: impl FnOnce(Pid),
) -> KilledOnDrop {
    let mut program = program.run_through("unshare", COPY_STOPPED);
    if let Some(namespace) = namespace {
        let mut entered = OsString::from("--mount=");
        entered.push(namespace);
        program = program.run_through("nsenter", [entered]);
    }
    let copy = KilledOnDrop::new(program.spawn().expect("the copy starts"));
    let pid = Pid::from_child(&copy.child);
    let options = WaitIdOptions::STOPPED | WaitIdOptions::EXITED | WaitIdOptions::NOWAIT;
    let status = retry_on_intr(|| waitid(WaitId::Pid(pid), options))
        .expect("the copy can be waited for")
        .expect("a wait without NOHANG returns a status");
    assert!(
        status.stopped(),
        "the copy ended before it stopped itself, with {status:?}"
    );
    while_stopped(pid);
    kill_process(pid, Signal::CONT).expect("the copy continues");
    copy
}

fn detach_other_tests(copy: Pid, kept: &[&Path]) {
    let table = mounts_of(copy);
    let detached = mounts_to_detach(&table, kept);
    if detached.is_empty() {
        return;
    }
    // Without `--no-canonicalize`, `umount` looks the mountpoint up, which
    // waits on a FUSE server that does not answer. `umount` fails on a mount
    // removed from the copy by the kernel meanwhile, because another test
    // removed its mountpoint, so only the mounts left afterwards count.
    let unmounted = Program::new("nsenter")
        .arg(format!("--target={copy}"))
        .args(["--mount", "umount", "--lazy", "--no-canonicalize", "--"])
        .args(detached.iter().map(|mounted| &mounted.mount_point))
        .output()
        .expect("nsenter runs");
    let remaining: HashSet<i32> = mounts_of(copy)
        .iter()
        .map(|mounted| mounted.mnt_id)
        .collect();
    let left: Vec<&Path> = detached
        .iter()
        .filter(|mounted| remaining.contains(&mounted.mnt_id))
        .map(|mounted| mounted.mount_point.as_path())
        .collect();
    assert!(
        left.is_empty(),
        "umount left {left:?} in the copy ({}): {}",
        unmounted.status,
        String::from_utf8_lossy(&unmounted.stderr)
    );
}

fn mounts_of(process: Pid) -> Vec<MountInfo> {
    Process::new(process.as_raw_nonzero().get())
        .and_then(|process| process.mountinfo())
        .expect("the mounts of the copy are readable")
        .0
}

fn device(mounted: &MountInfo) -> Dev {
    let (major, minor) = mounted
        .majmin
        .split_once(':')
        .and_then(|(major, minor)| Some((major.parse().ok()?, minor.parse().ok()?)))
        .unwrap_or_else(|| panic!("the device {} is not major:minor", mounted.majmin));
    rustix::fs::makedev(major, minor)
}

/// A hidden mount is left out. Such a mount exists when a test runs in a
/// namespace copied from one with test mounts in `/tmp`, and then mounts a
/// scratch filesystem on `/tmp`. The namespace of the test has the same
/// hidden mount, so the connection of that mount remains open whether or not
/// the copy detaches it.
fn mounts_to_detach<'table>(table: &'table [MountInfo], kept: &[&Path]) -> Vec<&'table MountInfo> {
    let reachable = ReachableMounts::of(table);
    table
        .iter()
        .filter(|mounted| {
            is_in_temp_dir(&mounted.mount_point)
                && !kept
                    .iter()
                    .any(|directory| mounted.mount_point.starts_with(directory))
                && reachable.contains(mounted)
        })
        .collect()
}

/// An unmount in the test process does not affect the copy. A copy made by
/// [`Self::start`] has every filesystem mounted below `kept` until it ends. A
/// copy made by [`Self::start_of_started_in_namespace`] copies the namespace
/// the test binary started in, as a process outside the test binary does, and
/// has no mount of the test.
#[derive(Debug)]
pub struct NamespaceCopy {
    process: KilledOnDrop,
}

impl NamespaceCopy {
    /// # Panics
    ///
    /// Panics where the test lacks `CAP_SYS_ADMIN` or the copy cannot be
    /// started.
    #[must_use]
    pub fn start(kept: &[&Path]) -> Self {
        Self::start_with(|cat| spawn_in_copy(cat, kept))
    }

    /// # Panics
    ///
    /// Panics where the test lacks `CAP_SYS_ADMIN`, the test binary did not
    /// move into a mount namespace of its own, or the copy cannot be started.
    #[must_use]
    pub fn start_of_started_in_namespace() -> Self {
        Self::start_with(|cat| spawn_in_copy_of(cat, Some(started_in_namespace()), |_| {}))
    }

    fn start_with(spawn: impl FnOnce(Program<'_>) -> KilledOnDrop) -> Self {
        let capabilities =
            rustix::thread::capabilities(None).expect("the capabilities of the test are readable");
        assert!(
            capabilities.effective.contains(CapabilitySet::SYS_ADMIN),
            "copying the mount namespace with `unshare --mount` needs CAP_SYS_ADMIN"
        );
        Self {
            process: spawn(
                Program::new("cat")
                    .stdin(Stream::Piped)
                    .stdout(Stream::Null)
                    .stderr(Stream::Inherit),
            ),
        }
    }

    /// # Panics
    ///
    /// Panics where the mountpoint cannot be read.
    #[must_use]
    pub fn has_mount_of(&self, mountpoint: &Path) -> bool {
        let mounted = fs::metadata(mountpoint).expect("the mount serves").dev();
        mounts_of(Pid::from_child(&self.process.child))
            .iter()
            .any(|copied| device(copied) == mounted)
    }

    /// # Panics
    ///
    /// Panics where the copy cannot be asked for its state.
    pub fn exists(&mut self) -> bool {
        self.process
            .child
            .try_wait()
            .expect("the copy can be asked")
            .is_none()
    }

    /// # Panics
    ///
    /// Panics where the copy does not exit or exits unsuccessfully.
    pub fn release(mut self) {
        drop(self.process.child.stdin.take());
        let status = self.process.child.wait().expect("the copy exits");
        assert!(status.success(), "the copy ended with {status}");
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::TempDir;
    use crate::mount_table::tests::fixture::{Parent, Table, TestMount};

    fn mount_points_to_detach(table: &Table, kept: &[&Path]) -> Vec<PathBuf> {
        mounts_to_detach(table.mounts(), kept)
            .into_iter()
            .map(|mounted| mounted.mount_point.clone())
            .collect()
    }

    #[test]
    fn the_mounts_of_other_tests_are_detached() {
        let kept_directory = TempDir::new("kept");
        let other_directory = TempDir::new("other");
        let kept = kept_directory.path().to_path_buf();
        let other = other_directory.path().to_path_buf();
        let scratch = kept.parent().expect("the scratch root");
        let slash = Path::new("/");
        let mut table = Table::default();
        let root = table.mount(&TestMount {
            parent: Parent::Unlisted,
            device: "0:30",
            root: slash,
            mount_point: slash,
        });
        let scratch_mount = table.mount(&TestMount {
            parent: Parent::Mount(root),
            device: "254:16",
            root: scratch,
            mount_point: scratch,
        });
        let _kept_mnt = table.mount(&TestMount {
            parent: Parent::Mount(scratch_mount),
            device: "0:60",
            root: slash,
            mount_point: &kept.join("mnt"),
        });
        let other_mount = table.mount(&TestMount {
            parent: Parent::Mount(scratch_mount),
            device: "0:64",
            root: slash,
            mount_point: &other,
        });
        let other_mnt = table.mount(&TestMount {
            parent: Parent::Mount(other_mount),
            device: "0:61",
            root: slash,
            mount_point: &other.join("mnt"),
        });
        let _other_tree = table.mount(&TestMount {
            parent: Parent::Mount(other_mnt),
            device: "0:62",
            root: slash,
            mount_point: &other.join("mnt/tree"),
        });
        let _unrelated = table.mount(&TestMount {
            parent: Parent::Mount(scratch_mount),
            device: "0:63",
            root: slash,
            mount_point: &scratch.join("unrelated/mnt"),
        });
        assert_eq!(
            mount_points_to_detach(&table, &[&kept]),
            [other.clone(), other.join("mnt"), other.join("mnt/tree")]
        );
    }

    #[test]
    fn a_mount_hidden_beneath_a_later_mount_is_not_detached() {
        let hidden_directory = TempDir::new("hidden");
        let other_directory = TempDir::new("other");
        let hidden = hidden_directory.path().to_path_buf();
        let other = other_directory.path().to_path_buf();
        let scratch = other.parent().expect("the scratch root");
        let slash = Path::new("/");
        let mut table = Table::default();
        let root = table.mount(&TestMount {
            parent: Parent::Unlisted,
            device: "0:30",
            root: slash,
            mount_point: slash,
        });
        let scratch_mount = table.mount(&TestMount {
            parent: Parent::Mount(root),
            device: "254:16",
            root: scratch,
            mount_point: scratch,
        });
        let _hidden_mnt = table.mount(&TestMount {
            parent: Parent::Mount(scratch_mount),
            device: "0:61",
            root: slash,
            mount_point: &hidden.join("mnt"),
        });
        let later_scratch = table.mount(&TestMount {
            parent: Parent::Mount(scratch_mount),
            device: "0:40",
            root: slash,
            mount_point: scratch,
        });
        let _other_mnt = table.mount(&TestMount {
            parent: Parent::Mount(later_scratch),
            device: "0:62",
            root: slash,
            mount_point: &other.join("mnt"),
        });
        assert_eq!(mount_points_to_detach(&table, &[]), [other.join("mnt")]);
    }
}
