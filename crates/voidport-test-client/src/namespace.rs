use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use procfs::process::{MountInfo, Process};
use rustix::fs::Dev;
use rustix::io::retry_on_intr;
use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, kill_process, waitid};
use rustix::thread::CapabilitySet;
use voidport_spawn::{Program, Stream};

use crate::mount_table::ReachableMounts;
use crate::{KilledOnDrop, is_in_temp_dir};

const STOP_BEFORE_PROGRAM: &str = r#"kill -STOP "$$"; exec "$@""#;

/// The copy has a mount of every filesystem mounted at that moment, and the
/// kernel does not end a FUSE connection while any mount of it exists, so the
/// mounts of other tests that a path resolves to are detached in the copy
/// before `program` starts. A hidden mount of another test stays, because no
/// path resolves to it. The mounts below `kept` are not detached.
pub fn spawn_in_copy(mut program: Program<'_>, kept: &[&Path]) -> KilledOnDrop {
    let copy = KilledOnDrop(
        program
            .run_through(
                "unshare",
                [
                    "--mount",
                    "--propagation",
                    "private",
                    "sh",
                    "-c",
                    STOP_BEFORE_PROGRAM,
                    "sh",
                ],
            )
            .spawn()
            .expect("unshare runs"),
    );
    let pid = Pid::from_child(&copy.0);
    let options = WaitIdOptions::STOPPED | WaitIdOptions::EXITED | WaitIdOptions::NOWAIT;
    let status = retry_on_intr(|| waitid(WaitId::Pid(pid), options))
        .expect("the copy can be waited for")
        .expect("a wait without NOHANG returns a status");
    assert!(
        status.stopped(),
        "unshare did not copy the mount namespace, and ended with {status:?}"
    );
    detach_other_tests(pid, kept);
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

#[derive(PartialEq, Eq, Hash)]
struct Filesystem<'table> {
    device: Dev,
    root: &'table str,
}

impl<'table> Filesystem<'table> {
    fn of(mounted: &'table MountInfo) -> Self {
        Self {
            device: device(mounted),
            root: &mounted.root,
        }
    }
}

fn device(mounted: &MountInfo) -> Dev {
    let (major, minor) = mounted
        .majmin
        .split_once(':')
        .and_then(|(major, minor)| Some((major.parse().ok()?, minor.parse().ok()?)))
        .unwrap_or_else(|| panic!("the device {} is not major:minor", mounted.majmin));
    rustix::fs::makedev(major, minor)
}

/// A filesystem mounted in the directory of a test also appears wherever a
/// peer of the mount containing that directory is, such as at the source of
/// `/tmp` where `/tmp` is a bind mount with shared propagation. That mount has
/// the device and the root of the one in the directory of the test.
///
/// A hidden mount is left out. Such a mount exists when a test runs in a
/// namespace copied from one with test mounts in `/tmp`, and then mounts a
/// scratch filesystem on `/tmp`. The namespace of the test has the same
/// hidden mount, so the connection of that mount remains open whether or not
/// the copy detaches it.
fn mounts_to_detach<'table>(table: &'table [MountInfo], kept: &[&Path]) -> Vec<&'table MountInfo> {
    let of_other_tests: HashSet<Filesystem<'_>> = table
        .iter()
        .filter(|mounted| {
            is_in_temp_dir(&mounted.mount_point)
                && !kept
                    .iter()
                    .any(|directory| mounted.mount_point.starts_with(directory))
        })
        .map(Filesystem::of)
        .collect();
    let reachable = ReachableMounts::of(table);
    table
        .iter()
        .filter(|mounted| {
            of_other_tests.contains(&Filesystem::of(mounted)) && reachable.contains(mounted)
        })
        .collect()
}

/// An unmount in the test process does not affect the copy, so the copy still
/// has every filesystem mounted below `kept` until it ends.
#[derive(Debug)]
pub struct NamespaceCopy {
    child: KilledOnDrop,
}

impl NamespaceCopy {
    #[must_use]
    pub fn start(kept: &[&Path]) -> Self {
        let capabilities =
            rustix::thread::capabilities(None).expect("the capabilities of the test are readable");
        assert!(
            capabilities.effective.contains(CapabilitySet::SYS_ADMIN),
            "copying the mount namespace with `unshare --mount` needs CAP_SYS_ADMIN"
        );
        let mut cat = Program::new("cat");
        cat.stdin(Stream::Piped)
            .stdout(Stream::Null)
            .stderr(Stream::Inherit);
        Self {
            child: spawn_in_copy(cat, kept),
        }
    }

    #[must_use]
    pub fn has_mount_of(&self, mountpoint: &Path) -> bool {
        let mounted = fs::metadata(mountpoint).expect("the mount serves").dev();
        mounts_of(Pid::from_child(&self.child.0))
            .iter()
            .any(|copied| device(copied) == mounted)
    }

    pub fn exists(&mut self) -> bool {
        self.child
            .0
            .try_wait()
            .expect("the copy can be asked")
            .is_none()
    }

    pub fn release(mut self) {
        drop(self.child.0.stdin.take());
        let status = self.child.0.wait().expect("the copy exits");
        assert!(status.success(), "the copy ended with {status}");
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::TempDir;
    use crate::mount_table::fixture::{Parent, Table, TestMount};

    fn mount_points_to_detach(table: &Table, kept: &[&Path]) -> Vec<PathBuf> {
        mounts_to_detach(table.mounts(), kept)
            .into_iter()
            .map(|mounted| mounted.mount_point.clone())
            .collect()
    }

    #[test]
    fn the_mounts_of_other_tests_and_their_peers_are_detached() {
        let kept = TempDir::unique_path("kept");
        let other = TempDir::unique_path("other");
        let scratch = kept.parent().expect("the scratch root");
        let backing = Path::new("/srv/backing");
        let peer_of = |path: &Path| backing.join(path.strip_prefix("/").expect("an absolute path"));
        let slash = Path::new("/");
        let mut table = Table::default();
        let root = table.mount(&TestMount {
            parent: Parent::Unlisted,
            device: "0:30",
            root: slash,
            mount_point: slash,
        });
        let backing_mount = table.mount(&TestMount {
            parent: Parent::Mount(root),
            device: "254:16",
            root: slash,
            mount_point: backing,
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
        let peer_of_other_mnt = table.mount(&TestMount {
            parent: Parent::Mount(backing_mount),
            device: "0:61",
            root: slash,
            mount_point: &peer_of(&other.join("mnt")),
        });
        let _peer_of_other_tree = table.mount(&TestMount {
            parent: Parent::Mount(peer_of_other_mnt),
            device: "0:62",
            root: slash,
            mount_point: &peer_of(&other.join("mnt/tree")),
        });
        let _unrelated = table.mount(&TestMount {
            parent: Parent::Mount(scratch_mount),
            device: "0:63",
            root: slash,
            mount_point: &scratch.join("unrelated/mnt"),
        });
        let _peer_of_kept_mnt = table.mount(&TestMount {
            parent: Parent::Mount(backing_mount),
            device: "0:60",
            root: slash,
            mount_point: &peer_of(&kept.join("mnt")),
        });
        assert_eq!(
            mount_points_to_detach(&table, &[&kept]),
            [
                other.clone(),
                other.join("mnt"),
                other.join("mnt/tree"),
                peer_of(&other.join("mnt")),
                peer_of(&other.join("mnt/tree")),
            ]
        );
    }

    #[test]
    fn a_mount_hidden_beneath_a_later_mount_is_not_detached() {
        let hidden = TempDir::unique_path("hidden");
        let other = TempDir::unique_path("other");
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
