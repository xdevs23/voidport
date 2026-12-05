//! Rename semantics are the policy of the host filesystem. Each case renames
//! once directly in a directory of an ext4 or btrfs image and once through the
//! mount in a sibling directory of the same image, so whatever the filesystem
//! answers and leaves, the mount answers and leaves the same.

use voidport_test_client as support;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use rustix::fs::{CWD, RenameFlags, renameat_with};
use rustix::io::Errno;
use support::{Fixture, Guest};
use voidport_test_support::{create_directory, for_each_filesystem};

/// An entry a case makes before its rename, at a path inside the directory of
/// the case. A file holds its own path, so its bytes tell where it came from.
#[derive(Clone, Copy, Debug)]
enum Arranged {
    File(&'static str),
    Directory(&'static str),
    /// A second name of the file at `target`.
    HardLink {
        name: &'static str,
        target: &'static str,
    },
}

#[derive(Debug)]
struct RenameCase {
    label: &'static str,
    arranged: &'static [Arranged],
    from: &'static str,
    to: &'static str,
    flags: RenameFlags,
}

const CASES: [RenameCase; 12] = [
    RenameCase {
        label: "file-over-file",
        arranged: &[Arranged::File("a"), Arranged::File("b")],
        from: "a",
        to: "b",
        flags: RenameFlags::empty(),
    },
    RenameCase {
        label: "file-over-its-other-name",
        arranged: &[
            Arranged::File("a"),
            Arranged::HardLink {
                name: "b",
                target: "a",
            },
        ],
        from: "a",
        to: "b",
        flags: RenameFlags::empty(),
    },
    RenameCase {
        label: "directory-over-empty-directory",
        arranged: &[
            Arranged::Directory("moved"),
            Arranged::File("moved/child"),
            Arranged::Directory("empty"),
        ],
        from: "moved",
        to: "empty",
        flags: RenameFlags::empty(),
    },
    RenameCase {
        label: "directory-over-non-empty-directory",
        arranged: &[
            Arranged::Directory("moved"),
            Arranged::Directory("full"),
            Arranged::File("full/child"),
        ],
        from: "moved",
        to: "full",
        flags: RenameFlags::empty(),
    },
    RenameCase {
        label: "file-over-directory",
        arranged: &[Arranged::File("a"), Arranged::Directory("d")],
        from: "a",
        to: "d",
        flags: RenameFlags::empty(),
    },
    RenameCase {
        label: "directory-over-file",
        arranged: &[Arranged::Directory("d"), Arranged::File("a")],
        from: "d",
        to: "a",
        flags: RenameFlags::empty(),
    },
    RenameCase {
        label: "directory-into-itself",
        arranged: &[Arranged::Directory("d"), Arranged::Directory("d/inner")],
        from: "d",
        to: "d/inner/moved",
        flags: RenameFlags::empty(),
    },
    RenameCase {
        label: "missing-source",
        arranged: &[Arranged::File("b")],
        from: "missing",
        to: "b",
        flags: RenameFlags::empty(),
    },
    RenameCase {
        label: "noreplace-over-file",
        arranged: &[Arranged::File("a"), Arranged::File("b")],
        from: "a",
        to: "b",
        flags: RenameFlags::NOREPLACE,
    },
    RenameCase {
        label: "noreplace-to-a-free-name",
        arranged: &[Arranged::File("a")],
        from: "a",
        to: "free",
        flags: RenameFlags::NOREPLACE,
    },
    RenameCase {
        label: "exchange-file-and-directory",
        arranged: &[
            Arranged::File("a"),
            Arranged::Directory("d"),
            Arranged::File("d/child"),
        ],
        from: "a",
        to: "d",
        flags: RenameFlags::EXCHANGE,
    },
    RenameCase {
        label: "exchange-with-a-missing-name",
        arranged: &[Arranged::File("a")],
        from: "a",
        to: "missing",
        flags: RenameFlags::EXCHANGE,
    },
];

/// An entry of the directory of a case after the rename, with every path its
/// inode had before it.
#[derive(Debug, PartialEq, Eq)]
struct EntryState {
    path: String,
    paths_before: Vec<String>,
    links: u64,
    mode: u32,
    body: EntryBody,
}

#[derive(Debug, PartialEq, Eq)]
enum EntryBody {
    File(Vec<u8>),
    Directory,
}

#[test]
fn a_rename_through_the_mount_answers_and_leaves_what_ext4_and_btrfs_do() {
    support::preflight();
    for_each_filesystem("rename-policy", |filesystem, image| {
        let kind = filesystem.name();
        let label = format!("rename-{kind}");
        let fixture = Fixture::start_over(&label, "", Some(image.root()));
        let guest = fixture.mount(&label, "image", "/fs");
        for case in &CASES {
            assert_a_rename_through_the_mount_matches_the_host(kind, image.root(), &guest, case);
        }
    });
}

/// The direct rename runs in `host`, the one through the mount in `through`,
/// both inside `root`, which `guest` mounts.
fn assert_a_rename_through_the_mount_matches_the_host(
    kind: &str,
    root: &Path,
    guest: &Guest,
    case: &RenameCase,
) {
    let label = case.label;
    let host = root.join("host").join(label);
    let through = root.join("through").join(label);
    let mounted = guest.root().join("through").join(label);
    arrange(&host, case.arranged);
    arrange(&through, case.arranged);

    let host_inodes = paths_by_inode(&host);
    let directly = rename_in(&host, case);
    let left = states(&host, &host_inodes);
    println!("{kind}: {label}: {directly:?}");

    let through_inodes = paths_by_inode(&through);
    let mounted_inodes = paths_by_inode(&mounted);
    assert_eq!(
        rename_in(&mounted, case),
        directly,
        "{kind}: {label}: the mount answers what the host answers"
    );
    assert_eq!(
        states(&through, &through_inodes),
        left,
        "{kind}: {label}: the host holds what a direct rename leaves"
    );
    assert_eq!(
        states(&mounted, &mounted_inodes),
        left,
        "{kind}: {label}: the mount shows what a direct rename leaves"
    );
}

fn arrange(directory: &Path, arranged: &[Arranged]) {
    create_directory(directory);
    for entry in arranged {
        match *entry {
            Arranged::File(path) => {
                fs::write(directory.join(path), path).expect("the image is writable");
            }
            Arranged::Directory(path) => create_directory(&directory.join(path)),
            Arranged::HardLink { name, target } => {
                fs::hard_link(directory.join(target), directory.join(name)).expect("linkable");
            }
        }
    }
}

fn rename_in(directory: &Path, case: &RenameCase) -> Result<(), Errno> {
    renameat_with(
        CWD,
        directory.join(case.from),
        CWD,
        directory.join(case.to),
        case.flags,
    )
}

/// Every entry below `directory`, by its path inside it, sorted.
fn entries(directory: &Path) -> Vec<(String, fs::Metadata)> {
    let mut found = Vec::new();
    let mut unlisted = vec![String::new()];
    while let Some(prefix) = unlisted.pop() {
        for entry in fs::read_dir(directory.join(&prefix)).expect("listable") {
            let name = entry
                .expect("a listed entry")
                .file_name()
                .into_string()
                .expect("a UTF-8 name");
            let path = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let metadata = fs::symlink_metadata(directory.join(&path)).expect("stattable");
            if metadata.is_dir() {
                unlisted.push(path.clone());
            }
            found.push((path, metadata));
        }
    }
    found.sort_by(|(left, _), (right, _)| left.cmp(right));
    found
}

fn paths_by_inode(directory: &Path) -> BTreeMap<u64, Vec<String>> {
    let mut paths: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    for (path, metadata) in entries(directory) {
        paths.entry(metadata.ino()).or_default().push(path);
    }
    paths
}

fn states(directory: &Path, paths_before: &BTreeMap<u64, Vec<String>>) -> Vec<EntryState> {
    entries(directory)
        .into_iter()
        .map(|(path, metadata)| EntryState {
            paths_before: paths_before
                .get(&metadata.ino())
                .cloned()
                .unwrap_or_default(),
            links: metadata.nlink(),
            mode: metadata.mode(),
            body: if metadata.is_dir() {
                EntryBody::Directory
            } else {
                EntryBody::File(fs::read(directory.join(&path)).expect("readable"))
            },
            path,
        })
        .collect()
}
