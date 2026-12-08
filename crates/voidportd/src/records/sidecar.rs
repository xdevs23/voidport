//! On disk the node identity cannot be the key as it stands: a device number is
//! not stable across a reboot, and an inode number recycles. A row therefore
//! persists the identity without the device, plus a known backing location as
//! a locator, one row for each name of the file the server knows, and every
//! row is revalidated at load. The locator is stat'd, the row survives only if
//! inode, kind and birth time match, and it rebinds to the fresh full
//! identity. A backing that records no birth time cannot be revalidated, so its
//! rows are dropped: records are lost conservatively and never resurrected onto
//! an unrelated file. A host-side rename leaves a locator stale, which the next
//! revalidation drops, and the record survives where another name still leads
//! to the file.
//!
//! The name of the file is derived from the namespace name and has to be
//! bounded, because a namespace name has no length limit and a filename does, and
//! injective, because two namespaces sharing a sidecar would serve the records
//! of each other. A fixed-width digest of the name satisfies both.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use voidport_control::NamespaceName;
use voidport_memory::Refused;
use voidport_rules::HostBacking;

use super::bits::PrivilegedBits;
use super::store::{Record, Records};
use crate::data::host_paths::HostPaths;
use crate::host::FileKind;
use crate::host::attr::{Birth, HostAttr, NodeIdentity};

/// A locator is where to look, never an identity: the stat that follows decides.
/// It is absolute because that is what a fresh process can stat, as the graft
/// descriptors do not survive a restart.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostLocator(PathBuf);

impl HostLocator {
    #[must_use]
    pub fn of(backing: &HostBacking) -> Self {
        let mut path = PathBuf::from(backing.graft().as_str());
        for component in backing.relative() {
            path.push(std::ffi::OsStr::from_bytes(component.as_bytes()));
        }
        Self(path)
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Swaps `from` for `to` where this locator names `from` itself or anything
    /// beneath it, as a rename requires. A locator that is `from` itself
    /// becomes `to` as it is spelled, since a join with the empty rest would
    /// end it in a separator, which a stat of a file refuses.
    #[must_use]
    pub fn rebased(&self, from: &Self, to: &Self) -> Option<Self> {
        let below = self.0.strip_prefix(&from.0).ok()?;
        if below.as_os_str().is_empty() {
            return Some(to.clone());
        }
        Some(Self(to.0.join(below)))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordHome {
    directory: PathBuf,
    prefix: String,
}

impl RecordHome {
    #[must_use]
    pub fn for_state_file(state_file: &Path) -> Self {
        Self {
            directory: crate::state::containing_directory(state_file).to_path_buf(),
            prefix: state_file.file_name().map_or_else(
                || "state.toml".to_owned(),
                |name| name.to_string_lossy().into_owned(),
            ),
        }
    }

    /// A fixed-width digest of the name, under the prefix of the state file, so a
    /// directory with the state files of two servers has disjoint sidecars.
    #[must_use]
    pub fn sidecar(&self, name: &NamespaceName) -> PathBuf {
        self.directory
            .join(format!(".{}.{}.records.toml", self.prefix, digest(name)))
    }

    /// The temporary uses the orphan-sweep prefix of the state file (`.<state
    /// file>.` and a `.tmp` suffix), so an interrupted persist leaves nothing
    /// that the next startup does not remove.
    #[must_use]
    pub fn temporary(&self, name: &NamespaceName, sequence: u64) -> PathBuf {
        self.directory.join(format!(
            ".{}.{}.records.{}.{sequence}.tmp",
            self.prefix,
            digest(name),
            std::process::id()
        ))
    }
}

fn digest(name: &NamespaceName) -> String {
    hex::encode(Sha256::digest(name.as_str().as_bytes()))
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarDocument {
    #[serde(default, rename = "record", skip_serializing_if = "Vec::is_empty")]
    pub records: Vec<Row>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    /// The host inode number. The device is absent because it is not stable
    /// across a boot.
    pub inode: u64,
    pub kind: RecordedKind,
    /// The seconds of the birth time, where the backing records one. A row
    /// without it cannot be revalidated and is dropped at load.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub birth_sec: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub birth_nsec: Option<u32>,
    pub locator: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub setuid: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub setgid: bool,
}

impl Row {
    /// `None` where the row lacks a birth time or the recorded birth time is
    /// not a valid timestamp: such a row cannot prove that the file is the one
    /// the row was written for.
    fn birth(&self) -> Option<Birth> {
        Birth::new(self.birth_sec?, self.birth_nsec?)
    }

    /// Only a row with a birth time describes a file, and only a file with
    /// the same birth time.
    fn describes(&self, identity: &NodeIdentity) -> bool {
        self.birth().is_some_and(|birth| {
            identity.inode == self.inode
                && identity.kind == FileKind::from(self.kind)
                && identity.birth == Some(birth)
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RecordedKind {
    Directory,
    Symlink,
    Regular,
    Other,
}

impl From<FileKind> for RecordedKind {
    fn from(kind: FileKind) -> Self {
        match kind {
            FileKind::Directory => Self::Directory,
            FileKind::Symlink => Self::Symlink,
            FileKind::Regular => Self::Regular,
            FileKind::Other => Self::Other,
        }
    }
}

impl From<RecordedKind> for FileKind {
    fn from(kind: RecordedKind) -> Self {
        match kind {
            RecordedKind::Directory => Self::Directory,
            RecordedKind::Symlink => Self::Symlink,
            RecordedKind::Regular => Self::Regular,
            RecordedKind::Other => Self::Other,
        }
    }
}

impl SidecarDocument {
    #[must_use]
    pub fn of(records: &Records) -> Self {
        Self {
            records: records
                .iter()
                .flat_map(|(identity, record)| {
                    record.locators.iter().map(|locator| Row {
                        inode: identity.inode,
                        kind: identity.kind.into(),
                        birth_sec: identity.birth.map(Birth::seconds),
                        birth_nsec: identity.birth.map(Birth::nanoseconds),
                        locator: locator.path().to_string_lossy().into_owned(),
                        setuid: record.bits.setuid(),
                        setgid: record.bits.setgid(),
                    })
                })
                .collect(),
        }
    }

    #[must_use]
    pub fn revalidate(&self) -> Records {
        let mut table = BTreeMap::new();
        for row in &self.records {
            if row.birth().is_none() {
                continue;
            }
            let locator = HostLocator(PathBuf::from(&row.locator));
            let Ok(found) = HostAttr::of_host_path(locator.path()) else {
                continue;
            };
            let identity = found.node_identity();
            if !row.describes(&identity) {
                continue;
            }
            let bits = PrivilegedBits::new(row.setuid, row.setgid);
            if bits.is_empty() {
                continue;
            }
            // A file with several names has a row for each of them.
            match table.entry(identity) {
                Entry::Vacant(vacant) => {
                    let _kept = vacant.insert(Record {
                        bits,
                        locators: HostPaths::new(locator),
                    });
                }
                Entry::Occupied(mut occupied) => occupied
                    .get_mut()
                    .locators
                    .put_last(locator)
                    .unwrap_or_else(|Refused| {
                        tracing::debug!(
                            "the host refused the memory to add a further path of a file to the setuid and setgid record, so after a later restart the record is found through the other paths of the file"
                        );
                    }),
            }
        }
        Records::of(table)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use voidport_test_host::TempDir;

    fn name(raw: &str) -> NamespaceName {
        NamespaceName::new(raw).expect("valid namespace name")
    }

    #[test]
    fn a_sidecar_is_named_beside_the_state_file_and_rides_its_sweep_prefix() {
        let home = RecordHome::for_state_file(Path::new("/srv/voidport/state.toml"));
        let sidecar = home.sidecar(&name("project"));
        assert_eq!(sidecar.parent(), Some(Path::new("/srv/voidport")));
        let file = sidecar
            .file_name()
            .expect("a file name")
            .to_string_lossy()
            .into_owned();
        assert!(file.starts_with(".state.toml."), "{file}");
        assert!(file.ends_with(".records.toml"), "{file}");

        let temporary = home
            .temporary(&name("project"), 0)
            .file_name()
            .expect("a file name")
            .to_string_lossy()
            .into_owned();
        assert!(temporary.starts_with(".state.toml."), "{temporary}");
        assert_eq!(
            Path::new(&temporary).extension(),
            Some(OsStr::new("tmp")),
            "{temporary}"
        );
    }

    #[test]
    fn the_derivation_is_bounded_and_injective_over_the_whole_name_grammar() {
        let home = RecordHome::for_state_file(Path::new("state.toml"));
        let long = name(&"ä".repeat(4096));
        let file = home.sidecar(&long);
        let file = file.file_name().expect("a file name").as_encoded_bytes();
        assert!(file.len() < 255, "{} bytes", file.len());

        for (left, right) in [(".", ".."), ("a b", "a  b"), ("x", "X"), ("a.b", "a-b")] {
            assert_ne!(home.sidecar(&name(left)), home.sidecar(&name(right)));
        }
        assert_eq!(
            home.sidecar(&name("project")),
            home.sidecar(&name("project"))
        );
    }

    #[test]
    fn a_row_survives_only_where_the_locator_still_names_its_file() {
        let scratch = TempDir::new("sidecar-revalidate");
        let kept = scratch.write("kept", b"x");
        let other = scratch.write("other", b"y");
        let found = HostAttr::of_host_path(&kept).expect("stattable");
        let identity = found.node_identity();
        let Some((sec, nsec)) = identity
            .birth
            .map(|birth| (birth.seconds(), birth.nanoseconds()))
        else {
            return;
        };

        let row = |locator: &Path, inode: u64| Row {
            inode,
            kind: RecordedKind::Regular,
            birth_sec: Some(sec),
            birth_nsec: Some(nsec),
            locator: locator.to_string_lossy().into_owned(),
            setuid: true,
            setgid: false,
        };
        let document = SidecarDocument {
            records: vec![
                row(&kept, identity.inode),
                row(&other, identity.inode),
                row(&scratch.join("gone"), identity.inode),
                row(&kept, identity.inode.wrapping_add(1)),
                Row {
                    birth_sec: None,
                    birth_nsec: None,
                    ..row(&kept, identity.inode)
                },
            ],
        };
        let records = document.revalidate();
        assert_eq!(records.len(), 1);
        assert_eq!(
            records.bits(&identity),
            PrivilegedBits::new(true, false),
            "the surviving row rebound to the fresh identity"
        );
    }

    /// A row whose birth nanoseconds are not a valid timestamp is treated as
    /// without a birth time, so the row does not describe any file. This
    /// includes a file without a birth time, where the two absent birth times
    /// would otherwise match and restore privileged bits.
    #[test]
    fn a_row_whose_birth_is_no_timestamp_describes_no_file() {
        let identity = |birth| NodeIdentity {
            device: 1,
            inode: 2,
            kind: FileKind::Regular,
            birth,
        };
        let row = |birth_nsec| Row {
            inode: 2,
            kind: RecordedKind::Regular,
            birth_sec: Some(0),
            birth_nsec: Some(birth_nsec),
            locator: "/nowhere".to_owned(),
            setuid: true,
            setgid: true,
        };
        let born = Birth::new(0, 7);
        assert!(row(7).describes(&identity(born)));
        assert!(!row(7).describes(&identity(None)));
        assert_eq!(row(u32::MAX).birth(), None);
        assert!(!row(u32::MAX).describes(&identity(None)));
        assert!(!row(1_000_000_000).describes(&identity(None)));
    }

    #[test]
    fn the_rows_of_two_names_of_one_file_become_one_record() {
        let scratch = TempDir::new("sidecar-names");
        let first = scratch.write("first", b"x");
        let second = scratch.join("second");
        std::fs::hard_link(&first, &second).expect("linkable");
        let identity = HostAttr::of_host_path(&first)
            .expect("stattable")
            .node_identity();
        let Some((sec, nsec)) = identity
            .birth
            .map(|birth| (birth.seconds(), birth.nanoseconds()))
        else {
            return;
        };
        let row = |locator: &Path| Row {
            inode: identity.inode,
            kind: RecordedKind::Regular,
            birth_sec: Some(sec),
            birth_nsec: Some(nsec),
            locator: locator.to_string_lossy().into_owned(),
            setuid: true,
            setgid: false,
        };
        let document = SidecarDocument {
            records: vec![row(&second), row(&scratch.join("gone")), row(&first)],
        };
        let records = document.revalidate();
        assert_eq!(records.len(), 1);
        let locators: Vec<&Path> = records
            .get(&identity)
            .expect("recorded")
            .locators
            .iter()
            .map(HostLocator::path)
            .collect();
        assert_eq!(locators, [second.as_path(), first.as_path()]);
        assert_eq!(SidecarDocument::of(&records).records.len(), 2);
    }

    #[test]
    fn a_document_round_trips_through_the_state_files_own_toml() {
        let document = SidecarDocument {
            records: vec![Row {
                inode: 42,
                kind: RecordedKind::Regular,
                birth_sec: Some(7),
                birth_nsec: Some(8),
                locator: "/srv/project/tool".to_owned(),
                setuid: true,
                setgid: true,
            }],
        };
        let text = toml::to_string(&document).expect("renders");
        assert_eq!(
            toml::from_str::<SidecarDocument>(&text).expect("parses"),
            document
        );
        assert_eq!(
            toml::from_str::<SidecarDocument>("").expect("parses"),
            SidecarDocument::default()
        );
        assert!(
            toml::from_str::<SidecarDocument>(
                "[[record]]\ninode = 1\nkind = \"regular\"\nlocator = \"/x\"\nsetuidd = true\n"
            )
            .is_err()
        );
    }
}
