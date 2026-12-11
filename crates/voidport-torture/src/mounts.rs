use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use voidport::guardian::Launch;
use voidport::mount::{Mount, MountOptions, TeardownError};
use voidport::url::MountUrl;

use crate::connections::{Connection, Connections, Registration};

pub const GUARDIAN: &str = "guardian";

#[derive(Debug)]
pub struct TortureMount {
    mount: Option<Mount>,
    mountpoint: PathBuf,
    url: MountUrl,
    listed: Option<Registration>,
}

impl TortureMount {
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.mountpoint
    }

    #[must_use]
    pub fn url(&self) -> &MountUrl {
        &self.url
    }

    pub fn unmount(&mut self) -> Result<(), TeardownError> {
        let Some(mount) = self.mount.as_mut() else {
            return Ok(());
        };
        let mountpoint = &self.mountpoint;
        mount.unmount_once_unused(|| {
            eprintln!(
                "{}: lazily unmounted; waiting for programs to close every file and directory still open on this mount",
                mountpoint.display()
            );
        })?;
        self.mount = None;
        self.listed = None;
        if let Err(error) = std::fs::remove_dir(&self.mountpoint)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!("{} is not removed: {error}", self.mountpoint.display());
        }
        Ok(())
    }
}

impl Drop for TortureMount {
    fn drop(&mut self) {
        if let Err(error) = self.unmount() {
            eprintln!(
                "!!! voidport-torture: {} is still mounted: {error}",
                self.mountpoint.display()
            );
        }
    }
}

#[derive(Debug)]
pub struct Fleet {
    urls: Vec<MountUrl>,
    root: PathBuf,
    guardian: Launch,
    sequence: AtomicU64,
    connections: Arc<Connections>,
}

impl Fleet {
    pub fn new(
        urls: &[String],
        root: &Path,
        guardian: Launch,
        connections: Arc<Connections>,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(!urls.is_empty(), "a run needs at least one URL to mount");
        Ok(Self {
            urls: urls
                .iter()
                .map(|url| MountUrl::parse(url))
                .collect::<Result<_, _>>()?,
            root: root.to_path_buf(),
            guardian,
            sequence: AtomicU64::new(0),
            connections,
        })
    }

    #[must_use]
    pub fn url(&self, index: u64) -> &MountUrl {
        &self.urls[mount_index(index, self.urls.len())]
    }

    #[must_use]
    pub fn urls(&self) -> &[MountUrl] {
        &self.urls
    }

    pub fn mount(&self, label: &str, url: &MountUrl) -> anyhow::Result<TortureMount> {
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed);
        let mountpoint = self.root.join(format!("mnt-{label}-{sequence}"));
        std::fs::create_dir_all(&mountpoint)?;
        let mount = Mount::new(
            url,
            &mountpoint,
            &MountOptions::default(),
            &self.guardian,
            voidport::client::PressuredMemory::with_source(
                voidport::client::Memory::host(),
                std::future::pending(),
            ),
        )?;
        let listed = self.connections.register(Connection::Kernel {
            mountpoint: mountpoint.clone(),
            abort: mount.abort_handle(),
        });
        Ok(TortureMount {
            mount: Some(mount),
            mountpoint,
            url: url.clone(),
            listed: Some(listed),
        })
    }
}

pub(crate) fn mount_index(index: u64, count: usize) -> usize {
    let count = u64::try_from(count).expect("a count of mounts");
    usize::try_from(index % count).expect("an index below a count of mounts")
}

#[must_use]
pub fn mounted_under(root: &Path) -> Vec<String> {
    let Ok(table) = std::fs::read_to_string("/proc/self/mounts") else {
        return Vec::new();
    };
    let root = root.to_string_lossy().into_owned();
    table
        .lines()
        .filter_map(|line| line.split_whitespace().nth(1))
        .filter(|point| point.starts_with(&root))
        .map(str::to_owned)
        .collect()
}

#[must_use]
pub fn loop_devices_under(root: &Path) -> Vec<(String, String)> {
    let Ok(entries) = std::fs::read_dir("/sys/block") else {
        return Vec::new();
    };
    let root = root.to_string_lossy().into_owned();
    entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let device = entry.file_name().to_string_lossy().into_owned();
            let backing = std::fs::read_to_string(entry.path().join("loop/backing_file")).ok()?;
            let backing = backing.trim().to_owned();
            backing.starts_with(&root).then_some((device, backing))
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use voidport_spawn::Program;

    use super::*;

    pub(crate) fn guardian() -> Launch {
        Launch {
            program: Program::current_executable().to_path_buf(),
            arguments: vec![GUARDIAN.into()],
        }
    }

    pub(crate) fn unmounted_mount(mountpoint: PathBuf, url: MountUrl) -> TortureMount {
        TortureMount {
            mount: None,
            mountpoint,
            url,
            listed: None,
        }
    }

    #[test]
    fn an_untouched_directory_holds_no_mounts_and_no_loop_devices() {
        let quiet = Path::new("/proc/self/fd/nothing-is-mounted-here");
        assert_eq!(mounted_under(quiet), Vec::<String>::new());
        assert_eq!(loop_devices_under(quiet), Vec::new());
    }

    #[test]
    fn a_fleet_deals_its_mounts_over_every_url_it_was_given() {
        let urls = [
            "voidport://127.0.0.1:9000/@work".to_owned(),
            "voidport+vsock://1:9001/@work".to_owned(),
        ];
        let fleet = Fleet::new(&urls, Path::new("/tmp"), guardian(), Arc::default())
            .expect("two parseable URLs");
        assert_eq!(fleet.urls().len(), 2);
        assert_eq!(fleet.url(0), &fleet.urls()[0]);
        assert_eq!(fleet.url(1), &fleet.urls()[1]);
        assert_eq!(fleet.url(2), &fleet.urls()[0]);

        assert!(Fleet::new(&[], Path::new("/tmp"), guardian(), Arc::default()).is_err());
    }

    #[test]
    fn the_mount_table_probe_finds_a_mount_that_is_there() {
        assert!(
            mounted_under(Path::new("/"))
                .iter()
                .any(|point| point == "/"),
            "the root filesystem is mounted"
        );
    }
}
