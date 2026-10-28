//! Every counter of `memory.events` counts reclaim, throttling or a kill, and
//! the kernel raises a change of the file on the cgroup whose boundary was
//! passed and on each of its ancestors, never on a descendant
//! (Documentation/admin-guide/cgroup-v2.rst, "memory.events", checked
//! 2026-10-28). So the file of every ancestor is watched, and none is parsed.

use std::convert::Infallible;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use procfs::process::{MountInfos, Process};
use procfs::{ProcResult, ProcessCGroups};
use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};
use rustix::io::Errno;
use tokio::io::unix::AsyncFd;

use crate::Memory;

const MEMORY_EVENTS: &str = "memory.events";

/// The hierarchy id of cgroup v2 in `/proc/self/cgroup` (cgroup-v2.rst,
/// `0::$PATH`, checked 2026-10-28).
const UNIFIED_HIERARCHY: u32 = 0;

/// Room for one event of a watch on a file, which has an empty name (inotify(7),
/// man-pages 6.19, checked 2026-10-28), after the bytes that
/// [`inotify::Reader`] skips to align it.
const EVENT_ROOM: usize = size_of::<libc::inotify_event>() + align_of::<libc::inotify_event>();

/// The cgroup is resolved and watched at this call, so a change after it is
/// not missed. The returned future needs a runtime with I/O enabled, and ends
/// at once where there is nothing to watch.
pub fn press_on_memory_events(memory: Arc<Memory>) -> impl Future<Output = ()> + Send + 'static {
    let changes = watch_own_cgroup();
    async move {
        let Some(changes) = changes else {
            return;
        };
        let Err(error) = press_on_changes(changes, &memory).await;
        tracing::warn!(
            %error,
            "The memory.events watch stopped. The program runs normally and detects memory shortage only when an allocation fails."
        );
    }
}

fn watch_own_cgroup() -> Option<OwnedFd> {
    let files = match own_event_files() {
        Ok(files) => files,
        Err(error) => {
            tracing::debug!(
                %error,
                "The program could not determine which cgroup it runs in. It does not watch memory.events and detects memory shortage only when an allocation fails."
            );
            return None;
        }
    };
    match watch(&files) {
        Ok(Some(changes)) => Some(changes),
        Ok(None) => {
            tracing::debug!(
                "The cgroup does not provide memory.events. The program runs without the memory pressure watch and detects memory shortage only when an allocation fails."
            );
            None
        }
        Err(errno) => {
            tracing::warn!(
                %errno,
                "The memory.events watch could not be set up. The program runs normally and detects memory shortage only when an allocation fails."
            );
            None
        }
    }
}

fn own_event_files() -> ProcResult<Vec<PathBuf>> {
    let myself = Process::myself()?;
    Ok(event_files(&myself.cgroups()?, &myself.mountinfo()?))
}

/// From the cgroup of the process up to the root that the mount shows. That
/// root is the root of a cgroup namespace, which has its own `memory.events`
/// unless it is the root of the hierarchy. Of several mounts, the one that
/// shows the most ancestors wins, and among those the first in the table.
fn event_files(cgroups: &ProcessCGroups, mounts: &MountInfos) -> Vec<PathBuf> {
    let Some(cgroup) = cgroups
        .into_iter()
        .find(|cgroup| cgroup.hierarchy == UNIFIED_HIERARCHY)
    else {
        return Vec::new();
    };
    let cgroup = Path::new(&cgroup.pathname);
    mounts
        .iter()
        .filter(|mount| mount.fs_type == "cgroup2")
        .filter_map(|mount| Some((mount, cgroup.strip_prefix(&mount.root).ok()?)))
        .min_by_key(|(mount, _)| Path::new(&mount.root).components().count())
        .map(|(mount, inside)| {
            inside
                .ancestors()
                .map(|cgroup| mount.mount_point.join(cgroup).join(MEMORY_EVENTS))
                .collect()
        })
        .unwrap_or_default()
}

/// `None` when none of `files` exists.
pub(crate) fn watch(files: &[PathBuf]) -> Result<Option<OwnedFd>, Errno> {
    let changes = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)?;
    let mut watched = false;
    for file in files {
        match inotify::add_watch(&changes, file, WatchFlags::MODIFY) {
            Ok(_) => watched = true,
            Err(Errno::NOENT) => {}
            Err(errno) => return Err(errno),
        }
    }
    Ok(watched.then_some(changes))
}

pub(crate) async fn press_on_changes(changes: OwnedFd, memory: &Memory) -> io::Result<Infallible> {
    let changes = AsyncFd::new(changes)?;
    let mut buffer = [MaybeUninit::<u8>::uninit(); EVENT_ROOM];
    loop {
        let mut ready = changes.readable().await?;
        let mut reader = inotify::Reader::new(changes.get_ref(), &mut buffer);
        loop {
            match reader.next() {
                // A watch whose cgroup was removed reports nothing more.
                Ok(event) if event.events().contains(ReadFlags::IGNORED) => {}
                // An overflow means that some changes were lost.
                Ok(_) => {
                    memory.press();
                    memory.wake();
                }
                Err(Errno::AGAIN) => {
                    ready.clear_ready();
                    break;
                }
                Err(Errno::INTR) => {}
                Err(errno) => return Err(errno.into()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Refused;
    use crate::tests::pending;
    use procfs::FromBufRead;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn resolved(cgroups: &str, mounts: &str) -> Vec<PathBuf> {
        event_files(
            &ProcessCGroups::from_buf_read(cgroups.as_bytes()).expect("the cgroup lines"),
            &MountInfos::from_buf_read(mounts.as_bytes()).expect("the mount lines"),
        )
    }

    const HOST_MOUNTS: &str = "\
24 1 0:22 / /sys rw,nosuid - sysfs sysfs rw
35 24 0:30 /user.slice /srv/user rw,nosuid - cgroup2 cgroup2 rw
36 24 0:30 / /sys/fs/cgroup rw,nosuid - cgroup2 cgroup2 rw,nsdelegate
";

    #[test]
    fn the_files_span_from_the_own_cgroup_to_the_root_of_the_mount_that_shows_most() {
        assert_eq!(
            resolved(
                "1:name=systemd:/legacy\n0::/user.slice/app.scope\n",
                HOST_MOUNTS
            ),
            [
                "/sys/fs/cgroup/user.slice/app.scope/memory.events",
                "/sys/fs/cgroup/user.slice/memory.events",
                "/sys/fs/cgroup/memory.events",
            ]
            .map(PathBuf::from),
        );
        assert_eq!(
            resolved(
                "0::/\n",
                "40 1 0:30 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n"
            ),
            [PathBuf::from("/sys/fs/cgroup/memory.events")],
            "the root of a cgroup namespace",
        );
    }

    #[test]
    fn a_cgroup_without_a_mount_that_shows_it_has_no_files() {
        assert!(resolved("1:name=systemd:/legacy\n", HOST_MOUNTS).is_empty());
        assert!(
            resolved(
                "0::/system.slice\n",
                "35 24 0:30 /user.slice /srv/user rw - cgroup2 cgroup2 rw\n"
            )
            .is_empty()
        );
    }

    #[test]
    fn missing_files_are_not_watched() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        assert!(
            watch(&[scratch.path().join(MEMORY_EVENTS)])
                .expect("an inotify instance")
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_write_to_any_watched_file_raises_pressure_and_wakes_a_parked_allocation() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let files = ["own", "parent"].map(|cgroup| scratch.path().join(cgroup));
        for file in &files {
            std::fs::write(file, "").expect("the file is written");
        }
        for file in &files {
            let memory = Memory::host();
            let changes = watch(&files).expect("the watch").expect("a watched file");
            let mut watching = std::pin::pin!(press_on_changes(changes, &memory));
            let giving = AtomicBool::new(false);
            let mut asked = std::pin::pin!(
                memory.obtain(|_| { giving.load(Ordering::SeqCst).then_some(()).ok_or(Refused) })
            );
            assert!(pending(asked.as_mut()).await, "the attempt is refused");
            let pressure = memory.pressure();

            giving.store(true, Ordering::SeqCst);
            std::fs::write(file, "high 1\n").expect("the file is written");
            tokio::select! {
                error = &mut watching => panic!("the watch ended: {error:?}"),
                ((), ()) = async { tokio::join!(pressure, asked) } => {}
            }
        }
    }
}
