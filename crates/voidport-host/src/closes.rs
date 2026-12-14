// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashMap;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};
use rustix::io::Errno;
use tokio::io::unix::AsyncFd;
use voidport_actor::{try_push_vec, try_reserve_map, try_vec_with_capacity};

use crate::lease::LeaseKind;
use crate::open::proc_path;
use crate::retry_eintr;

const READ_WATCH_FLAGS: WatchFlags = WatchFlags::CLOSE_WRITE
    .union(WatchFlags::MODIFY)
    .union(WatchFlags::ATTRIB);
const WRITE_WATCH_FLAGS: WatchFlags = READ_WATCH_FLAGS.union(WatchFlags::CLOSE_NOWRITE);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct WatchEntry {
    read_holders: usize,
    write_holders: usize,
}

impl WatchEntry {
    const fn total(self) -> usize {
        self.read_holders.saturating_add(self.write_holders)
    }

    const fn desired_flags(self) -> WatchFlags {
        if self.write_holders > 0 {
            WRITE_WATCH_FLAGS
        } else {
            READ_WATCH_FLAGS
        }
    }
}

#[derive(Debug)]
pub struct Closes {
    inotify: OwnedFd,
    watches: HashMap<WatchId, WatchEntry>,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct WatchId(i32);

impl WatchId {
    #[must_use]
    pub const fn as_raw(self) -> i32 {
        self.0
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Closed {
    pub changed: Vec<WatchId>,
    pub closed: Vec<WatchId>,
    pub lost: Vec<WatchId>,
    pub overflowed: bool,
}

fn alloc_inotify_buf() -> io::Result<Vec<MaybeUninit<u8>>> {
    let len = rustix::param::page_size();
    let mut buf = try_vec_with_capacity(len).map_err(|_| io::Error::from(Errno::NOMEM))?;
    buf.resize_with(len, MaybeUninit::uninit);
    Ok(buf)
}

impl Closes {
    pub fn new() -> io::Result<Self> {
        let inotify = retry_eintr(|| inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK))?;
        Ok(Self {
            inotify,
            watches: HashMap::new(),
        })
    }

    pub fn watch(&mut self, file: BorrowedFd<'_>, kind: LeaseKind) -> io::Result<WatchId> {
        let link = proc_path(file);
        let flags = match kind {
            LeaseKind::Read => READ_WATCH_FLAGS | WatchFlags::MASK_ADD,
            LeaseKind::Write => WRITE_WATCH_FLAGS | WatchFlags::MASK_ADD,
        };
        try_reserve_map(&mut self.watches, 1).map_err(|_| io::Error::from(Errno::NOMEM))?;
        let wd = WatchId(retry_eintr(|| {
            inotify::add_watch(&self.inotify, link.as_str(), flags)
        })?);
        let entry = self.watches.entry(wd).or_default();
        match kind {
            LeaseKind::Read => entry.read_holders = entry.read_holders.saturating_add(1),
            LeaseKind::Write => entry.write_holders = entry.write_holders.saturating_add(1),
        }
        Ok(wd)
    }

    pub fn unwatch(&mut self, watch: WatchId, kind: LeaseKind, file: Option<BorrowedFd<'_>>) {
        let Some(entry) = self.watches.get_mut(&watch) else {
            return;
        };
        let had_writers = entry.write_holders > 0;
        match kind {
            LeaseKind::Read => entry.read_holders = entry.read_holders.saturating_sub(1),
            LeaseKind::Write => entry.write_holders = entry.write_holders.saturating_sub(1),
        }
        if entry.total() == 0 {
            if self.watches.remove(&watch).is_some()
                && let Err(errno) = retry_eintr(|| inotify::remove_watch(&self.inotify, watch.0))
            {
                tracing::debug!(%errno, wd = watch.0, "watch already removed");
            }
            return;
        }
        if had_writers
            && entry.write_holders == 0
            && let Some(fd) = file
        {
            let link = proc_path(fd);
            let flags = entry.desired_flags();
            if let Err(errno) =
                retry_eintr(|| inotify::add_watch(&self.inotify, link.as_str(), flags))
            {
                tracing::debug!(%errno, wd = watch.0, "failed to narrow watch mask after writer release");
            }
        }
    }

    pub fn drop_lost(&mut self, lost: &[WatchId]) {
        self.watches.retain(|wd, _| !lost.contains(wd));
    }

    #[must_use]
    pub fn holder_count(&self, watch: WatchId) -> usize {
        self.watches.get(&watch).map_or(0, |entry| entry.total())
    }

    pub fn clone_fd(&self) -> io::Result<OwnedFd> {
        self.inotify.try_clone()
    }

    pub fn try_drain(&self) -> io::Result<Closed> {
        let mut buffer = alloc_inotify_buf()?;
        drain_fd(self.inotify.as_fd(), &mut buffer)
    }

    pub async fn read(&self, closed: impl FnMut(Closed)) -> io::Result<()> {
        read_inotify_fd(self.inotify.try_clone()?, closed).await
    }
}

pub async fn read_inotify_fd(inotify: OwnedFd, mut closed: impl FnMut(Closed)) -> io::Result<()> {
    let events = AsyncFd::new(inotify)?;
    let mut buffer = alloc_inotify_buf()?;
    loop {
        let mut ready = events.readable().await?;
        let seen = drain_fd(events.get_ref().as_fd(), &mut buffer)?;
        ready.clear_ready();
        if !seen.changed.is_empty()
            || !seen.closed.is_empty()
            || !seen.lost.is_empty()
            || seen.overflowed
        {
            closed(seen);
        }
    }
}

fn drain_fd(fd: BorrowedFd<'_>, buffer: &mut [MaybeUninit<u8>]) -> io::Result<Closed> {
    let mut seen = Closed::default();
    let mut reader = inotify::Reader::new(fd, buffer);
    loop {
        match reader.next() {
            Ok(event) if event.events().contains(ReadFlags::QUEUE_OVERFLOW) => {
                seen.overflowed = true;
            }
            Ok(event) if event.events().contains(ReadFlags::IGNORED) => {
                try_push_vec(&mut seen.lost, WatchId(event.wd()))
                    .map_err(|_| io::Error::from(Errno::NOMEM))?;
            }
            Ok(event)
                if event
                    .events()
                    .intersects(ReadFlags::CLOSE_WRITE | ReadFlags::CLOSE_NOWRITE) =>
            {
                if try_push_vec(&mut seen.closed, WatchId(event.wd())).is_err() {
                    seen.overflowed = true;
                }
            }
            Ok(event) => {
                if try_push_vec(&mut seen.changed, WatchId(event.wd())).is_err() {
                    seen.overflowed = true;
                }
            }
            Err(Errno::AGAIN) => return Ok(seen),
            Err(Errno::INTR) => {}
            Err(errno) => return Err(errno.into()),
        }
    }
}
