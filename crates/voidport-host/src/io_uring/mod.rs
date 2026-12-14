// SPDX-License-Identifier: AGPL-3.0-only

mod ring;
mod worker;

use std::borrow::Borrow;
use std::ffi::CString;
use std::fmt;
use std::num::NonZeroUsize;
use std::ops::Range;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, IntoRawFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;

use rustix::fs::{AtFlags, Mode, OFlags, Statx, StatxFlags};
use rustix::io::Errno;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::runtime::Handle;
use tokio::sync::{Notify, mpsc, oneshot};
use voidport_actor::{
    HostHealthHandle, IoPool, IoPoolError, current_fair_key, try_vec_with_capacity,
};

use self::ring::UringRing;
use self::worker::{ShardExitGuard, UringMessage, UringOp, ring_task};
use crate::direct::FileOffset;
use crate::open::proc_path;
use crate::{last_errno, retry_eintr};

pub trait TransferFd: fmt::Debug + Send + Sync + 'static {
    fn borrow_fd(&self) -> Option<BorrowedFd<'_>>;
}

impl TransferFd for OwnedFd {
    fn borrow_fd(&self) -> Option<BorrowedFd<'_>> {
        Some(self.as_fd())
    }
}

pub type SharedFd = Arc<dyn TransferFd>;

pub trait IntoSharedFd {
    fn into_shared_fd(self) -> SharedFd;
}

impl IntoSharedFd for Arc<OwnedFd> {
    fn into_shared_fd(self) -> SharedFd {
        self
    }
}

impl IntoSharedFd for SharedFd {
    fn into_shared_fd(self) -> SharedFd {
        self
    }
}

fn validate_range(buf: &[u8], range: &Range<usize>) -> Result<(), Errno> {
    if range.start > range.end || range.end > buf.len() {
        return Err(Errno::INVAL);
    }
    Ok(())
}

struct ReactorInner {
    shards: Box<[mpsc::UnboundedSender<UringMessage>]>,
    next_shard: AtomicUsize,
    closed: AtomicBool,
    remaining_shards: Arc<AtomicUsize>,
    all_stopped: Arc<Notify>,
    sq_entries: u32,
}

#[derive(Clone)]
pub struct IoUringReactor {
    inner: Arc<ReactorInner>,
}

impl fmt::Debug for IoUringReactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IoUringReactor")
            .field("shards", &self.inner.shards.len())
            .field("sq_entries", &self.inner.sq_entries)
            .field("closed", &self.inner.closed.load(Ordering::Relaxed))
            .finish()
    }
}

impl IoUringReactor {
    pub fn try_new() -> Result<Self, Errno> {
        Self::try_new_with_health(&HostHealthHandle::local_host())
    }

    pub fn try_new_with_health(health: &HostHealthHandle) -> Result<Self, Errno> {
        let handle = Handle::try_current().map_err(|_| Errno::NOTSUP)?;
        let shard_count = thread::available_parallelism().map_or(1, NonZeroUsize::get);
        let health_sub = health.subscribe();
        let initial_max_workers = health.sample_now().io_wq_max_workers();

        let mut prepared = Vec::with_capacity(shard_count);
        for _ in 0..shard_count {
            let (ring, raw_event_fd) = UringRing::setup_with_iowq_limits(initial_max_workers)?;
            let async_efd =
                AsyncFd::with_interest(raw_event_fd, Interest::READABLE).map_err(|err| {
                    err.raw_os_error()
                        .map_or(Errno::IO, Errno::from_raw_os_error)
                })?;
            prepared.push((ring, async_efd));
        }

        let sq_entries = prepared.first().map_or(0, |(ring, _)| ring.sq_entries());
        let remaining_shards = Arc::new(AtomicUsize::new(shard_count));
        let all_stopped = Arc::new(Notify::new());
        let mut senders = Vec::with_capacity(shard_count);

        for (ring, async_efd) in prepared {
            let (tx, rx) = mpsc::unbounded_channel();
            senders.push(tx);
            let exit_guard =
                ShardExitGuard::new(Arc::clone(&remaining_shards), Arc::clone(&all_stopped));
            let ring_health_rx = ring.iowq_supported().then(|| health_sub.clone());
            drop(handle.spawn(ring_task(
                ring,
                async_efd,
                rx,
                exit_guard,
                ring_health_rx,
                initial_max_workers,
            )));
        }

        Ok(Self {
            inner: Arc::new(ReactorInner {
                shards: senders.into_boxed_slice(),
                next_shard: AtomicUsize::new(0),
                closed: AtomicBool::new(false),
                remaining_shards,
                all_stopped,
                sq_entries,
            }),
        })
    }

    #[must_use]
    pub(crate) fn shard_count(&self) -> usize {
        self.inner.shards.len()
    }

    #[must_use]
    pub(crate) fn sq_entries(&self) -> u32 {
        self.inner.sq_entries
    }

    fn dispatch(&self, op: UringOp) -> Result<(), Errno> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(Errno::CANCELED);
        }
        let fair_key = current_fair_key();
        let idx = self.inner.next_shard.fetch_add(1, Ordering::Relaxed) % self.inner.shards.len();
        self.inner.shards[idx]
            .send(UringMessage::Op { fair_key, op })
            .map_err(|_| Errno::CANCELED)
    }

    pub async fn pread(
        &self,
        fd: impl IntoSharedFd,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, Errno> {
        let mut buf = try_vec_with_capacity::<u8>(len).map_err(|_| Errno::NOMEM)?;
        buf.resize(len, 0);
        let (mut filled, read_len) = self.pread_into(fd, offset, buf).await?;
        filled.truncate(read_len);
        Ok(filled)
    }

    pub async fn pread_into(
        &self,
        fd: impl IntoSharedFd,
        offset: u64,
        buf: Vec<u8>,
    ) -> Result<(Vec<u8>, usize), Errno> {
        let len = buf.len();
        self.pread_range(fd, offset, buf, 0..len).await
    }

    pub async fn pread_range(
        &self,
        fd: impl IntoSharedFd,
        offset: u64,
        buf: Vec<u8>,
        range: Range<usize>,
    ) -> Result<(Vec<u8>, usize), Errno> {
        validate_range(&buf, &range)?;
        let validated = FileOffset::try_from(offset)?;
        let shared = fd.into_shared_fd();
        let raw_fd = shared.borrow_fd().ok_or(Errno::BADF)?.as_raw_fd();
        let (tx, rx) = oneshot::channel();
        self.dispatch(UringOp::Pread {
            fd: shared,
            raw_fd,
            offset: validated.get(),
            buf,
            range,
            reply: tx,
        })?;
        let (returned, res) = rx.await.map_err(|_| Errno::CANCELED)?;
        res.map(|n| (returned, n))
    }

    pub async fn pwrite(
        &self,
        fd: impl IntoSharedFd,
        offset: u64,
        buf: Vec<u8>,
    ) -> Result<(Vec<u8>, usize), Errno> {
        let len = buf.len();
        let (returned, res) = self.pwrite_range(fd, offset, buf, 0..len).await;
        res.map(|n| (returned, n))
    }

    pub async fn pwrite_range(
        &self,
        fd: impl IntoSharedFd,
        offset: u64,
        buf: Vec<u8>,
        range: Range<usize>,
    ) -> (Vec<u8>, Result<usize, Errno>) {
        if let Err(errno) = validate_range(&buf, &range) {
            return (buf, Err(errno));
        }
        let validated = match FileOffset::try_from(offset) {
            Ok(v) => v,
            Err(errno) => return (buf, Err(errno)),
        };
        let shared = fd.into_shared_fd();
        let Some(raw_fd) = shared.borrow_fd().map(|f| f.as_raw_fd()) else {
            return (buf, Err(Errno::BADF));
        };
        let (tx, rx) = oneshot::channel();
        if let Err(errno) = self.dispatch(UringOp::Pwrite {
            fd: shared,
            raw_fd,
            offset: validated.get(),
            buf,
            range,
            reply: tx,
        }) {
            return (Vec::new(), Err(errno));
        }
        rx.await.unwrap_or((Vec::new(), Err(Errno::CANCELED)))
    }

    pub async fn statx(
        &self,
        dirfd: impl IntoSharedFd,
        path: CString,
        flags: AtFlags,
        mask: StatxFlags,
    ) -> Result<Statx, Errno> {
        let shared = dirfd.into_shared_fd();
        let raw_fd = shared.borrow_fd().ok_or(Errno::BADF)?.as_raw_fd();
        let (tx, rx) = oneshot::channel();
        self.dispatch(UringOp::Statx {
            dirfd: shared,
            raw_fd,
            path,
            flags,
            mask,
            reply: tx,
        })?;
        rx.await.unwrap_or(Err(Errno::CANCELED))
    }

    pub async fn openat(
        &self,
        dirfd: impl IntoSharedFd,
        path: CString,
        flags: OFlags,
        mode: Mode,
    ) -> Result<OwnedFd, Errno> {
        let shared = dirfd.into_shared_fd();
        let raw_fd = shared.borrow_fd().ok_or(Errno::BADF)?.as_raw_fd();
        let (tx, rx) = oneshot::channel();
        self.dispatch(UringOp::Openat {
            dirfd: shared,
            raw_fd,
            path,
            flags,
            mode,
            reply: tx,
        })?;
        rx.await.unwrap_or(Err(Errno::CANCELED))
    }

    pub async fn fsync(&self, fd: impl IntoSharedFd, datasync: bool) -> Result<(), Errno> {
        let shared = fd.into_shared_fd();
        let raw_fd = shared.borrow_fd().ok_or(Errno::BADF)?.as_raw_fd();
        let (tx, rx) = oneshot::channel();
        self.dispatch(UringOp::Fsync {
            fd: shared,
            raw_fd,
            datasync,
            reply: tx,
        })?;
        rx.await.unwrap_or(Err(Errno::CANCELED))
    }

    pub async fn close(&self, fd: OwnedFd) -> Result<(), Errno> {
        let (tx, rx) = oneshot::channel();
        self.dispatch(UringOp::Close { fd, reply: tx })?;
        rx.await.unwrap_or(Err(Errno::CANCELED))
    }

    pub async fn shutdown(&self) {
        self.inner.closed.store(true, Ordering::Release);
        for shard in &self.inner.shards {
            if let Err(unsent) = shard.send(UringMessage::Shutdown) {
                drop(unsent);
            }
        }
        loop {
            let mut notified = std::pin::pin!(self.inner.all_stopped.notified());
            let ready = notified.as_mut().enable();
            if self.inner.remaining_shards.load(Ordering::Acquire) == 0 {
                return;
            }
            if !ready {
                notified.await;
            }
        }
    }
}

fn map_pool_err(err: IoPoolError) -> Errno {
    match err {
        IoPoolError::Oom(_) => Errno::NOMEM,
        IoPoolError::Closed | IoPoolError::Panicked => Errno::IO,
    }
}

#[derive(Clone)]
pub struct HostIo {
    ring: Option<IoUringReactor>,
    pool: IoPool,
}

impl fmt::Debug for HostIo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostIo")
            .field("io_uring", &self.is_io_uring())
            .field("ring", &self.ring)
            .field("pool", &self.pool)
            .finish()
    }
}

impl HostIo {
    #[must_use]
    pub fn new(pool: IoPool) -> Self {
        Self::with_health(pool, HostHealthHandle::local_host())
    }

    #[must_use]
    pub fn with_health(pool: IoPool, health: impl Borrow<HostHealthHandle>) -> Self {
        let ring = match IoUringReactor::try_new_with_health(health.borrow()) {
            Ok(reactor) => {
                tracing::debug!(
                    shards = reactor.shard_count(),
                    sq_entries = reactor.sq_entries(),
                    "io_uring reactor initialized"
                );
                Some(reactor)
            }
            Err(errno) => {
                tracing::info!(
                    error = %errno,
                    "io_uring unavailable; using IoPool for host I/O"
                );
                None
            }
        };
        Self { ring, pool }
    }

    #[must_use]
    pub(crate) fn is_io_uring(&self) -> bool {
        self.ring.is_some()
    }

    #[must_use]
    pub fn pool(&self) -> &IoPool {
        &self.pool
    }

    #[must_use]
    pub(crate) fn reactor(&self) -> Option<&IoUringReactor> {
        self.ring.as_ref()
    }

    pub async fn pread(
        &self,
        fd: impl IntoSharedFd,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, Errno> {
        if let Some(ring) = &self.ring {
            return ring.pread(fd, offset, len).await;
        }
        let mut buf = try_vec_with_capacity::<u8>(len).map_err(|_| Errno::NOMEM)?;
        buf.resize(len, 0);
        let (mut filled, read_len) = self.pread_into(fd, offset, buf).await?;
        filled.truncate(read_len);
        Ok(filled)
    }

    pub async fn pread_into(
        &self,
        fd: impl IntoSharedFd,
        offset: u64,
        buf: Vec<u8>,
    ) -> Result<(Vec<u8>, usize), Errno> {
        let len = buf.len();
        self.pread_range(fd, offset, buf, 0..len).await
    }

    pub async fn pread_range(
        &self,
        fd: impl IntoSharedFd,
        offset: u64,
        mut buf: Vec<u8>,
        range: Range<usize>,
    ) -> Result<(Vec<u8>, usize), Errno> {
        if let Some(ring) = &self.ring {
            return ring.pread_range(fd, offset, buf, range).await;
        }
        validate_range(&buf, &range)?;
        let validated = FileOffset::try_from(offset)?;
        let shared = fd.into_shared_fd();
        self.pool
            .spawn(move || {
                let raw = shared.borrow_fd().ok_or(Errno::BADF)?;
                let n = retry_eintr(|| {
                    rustix::io::pread(raw, &mut buf[range.clone()], validated.get())
                })?;
                Ok((buf, n))
            })
            .await
            .map_err(map_pool_err)?
    }

    pub async fn pwrite(
        &self,
        fd: impl IntoSharedFd,
        offset: u64,
        buf: Vec<u8>,
    ) -> Result<(Vec<u8>, usize), Errno> {
        let len = buf.len();
        let (returned, res) = self.pwrite_range(fd, offset, buf, 0..len).await;
        res.map(|n| (returned, n))
    }

    pub async fn pwrite_range(
        &self,
        fd: impl IntoSharedFd,
        offset: u64,
        buf: Vec<u8>,
        range: Range<usize>,
    ) -> (Vec<u8>, Result<usize, Errno>) {
        if let Some(ring) = &self.ring {
            return ring.pwrite_range(fd, offset, buf, range).await;
        }
        if let Err(errno) = validate_range(&buf, &range) {
            return (buf, Err(errno));
        }
        let validated = match FileOffset::try_from(offset) {
            Ok(v) => v,
            Err(errno) => return (buf, Err(errno)),
        };
        let shared = fd.into_shared_fd();
        match self
            .pool
            .spawn(move || {
                let res = shared.borrow_fd().ok_or(Errno::BADF).and_then(|raw| {
                    retry_eintr(|| rustix::io::pwrite(raw, &buf[range.clone()], validated.get()))
                });
                (buf, res)
            })
            .await
        {
            Ok(pair) => pair,
            Err(err) => (Vec::new(), Err(map_pool_err(err))),
        }
    }

    pub async fn statx(
        &self,
        dirfd: impl IntoSharedFd,
        path: CString,
        flags: AtFlags,
        mask: StatxFlags,
    ) -> Result<Statx, Errno> {
        if let Some(ring) = &self.ring {
            return ring.statx(dirfd, path, flags, mask).await;
        }
        let shared = dirfd.into_shared_fd();
        self.pool
            .spawn(move || {
                let raw = shared.borrow_fd().ok_or(Errno::BADF)?;
                retry_eintr(|| rustix::fs::statx(raw, path.as_c_str(), flags, mask))
            })
            .await
            .map_err(map_pool_err)?
    }

    pub async fn openat(
        &self,
        dirfd: impl IntoSharedFd,
        path: CString,
        flags: OFlags,
        mode: Mode,
    ) -> Result<OwnedFd, Errno> {
        if let Some(ring) = &self.ring {
            return ring.openat(dirfd, path, flags, mode).await;
        }
        let shared = dirfd.into_shared_fd();
        self.pool
            .spawn(move || {
                let raw = shared.borrow_fd().ok_or(Errno::BADF)?;
                retry_eintr(|| rustix::fs::openat(raw, path.as_c_str(), flags, mode))
            })
            .await
            .map_err(map_pool_err)?
    }

    pub async fn reopen(&self, pinned: impl IntoSharedFd, flags: OFlags) -> Result<OwnedFd, Errno> {
        let shared = pinned.into_shared_fd();
        let path = {
            let raw = shared.borrow_fd().ok_or(Errno::BADF)?;
            CString::new(proc_path(raw)).map_err(|_| Errno::INVAL)?
        };
        self.openat(shared, path, flags | OFlags::CLOEXEC, Mode::empty())
            .await
    }

    pub async fn fsync(&self, fd: impl IntoSharedFd, datasync: bool) -> Result<(), Errno> {
        if let Some(ring) = &self.ring {
            return ring.fsync(fd, datasync).await;
        }
        let shared = fd.into_shared_fd();
        self.pool
            .spawn(move || {
                let raw = shared.borrow_fd().ok_or(Errno::BADF)?;
                if datasync {
                    retry_eintr(|| rustix::fs::fdatasync(raw))
                } else {
                    retry_eintr(|| rustix::fs::fsync(raw))
                }
            })
            .await
            .map_err(map_pool_err)?
    }

    pub async fn close(&self, fd: OwnedFd) -> Result<(), Errno> {
        if let Some(ring) = &self.ring {
            return ring.close(fd).await;
        }
        self.pool
            .spawn(move || {
                let raw = fd.into_raw_fd();
                // SAFETY: Unavoidable because `libc::close` is required to observe the
                // kernel close `Errno` matching `IORING_OP_CLOSE`. `raw` was just
                // surrendered by `OwnedFd::into_raw_fd()`, giving this closure exclusive
                // ownership to close the descriptor exactly once.
                let rc = unsafe { libc::close(raw) };
                if rc == 0 { Ok(()) } else { Err(last_errno()) }
            })
            .await
            .map_err(map_pool_err)?
    }

    pub async fn shutdown(&self) {
        if let Some(ring) = self.reactor() {
            ring.shutdown().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;
    use std::io::Read;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;

    use rustix::fs::{AtFlags, Mode, OFlags, StatxFlags};
    use tempfile::tempdir;
    use voidport_actor::IoPool;

    use super::HostIo;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pool_fallback_supports_every_host_io_operation()
    -> Result<(), Box<dyn std::error::Error>> {
        let pool = IoPool::new()?;
        let io = HostIo {
            ring: None,
            pool: pool.clone(),
        };
        assert!(!io.is_io_uring());
        assert!(io.reactor().is_none());

        let dir = tempdir()?;
        let dir_file = std::fs::File::open(dir.path())?;
        let dirfd = Arc::new(OwnedFd::from(dir_file));

        let name = CString::new("fallback.bin")?;
        let created = io
            .openat(
                Arc::clone(&dirfd),
                name.clone(),
                OFlags::CREATE | OFlags::RDWR | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )
            .await?;
        let fd = Arc::new(created);

        let payload = b"fallback-path-payload".to_vec();
        let (returned, written) = io.pwrite(Arc::clone(&fd), 0, payload.clone()).await?;
        assert_eq!(written, payload.len());
        assert_eq!(returned, payload);

        io.fsync(Arc::clone(&fd), true).await?;
        io.fsync(Arc::clone(&fd), false).await?;

        let read = io.pread(Arc::clone(&fd), 0, payload.len()).await?;
        assert_eq!(read, payload);

        let (buf, n) = io.pread_into(Arc::clone(&fd), 9, vec![0u8; 4]).await?;
        assert_eq!(n, 4);
        assert_eq!(&buf[..n], b"path");

        let stat_named = io
            .statx(
                Arc::clone(&dirfd),
                name,
                AtFlags::SYMLINK_NOFOLLOW,
                StatxFlags::BASIC_STATS,
            )
            .await?;
        assert_eq!(stat_named.stx_size, u64::try_from(payload.len())?);

        let stat_empty = io
            .statx(
                Arc::clone(&fd),
                CString::new("")?,
                AtFlags::EMPTY_PATH,
                StatxFlags::BASIC_STATS,
            )
            .await?;
        assert_eq!(stat_empty.stx_ino, stat_named.stx_ino);

        let owned_fd = Arc::into_inner(fd).ok_or("single fd ref")?;
        io.close(owned_fd).await?;

        let (mut read_end, write_end) = UnixStream::pair()?;
        io.close(OwnedFd::from(write_end)).await?;
        let mut eof = [0u8; 1];
        assert_eq!(read_end.read(&mut eof)?, 0);

        io.shutdown().await;
        pool.close().await;
        Ok(())
    }
}
