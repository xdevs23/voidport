// SPDX-License-Identifier: AGPL-3.0-only

mod bulk_batch_tests;
mod close_retry_tests;
mod dax_deleg_tests;
mod ext_break_tests;
mod lease_tests;
mod race_and_teardown_tests;
mod regression_tests;
mod scale_and_store_tests;
mod sharding_tests;
mod watch_give_up_tests;

use std::fmt::Debug;
use std::fs::{File, OpenOptions};
use std::future::Future;
use std::io::Write;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;
use tokio::sync::mpsc;
use voidport_host::{HostAttr, HostIdentity, PIN_FLAGS};
use voidport_proto::ops::dax::WindowAccess;
use voidport_proto::ops::recall::Grants;
use voidport_session::Window;

use crate::{
    ChannelId, CoherenceConfig, CoherenceHandle, CoherenceRunner, Coverage, DaxMapRequest,
    DaxWindowBackend, NoticeSink, OpenFileRequest, SessionId, spawn_coherence_actor,
};

pub(crate) fn must<T, E: Debug>(res: Result<T, E>, msg: &str) -> T {
    match res {
        Ok(val) => val,
        Err(err) => panic!("{msg}: {err:?}"),
    }
}

pub(crate) fn must_some<T>(opt: Option<T>, msg: &str) -> T {
    match opt {
        Some(val) => val,
        None => panic!("{msg}"),
    }
}

pub(crate) fn page_size() -> u64 {
    must(
        u64::try_from(rustix::param::page_size()),
        "page size fits u64",
    )
}

pub(crate) fn open_fd_count_under(dir: &Path) -> usize {
    let entries = must(std::fs::read_dir("/proc/self/fd"), "read /proc/self/fd");
    entries
        .filter_map(Result::ok)
        .filter(|entry| {
            std::fs::read_link(entry.path()).is_ok_and(|target| target.starts_with(dir))
        })
        .count()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NoticeEvent {
    Recall {
        session: SessionId,
        recall_id: u64,
        node_id: u64,
        covers: Grants,
    },
    WindowRecall {
        session: SessionId,
        recall_id: u64,
        node_id: u64,
        from_offset: u64,
    },
}

pub(crate) struct TestSink {
    tx: mpsc::UnboundedSender<NoticeEvent>,
}

impl TestSink {
    pub(crate) fn new() -> (Arc<Self>, mpsc::UnboundedReceiver<NoticeEvent>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (Arc::new(Self { tx }), rx)
    }
}

impl NoticeSink for TestSink {
    fn send_recall(&self, session: SessionId, recall_id: u64, node_id: u64, covers: Grants) {
        if self
            .tx
            .send(NoticeEvent::Recall {
                session,
                recall_id,
                node_id,
                covers,
            })
            .is_err()
        {
            tracing::trace!("test notice receiver dropped");
        }
    }

    fn send_window_recall(
        &self,
        session: SessionId,
        recall_id: u64,
        node_id: u64,
        from_offset: u64,
    ) {
        if self
            .tx
            .send(NoticeEvent::WindowRecall {
                session,
                recall_id,
                node_id,
                from_offset,
            })
            .is_err()
        {
            tracing::trace!("test notice receiver dropped");
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DaxEvent {
    Mapped {
        channel: ChannelId,
        shm_offset: u64,
        len: u64,
        file_offset: u64,
        writable: bool,
    },
    Unmapped {
        channel: ChannelId,
        shm_offset: u64,
        len: u64,
    },
}

pub(crate) struct TestDaxBackend {
    tx: mpsc::UnboundedSender<DaxEvent>,
    map_count: AtomicUsize,
    unmap_count: AtomicUsize,
    fail_unmap: AtomicBool,
}

impl TestDaxBackend {
    pub(crate) fn new() -> (Arc<Self>, mpsc::UnboundedReceiver<DaxEvent>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (
            Arc::new(Self {
                tx,
                map_count: AtomicUsize::new(0),
                unmap_count: AtomicUsize::new(0),
                fail_unmap: AtomicBool::new(false),
            }),
            rx,
        )
    }

    pub(crate) fn map_count(&self) -> usize {
        self.map_count.load(Ordering::SeqCst)
    }

    pub(crate) fn unmap_count(&self) -> usize {
        self.unmap_count.load(Ordering::SeqCst)
    }

    pub(crate) fn set_fail_unmap(&self, fail: bool) {
        self.fail_unmap.store(fail, Ordering::SeqCst);
    }
}

impl DaxWindowBackend for TestDaxBackend {
    fn map_region<'a>(
        &'a self,
        channel: ChannelId,
        shm_offset: u64,
        len: u64,
        _fd: BorrowedFd<'a>,
        file_offset: u64,
        writable: bool,
    ) -> Pin<Box<dyn Future<Output = Result<(), Errno>> + Send + 'a>> {
        Box::pin(async move {
            assert!(self.map_count.fetch_add(1, Ordering::SeqCst) < usize::MAX);
            if self
                .tx
                .send(DaxEvent::Mapped {
                    channel,
                    shm_offset,
                    len,
                    file_offset,
                    writable,
                })
                .is_err()
            {
                tracing::trace!("test dax receiver dropped");
            }
            Ok(())
        })
    }

    fn unmap_region(
        &self,
        channel: ChannelId,
        shm_offset: u64,
        len: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), Errno>> + Send + '_>> {
        Box::pin(async move {
            if self.fail_unmap.load(Ordering::SeqCst) {
                return Err(Errno::IO);
            }
            assert!(self.unmap_count.fetch_add(1, Ordering::SeqCst) < usize::MAX);
            if self
                .tx
                .send(DaxEvent::Unmapped {
                    channel,
                    shm_offset,
                    len,
                })
                .is_err()
            {
                tracing::trace!("test dax receiver dropped");
            }
            Ok(())
        })
    }
}

pub(crate) fn start_harness(
    config: CoherenceConfig,
) -> (
    CoherenceHandle,
    CoherenceRunner,
    mpsc::UnboundedReceiver<NoticeEvent>,
    Arc<TestDaxBackend>,
    mpsc::UnboundedReceiver<DaxEvent>,
) {
    let (sink, notices) = TestSink::new();
    let (dax, dax_events) = TestDaxBackend::new();
    let (handle, runner) = must(
        spawn_coherence_actor(sink, Arc::clone(&dax), config),
        "coherence actor starts",
    );
    (handle, runner, notices, dax, dax_events)
}

pub(crate) fn create_ext4_file(
    dir: &Path,
    name: &str,
    size: usize,
) -> (Arc<OwnedFd>, HostIdentity) {
    let path = dir.join(name);
    let mut file = must(
        OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path),
        "create ext4 test file",
    );
    let data = vec![b'x'; size];
    must(file.write_all(&data), "write ext4 test file");
    must(file.sync_all(), "sync ext4 test file");
    drop(file);
    pin_path(&path)
}

pub(crate) fn pin_path(path: &Path) -> (Arc<OwnedFd>, HostIdentity) {
    let fd = must(
        rustix::fs::open(path, PIN_FLAGS, Mode::empty()),
        "pin path with O_PATH",
    );
    let attr = must(HostAttr::of(fd.as_fd()), "statx pinned path");
    (Arc::new(fd), attr.host_identity())
}

pub(crate) fn pin_existing_ro(path: &Path) -> (Arc<OwnedFd>, HostIdentity) {
    let fd: OwnedFd = must(File::open(path), "open existing path").into();
    let attr = must(HostAttr::of(fd.as_fd()), "statx existing path");
    (Arc::new(fd), attr.host_identity())
}

pub(crate) async fn subscribe_with_window(
    handle: &CoherenceHandle,
    session: SessionId,
    window: Window,
) {
    must(handle.subscribe(session).await, "subscribe");
    let granted = must(
        handle.grant_window(session, Some(window)).await,
        "grant_window",
    );
    assert_eq!(granted, Some(window));
}

pub(crate) fn default_window() -> Window {
    must_some(
        Window::new(Duration::from_secs(10), Duration::from_secs(5)),
        "valid window",
    )
}

pub(crate) async fn recv_notice(rx: &mut mpsc::UnboundedReceiver<NoticeEvent>) -> NoticeEvent {
    must_some(rx.recv().await, "notice channel closed")
}

pub(crate) async fn recv_dax(rx: &mut mpsc::UnboundedReceiver<DaxEvent>) -> DaxEvent {
    must_some(rx.recv().await, "DAX event channel closed")
}

pub(crate) async fn ack_next_recall(
    handle: &CoherenceHandle,
    notices: &mut mpsc::UnboundedReceiver<NoticeEvent>,
    expected_session: SessionId,
) -> (u64, Grants) {
    match recv_notice(notices).await {
        NoticeEvent::Recall {
            session,
            recall_id,
            node_id,
            covers,
        } => {
            assert_eq!(session, expected_session);
            must(handle.recalled(session, recall_id).await, "ack recall");
            (node_id, covers)
        }
        other @ NoticeEvent::WindowRecall { .. } => panic!("expected Recall, got {other:?}"),
    }
}

pub(crate) fn open_req(
    session: SessionId,
    identity: HostIdentity,
    node_id: u64,
    coverage: Coverage,
    pinned: &Arc<OwnedFd>,
    flags: OFlags,
) -> OpenFileRequest {
    OpenFileRequest {
        session,
        identity,
        node_id,
        coverage,
        pinned: Arc::clone(pinned),
        flags,
        created: None,
        transfer: None,
    }
}

pub(crate) struct DaxReqSpec {
    pub(crate) session: SessionId,
    pub(crate) channel: ChannelId,
    pub(crate) identity: HostIdentity,
    pub(crate) node_id: u64,
    pub(crate) file_offset: u64,
    pub(crate) window_offset: u64,
    pub(crate) len: u64,
    pub(crate) access: WindowAccess,
    pub(crate) handle_cached: bool,
    pub(crate) fallback_fd: Option<Arc<OwnedFd>>,
}

impl DaxReqSpec {
    pub(crate) fn simple(
        session: SessionId,
        channel: ChannelId,
        identity: HostIdentity,
        node_id: u64,
        window_offset: u64,
        len: u64,
        access: WindowAccess,
    ) -> DaxMapRequest {
        Self {
            session,
            channel,
            identity,
            node_id,
            file_offset: 0,
            window_offset,
            len,
            access,
            handle_cached: access == WindowAccess::ReadWrite,
            fallback_fd: None,
        }
        .into_req()
    }

    pub(crate) fn into_req(self) -> DaxMapRequest {
        DaxMapRequest {
            session: self.session,
            channel: self.channel,
            identity: self.identity,
            node_id: self.node_id,
            file_offset: self.file_offset,
            window_offset: self.window_offset,
            len: self.len,
            access: self.access,
            handle_cached: self.handle_cached,
            handle_readable: true,
            handle_writable: self.access == WindowAccess::ReadWrite,
            fallback_fd: self.fallback_fd,
        }
    }
}
