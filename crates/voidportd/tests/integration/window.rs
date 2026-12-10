//! The shared memory window as a frontend keeps it: the test serves the
//! backend channel of the device and records every map and unmap the device
//! asks for.

#![forbid(unsafe_code)]

use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::sync::{Arc, mpsc};

use rustix::io::Errno;
use tokio::sync::mpsc as tokio_mpsc;
use vhost::vhost_user::message::{VhostUserHeaderFlag, VhostUserMMap, VhostUserMMapFlags};
use vhost::vhost_user::{
    VhostUserFrontend as _, VhostUserFrontendReqHandler, VhostUserProtocolFeatures,
};
use voidport_keeper::channel::BackendChannel;
use voidport_linux_limits::LIMITS;
use voidport_proto::frame::Frame;
use voidport_proto::message::RequestBody;

use crate::frontend::{Device, REPLY_LEN, Wait, frame};

/// The protocol features of a frontend that keeps a window for the device.
pub const WINDOW_PROTOCOL: VhostUserProtocolFeatures = VhostUserProtocolFeatures::REPLY_ACK
    .union(VhostUserProtocolFeatures::BACKEND_REQ)
    .union(VhostUserProtocolFeatures::BACKEND_SEND_FD)
    .union(VhostUserProtocolFeatures::SHMEM);

/// The file a descriptor is open on, by its device and inode numbers. Read
/// without opening the file, which would break a lease the server holds on
/// it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileId {
    device: u64,
    inode: u64,
}

impl FileId {
    pub fn of(path: &Path) -> io::Result<Self> {
        let metadata = fs::metadata(path)?;
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WindowRequest {
    /// `file` is the file handed over.
    Map {
        offset: u64,
        len: u64,
        file_offset: u64,
        writable: bool,
        file: FileId,
    },
    Unmap {
        offset: u64,
        len: u64,
    },
}

enum RecorderMsg {
    Record(WindowRequest),
    Snapshot(mpsc::SyncSender<Vec<WindowRequest>>),
}

struct Recorder {
    tx: tokio_mpsc::UnboundedSender<RecorderMsg>,
    hold_tx: Option<tokio_mpsc::UnboundedSender<mpsc::SyncSender<io::Result<()>>>>,
}

impl Recorder {
    fn spawn(hold: Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>) -> Self {
        let (tx, mut rx) = tokio_mpsc::unbounded_channel::<RecorderMsg>();
        drop(
            std::thread::Builder::new()
                .name("test-window-recorder".to_owned())
                .spawn(move || {
                    let mut requests = Vec::new();
                    while let Some(msg) = rx.blocking_recv() {
                        match msg {
                            RecorderMsg::Record(request) => requests.push(request),
                            RecorderMsg::Snapshot(reply) => {
                                drop(reply.send(requests.clone()));
                            }
                        }
                    }
                }),
        );
        let hold_tx = hold.map(|(arrived, released)| {
            let (htx, mut hrx) =
                tokio_mpsc::unbounded_channel::<mpsc::SyncSender<io::Result<()>>>();
            drop(
                std::thread::Builder::new()
                    .name("test-window-hold".to_owned())
                    .spawn(move || {
                        while let Some(reply) = hrx.blocking_recv() {
                            let res = arrived
                                .send(())
                                .map_err(|_| io::Error::from(Errno::PIPE))
                                .and_then(|()| {
                                    released.recv().map_err(|_| io::Error::from(Errno::PIPE))
                                });
                            drop(reply.send(res));
                        }
                    }),
            );
            htx
        });
        Self { tx, hold_tx }
    }

    fn record(&self, request: WindowRequest) {
        drop(self.tx.send(RecorderMsg::Record(request)));
    }

    fn snapshot(&self) -> Vec<WindowRequest> {
        let (tx, rx) = mpsc::sync_channel(1);
        if self.tx.send(RecorderMsg::Snapshot(tx)).is_err() {
            return Vec::new();
        }
        rx.recv().unwrap_or_default()
    }
}

impl VhostUserFrontendReqHandler for Recorder {
    fn shmem_map(&self, request: &VhostUserMMap, fd: &dyn AsRawFd) -> io::Result<u64> {
        if let Some(hold_tx) = &self.hold_tx {
            let (tx, rx) = mpsc::sync_channel(1);
            hold_tx.send(tx).map_err(|_| io::Error::from(Errno::PIPE))?;
            rx.recv().map_err(|_| io::Error::from(Errno::PIPE))??;
        }
        let file = FileId::of(Path::new(&format!("/proc/self/fd/{}", fd.as_raw_fd())))?;
        self.record(WindowRequest::Map {
            offset: request.shm_offset,
            len: request.len,
            file_offset: request.fd_offset,
            writable: request.flags & VhostUserMMapFlags::WRITABLE.bits() != 0,
            file,
        });
        Ok(0)
    }

    fn shmem_unmap(&self, request: &VhostUserMMap) -> io::Result<u64> {
        self.record(WindowRequest::Unmap {
            offset: request.shm_offset,
            len: request.len,
        });
        Ok(0)
    }
}

/// Each map waits in the frontend until the test lets it go, as QEMU leaves a
/// request on the backend channel unserved while it waits for the reply to a
/// message of its own.
pub struct HeldMaps {
    arrived: mpsc::Receiver<()>,
    release: mpsc::Sender<()>,
}

impl HeldMaps {
    /// Returns once a map waits in the frontend.
    pub fn wait_for_map(&self) {
        self.arrived
            .recv()
            .expect("the frontend serves its backend channel");
    }

    pub fn release_map(&self) {
        self.release
            .send(())
            .expect("the frontend serves its backend channel");
    }
}

/// A window the test keeps for a device, which sends its maps and unmaps on
/// a backend channel the test serves until the window is dropped.
pub struct Window {
    recorder: Arc<Recorder>,
    channel: Option<BackendChannel>,
}

impl Window {
    pub fn handed_to(device: &mut Device<'_>) -> Self {
        Self::serving(device, Recorder::spawn(None))
    }

    /// A window whose maps wait until the test lets each go.
    pub fn holding_maps_of(device: &mut Device<'_>) -> (Self, HeldMaps) {
        let (arrived, arrivals) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let recorder = Recorder::spawn(Some((arrived, released)));
        let held = HeldMaps {
            arrived: arrivals,
            release,
        };
        (Self::serving(device, recorder), held)
    }

    fn serving(device: &mut Device<'_>, recorder: Recorder) -> Self {
        let recorder = Arc::new(recorder);
        let (channel, handed) = BackendChannel::serve(Arc::clone(&recorder), true, "test-window")
            .expect("the backend channel is served");
        device
            .frontend
            .set_hdr_flags(VhostUserHeaderFlag::NEED_REPLY);
        device
            .frontend
            .set_backend_request_fd(&handed)
            .expect("the device takes the backend channel");
        device.frontend.set_hdr_flags(VhostUserHeaderFlag::empty());
        Self {
            recorder,
            channel: Some(channel),
        }
    }

    pub fn requests(&self) -> Vec<WindowRequest> {
        self.recorder.snapshot()
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        if let Some(channel) = self.channel.take() {
            channel.stop();
        }
    }
}

pub fn page() -> u64 {
    u64::try_from(rustix::param::page_size()).expect("a page size fits 64 bits")
}

pub fn errno_status(errno: Errno) -> i32 {
    -errno.raw_os_error()
}

/// Sends `body` on `channel` through queue 0 and returns the status of the
/// reply.
pub fn status_of_request<M: RequestBody>(
    device: &mut Device<'_>,
    wait: &impl Wait,
    channel: u64,
    request_id: u64,
    node_id: u64,
    body: &M,
) -> i32 {
    let request = frame(request_id, node_id, body, &[]);
    let reply = device.exchange(wait, 0, channel, &request, &[], &[REPLY_LEN]);
    status_of_reply(&reply)
}

pub fn status_of_reply(reply: &[u8]) -> i32 {
    Frame::parse(reply, &LIMITS)
        .expect("a reply")
        .status()
        .expect("a response")
}
