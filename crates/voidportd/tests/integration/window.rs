//! The shared memory window as a frontend keeps it: the test serves the
//! backend channel of the device and records every map and unmap the device
//! asks for.

#![forbid(unsafe_code)]

use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex, PoisonError};

use rustix::io::Errno;
use vhost::vhost_user::message::{VhostUserMMap, VhostUserMMapFlags};
use vhost::vhost_user::{
    VhostUserFrontend as _, VhostUserFrontendReqHandler, VhostUserProtocolFeatures,
};
use voidport_keeper::channel::BackendChannel;
use voidport_proto::frame::Frame;
use voidport_proto::limits::LIMITS;
use voidport_proto::message::RequestBody;

use crate::frontend::{Device, REPLY_LEN, Wait, frame};

/// The protocol features of a frontend that keeps a window for the device.
pub const WINDOW_PROTOCOL: VhostUserProtocolFeatures = VhostUserProtocolFeatures::REPLY_ACK
    .union(VhostUserProtocolFeatures::BACKEND_REQ)
    .union(VhostUserProtocolFeatures::BACKEND_SEND_FD)
    .union(VhostUserProtocolFeatures::SHMEM);

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WindowRequest {
    /// `file` holds the bytes of the whole file handed over.
    Map {
        offset: u64,
        len: u64,
        file_offset: u64,
        writable: bool,
        file: Vec<u8>,
    },
    Unmap {
        offset: u64,
        len: u64,
    },
}

#[derive(Default)]
struct Recorder {
    requests: Mutex<Vec<WindowRequest>>,
}

impl Recorder {
    fn record(&self, request: WindowRequest) {
        self.requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(request);
    }
}

impl VhostUserFrontendReqHandler for Recorder {
    fn shmem_map(&self, request: &VhostUserMMap, fd: &dyn AsRawFd) -> io::Result<u64> {
        // The descriptor is open while the request is served, so the link of
        // the process to it opens the same file.
        let file = fs::read(format!("/proc/self/fd/{}", fd.as_raw_fd()))?;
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

/// A window the test keeps for a device, which sends its maps and unmaps on
/// a backend channel the test serves until the window is dropped.
pub struct Window {
    recorder: Arc<Recorder>,
    channel: Option<BackendChannel>,
}

impl Window {
    pub fn handed_to(device: &mut Device<'_>) -> Self {
        let recorder = Arc::new(Recorder::default());
        let (channel, handed) = BackendChannel::serve(Arc::clone(&recorder), true, "test-window")
            .expect("the backend channel is served");
        device
            .frontend
            .set_backend_request_fd(&handed)
            .expect("the device takes the backend channel");
        Self {
            recorder,
            channel: Some(channel),
        }
    }

    pub fn requests(&self) -> Vec<WindowRequest> {
        self.recorder
            .requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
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
    Frame::parse(&reply, &LIMITS)
        .expect("a reply")
        .status()
        .expect("a response")
}
