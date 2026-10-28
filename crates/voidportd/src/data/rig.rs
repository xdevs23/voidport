//! What the tests of leases and delegations share.

use std::os::fd::AsFd as _;
use std::sync::Arc;
use std::time::Duration;

use rustix::fs::{Mode, OFlags};
use voidport_proto::frame::Frame;
use voidport_proto::limits::LIMITS;
use voidport_proto::ops::recall::Recall;
use voidport_session::Window;
use voidport_test_host::TempDir;

use crate::data::recall::Recalls;
use crate::data::subscribe::{NotificationQueue, Wake, recall_frame};
use crate::data::unnamed::NodeFd;
use crate::host::attr::{HostAttr, NodeIdentity};

/// A file of `scratch` opened by path, as a node pins it.
pub fn pinned_file(scratch: &TempDir, name: &str) -> (NodeFd, NodeIdentity) {
    let pinned = rustix::fs::open(scratch.write(name, b"data"), OFlags::PATH, Mode::empty())
        .expect("the file opens by path");
    let identity = HostAttr::of(pinned.as_fd())
        .expect("stattable")
        .node_identity();
    (NodeFd::detached(pinned), identity)
}

pub async fn renew_window(recalls: &Recalls, length: Duration) {
    let window = Window::new(length, Duration::from_millis(100));
    let _window = recalls.renew(window.expect("a window")).await;
}

/// The next recall the writer of `queue` reads from `recalls`.
pub async fn sent_recall(recalls: &Recalls, queue: &Arc<NotificationQueue>) -> Recall {
    let notice = loop {
        let Wake::RecallsOwed = queue.next().await else {
            panic!("a recall is sent");
        };
        if let Some(notice) = recalls.take_owed(queue) {
            break notice;
        }
    };
    let bytes = recall_frame(&notice).expect("an encodable recall");
    let frame = Frame::parse(&bytes, &LIMITS).expect("a frame");
    *frame.notification::<Recall>().expect("a recall").body()
}
