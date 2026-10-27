//! What the tests of leases and delegations share.

use std::os::fd::AsFd as _;
use std::time::Duration;

use rustix::fs::{Mode, OFlags};
use voidport_proto::frame::Frame;
use voidport_proto::limits::LIMITS;
use voidport_proto::ops::recall::Recall;
use voidport_session::Window;
use voidport_test_host::TempDir;

use crate::data::recall::Recalls;
use crate::data::subscribe::{Notice, NotificationQueue, Wake};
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

pub async fn sent_recall(queue: &NotificationQueue) -> Recall {
    let Wake::Notice(Notice::Frame(bytes)) = queue.next().await else {
        panic!("a recall is sent");
    };
    let frame = Frame::parse(&bytes, &LIMITS).expect("a frame");
    *frame.notification::<Recall>().expect("a recall").body()
}
