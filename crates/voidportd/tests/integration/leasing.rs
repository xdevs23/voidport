//! A session of a device whose opens take a lease: it subscribes, so the
//! server can recall what it leased, and renews the window the guest replies
//! to a recall within.

#![forbid(unsafe_code)]

use rustix::fs::OFlags;
use voidport_proto::chain::{ChainHead, ChainKind, ChannelNumber};
use voidport_proto::frame::Frame;
use voidport_proto::limits::LIMITS;
use voidport_proto::ops::file::open_flags;
use voidport_proto::ops::recall::{RenewRequest, RenewResponse};
use voidport_proto::ops::subscribe::{SubscribeRequest, SubscribeResponse};
use zerocopy::IntoBytes as _;
use zerocopy::byteorder::little_endian::U32;

use crate::frontend::{Device, REPLY_LEN, Wait, body, frame, hello, lookup_in_session, open_node};
use voidport_test_server::wire::ROOT;

/// Room for the snapshot of the one rule of the namespace the tests share,
/// and for a notification after it.
const LISTEN_CHAINS: usize = 4;

/// Opens a session on `channel`, whose notifications arrive in listen chains
/// on queue `listening`, and whose requests go through queue 0.
pub fn leasing_session(device: &mut Device<'_>, wait: &impl Wait, channel: u64, listening: usize) {
    let reply = device.exchange(wait, 0, channel, &hello(1), &[], &[REPLY_LEN]);
    assert_eq!(
        Frame::parse(&reply, &LIMITS).expect("a reply").status(),
        Ok(0)
    );
    let reply_len = u32::try_from(REPLY_LEN).expect("a short reply area");
    let listen = ChainHead::new(ChannelNumber(channel), ChainKind::Listen, reply_len);
    for _ in 0..LISTEN_CHAINS {
        let _listening = device.send(listening, listen.as_bytes(), &[], &[REPLY_LEN]);
    }
    let subscribe = SubscribeRequest {
        reserved: U32::ZERO,
    };
    let reply = device.exchange(
        wait,
        0,
        channel,
        &frame(5, ROOT, &subscribe, &[]),
        &[],
        &[REPLY_LEN],
    );
    let _subscribed: SubscribeResponse = body(&reply);
}

/// Renews the recall window on `channel`, looks up `name` before renewing so
/// the lookup takes no delegation that a writable open would have to recall,
/// and opens `name` with `flags` under a lease.
pub fn leased_open(
    device: &mut Device<'_>,
    wait: &impl Wait,
    channel: u64,
    name: &str,
    flags: OFlags,
) -> (u64, u64) {
    let node = lookup_in_session(device, wait, channel, name);
    let renew = RenewRequest {
        reserved: U32::ZERO,
    };
    let reply = device.exchange(
        wait,
        0,
        channel,
        &frame(6, 0, &renew, &[]),
        &[],
        &[REPLY_LEN],
    );
    let granted: RenewResponse = body(&reply);
    assert_ne!(
        granted.window_ns.get(),
        0,
        "the server grants the guest a window, which a lease needs"
    );
    let opened = open_node(device, wait, channel, node, flags);
    assert_eq!(
        opened.flags & open_flags::UNCACHED,
        0,
        "the session leases the file"
    );
    (opened.handle, opened.node)
}
