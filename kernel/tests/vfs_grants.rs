// SPDX-License-Identifier: GPL-2.0

use super::server::WINDOW_NS;
use super::writable::{FIRST_FILE, Held, Mapping, Peer, Received, mount, path, pattern, unmount};
use crate::{Result, load_module, unload_module};
use std::fs::{File, OpenOptions};
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};
use std::sync::Arc;
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::recall::Grants;

const LEASED: u64 = FIRST_FILE;
const UNCACHED: u64 = FIRST_FILE + 1;
const RACED: u64 = FIRST_FILE + 2;
const UNTIL_CLOSE: u64 = FIRST_FILE + 3;
const WRITTEN: u64 = FIRST_FILE + 4;
const GRANTED: u64 = FIRST_FILE + 5;
const CROSSED: u64 = FIRST_FILE + 6;
const SIZE: u64 = 10_000;
/// A window short enough that a case waits for a renewal, and long enough
/// that a renewal is answered within it.
const SHORT_WINDOW_NS: u64 = 4_000_000_000;

fn read(name: &str) -> Result<Vec<u8>> {
    Ok(std::fs::read(path(name))?)
}

fn reads_of(node: u64, received: &[Received]) -> usize {
    received
        .iter()
        .filter(|request| matches!(request, Received::Read { node: target, .. } if *target == node))
        .count()
}

fn file(name: &str, held: impl FnOnce(Held) -> Held) -> Held {
    held(Held::new(name, libc::S_IFREG | 0o644, pattern(0, 0..SIZE)))
}

/// A mount caches the pages of a file while the peer leases the file to it,
/// drops them when the peer recalls the lease or stops granting a window, and
/// reads a file opened without a lease by the peer every time.
pub(crate) fn run() -> Result {
    load_module()?;
    let peer = Peer::new(vec![
        file("leased", |held| held),
        file("uncached", Held::uncached),
        file("raced", |held| held),
        file("until-close", Held::until_close),
        file("written", |held| held),
        file("granted", Held::granted),
        file("crossed", Held::granted),
    ]);
    let session = mount(&peer, "")?;
    recall_drops_cached_pages(&peer)?;
    uncached_file_is_read_from_the_peer(&peer)?;
    subscription_is_made_again(&peer)?;
    recall_waits_for_a_read_in_flight(&peer)?;
    open_for_the_handle_drops_cached_pages(&peer)?;
    write_in_flight_across_a_recall_caches_nothing(&peer)?;
    recall_drops_kept_attributes_and_names(&peer)?;
    getattr_in_flight_across_a_recall_caches_nothing(&peer)?;
    unmount(session)?;
    lapse_drops_cached_pages()?;
    session_end_drops_cached_pages()?;
    println!(
        "page grant acceptance: a leased file is read from its cached pages until a recall, a lapse or a restart of the peer drops them, a file opened without a lease is read from the peer every time, and a granted file is shown from its kept attributes and name until a recall"
    );
    unload_module()
}

fn recall_drops_cached_pages(peer: &Peer) -> Result {
    assert_eq!(read("leased")?, pattern(0, 0..SIZE));
    assert_ne!(reads_of(LEASED, &peer.take()), 0);
    // The peer changes the bytes without a recall, so only the cached pages
    // can show the old ones.
    peer.replace_content(LEASED, pattern(1, 0..SIZE))?;
    assert_eq!(read("leased")?, pattern(0, 0..SIZE));
    assert_eq!(reads_of(LEASED, &peer.take()), 0);

    peer.recall(LEASED, 7)?;
    peer.wait_for(&Received::Recalled {
        node: LEASED,
        recall: 7,
    })?;
    assert_eq!(read("leased")?, pattern(1, 0..SIZE));
    assert_ne!(reads_of(LEASED, &peer.take()), 0);
    Ok(())
}

fn uncached_file_is_read_from_the_peer(peer: &Peer) -> Result {
    for _ in 0..2 {
        assert_eq!(read("uncached")?, pattern(0, 0..SIZE));
        assert_ne!(reads_of(UNCACHED, &peer.take()), 0);
    }
    let file = File::open(path("uncached"))?;
    let len = SIZE as usize;
    let shared = Mapping::new(&file, len, libc::PROT_READ, libc::MAP_SHARED).err();
    assert_eq!(
        shared.and_then(|error| error.raw_os_error()),
        Some(libc::ENODEV)
    );
    let private = Mapping::new(&file, len, libc::PROT_READ, libc::MAP_PRIVATE)?;
    assert_eq!(private.bytes(), pattern(0, 0..SIZE));
    Ok(())
}

/// The subscription ends with its connection, and the mount subscribes again
/// on another connection of the session to receive the recalls sent after.
fn subscription_is_made_again(peer: &Peer) -> Result {
    // A session ends with its last connection. A read whose reply the peer
    // withholds keeps one connection busy, so the lookup that sends the reply
    // opens a second one if the mount has none.
    peer.take();
    peer.withhold(&[Opcode::Read]);
    let reader = std::thread::spawn(|| read("uncached"));
    peer.wait(|fresh| reads_of(UNCACHED, fresh) != 0)?;
    peer.send_withheld();
    let bytes = reader.join().map_err(|_| "the reader panicked")??;
    assert_eq!(bytes, pattern(0, 0..SIZE));
    peer.end_subscription()?;
    peer.wait_subscribed(1, 2)?;
    peer.recall(LEASED, 8)?;
    peer.wait_for(&Received::Recalled {
        node: LEASED,
        recall: 8,
    })?;
    Ok(())
}

/// A recall that arrives while a read fills a page waits for the fill and
/// drops the page it filled, and the read caches no page with bytes from
/// before the writer that the reply to the recall lets go ahead.
fn recall_waits_for_a_read_in_flight(peer: &Peer) -> Result {
    let (old, new) = (pattern(0, 0..SIZE), pattern(1, 0..SIZE));
    peer.withhold(&[Opcode::Read]);
    let reader = std::thread::spawn(|| read("raced"));
    peer.wait(|fresh| reads_of(RACED, fresh) != 0)?;
    peer.recall_for_writer(RACED, 9, new.clone())?;
    peer.send_withheld();
    let bytes = reader.join().map_err(|_| "the reader panicked")??;
    // The pages that the read fills once the reply is answered show the bytes
    // of the writer.
    let overtaken_at = (bytes.iter().zip(&old))
        .take_while(|(byte, old_byte)| byte == old_byte)
        .count();
    assert_eq!(bytes[overtaken_at..], new[overtaken_at..]);
    peer.wait_for(&Received::Recalled {
        node: RACED,
        recall: 9,
    })?;
    assert_ne!(reads_of(RACED, &peer.take()), 0);
    assert_eq!(read("raced")?, new);
    Ok(())
}

/// The pages cached through a handle leased for its lifetime show the file
/// only until the handle closes, so the next open drops them.
fn open_for_the_handle_drops_cached_pages(peer: &Peer) -> Result {
    assert_eq!(read("until-close")?, pattern(0, 0..SIZE));
    assert_ne!(reads_of(UNTIL_CLOSE, &peer.take()), 0);
    peer.replace_content(UNTIL_CLOSE, pattern(1, 0..SIZE))?;
    assert_eq!(read("until-close")?, pattern(1, 0..SIZE));
    assert_ne!(reads_of(UNTIL_CLOSE, &peer.take()), 0);
    Ok(())
}

/// A write whose reply arrives after a recall of its file does not cache the
/// bytes it wrote, which the host may have overwritten since.
fn write_in_flight_across_a_recall_caches_nothing(peer: &Peer) -> Result {
    let file = Arc::new(OpenOptions::new().write(true).open(path("written"))?);
    peer.withhold(&[Opcode::Write]);
    let writing = file.clone();
    let writer = std::thread::spawn(move || writing.write_at(&pattern(2, 0..SIZE), 0));
    peer.wait_for(&Received::Write {
        node: WRITTEN,
        offset: 0,
        len: u32::try_from(SIZE)?,
    })?;
    peer.recall(WRITTEN, 10)?;
    peer.wait_for(&Received::Recalled {
        node: WRITTEN,
        recall: 10,
    })?;
    peer.send_withheld();
    let written = writer.join().map_err(|_| "the writer panicked")?;
    assert_eq!(written?, SIZE as usize);
    drop(file);
    assert_eq!(reads_of(WRITTEN, &peer.take()), 0);
    peer.replace_content(WRITTEN, pattern(3, 0..SIZE))?;
    assert_eq!(read("written")?, pattern(3, 0..SIZE));
    assert_ne!(reads_of(WRITTEN, &peer.take()), 0);
    Ok(())
}

fn permissions(name: &str) -> Result<u32> {
    Ok(std::fs::metadata(path(name))?.permissions().mode() & 0o7777)
}

/// The mount shows a granted file from what it caches, and queries the peer
/// again once the peer recalled its attributes and its name.
fn recall_drops_kept_attributes_and_names(peer: &Peer) -> Result {
    assert_eq!(permissions("granted")?, 0o644);
    let asked = peer.asked_about(GRANTED);
    // The peer changes the mode without a recall, so only the kept attributes
    // can show the old one.
    peer.set_permissions(GRANTED, 0o600)?;
    assert_eq!(permissions("granted")?, 0o644);
    assert_eq!(peer.asked_about(GRANTED), asked);

    peer.recall_covering(GRANTED, 11, Grants::ATTRIBUTES | Grants::NAMES)?;
    peer.wait_for(&Received::Recalled {
        node: GRANTED,
        recall: 11,
    })?;
    assert_eq!(permissions("granted")?, 0o600);
    assert_ne!(peer.asked_about(GRANTED), asked);
    Ok(())
}

/// A getattr whose reply arrives after a recall of the attributes it shows
/// caches nothing, since the peer may have changed them before the recall.
fn getattr_in_flight_across_a_recall_caches_nothing(peer: &Peer) -> Result {
    permissions("crossed")?;
    // The permission check of a path walk asks for the attributes of the
    // root, whose reply the peer would withhold as well, so the getattr in
    // flight comes from an fstat, which walks no path.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(path("crossed"))?;
    recall_attributes(peer, CROSSED, 12)?;
    peer.withhold(&[Opcode::Getattr]);
    let asked = peer.asked_about(CROSSED);
    let stat = std::thread::spawn(move || file.metadata());
    loop {
        // Read before the count: the peer counts a getattr before it
        // withholds the reply.
        let withholding = peer.withholds_a_reply();
        if peer.asked_about(CROSSED) != asked {
            break;
        }
        if withholding {
            return Err("the peer withholds the reply to another getattr of the mount".into());
        }
        if stat.is_finished() {
            return Err("the mount did not ask the peer about the recalled attributes".into());
        }
    }
    recall_attributes(peer, CROSSED, 13)?;
    peer.send_withheld();
    stat.join().map_err(|_| "the stat panicked")??;
    let asked = peer.asked_about(CROSSED);
    permissions("crossed")?;
    assert_ne!(peer.asked_about(CROSSED), asked);
    Ok(())
}

fn recall_attributes(peer: &Peer, node: u64, recall: u64) -> Result {
    peer.recall_covering(node, recall, Grants::ATTRIBUTES)?;
    peer.wait_for(&Received::Recalled { node, recall })
}

/// Once the peer stops granting a window, the mount drops every cached page,
/// and the next read of a file reaches the peer.
fn lapse_drops_cached_pages() -> Result {
    let peer = Peer::with_window(vec![file("leased", |held| held)], SHORT_WINDOW_NS);
    let session = mount(&peer, "")?;
    assert_eq!(read("leased")?, pattern(0, 0..SIZE));
    peer.replace_content(LEASED, pattern(1, 0..SIZE))?;
    peer.withdraw_window()?;
    // A read before the lapse drops the pages shows the bytes cached before.
    while read("leased")? != pattern(1, 0..SIZE) {}
    assert_ne!(reads_of(LEASED, &peer.take()), 0);
    unmount(session)
}

/// The leases of a session end with it, so the mount drops the pages cached
/// in a session once it ends, before a later session answers a renewal.
fn session_end_drops_cached_pages() -> Result {
    let peer = Peer::restarting(vec![file("leased", |held| held)], WINDOW_NS);
    let session = mount(&peer, "")?;
    assert_eq!(read("leased")?, pattern(0, 0..SIZE));
    let file = File::open(path("leased"))?;
    let len = SIZE as usize;
    let mapping = Mapping::new(&file, len, libc::PROT_READ, libc::MAP_PRIVATE)?;
    assert!(mapping.cached()?);
    peer.replace_content(LEASED, pattern(1, 0..SIZE))?;
    peer.withhold(&[Opcode::Renew]);
    peer.restart()?;
    while mapping.cached()? {}
    peer.wait_subscribed(2, 1)?;
    drop(mapping);
    drop(file);
    peer.send_withheld();
    assert_eq!(read("leased")?, pattern(1, 0..SIZE));
    assert_ne!(reads_of(LEASED, &peer.take()), 0);
    unmount(session)
}
