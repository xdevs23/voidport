// SPDX-License-Identifier: GPL-2.0

use super::server::{SHORT_WINDOW_NS, WINDOW_NS};
use super::server::page;
use super::writable::{
    FIRST_FILE, Held, Mapping, Peer, Received, mount, path, pattern, reads_of, unmount,
};
use crate::supervision::{Supervision, fork_child};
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
const FORKED: u64 = FIRST_FILE + 7;
const THREADED: u64 = FIRST_FILE + 8;
const SIZE: u64 = 10_000;

fn read(name: &str) -> Result<Vec<u8>> {
    Ok(std::fs::read(path(name))?)
}

fn file(name: &str, held: impl FnOnce(Held) -> Held) -> Held {
    held(Held::new(name, libc::S_IFREG | 0o644, pattern(0, 0..SIZE)))
}

/// A mount caches the pages of a file while the peer leases the file to it,
/// drops them when the peer recalls the lease or stops granting a window, and
/// reads a file opened without a lease by the peer every time, also to lock
/// a private mapping of it in memory. A page a fault read with the lock of
/// its mapping released goes only to the retry of that fault.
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
        file("forked", Held::uncached),
        file("threaded", Held::uncached),
    ]);
    let session = mount(&peer, "")?;
    recall_drops_cached_pages(&peer)?;
    uncached_file_is_read_from_the_peer(&peer)?;
    killed_fork_leaves_its_parent_no_failure(&peer)?;
    page_of_another_thread_is_not_mapped_after_a_discard(&peer)?;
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
    assert!(!reads_of(LEASED, &peer.take()).is_empty());
    // The peer changes the bytes without a recall, so only the cached pages
    // can show the old ones.
    peer.replace_content(LEASED, pattern(1, 0..SIZE))?;
    assert_eq!(read("leased")?, pattern(0, 0..SIZE));
    assert!(reads_of(LEASED, &peer.take()).is_empty());

    peer.recall(LEASED, 7)?;
    peer.wait_for(&Received::Recalled {
        node: LEASED,
        recall: 7,
    })?;
    assert_eq!(read("leased")?, pattern(1, 0..SIZE));
    assert!(!reads_of(LEASED, &peer.take()).is_empty());
    Ok(())
}

fn uncached_file_is_read_from_the_peer(peer: &Peer) -> Result {
    for _ in 0..2 {
        assert_eq!(read("uncached")?, pattern(0, 0..SIZE));
        assert!(!reads_of(UNCACHED, &peer.take()).is_empty());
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
    drop(private);
    // The population of the range runs each retry of a fault as a first
    // fault, which finds the page that the fault before it read.
    let locked = Mapping::new(&file, len, libc::PROT_READ, libc::MAP_PRIVATE)?;
    peer.take();
    locked.lock()?;
    let mut offsets: Vec<u64> = reads_of(UNCACHED, &peer.take())
        .iter()
        .map(|read| read.offset)
        .collect();
    offsets.sort_unstable();
    assert_eq!(offsets, page_offsets()?);
    assert_eq!(locked.bytes(), pattern(0, 0..SIZE));
    Ok(())
}

/// The offset of each page of a file of `SIZE` bytes.
fn page_offsets() -> Result<Vec<u64>> {
    let page = page()?;
    Ok((0..SIZE.div_ceil(page)).map(|index| index * page).collect())
}

/// A child that a fork made is killed while its fault of a private mapping
/// of an unleased file waits for the peer. The failure of that fault belongs
/// to the child, so the parent's own fault of the page reads it.
fn killed_fork_leaves_its_parent_no_failure(peer: &Peer) -> Result {
    let file = File::open(path("forked"))?;
    let mapping = Mapping::new(&file, SIZE as usize, libc::PROT_READ, libc::MAP_PRIVATE)?;
    peer.take();
    peer.withhold(&[Opcode::Read]);
    let supervision = Supervision::new();
    let child = fork_child(|| libc::c_int::from(mapping.byte(0)));
    peer.wait(|fresh| !reads_of(FORKED, fresh).is_empty())?;
    supervision.kill_and_reap(child, "the fault of the forked child")?;
    peer.send_withheld();
    peer.take();
    assert_eq!(mapping.bytes(), pattern(0, 0..SIZE));
    assert!(reads_of(FORKED, &peer.take()).iter().any(|read| read.offset == 0));
    Ok(())
}

/// Two threads fault one page of a private mapping of an unleased file, and
/// the second one's read is answered only after the first one mapped the
/// page, so the retry of the second finds the page mapped and leaves its read
/// untaken. After the page is discarded and the peer changed the file, the
/// next fault reads the new bytes instead of that old read.
fn page_of_another_thread_is_not_mapped_after_a_discard(peer: &Peer) -> Result {
    let file = File::open(path("threaded"))?;
    let mapping = Mapping::new(&file, SIZE as usize, libc::PROT_READ, libc::MAP_PRIVATE)?;
    peer.take();
    peer.withhold(&[Opcode::Read]);
    std::thread::scope(|threads| -> Result {
        let first = threads.spawn(|| mapping.byte(0));
        peer.wait(|fresh| reads_of(THREADED, fresh).len() == 1)?;
        let second = threads.spawn(|| mapping.byte(0));
        peer.wait(|fresh| reads_of(THREADED, fresh).len() == 2)?;
        peer.answer_oldest_withheld()?;
        let first = first.join().map_err(|_| "the first thread panicked")?;
        peer.send_withheld();
        let second = second.join().map_err(|_| "the second thread panicked")?;
        assert_eq!([first, second], [pattern(0, 0..1)[0]; 2]);
        Ok(())
    })?;
    peer.replace_content(THREADED, pattern(1, 0..SIZE))?;
    mapping.discard()?;
    assert_eq!(mapping.bytes(), pattern(1, 0..SIZE));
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
    peer.wait(|fresh| !reads_of(UNCACHED, fresh).is_empty())?;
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
    peer.wait(|fresh| !reads_of(RACED, fresh).is_empty())?;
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
    assert!(!reads_of(RACED, &peer.take()).is_empty());
    assert_eq!(read("raced")?, new);
    Ok(())
}

/// The pages cached through a handle leased for its lifetime show the file
/// only until the handle closes, so the next open drops them.
fn open_for_the_handle_drops_cached_pages(peer: &Peer) -> Result {
    assert_eq!(read("until-close")?, pattern(0, 0..SIZE));
    assert!(!reads_of(UNTIL_CLOSE, &peer.take()).is_empty());
    peer.replace_content(UNTIL_CLOSE, pattern(1, 0..SIZE))?;
    assert_eq!(read("until-close")?, pattern(1, 0..SIZE));
    assert!(!reads_of(UNTIL_CLOSE, &peer.take()).is_empty());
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
    assert!(reads_of(WRITTEN, &peer.take()).is_empty());
    peer.replace_content(WRITTEN, pattern(3, 0..SIZE))?;
    assert_eq!(read("written")?, pattern(3, 0..SIZE));
    assert!(!reads_of(WRITTEN, &peer.take()).is_empty());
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
    assert!(!reads_of(LEASED, &peer.take()).is_empty());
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
    assert!(!reads_of(LEASED, &peer.take()).is_empty());
    unmount(session)
}
