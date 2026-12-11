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
const UNEVEN: [(&str, u64); 3] = [("uneven-23", 23), ("uneven-4097", 4097), ("empty", 0)];

fn read(name: &str) -> Result<Vec<u8>> {
    Ok(std::fs::read(path(name))?)
}

fn file(name: &str, held: impl FnOnce(Held) -> Held) -> Held {
    file_of_size((name, SIZE), held)
}

fn file_of_size((name, size): (&str, u64), held: impl FnOnce(Held) -> Held) -> Held {
    held(Held::new(name, libc::S_IFREG | 0o644, pattern(0, 0..size)))
}

pub(crate) fn run() -> Result {
    load_module()?;
    let mut files = vec![
        file("leased", |held| held),
        file("uncached", Held::uncached),
        file("raced", |held| held),
        file("until-close", Held::until_close),
        file("written", |held| held),
        file("granted", Held::granted),
        file("crossed", Held::granted),
        file("forked", Held::uncached),
        file("threaded", Held::uncached),
    ];
    files.extend(UNEVEN.map(|uneven| file_of_size(uneven, Held::uncached)));
    let peer = Peer::new(files);
    let session = mount(&peer, "")?;
    recall_drops_cached_pages(&peer)?;
    uncached_file_is_read_from_the_peer(&peer)?;
    shared_mapping_of_an_uncached_file_reads_the_peer(&peer)?;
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
    let private = Mapping::new(&file, len, libc::PROT_READ, libc::MAP_PRIVATE)?;
    assert_eq!(private.bytes(), pattern(0, 0..SIZE));
    drop(private);
    let locked = Mapping::new(&file, len, libc::PROT_READ, libc::MAP_PRIVATE)?;
    peer.take();
    locked.lock()?;
    assert_eq!(uncached_read_offsets(peer), page_offsets()?);
    assert_eq!(locked.bytes(), pattern(0, 0..SIZE));
    drop(locked);
    let all_locked = Mapping::new(&file, len, libc::PROT_READ, libc::MAP_PRIVATE)?;
    peer.take();
    let process_lock = ProcessMemoryLock::new()?;
    let offsets = uncached_read_offsets(peer);
    drop(process_lock);
    assert_eq!(offsets, page_offsets()?);
    assert_eq!(all_locked.bytes(), pattern(0, 0..SIZE));
    Ok(())
}

fn uncached_read_offsets(peer: &Peer) -> Vec<u64> {
    let mut offsets: Vec<u64> = reads_of(UNCACHED, &peer.take())
        .iter()
        .map(|read| read.offset)
        .collect();
    offsets.sort_unstable();
    offsets
}

struct ProcessMemoryLock;

impl ProcessMemoryLock {
    fn new() -> std::io::Result<Self> {
        // SAFETY: the call reads only its flags. The drop of the value
        // unlocks the mappings again.
        if unsafe { libc::mlockall(libc::MCL_CURRENT) } == 0 {
            Ok(Self)
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

impl Drop for ProcessMemoryLock {
    fn drop(&mut self) {
        // SAFETY: the call does not take arguments.
        assert_eq!(unsafe { libc::munlockall() }, 0);
    }
}

fn shared_mapping_of_an_uncached_file_reads_the_peer(peer: &Peer) -> Result {
    let page = usize::try_from(page()?)?;
    for (name, size) in UNEVEN.into_iter().chain([("uncached", SIZE)]) {
        let len = usize::try_from(size)?.div_ceil(page).max(1) * page;
        let mut expected = pattern(0, 0..size);
        expected.resize(len, 0);
        let reader = File::open(path(name))?;
        let mapping = Mapping::new(&reader, len, libc::PROT_READ, libc::MAP_SHARED)?;
        if size == 0 {
            let error = mapping
                .copy_byte_at(0)
                .expect_err("a copy from a mapping of an empty file");
            assert_eq!(error.raw_os_error(), Some(libc::EFAULT), "{error}");
        } else {
            assert_eq!(mapping.bytes(), expected, "{name}");
        }
        let upgraded = mapping.protect(libc::PROT_READ | libc::PROT_WRITE).err();
        assert_eq!(
            upgraded.and_then(|error| error.raw_os_error()),
            Some(libc::EACCES)
        );
        let writer = OpenOptions::new().read(true).write(true).open(path(name))?;
        for protection in [libc::PROT_READ, libc::PROT_READ | libc::PROT_WRITE] {
            let refused = Mapping::new(&writer, len, protection, libc::MAP_SHARED).err();
            assert_eq!(
                refused.and_then(|error| error.raw_os_error()),
                Some(libc::ENODEV)
            );
        }
    }

    let file = File::open(path("uncached"))?;
    let len = SIZE as usize;
    let mapping = Mapping::new(&file, len, libc::PROT_READ, libc::MAP_SHARED)?;
    peer.take();
    mapping.lock()?;
    assert_eq!(uncached_read_offsets(peer), page_offsets()?);
    let expected = pattern(0, 0..SIZE);
    let supervision = Supervision::new();
    let child = fork_child(|| {
        let same = (0..len).all(|offset| mapping.byte(offset) == expected[offset]);
        libc::c_int::from(!same)
    });
    assert_eq!(
        supervision.reap(child)?,
        0,
        "the bytes the forked child read"
    );
    assert_eq!(mapping.moved()?.bytes(), expected);
    Ok(())
}

fn page_offsets() -> Result<Vec<u64>> {
    let page = page()?;
    Ok((0..SIZE.div_ceil(page)).map(|index| index * page).collect())
}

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

fn subscription_is_made_again(peer: &Peer) -> Result {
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

fn recall_waits_for_a_read_in_flight(peer: &Peer) -> Result {
    let (old, new) = (pattern(0, 0..SIZE), pattern(1, 0..SIZE));
    peer.withhold(&[Opcode::Read]);
    let reader = std::thread::spawn(|| read("raced"));
    peer.wait(|fresh| !reads_of(RACED, fresh).is_empty())?;
    peer.recall_for_writer(RACED, 9, new.clone())?;
    peer.send_withheld();
    let bytes = reader.join().map_err(|_| "the reader panicked")??;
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

fn open_for_the_handle_drops_cached_pages(peer: &Peer) -> Result {
    assert_eq!(read("until-close")?, pattern(0, 0..SIZE));
    assert!(!reads_of(UNTIL_CLOSE, &peer.take()).is_empty());
    peer.replace_content(UNTIL_CLOSE, pattern(1, 0..SIZE))?;
    assert_eq!(read("until-close")?, pattern(1, 0..SIZE));
    assert!(!reads_of(UNTIL_CLOSE, &peer.take()).is_empty());
    Ok(())
}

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

fn recall_drops_kept_attributes_and_names(peer: &Peer) -> Result {
    assert_eq!(permissions("granted")?, 0o644);
    let asked = peer.asked_about(GRANTED);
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

fn getattr_in_flight_across_a_recall_caches_nothing(peer: &Peer) -> Result {
    permissions("crossed")?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(path("crossed"))?;
    recall_attributes(peer, CROSSED, 12)?;
    peer.withhold(&[Opcode::Getattr]);
    let asked = peer.asked_about(CROSSED);
    let stat = std::thread::spawn(move || file.metadata());
    loop {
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

fn lapse_drops_cached_pages() -> Result {
    let peer = Peer::with_window(vec![file("leased", |held| held)], SHORT_WINDOW_NS);
    let session = mount(&peer, "")?;
    assert_eq!(read("leased")?, pattern(0, 0..SIZE));
    peer.replace_content(LEASED, pattern(1, 0..SIZE))?;
    peer.withdraw_window()?;
    while read("leased")? != pattern(1, 0..SIZE) {}
    assert!(!reads_of(LEASED, &peer.take()).is_empty());
    unmount(session)
}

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
