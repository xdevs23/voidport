// SPDX-License-Identifier: GPL-2.0

use super::guest::{SIGUSR1_HANDLED, count_sigusr1, errno};
use super::server::{SHORT_WINDOW_NS, WINDOW_NS, page};
use super::signals::{signal_at_entry, stop_for_trace};
use super::tasks::{CONNECTION_TASK, task_name};
use super::trace::{Probe, ProbeHits};
use super::trace_record::find_task_named_in;
use super::writable::{
    FIRST_FILE, Held, PIECE, Peer, Read, Received, Transport, mount_over, path, pattern, read_at,
    reads_of, unmount,
};
use crate::supervision::{Supervision, fork_child};
use crate::{Result, load_module, unload_module};
use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::sync::atomic::Ordering;

const SEQUENTIAL: u64 = FIRST_FILE;
const DIRECT: u64 = FIRST_FILE + 1;
const WRITTEN: u64 = FIRST_FILE + 2;
const WITHDRAWN: u64 = FIRST_FILE + 3;
const LEFT: u64 = FIRST_FILE + 4;
const OVERWRITTEN: u64 = FIRST_FILE + 5;
const RESIZED: u64 = FIRST_FILE + 6;
const REOPENED: u64 = FIRST_FILE + 7;
const RECREATED: u64 = FIRST_FILE + 8;
const UNLEASED: u64 = FIRST_FILE + 9;
const SIZE: u64 = (1 << 20) + 1000;

fn file(name: &str) -> Held {
    Held::new(name, libc::S_IFREG | 0o644, pattern(0, 0..SIZE))
}

fn plain(offset: u64, size: u32) -> Read {
    Read {
        offset,
        size,
        ahead: false,
    }
}

fn ahead(offset: u64, size: u32) -> Read {
    Read {
        offset,
        size,
        ahead: true,
    }
}

fn open_direct(name: &str) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECT)
        .open(path(name))?;
    Ok(file)
}

pub(super) fn open_by_page(name: &str) -> Result<File> {
    let file = File::open(path(name))?;
    // SAFETY: the descriptor is open, and posix_fadvise does not read through
    // a pointer.
    let advised = unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_RANDOM) };
    assert_eq!(advised, 0, "{}", std::io::Error::from_raw_os_error(advised));
    Ok(file)
}

fn read_page(file: &File, index: u64) -> Result {
    let page = page()?;
    let range = index * page..(index + 1) * page;
    assert!(read_at(file, range.start, usize::try_from(page)?)? == pattern(0, range));
    Ok(())
}

fn second_piece() -> Result<u64> {
    Ok(page()? + u64::try_from(PIECE)?)
}

fn start_stream(peer: &Peer, file: &File, node: u64) -> Result<u64> {
    let page = page()?;
    peer.take();
    read_page(file, 0)?;
    read_page(file, 1)?;
    let size = u32::try_from(page)?;
    assert_eq!(
        reads_of(node, &peer.take()),
        [plain(0, size), ahead(page, size)]
    );
    Ok(2 * page)
}

pub(crate) fn run(transport: Transport) -> Result {
    load_module()?;
    let peer = Peer::new(vec![
        file("sequential"),
        file("direct"),
        file("written"),
        file("withdrawn"),
        file("left"),
        file("overwritten"),
        file("resized"),
        file("reopened"),
        file("recreated"),
        file("unleased").uncached(),
    ]);
    let session = mount_over(&peer, transport, "")?;
    sequential_read_streams_the_file_once(&peer)?;
    read_from_the_stream_sends_no_request(&peer)?;
    host_writer_between_two_halves(&peer)?;
    signal_before_the_fill_leaves_the_stream(&peer)?;
    signal_during_the_fill_ends_the_stream(&peer)?;
    write_at_the_position_ends_the_stream(&peer)?;
    size_change_ends_the_stream(&peer)?;
    truncating_open_ends_the_stream(&peer)?;
    truncating_create_ends_the_stream(&peer)?;
    unleased_file_is_read_as_asked(&peer)?;
    unmount(session)?;
    lapse_ends_the_stream(transport)?;
    lost_connection_ends_the_stream(transport)?;
    lost_stream_leaves_no_bytes_in_a_read(transport)?;
    println!(
        "read-ahead over {transport:?}: a sequential read of a leased file returns its bytes from one stream, a read from the stream sends no request, a signal before the fill of a read leaves the stream open, and a read elsewhere, a release, a recall, a lapse, a signal during a fill, a write at the stream, a size change, a truncating open or create and a lost connection end it, and a read of a page that a lost stream filled in part asks for the whole page again; a file without a lease is read as asked"
    );
    unload_module()
}

fn sequential_read_streams_the_file_once(peer: &Peer) -> Result {
    let sent = peer.data_bytes();
    let file = File::open(path("sequential"))?;
    assert!(read_at(&file, 0, usize::try_from(SIZE)?)? == pattern(0, 0..SIZE));
    drop(file);
    let reads = reads_of(SEQUENTIAL, &peer.take());
    assert!(
        reads
            .first()
            .is_some_and(|read| read.offset == 0 && !read.ahead),
        "{reads:?}"
    );
    assert!(reads.iter().any(|read| read.ahead), "{reads:?}");
    let streamed = peer.data_bytes() - sent;
    assert!(
        streamed <= SIZE,
        "the replies sent {streamed} bytes of file data for a file of {SIZE} bytes"
    );
    Ok(())
}

fn read_from_the_stream_sends_no_request(peer: &Peer) -> Result {
    let page = page()?;
    let size = u32::try_from(page)?;
    let file = open_direct("direct")?;
    let position = start_stream(peer, &file, DIRECT)?;
    read_page(&file, position / page)?;
    assert!(reads_of(DIRECT, &peer.take()).is_empty());

    let far = SIZE / 2 / page * page;
    read_page(&file, far / page)?;
    peer.wait_for(&Received::Cancel { node: DIRECT })?;
    read_page(&file, 3)?;
    assert_eq!(
        reads_of(DIRECT, &peer.take()),
        [plain(far, size), plain(3 * page, size)]
    );

    read_page(&file, 4)?;
    assert_eq!(reads_of(DIRECT, &peer.take()), [ahead(4 * page, size)]);
    drop(file);
    peer.wait(|fresh| {
        fresh.contains(&Received::Cancel { node: DIRECT })
            && fresh.contains(&Received::Release { node: DIRECT })
    })
}

fn host_writer_between_two_halves(peer: &Peer) -> Result {
    let half = SIZE / 2;
    let file = File::open(path("written"))?;
    peer.take();
    assert!(read_at(&file, 0, usize::try_from(half)?)? == pattern(0, 0..half));
    let reads = reads_of(WRITTEN, &peer.take());
    assert!(reads.iter().any(|read| read.ahead), "{reads:?}");
    peer.recall_for_writer(WRITTEN, 1, pattern(1, 0..SIZE))?;
    peer.wait_for(&Received::Recalled {
        node: WRITTEN,
        recall: 1,
    })?;
    let rest = usize::try_from(SIZE - half)?;
    assert!(read_at(&file, half, rest)? == pattern(1, half..SIZE));
    Ok(())
}

#[derive(Clone, Copy)]
enum Signal {
    BeforeTheFill,
    DuringTheFill,
}

fn signalled_read(file: &File, index: u64, signal: Signal) -> Result<libc::pid_t> {
    let page = page()?;
    let range = index * page..(index + 1) * page;
    let offset = libc::off_t::try_from(range.start)?;
    let expected = pattern(0, range);
    let mut bytes = vec![0; expected.len()];
    let descriptor = file.as_raw_fd();
    Ok(fork_child(move || {
        let traced = matches!(signal, Signal::BeforeTheFill);
        if !count_sigusr1() || (traced && !stop_for_trace()) {
            return 1;
        }
        // SAFETY: the buffer is live and as long as the length passed.
        let read =
            unsafe { libc::pread(descriptor, bytes.as_mut_ptr().cast(), bytes.len(), offset) };
        let ended = match signal {
            Signal::BeforeTheFill => read < 0 && errno() == libc::EINTR,
            Signal::DuringTheFill => {
                usize::try_from(read).is_ok_and(|read| read == bytes.len()) && bytes == expected
            }
        };
        if ended && SIGUSR1_HANDLED.load(Ordering::Relaxed) == 1 {
            0
        } else {
            1
        }
    }))
}

fn signal_before_the_fill_leaves_the_stream(peer: &Peer) -> Result {
    let page = page()?;
    let boundary = second_piece()?;
    peer.pause_stream(WITHDRAWN, boundary);
    let file = open_by_page("withdrawn")?;
    start_stream(peer, &file, WITHDRAWN)?;
    for index in 2..boundary / page {
        read_page(&file, index)?;
    }
    peer.wait_stream_paused()?;
    let child = signalled_read(&file, boundary / page, Signal::BeforeTheFill)?;
    signal_at_entry(child, libc::SYS_pread64)?;
    assert_eq!(Supervision::new().reap(child)?, 0, "the signalled read");
    peer.resume_stream();
    read_page(&file, boundary / page)?;
    assert!(reads_of(WITHDRAWN, &peer.take()).is_empty());
    drop(file);
    peer.wait_for(&Received::Release { node: WITHDRAWN })
}

fn signal_during_the_fill_ends_the_stream(peer: &Peer) -> Result {
    let page = page()?;
    let size = u32::try_from(page)?;
    peer.pause_stream(LEFT, 3 * page + page / 2);
    let file = open_by_page("left")?;
    start_stream(peer, &file, LEFT)?;
    let stream_thread = thread_handing_back(|| read_page(&file, 2))?;
    peer.wait_stream_paused()?;
    let mut socket_reads =
        ProbeHits::record_of("vfs_options/stream_fill", "kernel_recvmsg", stream_thread)?;
    let child = signalled_read(&file, 3, Signal::DuringTheFill)?;
    socket_reads.next_hit_while_running(child)?;
    let mut sleeps = socket_reads.then_uninterruptible_sleeps_of(child)?;
    assert_eq!(unsafe { libc::kill(child, libc::SIGUSR1) }, 0);
    sleeps.next_hit_while_running(child)?;
    drop(sleeps);
    peer.resume_stream();
    assert_eq!(Supervision::new().reap(child)?, 0, "the signalled read");
    read_page(&file, 4)?;
    peer.wait(|fresh| {
        reads_of(LEFT, fresh).is_empty() || fresh.contains(&Received::Cancel { node: LEFT })
    })?;
    assert_eq!(
        reads_of(LEFT, &peer.take()),
        [plain(4 * page, size)],
        "the read after the signal during the fill"
    );
    Ok(())
}

fn thread_handing_back(read: impl FnOnce() -> Result) -> Result<libc::pid_t> {
    // SAFETY: gettid reads no memory and cannot fail.
    let reader = unsafe { libc::gettid() };
    let wakeups = Probe::wakeups_of(reader)?;
    read()?;
    Ok(find_task_named_in(
        wakeups.finish()?,
        CONNECTION_TASK,
        task_name,
    )?)
}

fn open_writer(name: &str, options: &mut OpenOptions) -> Result<File> {
    Ok(options.write(true).open(path(name))?)
}

fn write_at_the_position_ends_the_stream(peer: &Peer) -> Result {
    let page = page()?;
    let size = u32::try_from(page)?;
    let file = open_direct("overwritten")?;
    let position = start_stream(peer, &file, OVERWRITTEN)?;
    let writer = open_writer(
        "overwritten",
        OpenOptions::new().custom_flags(libc::O_DIRECT),
    )?;
    writer.write_all_at(&pattern(1, 0..page), 0)?;
    read_page(&file, position / page)?;
    assert!(reads_of(OVERWRITTEN, &peer.take()).is_empty());

    let position = position + page;
    let written = pattern(2, position..position + page);
    writer.write_all_at(&written, position)?;
    peer.wait_for(&Received::Cancel { node: OVERWRITTEN })?;
    assert!(read_at(&file, position, usize::try_from(page)?)? == written);
    assert_eq!(reads_of(OVERWRITTEN, &peer.take()), [plain(position, size)]);
    Ok(())
}

fn size_change_ends_the_stream(peer: &Peer) -> Result {
    let page = page()?;
    let size = u32::try_from(page)?;
    let file = open_direct("resized")?;
    let position = start_stream(peer, &file, RESIZED)?;
    open_writer("resized", &mut OpenOptions::new())?.set_len(SIZE / 2)?;
    peer.wait_for(&Received::Cancel { node: RESIZED })?;
    read_page(&file, position / page)?;
    assert_eq!(reads_of(RESIZED, &peer.take()), [plain(position, size)]);
    Ok(())
}

fn truncating_open_ends_the_stream(peer: &Peer) -> Result {
    let file = open_direct("reopened")?;
    let position = start_stream(peer, &file, REOPENED)?;
    open_writer("reopened", OpenOptions::new().truncate(true))?;
    peer.wait_for(&Received::Cancel { node: REOPENED })?;
    assert!(read_at(&file, position, usize::try_from(page()?)?)?.is_empty());
    Ok(())
}

fn truncating_create_ends_the_stream(peer: &Peer) -> Result {
    let file = open_direct("recreated")?;
    let position = start_stream(peer, &file, RECREATED)?;
    peer.link_at_create("recreated-link", RECREATED);
    open_writer(
        "recreated-link",
        OpenOptions::new().create(true).truncate(true),
    )?;
    peer.wait_for(&Received::Cancel { node: RECREATED })?;
    assert!(read_at(&file, position, usize::try_from(page()?)?)?.is_empty());
    Ok(())
}

fn unleased_file_is_read_as_asked(peer: &Peer) -> Result {
    let sent = peer.data_bytes();
    peer.take();
    assert!(std::fs::read(path("unleased"))? == pattern(0, 0..SIZE));
    let reads = reads_of(UNLEASED, &peer.take());
    assert!(
        !reads.is_empty() && reads.iter().all(|read| !read.ahead),
        "{reads:?}"
    );
    assert_eq!(peer.data_bytes() - sent, SIZE);
    Ok(())
}

fn lapse_ends_the_stream(transport: Transport) -> Result {
    let peer = Peer::with_window(vec![file("lapsed")], SHORT_WINDOW_NS);
    let session = mount_over(&peer, transport, "")?;
    let page = page()?;
    let file = open_direct("lapsed")?;
    let position = start_stream(&peer, &file, FIRST_FILE)?;
    peer.replace_content(FIRST_FILE, pattern(1, 0..SIZE))?;
    peer.withdraw_window()?;
    peer.wait_for(&Received::Cancel { node: FIRST_FILE })?;
    let range = position..position + page;
    assert!(read_at(&file, position, usize::try_from(page)?)? == pattern(1, range));
    drop(file);
    unmount(session)
}

fn lost_connection_ends_the_stream(transport: Transport) -> Result {
    let peer = Peer::restarting(vec![file("lost")], WINDOW_NS);
    let session = mount_over(&peer, transport, "")?;
    let page = page()?;
    let size = u32::try_from(page)?;
    let boundary = second_piece()?;
    peer.pause_stream(FIRST_FILE, boundary);
    let file = open_direct("lost")?;
    start_stream(&peer, &file, FIRST_FILE)?;
    for index in 2..boundary / page {
        read_page(&file, index)?;
    }
    peer.wait_stream_paused()?;
    peer.restart()?;
    peer.resume_stream();
    read_page(&file, boundary / page)?;
    assert_eq!(reads_of(FIRST_FILE, &peer.take()), [plain(boundary, size)]);
    drop(file);
    unmount(session)
}

fn read_in_child(file: &File, index: u64, seed: u8) -> Result<libc::pid_t> {
    let page = page()?;
    let range = index * page..(index + 1) * page;
    let offset = libc::off_t::try_from(range.start)?;
    let expected = pattern(seed, range);
    let mut bytes = vec![0; expected.len()];
    let descriptor = file.as_raw_fd();
    Ok(fork_child(move || {
        // SAFETY: the buffer is live and as long as the length passed.
        let read =
            unsafe { libc::pread(descriptor, bytes.as_mut_ptr().cast(), bytes.len(), offset) };
        if usize::try_from(read).is_ok_and(|read| read == bytes.len()) && bytes == expected {
            0
        } else {
            1
        }
    }))
}

fn lost_stream_leaves_no_bytes_in_a_read(transport: Transport) -> Result {
    let page = page()?;
    let size = u32::try_from(page)?;
    let half = file("half-lost").in_pieces(usize::try_from(page / 2)?);
    let peer = Peer::restarting(vec![half], WINDOW_NS);
    let session = mount_over(&peer, transport, "")?;
    peer.pause_stream(FIRST_FILE, 3 * page + page / 2);
    let file = open_by_page("half-lost")?;
    start_stream(&peer, &file, FIRST_FILE)?;
    let stream_thread = thread_handing_back(|| read_page(&file, 2))?;
    peer.wait_stream_paused()?;
    peer.replace_content(FIRST_FILE, pattern(1, 0..SIZE))?;
    let mut socket_reads =
        ProbeHits::record_of("vfs_options/stream_fill", "kernel_recvmsg", stream_thread)?;
    let child = read_in_child(&file, 3, 1)?;
    socket_reads.next_hit_while_running(child)?;
    drop(socket_reads);
    peer.restart()?;
    peer.resume_stream();
    assert_eq!(
        Supervision::new().reap(child)?,
        0,
        "the read of page 3 failed or did not return the bytes of the changed file, for example half a page from the lost stream"
    );
    assert_eq!(
        reads_of(FIRST_FILE, &peer.take()),
        [plain(3 * page, size)],
        "the read of page 3 sent requests other than one for the whole page, for example one for its second half only"
    );
    drop(file);
    unmount(session)
}
