// SPDX-License-Identifier: GPL-2.0

use super::guest::{SIGUSR1_HANDLED, count_sigusr1};
use super::readahead::open_by_page;
use super::server::{Handle, page};
use super::trace::PacedWriter;
use super::writable::{
    FIRST_FILE, Held, Peer, Read, ReadAnswer, Received, Transport, mount_over, pattern, read_at,
    reads_of, unmount,
};
use crate::supervision::{Supervision, fork_child};
use crate::{Result, load_module, response, unload_module};
use std::fs::File;
use std::os::fd::AsRawFd;
use std::sync::atomic::Ordering;
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::file::ReadResponse;
use voidport_proto::piece::{Closing, PIECE_LEN_LEN};

const ONE_REQUEST: u64 = FIRST_FILE;
const FAILED_TAIL: u64 = FIRST_FILE + 1;
const SHORT: u64 = FIRST_FILE + 2;
const LOST: u64 = FIRST_FILE + 3;
const LOST_AFTER_SHORT: u64 = FIRST_FILE + 4;

const RUN: u64 = 8;

const FILE_PAGES: u64 = 2 * RUN + 1;

fn file(name: &str) -> Result<Held> {
    Ok(Held::new(
        name,
        libc::S_IFREG | 0o644,
        pattern(0, 0..FILE_PAGES * page()?),
    ))
}

fn plain(offset: u64, size: u64) -> Result<Read> {
    Ok(Read {
        offset,
        size: u32::try_from(size)?,
        ahead: false,
    })
}

fn close(peer: &Peer, file: File, node: u64) -> Result {
    drop(file);
    peer.wait_for(&Received::Release { node })
}

fn read_ahead(file: &File, len: u64) -> Result {
    // SAFETY: the descriptor is open, and readahead reads no memory of the
    // process.
    let done = unsafe { libc::readahead(file.as_raw_fd(), 0, usize::try_from(len)?) };
    if done != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

pub(crate) fn run() -> Result {
    load_module()?;
    let peer = Peer::new(vec![
        file("one-request")?,
        file("failed-tail")?,
        file("short")?,
        file("lost")?,
        file("lost-after-short")?,
    ]);
    let session = mount_over(&peer, Transport::Unix, "")?;
    a_run_is_one_request(&peer)?;
    an_error_fails_the_rest_of_the_run(&peer)?;
    an_early_end_of_file_zeroes_the_rest_of_the_run(&peer)?;
    a_lost_reply_leaves_its_handed_run_unread(&peer)?;
    a_lost_reply_after_a_short_one_keeps_the_short_one(&peer)?;
    unmount(session)?;
    println!(
        "folio runs: a readahead request of several folios sends one read request, an error after some folios leaves those uptodate and the rest failed, each read alone later, an end of the file inside the run zeroes the folios past it, a run that a signal left to the thread of the connection has none of the bytes of a lost reply, and a lost reply after a short one leaves the folios of the short one uptodate and the rest to read again"
    );
    unload_module()
}

fn a_run_is_one_request(peer: &Peer) -> Result {
    let run = RUN * page()?;
    let file = open_by_page("one-request")?;
    peer.take();
    read_ahead(&file, run)?;
    assert_eq!(reads_of(ONE_REQUEST, &peer.take()), [plain(0, run)?]);
    assert!(read_at(&file, 0, usize::try_from(run)?)? == pattern(0, 0..run));
    assert_eq!(
        reads_of(ONE_REQUEST, &peer.take()),
        [],
        "the read after the readahead sent requests: a folio of the run was not uptodate"
    );
    close(peer, file, ONE_REQUEST)
}

fn an_error_fails_the_rest_of_the_run(peer: &Peer) -> Result {
    let page = page()?;
    let run = RUN * page;
    let filled = 3 * page;
    let failure = Closing {
        status: -libc::EIO,
        exhausted: false,
    };
    peer.answer_reads(
        FAILED_TAIL,
        &[
            ReadAnswer {
                end: filled,
                closing: failure,
            },
            ReadAnswer {
                end: 0,
                closing: failure,
            },
        ],
    );
    let file = open_by_page("failed-tail")?;
    peer.take();
    read_ahead(&file, run)?;
    assert_eq!(
        reads_of(FAILED_TAIL, &peer.take()),
        [plain(0, run)?, plain(filled, run - filled)?]
    );
    assert!(read_at(&file, 0, usize::try_from(filled)?)? == pattern(0, 0..filled));
    assert_eq!(
        reads_of(FAILED_TAIL, &peer.take()),
        [],
        "the read of the folios before the error sent requests: one of them was not uptodate"
    );
    let last = run - page;
    for offset in [filled, last] {
        let bytes = read_at(&file, offset, usize::try_from(page)?)?;
        assert!(bytes == pattern(0, offset..offset + page));
    }
    assert_eq!(
        reads_of(FAILED_TAIL, &peer.take()),
        [plain(filled, page)?, plain(last, page)?]
    );
    close(peer, file, FAILED_TAIL)
}

fn an_early_end_of_file_zeroes_the_rest_of_the_run(peer: &Peer) -> Result {
    let page = page()?;
    let run = RUN * page;
    let end = 2 * page + page / 2;
    peer.answer_reads(
        SHORT,
        &[ReadAnswer {
            end,
            closing: Closing::done(true),
        }],
    );
    let file = open_by_page("short")?;
    peer.take();
    read_ahead(&file, run)?;
    assert_eq!(reads_of(SHORT, &peer.take()), [plain(0, run)?]);
    let mut expected = pattern(0, 0..end);
    expected.resize(usize::try_from(run)?, 0);
    assert!(read_at(&file, 0, usize::try_from(run)?)? == expected);
    assert_eq!(
        reads_of(SHORT, &peer.take()),
        [],
        "the read of the run sent requests: a folio past the end of the file was not uptodate"
    );
    close(peer, file, SHORT)
}

fn signalled_read_ahead(file: &File, len: u64) -> Result<libc::pid_t> {
    let descriptor = file.as_raw_fd();
    let len = usize::try_from(len)?;
    Ok(fork_child(move || {
        if !count_sigusr1() {
            return 1;
        }
        // SAFETY: the descriptor is open, and readahead reads no memory of
        // the process.
        let done = unsafe { libc::readahead(descriptor, 0, len) };
        if done == 0 && SIGUSR1_HANDLED.load(Ordering::Relaxed) == 1 {
            0
        } else {
            1
        }
    }))
}

fn lose_after_hand_off(connection: &mut dyn Handle, reply: &[u8], reader: libc::pid_t) -> Result {
    let frame = response(1, &ReadResponse, &[])?.len();
    let start = frame + PIECE_LEN_LEN + usize::try_from(2 * page()?)?;
    let data_end = reply.len() - Closing::done(false).encode().len();
    let mut writer = PacedWriter::start()?;
    writer.write(connection, &reply[..start])?;
    // SAFETY: kill reads no memory of the process.
    assert_eq!(unsafe { libc::kill(reader, libc::SIGUSR1) }, 0);
    assert_eq!(
        Supervision::new().reap(reader)?,
        0,
        "the signalled readahead failed or did not handle exactly one SIGUSR1"
    );
    writer.write(connection, &reply[start..data_end])?;
    Ok(connection.shut()?)
}

fn a_lost_reply_leaves_its_handed_run_unread(peer: &Peer) -> Result {
    let page = page()?;
    let run = RUN * page;
    let size = FILE_PAGES * page;
    let file = open_by_page("lost")?;
    peer.replace_content(LOST, pattern(1, 0..size))?;
    peer.take();
    peer.withhold(&[Opcode::Read]);
    let reader = signalled_read_ahead(&file, run)?;
    peer.wait(|fresh| !reads_of(LOST, fresh).is_empty())?;
    let (mut connection, reply) = peer.take_oldest_withheld()?;
    peer.withhold(&[]);
    peer.replace_content(LOST, pattern(0, 0..size))?;
    assert_eq!(reads_of(LOST, &peer.take()), [plain(0, run)?]);
    lose_after_hand_off(&mut *connection, &reply, reader)?;
    assert!(
        read_at(&file, 0, usize::try_from(run)?)? == pattern(0, 0..run),
        "the read after the lost connection returned bytes of the lost reply: a folio was uptodate with them"
    );
    let reads = reads_of(LOST, &peer.take());
    assert_eq!(reads.first(), Some(&plain(0, page)?), "{reads:?}");
    close(peer, file, LOST)
}

fn a_lost_reply_after_a_short_one_keeps_the_short_one(peer: &Peer) -> Result {
    let page = page()?;
    let run = RUN * page;
    let size = FILE_PAGES * page;
    let filled = 3 * page;
    peer.answer_reads(
        LOST_AFTER_SHORT,
        &[ReadAnswer {
            end: filled,
            closing: Closing::done(false),
        }],
    );
    let file = open_by_page("lost-after-short")?;
    peer.replace_content(LOST_AFTER_SHORT, pattern(1, 0..size))?;
    peer.take();
    peer.withhold(&[Opcode::Read]);
    let reader = signalled_read_ahead(&file, run)?;
    peer.wait(|fresh| !reads_of(LOST_AFTER_SHORT, fresh).is_empty())?;
    peer.answer_oldest_withheld()?;
    peer.wait(|fresh| reads_of(LOST_AFTER_SHORT, fresh).len() == 2)?;
    let (mut connection, reply) = peer.take_oldest_withheld()?;
    peer.withhold(&[]);
    peer.replace_content(LOST_AFTER_SHORT, pattern(0, 0..size))?;
    assert_eq!(
        reads_of(LOST_AFTER_SHORT, &peer.take()),
        [plain(0, run)?, plain(filled, run - filled)?]
    );
    lose_after_hand_off(&mut *connection, &reply, reader)?;
    let mut expected = pattern(1, 0..filled);
    expected.extend(pattern(0, filled..run));
    assert!(
        read_at(&file, 0, usize::try_from(run)?)? == expected,
        "the read after the lost connection returned other bytes than the first reply for its folios and the file for the rest"
    );
    let reads = reads_of(LOST_AFTER_SHORT, &peer.take());
    assert_eq!(reads.first(), Some(&plain(filled, page)?), "{reads:?}");
    assert!(
        reads.iter().all(|read| read.offset >= filled),
        "the read after the lost connection read a folio of the first reply again: {reads:?}"
    );
    close(peer, file, LOST_AFTER_SHORT)
}
