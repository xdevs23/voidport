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

/// The folios of the readahead request of each case.
const RUN: u64 = 8;

/// The pages of each file, past the run, so that the run ends before the
/// file does.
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

/// Closes `file`, of the node `node`, and waits until the peer received its
/// release, so that no request of the case is left for the peer to receive
/// once the next case starts.
fn close(peer: &Peer, file: File, node: u64) -> Result {
    drop(file);
    peer.wait_for(&Received::Release { node })
}

/// Asks the kernel to read `len` bytes of `file` from its start into the
/// page cache, which it does with one readahead request. The call returns
/// once the request ended, whether its reads failed or not.
fn read_ahead(file: &File, len: u64) -> Result {
    // SAFETY: the descriptor is open, and readahead reads no memory of the
    // process.
    let done = unsafe { libc::readahead(file.as_raw_fd(), 0, usize::try_from(len)?) };
    if done != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// The kernel reads a readahead request of several folios with one read, and
/// ends the read of each folio of the request by the bytes that arrived for
/// it, also when the reply ends early, fails, or is lost after the reader
/// left it to the thread of the connection, whether it was the first reply
/// to the request or one after a short reply.
pub(crate) fn run() -> Result {
    load_module()?;
    let peer = Peer::new(vec![
        file("one-request")?,
        file("failed-tail")?,
        file("short")?,
        file("lost")?,
        file("lost-after-short")?,
    ]);
    // Over a socket of the Unix domain each write of the peer arrives whole,
    // so the case that stops a reply part way knows what the mount took in.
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

/// A readahead request of several folios goes out as one read of all of
/// them, and leaves each of them uptodate.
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

/// A reply that ends with an errno after the bytes of some folios of a run
/// leaves those folios uptodate. The server refuses the read of the rest, so
/// the other folios fail, and a later read of each of them reads it alone.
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

/// A reply that reports the end of the file inside a run leaves every folio
/// of the run uptodate, with zeroes past the end.
fn an_early_end_of_file_zeroes_the_rest_of_the_run(peer: &Peer) -> Result {
    let page = page()?;
    let run = RUN * page;
    // The end lies inside a folio, as for a file that the host shortened
    // after the mount saw its size.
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

/// Starts a child that reads `len` bytes of `file` ahead and counts SIGUSR1.
/// The child exits with 0 when the call returned and the child handled one
/// signal.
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

/// Sends `reply`, the withheld reply to the read of a run, on `connection`,
/// and ends the connection before the closing piece of the reply. The first
/// part of the reply ends inside the bytes of the run, and a signal then
/// makes `reader`, the child that waits for the reply, leave the run to the
/// thread of the connection. The second part brings the rest of the bytes of
/// the run.
fn lose_after_hand_off(connection: &mut dyn Handle, reply: &[u8], reader: libc::pid_t) -> Result {
    // The frame, the length of its one piece, and the bytes of two folios.
    // The length of the frame is the same for every request id.
    let frame = response(1, &ReadResponse, &[])?.len();
    let start = frame + PIECE_LEN_LEN + usize::try_from(2 * page()?)?;
    let data_end = reply.len() - Closing::done(false).encode().len();
    let mut writer = PacedWriter::start()?;
    // The thread of the connection took in the start of the reply, and waits
    // for the rest of it.
    writer.write(connection, &reply[..start])?;
    // SAFETY: kill reads no memory of the process.
    assert_eq!(unsafe { libc::kill(reader, libc::SIGUSR1) }, 0);
    // The child returns with the rest of the reply unsent, so it left the
    // run to the thread of the connection.
    assert_eq!(
        Supervision::new().reap(reader)?,
        0,
        "the signalled readahead failed or did not handle exactly one SIGUSR1"
    );
    // The thread of the connection took in every byte of the run, and waits
    // for the closing piece.
    writer.write(connection, &reply[start..data_end])?;
    Ok(connection.shut()?)
}

/// A signal that arrives while the reply to a run streams in leaves the run
/// to the thread of the connection. When the connection ends after every
/// byte of the run but before the closing piece, that thread ends the read
/// of each folio, and none of them is uptodate with the bytes of the lost
/// reply: the next read of the run reads them again.
fn a_lost_reply_leaves_its_handed_run_unread(peer: &Peer) -> Result {
    let page = page()?;
    let run = RUN * page;
    let size = FILE_PAGES * page;
    let file = open_by_page("lost")?;
    // The reply carries other bytes than the file has once the reply is
    // lost, so a folio left uptodate with them shows.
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
    // The thread of the connection holds the folios of the run until it
    // ended their reads, so this read waits for that.
    assert!(
        read_at(&file, 0, usize::try_from(run)?)? == pattern(0, 0..run),
        "the read after the lost connection returned bytes of the lost reply: a folio was uptodate with them"
    );
    let reads = reads_of(LOST, &peer.take());
    assert_eq!(reads.first(), Some(&plain(0, page)?), "{reads:?}");
    close(peer, file, LOST)
}

/// A reply that ends without an error after the bytes of some folios of a
/// run leaves the rest of the run to a read of its own. When a signal leaves
/// that read to the thread of the connection and its reply is lost before
/// its closing piece, the folios of the first reply stay uptodate with its
/// bytes, and none of the others is uptodate with the bytes of the lost
/// reply: the next read of the run reads the others again, and only them.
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
    // Both replies carry other bytes than the file has once the second one
    // is lost, so the folios that the first one filled show where their
    // bytes came from, and a folio left uptodate with the bytes of the
    // second one shows.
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
