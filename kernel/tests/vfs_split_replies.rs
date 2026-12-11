// SPDX-License-Identifier: GPL-2.0

use super::readahead::open_by_page;
use super::server::page;
use super::trace::PacedWriter;
use super::writable::{
    FIRST_FILE, Held, Peer, Read, Transport, mount_over, pattern, reads_of, unmount,
};
use crate::supervision::{Supervision, fork_child};
use crate::{Result, load_module, response, unload_module};
use std::fs::File;
use std::io::Write;
use std::os::fd::AsRawFd;
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::file::ReadResponse;
use voidport_proto::piece::PIECE_LEN_LEN;

const SPLIT: u64 = FIRST_FILE;

const READ_PAGES: u64 = 4;

const PIECE_LEN: usize = 1536;

const WORD_SPLITS: [(usize, &[usize]); 7] = [
    (0, &[4]),
    (1, &[3]),
    (2, &[2]),
    (3, &[1]),
    (4, &[]),
    (0, &[1, 1, 1, 1]),
    (1, &[2, 1]),
];

pub(crate) fn run() -> Result {
    load_module()?;
    let size = (READ_PAGES + 1) * page()?;
    let peer = Peer::new(vec![
        Held::new("split", libc::S_IFREG | 0o644, pattern(0, 0..size)).in_pieces(PIECE_LEN),
    ]);
    let session = mount_over(&peer, Transport::Unix, "")?;
    split_length_words(&peer)?;
    unmount(session)?;
    println!(
        "split replies: a read of several pages returns the bytes of the file when the reply arrives in parts cut before the last byte of each piece and inside the length word behind it (0+4, 1+3, 2+2, 3+1, 4+0 and byte by byte), each part sent once the thread of the connection took in the parts before it"
    );
    unload_module()
}

fn cuts(frame: usize, data: usize) -> Vec<usize> {
    let mut cuts = Vec::new();
    let mut piece_end = frame;
    for (index, start) in (0..data).step_by(PIECE_LEN).enumerate() {
        piece_end += PIECE_LEN_LEN + PIECE_LEN.min(data - start);
        let (with_last, parts) = WORD_SPLITS[index % WORD_SPLITS.len()];
        cuts.push(piece_end - 1);
        let mut at = piece_end + with_last;
        cuts.push(at);
        for part in parts {
            at += part;
            cuts.push(at);
        }
    }
    cuts
}

fn read_in_child(file: &File, len: u64) -> Result<libc::pid_t> {
    let expected = pattern(0, 0..len);
    let mut bytes = vec![0; expected.len()];
    let descriptor = file.as_raw_fd();
    Ok(fork_child(move || {
        // SAFETY: the buffer is live and as long as the length passed.
        let read = unsafe { libc::pread(descriptor, bytes.as_mut_ptr().cast(), bytes.len(), 0) };
        if usize::try_from(read).is_ok_and(|read| read == bytes.len()) && bytes == expected {
            0
        } else {
            1
        }
    }))
}

fn split_length_words(peer: &Peer) -> Result {
    let len = READ_PAGES * page()?;
    let file = open_by_page("split")?;
    peer.take();
    peer.withhold(&[Opcode::Read]);
    let reader = read_in_child(&file, len)?;
    peer.wait(|fresh| !reads_of(SPLIT, fresh).is_empty())?;
    let (mut connection, reply) = peer.take_oldest_withheld()?;
    peer.withhold(&[]);
    let read = Read {
        offset: 0,
        size: u32::try_from(len)?,
        ahead: false,
    };
    assert_eq!(reads_of(SPLIT, &peer.take()), [read]);
    let frame = response(1, &ReadResponse, &[])?.len();
    let mut writer = PacedWriter::start()?;
    let mut sent = 0;
    for cut in cuts(frame, usize::try_from(len)?) {
        writer.write(&mut *connection, &reply[sent..cut])?;
        sent = cut;
    }
    drop(writer);
    connection.write_all(&reply[sent..])?;
    assert_eq!(
        Supervision::new().reap(reader)?,
        0,
        "the read of the split reply failed or returned other bytes than the file has"
    );
    Ok(())
}
