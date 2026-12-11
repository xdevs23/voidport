// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::prelude::*;
use kernel::time::Delta;
use voidport_proto::error::FramingError;
use voidport_proto::frame::{
    Frame, FrameWriter, Parsed, FRAME_HEADER_LEN, NOTIFICATION_FIXED_LEN_MAX,
};
use voidport_proto::limits::Limits;
use voidport_proto::message::{Follows, RequestBody, RequestHead, ResponseBody, RESPONSE_HEAD_LEN};
use voidport_proto::piece::{self, Closing, ClosingBody, CLOSING_LEN, PIECE_LEN_LEN};

use crate::socket::Stream;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Caller {
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
}

impl Caller {
    /// # Safety
    ///
    /// `cred` must point at a live `struct cred`.
    pub(crate) unsafe fn of_cred(cred: *const bindings::cred) -> Self {
        // SAFETY: the caller promises `cred` is live; its id fields are stable
        // for reads while it is held.
        unsafe {
            let fsuid = core::ptr::addr_of!((*cred).fsuid).read();
            let fsgid = core::ptr::addr_of!((*cred).fsgid).read();
            Self {
                uid: bindings::from_kuid(&raw mut bindings::init_user_ns, fsuid),
                gid: bindings::from_kgid(&raw mut bindings::init_user_ns, fsgid),
                pid: 0,
            }
        }
    }

    /// # Safety
    ///
    /// `file` must point at a live `struct file`.
    pub unsafe fn of_file(file: *const bindings::file) -> Self {
        // SAFETY: the caller promises `file` is live; `f_cred` is stable for
        // the file's life.
        unsafe { Self::of_cred((*file).f_cred) }
    }

    pub fn current() -> Self {
        let task = kernel::current!().as_ptr();
        // SAFETY: `task` is the current task, whose credentials pointer is
        // stable for the task's own reads; the credential it names lives as
        // long as the task holds it, which it does for the whole of this call.
        let mut caller = unsafe { Self::of_cred(core::ptr::addr_of!((*task).cred).read()) };
        caller.pid = u32::try_from(kernel::current!().pid()).unwrap_or(0);
        caller
    }
}

pub const LIMITS: Limits = Limits {
    name_max: bindings::NAME_MAX,
    path_max: bindings::PATH_MAX,
    xattr_name_max: bindings::XATTR_NAME_MAX,
    xattr_size_max: bindings::XATTR_SIZE_MAX,
    xattr_list_max: bindings::XATTR_LIST_MAX,
};

pub const fn request_len<Q: RequestBody>(payload: usize) -> usize {
    FrameWriter::request_len::<Q>(payload)
}

pub fn reply_capacity<R: ResponseBody>(payload: usize) -> usize {
    FRAME_HEADER_LEN + RESPONSE_HEAD_LEN + size_of::<R>() + payload
}

pub fn encode<'a, Q: RequestBody>(
    buffer: &'a mut [u8],
    request_id: u64,
    caller: Caller,
    node_id: u64,
    body: &Q,
    payload: &[u8],
) -> core::result::Result<&'a [u8], FramingError> {
    let head = RequestHead::new(node_id, caller.uid, caller.gid, caller.pid);
    let mut writer = FrameWriter::request(buffer, &LIMITS, request_id, &head, body)?;
    writer.payload(payload)?;
    writer.finish()
}

#[derive(Debug)]
pub enum ReadFrame {
    Whole(usize, Follows),
    BufferTooSmall {
        declared: usize,
        have: usize,
    },
}

#[derive(Debug)]
pub enum ReadError {
    Transport(Error),
    Framing(FramingError),
}

pub trait Source {
    fn receive_exact(&self, buf: &mut [u8]) -> Result;

    fn discard(&self, len: usize) -> Result;

    fn receive_exact_before(&self, buf: &mut [u8], _behind: Behind) -> Result {
        self.receive_exact(buf)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Behind {
    Anything,
    LengthWord,
}

impl Behind {
    pub fn after_part(self, rest: usize) -> Self {
        if rest == 0 {
            self
        } else {
            Self::Anything
        }
    }
}

pub struct PieceReader<'a> {
    stream: &'a Stream,
    word: core::cell::Cell<WordAhead>,
}

#[derive(Clone, Copy, Default)]
struct WordAhead {
    bytes: [u8; PIECE_LEN_LEN],
    at: usize,
    len: usize,
}

impl<'a> PieceReader<'a> {
    pub fn new(stream: &'a Stream) -> Self {
        Self {
            stream,
            word: core::cell::Cell::new(WordAhead::default()),
        }
    }

    pub fn is_caught_up(&self) -> bool {
        let word = self.word.get();
        word.at == word.len
    }

    fn take_ahead(&self, len: usize, into: Option<&mut [u8]>) -> usize {
        let mut word = self.word.get();
        let taken = (word.len - word.at).min(len);
        if let Some(into) = into {
            into[..taken].copy_from_slice(&word.bytes[word.at..word.at + taken]);
        }
        word.at += taken;
        self.word.set(word);
        taken
    }
}

impl Source for PieceReader<'_> {
    fn receive_exact(&self, buf: &mut [u8]) -> Result {
        let taken = self.take_ahead(buf.len(), Some(&mut *buf));
        self.stream.receive_exact(&mut buf[taken..])
    }

    fn discard(&self, len: usize) -> Result {
        let taken = self.take_ahead(len, None);
        self.stream.discard(len - taken)
    }

    fn receive_exact_before(&self, buf: &mut [u8], behind: Behind) -> Result {
        let taken = self.take_ahead(buf.len(), Some(&mut *buf));
        let rest = &mut buf[taken..];
        if behind == Behind::Anything || rest.is_empty() {
            return self.stream.receive_exact(rest);
        }
        let mut word = WordAhead::default();
        word.len = self
            .stream
            .receive_exact_and_arrived(rest, &mut word.bytes)?;
        self.word.set(word);
        Ok(())
    }
}

impl Source for Stream {
    fn receive_exact(&self, buf: &mut [u8]) -> Result {
        Stream::receive_exact(self, buf)
    }

    fn discard(&self, len: usize) -> Result {
        Stream::discard(self, len)
    }
}

pub struct Kept<'a>(core::cell::Cell<&'a [u8]>);

impl<'a> Kept<'a> {
    pub fn new(kept: &'a [u8]) -> Self {
        Self(core::cell::Cell::new(kept))
    }

    pub fn is_empty(&self) -> bool {
        self.0.get().is_empty()
    }

    fn take(&self, len: usize) -> Result<&'a [u8]> {
        let rest = self.0.get();
        let front = rest.get(..len).ok_or(EPIPE)?;
        self.0.set(&rest[len..]);
        Ok(front)
    }
}

impl Source for Kept<'_> {
    fn receive_exact(&self, buf: &mut [u8]) -> Result {
        buf.copy_from_slice(self.take(buf.len())?);
        Ok(())
    }

    fn discard(&self, len: usize) -> Result {
        self.take(len).map(|_| ())
    }
}

pub fn read_header(
    source: &impl Source,
    header: &mut [u8; FRAME_HEADER_LEN],
) -> core::result::Result<bool, ReadError> {
    match source.receive_exact(header) {
        Ok(()) => Ok(true),
        Err(error) if error == EPIPE => Ok(false),
        Err(error) => Err(ReadError::Transport(error)),
    }
}

pub fn read_rest(
    source: &impl Source,
    buffer: &mut [u8],
    mut have: usize,
) -> core::result::Result<ReadFrame, ReadError> {
    loop {
        let needed =
            match Frame::parse_prefix(&buffer[..have], &LIMITS).map_err(ReadError::Framing)? {
                Parsed::Frame(frame) => return Ok(ReadFrame::Whole(frame.len(), frame.follows())),
                Parsed::Need(needed) => needed,
            };
        let Some(rest) = buffer.get_mut(have..needed) else {
            return Ok(ReadFrame::BufferTooSmall {
                declared: needed,
                have,
            });
        };
        source.receive_exact(rest).map_err(ReadError::Transport)?;
        have = needed;
    }
}

pub enum Piece {
    Of(u32),
    Closing(Closing),
}

pub fn read_piece(source: &impl Source) -> core::result::Result<Piece, ReadError> {
    let mut len = [0u8; PIECE_LEN_LEN];
    source
        .receive_exact(&mut len)
        .map_err(ReadError::Transport)?;
    match piece::read_length(&len) {
        0 => {
            let mut body = [0u8; CLOSING_LEN];
            source
                .receive_exact(&mut body)
                .map_err(ReadError::Transport)?;
            ClosingBody::parse(&body)
                .map(Piece::Closing)
                .map_err(ReadError::Framing)
        }
        len => Ok(Piece::Of(len)),
    }
}

pub fn drain_pieces(source: &impl Source, bound: u64) -> core::result::Result<Closing, ReadError> {
    loop {
        match read_piece(source)? {
            Piece::Closing(closing) => return Ok(closing),
            Piece::Of(len) => {
                piece::check(len, bound).map_err(ReadError::Framing)?;
                source.discard(len as usize).map_err(ReadError::Transport)?;
            }
        }
    }
}

pub enum Message<'a> {
    Whole(&'a [u8]),
    Dropped,
}

pub fn read_message<'a, const N: usize>(
    stream: &Stream,
    header: &[u8; FRAME_HEADER_LEN],
    buffer: &'a mut [u8; N],
) -> core::result::Result<Message<'a>, ReadError> {
    const { assert!(N >= NOTIFICATION_FIXED_LEN_MAX) };
    buffer[..FRAME_HEADER_LEN].copy_from_slice(header);
    let (whole, follows) = match read_rest(stream, buffer, FRAME_HEADER_LEN)? {
        ReadFrame::Whole(len, follows) => (Some(len), follows),
        ReadFrame::BufferTooSmall { have, .. } if have == FRAME_HEADER_LEN => {
            return Err(ReadError::Framing(FramingError::LengthOverflow));
        }
        ReadFrame::BufferTooSmall { declared, have } => {
            stream
                .discard(declared - have)
                .map_err(ReadError::Transport)?;
            (None, Follows::Nothing)
        }
    };
    match follows {
        Follows::Nothing => {}
        Follows::Data(len) => stream.discard(len as usize).map_err(ReadError::Transport)?,
        Follows::Pieces(kind) => {
            let bound = kind.piece_bound(&LIMITS).map_or(u64::MAX, u64::from);
            drain_pieces(stream, bound)?;
        }
    }
    Ok(whole.map_or(Message::Dropped, |len| Message::Whole(&buffer[..len])))
}

pub(crate) fn jiffies_of(delta: Delta) -> kernel::time::Jiffies {
    let millis = delta.as_millis().max(1);
    kernel::time::msecs_to_jiffies(u32::try_from(millis).unwrap_or(u32::MAX))
}
