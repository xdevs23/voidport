use std::ffi::OsStr;
use std::io::IoSlice;
use std::marker::PhantomData;
use std::os::unix::ffi::OsStrExt as _;
use std::sync::Arc;
use std::time::Duration;

use rustix::fs::FileType;
use rustix::io::Errno;
use voidport_memory::{Memory, Reserved};
use zerocopy::IntoBytes as _;
use zerocopy::byteorder::native_endian::{I32, U32, U64};

use crate::abi;
use crate::attributes::{self, Attributes, Entry};
use crate::device::{Device, PAYLOAD_SLICES};
use crate::flags::{FopenFlags, PollEvents};
use crate::lock::FileLock;

#[derive(Debug)]
pub(crate) struct Reply {
    device: Arc<Device>,
    unique: u64,
    answered: bool,
}

impl Reply {
    pub(crate) fn new(device: Arc<Device>, unique: u64) -> Self {
        Self {
            device,
            unique,
            answered: false,
        }
    }

    fn ok(mut self, payload: [&[u8]; 2]) {
        let written = self.device.reply_ok(self.unique, payload);
        self.sent_unless_too_long(written);
    }

    fn ok_vectored(mut self, payload: &[IoSlice<'_>]) {
        let written = self.device.reply_ok_vectored(self.unique, payload);
        self.sent_unless_too_long(written);
    }

    fn sent_unless_too_long(&mut self, written: Result<(), Errno>) {
        let sent = match written {
            Err(Errno::TOOBIG) => {
                tracing::error!(
                    unique = self.unique,
                    "FUSE reply exceeds maximum message length; returning EIO"
                );
                self.device.reply_error(self.unique, Errno::IO)
            }
            written => written,
        };
        self.sent(sent);
    }

    pub(crate) fn error(mut self, error: Errno) {
        let sent = self.device.reply_error(self.unique, error);
        self.sent(sent);
    }

    fn owed(&self) -> bool {
        !self.answered && !self.device.connection_ended()
    }

    fn sent(&mut self, sent: Result<(), Errno>) {
        self.answered = true;
        log_reply_result(self.unique, sent);
    }
}

fn log_reply_result(unique: u64, sent: Result<(), Errno>) {
    match sent {
        Ok(()) => {}
        Err(Errno::NOENT) => {
            tracing::debug!(unique, "the request ended before its reply");
        }
        Err(error) => {
            tracing::error!(unique, %error, "a reply could not be written");
        }
    }
}

impl Drop for Reply {
    fn drop(&mut self) {
        if self.owed() {
            tracing::warn!(
                unique = self.unique,
                "a request was left without a reply; answering EIO"
            );
            let sent = self.device.reply_error(self.unique, Errno::IO);
            self.sent(sent);
        }
    }
}

pub trait ErrorReply {
    fn error(self, error: Errno);
}

macro_rules! reply_types {
    ($($(#[$meta:meta])* $name:ident;)*) => {$(
        $(#[$meta])*
        #[derive(Debug)]
        pub struct $name(pub(crate) Reply);

        impl ErrorReply for $name {
            fn error(self, error: Errno) {
                self.0.error(error);
            }
        }
    )*};
}

reply_types! {
    ReplyEntry;
    ReplyAttr;
    ReplyData;
    ReplyEmpty;
    ReplyOpen;
    ReplyWrite;
    ReplyStatfs;
    ReplyXattr;
    ReplyCreate;
    ReplyLock;
    ReplyPoll;
    ReplyIoctl;
}

impl ReplyEntry {
    pub fn entry(self, entry: &Entry) {
        self.0.ok([entry.encode().as_bytes(), &[]]);
    }
}

impl ReplyAttr {
    pub fn attr(self, attributes: &Attributes, valid: Duration) {
        let reply = abi::AttrOut {
            attr_valid: U64::new(valid.as_secs()),
            attr_valid_nsec: U32::new(valid.subsec_nanos()),
            dummy: U32::ZERO,
            attr: attributes.encode(),
        };
        self.0.ok([reply.as_bytes(), &[]]);
    }
}

impl ReplyData {
    pub const MAX_SLICES: usize = PAYLOAD_SLICES;

    pub fn data(self, data: &[u8]) {
        self.0.ok([data, &[]]);
    }

    pub fn data_vectored(self, slices: &[IoSlice<'_>]) {
        if slices.len() > Self::MAX_SLICES {
            tracing::error!(
                slices = slices.len(),
                "FUSE reply exceeds maximum writev slice count; returning EIO"
            );
            self.0.error(Errno::IO);
            return;
        }
        self.0.ok_vectored(slices);
    }
}

impl ReplyEmpty {
    pub fn ok(self) {
        self.0.ok([&[], &[]]);
    }
}

impl ReplyOpen {
    pub fn opened(self, handle: u64, flags: FopenFlags) {
        self.0.ok([open_out(handle, flags).as_bytes(), &[]]);
    }
}

fn open_out(handle: u64, flags: FopenFlags) -> abi::OpenOut {
    abi::OpenOut {
        fh: U64::new(handle),
        open_flags: U32::new(flags.bits()),
        backing_id: I32::ZERO,
    }
}

impl ReplyWrite {
    pub fn written(self, size: u32) {
        let reply = abi::WriteOut {
            size: U32::new(size),
            padding: U32::ZERO,
        };
        self.0.ok([reply.as_bytes(), &[]]);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FilesystemStats {
    pub blocks: u64,
    pub free_blocks: u64,
    pub available_blocks: u64,
    pub files: u64,
    pub free_files: u64,
    pub block_size: u32,
    pub name_length: u32,
    pub fragment_size: u32,
}

impl ReplyStatfs {
    pub fn statfs(self, stats: &FilesystemStats) {
        let reply = abi::StatfsOut {
            blocks: U64::new(stats.blocks),
            bfree: U64::new(stats.free_blocks),
            bavail: U64::new(stats.available_blocks),
            files: U64::new(stats.files),
            ffree: U64::new(stats.free_files),
            bsize: U32::new(stats.block_size),
            namelen: U32::new(stats.name_length),
            frsize: U32::new(stats.fragment_size),
            padding: U32::ZERO,
            spare: [U32::ZERO; 6],
        };
        self.0.ok([reply.as_bytes(), &[]]);
    }
}

impl ReplyXattr {
    pub fn size(self, size: u32) {
        let reply = abi::GetxattrOut {
            size: U32::new(size),
            padding: U32::ZERO,
        };
        self.0.ok([reply.as_bytes(), &[]]);
    }

    pub fn data(self, data: &[u8]) {
        self.0.ok([data, &[]]);
    }
}

impl ReplyCreate {
    pub fn created(self, entry: &Entry, handle: u64, flags: FopenFlags) {
        let reply = abi::CreateOut {
            entry: entry.encode(),
            open: open_out(handle, flags),
        };
        self.0.ok([reply.as_bytes(), &[]]);
    }
}

impl ReplyLock {
    pub fn lock(self, lock: &FileLock) {
        let reply = abi::LkOut { lk: lock.encode() };
        self.0.ok([reply.as_bytes(), &[]]);
    }
}

impl ReplyPoll {
    pub fn ready(self, events: PollEvents) {
        let reply = abi::PollOut {
            revents: U32::new(events.bits()),
            padding: U32::ZERO,
        };
        self.0.ok([reply.as_bytes(), &[]]);
    }
}

#[derive(Debug)]
pub enum Plain {}

#[derive(Debug)]
pub enum Plus {}

#[derive(Debug)]
pub struct ReplyListing<Kind> {
    reply: Reply,
    buffer: Reserved<u8>,
    limit: usize,
    kind: PhantomData<Kind>,
}

pub type ReplyDirectory = ReplyListing<Plain>;

pub type ReplyDirectoryPlus = ReplyListing<Plus>;

impl<Kind> ReplyListing<Kind> {
    pub(crate) fn new(reply: Reply, size: u32, memory: &Arc<Memory>) -> Self {
        let limit = size as usize;
        Self {
            reply,
            buffer: memory.obtain_blocking(|attempt| attempt.reserved(limit)),
            limit,
            kind: PhantomData,
        }
    }

    #[must_use]
    pub fn remaining(&self) -> u32 {
        u32::try_from(self.limit - self.buffer.len()).unwrap_or(u32::MAX)
    }

    fn push(&mut self, head: &[u8], name: &[u8]) -> bool {
        let end = self.buffer.len() + (head.len() + name.len()).next_multiple_of(8);
        if end > self.limit {
            return true;
        }
        self.buffer.extend_from_slice(head);
        self.buffer.extend_from_slice(name);
        self.buffer.resize(end, 0);
        false
    }

    pub fn ok(self) {
        self.reply.ok([&self.buffer, &[]]);
    }
}

impl<Kind> ErrorReply for ReplyListing<Kind> {
    fn error(self, error: Errno) {
        self.reply.error(error);
    }
}

impl ReplyListing<Plain> {
    #[must_use]
    pub fn add(&mut self, ino: u64, offset: u64, kind: FileType, name: &OsStr) -> bool {
        let name = name.as_bytes();
        let Some(dirent) = dirent(ino, offset, kind, name) else {
            return true;
        };
        self.push(dirent.as_bytes(), name)
    }
}

impl ReplyListing<Plus> {
    #[must_use]
    pub fn add(&mut self, name: &OsStr, offset: u64, entry: &Entry) -> bool {
        let name = name.as_bytes();
        let attributes = &entry.attributes;
        let Some(dirent) = dirent(attributes.ino, offset, attributes.kind, name) else {
            return true;
        };
        let record = abi::Direntplus {
            entry_out: entry.encode(),
            dirent,
        };
        self.push(record.as_bytes(), name)
    }
}

fn dirent(ino: u64, offset: u64, kind: FileType, name: &[u8]) -> Option<abi::Dirent> {
    Some(abi::Dirent {
        ino: U64::new(ino),
        off: U64::new(offset),
        namelen: U32::new(u32::try_from(name.len()).ok()?),
        file_type: U32::new(attributes::dirent_type(kind)),
    })
}

#[derive(Debug)]
pub struct ReplyInterrupt {
    device: Arc<Device>,
    devices: Arc<[Arc<Device>]>,
    unique: u64,
}

impl ReplyInterrupt {
    pub(crate) fn new(device: Arc<Device>, devices: Arc<[Arc<Device>]>, unique: u64) -> Self {
        Self {
            device,
            devices,
            unique,
        }
    }

    pub fn retry(self) {
        self.answer(Errno::AGAIN);
    }

    pub fn unsupported(self) {
        self.answer(Errno::NOSYS);
    }

    fn answer(self, error: Errno) {
        let outcome = retry_across(&self.device, &self.devices, |device| {
            device.reply_error(self.unique, error)
        });
        log_reply_result(self.unique, outcome);
    }
}

fn retry_across<T>(
    first: &Arc<T>,
    devices: &[Arc<T>],
    mut send: impl FnMut(&T) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let mut outcome = send(first);
    if outcome == Err(Errno::NOENT) {
        for device in devices.iter().filter(|other| !Arc::ptr_eq(other, first)) {
            outcome = send(device);
            if outcome != Err(Errno::NOENT) {
                break;
            }
        }
    }
    outcome
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::{UnixDatagram, UnixStream};

    use zerocopy::FromBytes as _;

    use super::*;
    use crate::attributes::tests::attributes;
    use crate::device::tests::{answer, kernel};

    fn reply() -> (Reply, UnixDatagram) {
        let (device, kernel) = kernel(&[]);
        (Reply::new(Arc::new(device), 77), kernel)
    }

    fn entry() -> Entry {
        Entry {
            node: 5,
            generation: 0,
            attributes: attributes(),
            entry_valid: Duration::from_secs(1),
            attr_valid: Duration::from_secs(2),
        }
    }

    #[test]
    fn a_dropped_reply_answers_eio() {
        let (reply, kernel) = reply();
        drop(ReplyData(reply));
        let (header, _) = answer(&kernel);
        assert_eq!(header.error.get(), -Errno::IO.raw_os_error());
    }

    #[test]
    fn vectored_data_is_one_reply_of_every_slice_in_order() {
        let (reply, kernel) = reply();
        let slices = [b"read ".as_slice(), b"", b"in three", b" parts"].map(IoSlice::new);
        ReplyData(reply).data_vectored(&slices);
        let (header, payload) = answer(&kernel);
        assert_eq!(
            header.len.get() as usize,
            size_of::<abi::OutHeader>() + slices.iter().map(|slice| slice.len()).sum::<usize>()
        );
        assert_eq!((header.error.get(), header.unique.get()), (0, 77));
        assert_eq!(payload, b"read in three parts");
    }

    #[test]
    fn vectored_data_of_more_slices_than_one_write_takes_answers_eio() {
        let (reply, kernel) = reply();
        let slices = vec![IoSlice::new(b"x"); ReplyData::MAX_SLICES + 1];
        ReplyData(reply).data_vectored(&slices);
        let (header, payload) = answer(&kernel);
        assert_eq!(header.error.get(), -Errno::IO.raw_os_error());
        assert_eq!(payload, [] as [u8; 0]);
    }

    #[test]
    fn vectored_data_longer_than_one_message_takes_answers_eio() {
        let (reply, kernel) = reply();
        let message_max = usize::try_from(u32::MAX).expect("a 64-bit target");
        let part = vec![0u8; message_max.div_ceil(ReplyData::MAX_SLICES) + 1];
        let slices = vec![IoSlice::new(&part); ReplyData::MAX_SLICES];
        ReplyData(reply).data_vectored(&slices);
        let (header, payload) = answer(&kernel);
        assert_eq!(
            (header.error.get(), header.unique.get()),
            (-Errno::IO.raw_os_error(), 77)
        );
        assert_eq!(payload, [] as [u8; 0]);
    }

    #[test]
    fn a_reply_is_not_owed_once_the_connection_has_ended() {
        let (ours, theirs) = UnixStream::pair().expect("a socket pair");
        let device = Arc::new(Device::new(OwnedFd::from(ours)).expect("a device"));
        let reply = Reply::new(Arc::clone(&device), 77);
        device.reply_error(1, Errno::IO).expect("written");
        assert!(reply.owed());
        drop(theirs);
        assert!(!reply.owed());
    }

    #[test]
    fn a_create_is_the_entry_followed_by_the_open() {
        let (reply, kernel) = reply();
        ReplyCreate(reply).created(&entry(), 33, FopenFlags::DIRECT_IO);
        let (header, payload) = answer(&kernel);
        assert_eq!(header.error.get(), 0);
        let created = abi::CreateOut::read_from_bytes(&payload).expect("one create reply");
        assert_eq!(created.entry.nodeid.get(), 5);
        assert_eq!(created.open.fh.get(), 33);
        assert_eq!(created.open.open_flags.get(), 1);
    }

    #[test]
    fn a_listing_stops_at_the_size_the_kernel_asked_for() {
        let (reply, kernel) = reply();
        let mut listing = ReplyDirectory::new(reply, 72, &Memory::host());
        assert_eq!(listing.remaining(), 72);
        assert!(!listing.add(3, 1, FileType::Directory, OsStr::new("a")));
        assert_eq!(listing.remaining(), 40);
        assert!(!listing.add(4, 2, FileType::RegularFile, OsStr::new("abcdefghij")));
        assert_eq!(listing.remaining(), 0);
        assert!(listing.add(5, 3, FileType::RegularFile, OsStr::new("b")));
        assert_eq!(listing.remaining(), 0, "a refused entry takes nothing");
        listing.ok();

        let (_, payload) = answer(&kernel);
        assert_eq!(
            payload.len(),
            32 + 40,
            "a 1-byte name pads to 32, a 10-byte one to 40"
        );
        let (first, rest) = abi::Dirent::read_from_prefix(&payload).expect("a record");
        assert_eq!(
            (first.ino.get(), first.off.get(), first.namelen.get()),
            (3, 1, 1)
        );
        assert_eq!(first.file_type.get(), 4);
        assert_eq!(&rest[..8], b"a\0\0\0\0\0\0\0");
        let (second, name) = abi::Dirent::read_from_prefix(&rest[8..]).expect("a record");
        assert_eq!(second.ino.get(), 4);
        assert_eq!(&name[..10], b"abcdefghij");
    }

    #[test]
    fn an_entry_with_attributes_shows_its_ino_in_the_listing() {
        let (reply, kernel) = reply();
        let mut listing = ReplyDirectoryPlus::new(reply, 4096, &Memory::host());
        assert!(!listing.add(OsStr::new("file"), 7, &entry()));
        listing.ok();

        let (_, payload) = answer(&kernel);
        assert_eq!(payload.len(), 160);
        let (record, name) = abi::Direntplus::read_from_prefix(&payload).expect("a record");
        assert_eq!(record.entry_out.nodeid.get(), 5);
        assert_eq!(record.dirent.ino.get(), 9);
        assert_eq!(record.dirent.off.get(), 7);
        assert_eq!(record.dirent.file_type.get(), 8);
        assert_eq!(&name[..4], b"file");
    }

    #[test]
    fn an_interrupt_answer_names_the_interrupt_and_its_error() {
        let (device, kernel) = kernel(&[]);
        let device = Arc::new(device);
        let devices = Arc::from([Arc::clone(&device)]);
        ReplyInterrupt::new(device, devices, 9).retry();
        let (header, _) = answer(&kernel);
        assert_eq!(header.unique.get(), 9);
        assert_eq!(header.error.get(), -Errno::AGAIN.raw_os_error());
    }

    #[test]
    fn an_interrupt_retry_forwards_eagain_to_a_sibling_when_the_reading_device_returns_enoent() {
        let (primary, primary_kernel) = kernel(&[]);
        let (first_sibling, first_kernel) = kernel(&[]);
        let (second_sibling, second_kernel) = kernel(&[]);
        let primary = Arc::new(primary);
        let first_sibling = Arc::new(first_sibling);
        let second_sibling = Arc::new(second_sibling);
        let devices = Arc::from([
            Arc::clone(&primary),
            Arc::clone(&first_sibling),
            Arc::clone(&second_sibling),
        ]);

        let outcome = retry_across(&primary, &devices, |device| {
            if std::ptr::eq(device, Arc::as_ptr(&primary))
                || std::ptr::eq(device, Arc::as_ptr(&first_sibling))
            {
                return Err(Errno::NOENT);
            }
            device.reply_error(9, Errno::AGAIN)
        });
        assert_eq!(outcome, Ok(()));
        let (header, _) = answer(&second_kernel);
        assert_eq!(header.unique.get(), 9);
        assert_eq!(header.error.get(), -Errno::AGAIN.raw_os_error());
        for untouched in [&primary_kernel, &first_kernel] {
            untouched.set_nonblocking(true).expect("non-blocking");
            assert!(untouched.recv(&mut [0; 64]).is_err());
        }

        let all_missing = retry_across(&primary, &devices, |_| Err(Errno::NOENT));
        assert_eq!(all_missing, Err(Errno::NOENT));

        let mut attempts = 0usize;
        let hard_error = retry_across(&primary, &devices, |_| {
            attempts += 1;
            Err(Errno::IO)
        });
        assert_eq!(hard_error, Err(Errno::IO));
        assert_eq!(attempts, 1, "a non-ENOENT error stops immediately");
    }
}
