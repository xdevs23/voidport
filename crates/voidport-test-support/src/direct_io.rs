//! What a file asks of an `O_DIRECT` transfer differs between filesystems and
//! devices, so it is read from the kernel and never assumed.

use std::fs;
use std::io::{self, Write as _};
use std::ops::{Deref, DerefMut};
use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};
use std::path::Path;

use rustix::fs::{AtFlags, CWD, OFlags, StatxFlags, statx};
use rustix::io::Errno;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectIoAlignment {
    /// Where the buffer of a transfer may start in memory.
    pub memory: usize,
    /// Where the offset and the length of a transfer may fall.
    pub offset: usize,
}

impl DirectIoAlignment {
    /// As `statx` reports it with `STATX_DIOALIGN`, and the page size where
    /// the kernel reports none.
    ///
    /// # Panics
    ///
    /// Panics where `path` cannot be stat'd.
    #[must_use]
    pub fn of(path: &Path) -> Self {
        let stat = statx(CWD, path, AtFlags::empty(), StatxFlags::DIOALIGN)
            .unwrap_or_else(|errno| panic!("statx of {} failed: {errno}", path.display()));
        let filled = StatxFlags::from_bits_truncate(stat.stx_mask);
        let reported = filled.contains(StatxFlags::DIOALIGN);
        let or_page = |alignment: u32| {
            usize::try_from(alignment)
                .ok()
                .filter(|alignment| reported && *alignment > 0)
                .unwrap_or_else(rustix::param::page_size)
        };
        Self {
            memory: or_page(stat.stx_dio_mem_align),
            offset: or_page(stat.stx_dio_offset_align),
        }
    }
}

/// Zeroed bytes whose start in memory meets an alignment, for the buffer of an
/// `O_DIRECT` transfer.
#[derive(Debug)]
pub struct AlignedBuffer {
    bytes: Vec<u8>,
    start: usize,
    len: usize,
}

impl AlignedBuffer {
    /// # Panics
    ///
    /// Panics where `alignment` is not a power of two.
    #[must_use]
    pub fn zeroed(len: usize, alignment: usize) -> Self {
        let bytes = vec![0u8; len + alignment];
        let start = bytes.as_ptr().align_offset(alignment);
        Self { bytes, start, len }
    }
}

impl Deref for AlignedBuffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes[self.start..self.start + self.len]
    }
}

impl DerefMut for AlignedBuffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.bytes[self.start..self.start + self.len]
    }
}

/// Opens `path` for reading with `O_DIRECT`.
///
/// # Errors
///
/// Returns the error of the open, `EINVAL` where the filesystem refuses
/// `O_DIRECT`.
pub fn open_direct(path: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(OFlags::DIRECT.bits().cast_signed())
        .open(path)
}

/// Whether the filesystem of `directory` serves `O_DIRECT` reads. A probe file
/// of its own is opened the way a server opens one and read through, because a
/// filesystem may accept the flag and refuse the transfer. The probe holds data
/// across the whole transfer, since a read at or past the end of a file returns
/// before the kernel reaches its direct-I/O path.
///
/// # Panics
///
/// Panics where the probe file cannot be written or removed, where the read
/// returns fewer bytes than the probe holds, and where the probe fails with an
/// error other than `EINVAL`, the answer of a filesystem without direct I/O
/// such as `tmpfs` before Linux 6.6.
#[must_use]
pub fn serves_direct_io(directory: &Path) -> bool {
    let probe = directory.join(".direct-io-probe");
    let page = rustix::param::page_size();
    fs::write(&probe, vec![0u8; page]).expect("the probe file is writable");
    let alignment = DirectIoAlignment::of(&probe);
    fs::OpenOptions::new()
        .append(true)
        .open(&probe)
        .and_then(|mut file| file.write_all(&vec![0u8; alignment.offset.saturating_sub(page)]))
        .expect("the probe file is extendable to one transfer");
    let read = open_direct(&probe).and_then(|file| {
        let mut buffer = AlignedBuffer::zeroed(alignment.offset, alignment.memory);
        file.read_at(&mut buffer, 0)
    });
    fs::remove_file(&probe).expect("the probe file is removable");
    match read {
        Ok(len) => {
            assert_eq!(
                len,
                alignment.offset,
                "an O_DIRECT read of {} returned fewer bytes than the file holds",
                probe.display()
            );
            true
        }
        Err(error) if error.raw_os_error() == Some(Errno::INVAL.raw_os_error()) => false,
        Err(error) => panic!("an O_DIRECT read of {} failed: {error}", probe.display()),
    }
}
