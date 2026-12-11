use std::fs;
use std::io::{self, Write as _};
use std::ops::{Deref, DerefMut};
use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};
use std::path::Path;

use rustix::fs::{AtFlags, CWD, OFlags, StatxFlags, statx};
use rustix::io::Errno;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectIoAlignment {
    pub memory: usize,
    pub offset: usize,
}

impl DirectIoAlignment {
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

#[derive(Debug)]
pub struct AlignedBuffer {
    bytes: Vec<u8>,
    start: usize,
    len: usize,
}

impl AlignedBuffer {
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

pub fn open_direct(path: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(OFlags::DIRECT.bits().cast_signed())
        .open(path)
}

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
