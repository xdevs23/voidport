// SPDX-License-Identifier: AGPL-3.0-only

use std::fs::File;
use std::io::{self, Seek as _, Write as _};
use std::os::fd::OwnedFd;

use rustix::fs::{MemfdFlags, fstat, memfd_create};
use rustix::io::{Errno, pread};
use voidport_actor::try_vec_with_capacity;

pub(crate) fn write_memfd(bytes: &[u8]) -> io::Result<OwnedFd> {
    let memfd = memfd_create(c"voidport-ipc", MemfdFlags::CLOEXEC).map_err(io::Error::from)?;
    let mut file = File::from(memfd);
    file.write_all(bytes)?;
    file.rewind()?;
    Ok(OwnedFd::from(file))
}

pub(crate) fn read_memfd(fd: &OwnedFd, len: usize) -> io::Result<Vec<u8>> {
    let stat = fstat(fd).map_err(io::Error::from)?;
    let actual_len = usize::try_from(stat.st_size).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "memfd payload size out of range",
        )
    })?;
    if actual_len != len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "memfd payload size mismatch",
        ));
    }
    let mut bytes = try_vec_with_capacity::<u8>(len)
        .map_err(|err| io::Error::new(io::ErrorKind::OutOfMemory, err.to_string()))?;
    bytes.resize(len, 0);
    let mut offset = 0usize;
    while offset < len {
        let file_offset = u64::try_from(offset)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "memfd offset overflow"))?;
        match pread(fd, &mut bytes[offset..], file_offset) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "memfd payload shorter than declared length",
                ));
            }
            Ok(n) => offset += n,
            Err(Errno::INTR) => {}
            Err(err) => return Err(io::Error::from(err)),
        }
    }
    let mut extra = [0u8; 1];
    let end_offset = u64::try_from(len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "memfd offset overflow"))?;
    loop {
        match pread(fd, &mut extra, end_offset) {
            Ok(0) => break,
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "memfd payload longer than declared length",
                ));
            }
            Err(Errno::INTR) => {}
            Err(err) => return Err(io::Error::from(err)),
        }
    }
    Ok(bytes)
}
