// SPDX-License-Identifier: AGPL-3.0-only

use std::fs;
use std::io::IoSlice;
use std::os::fd::AsFd;

use linux_raw_sys::general::NAME_MAX;
use rustix::fs::{CWD, FallocateFlags, Mode, OFlags, StatxFlags, openat};
use rustix::io::{Errno, ReadWriteFlags};
use tempfile::TempDir;

use super::TestResult;
use crate::attr::HostAttr;
use crate::dir::{DirChunk, DirReadError, default_dir_buf_size, read_dir_chunk, seek_dir};
use crate::direct::{
    FileOffset, Transfer, TransferError, fallocate, fdatasync, fsync, ftruncate, pread, pwrite,
    pwritev2_append,
};

#[test]
fn getdents64_reads_large_directory_including_name_max_and_rejects_malformed() -> TestResult {
    let dir = TempDir::new()?;
    let mut expected = Vec::new();
    for i in 0..300usize {
        let fname = format!("entry-{i:04}");
        fs::write(dir.path().join(&fname), b"")?;
        expected.push(fname.into_bytes());
    }
    let max_len = NAME_MAX as usize;
    let max_name = "m".repeat(max_len);
    assert_eq!(max_name.len(), 255);
    let long_250 = format!("a{:0249}", 1);
    assert_eq!(long_250.len(), 250);
    fs::write(dir.path().join(&max_name), b"")?;
    fs::write(dir.path().join(&long_250), b"")?;
    expected.push(max_name.into_bytes());
    expected.push(long_250.into_bytes());
    expected.push(b".".to_vec());
    expected.push(b"..".to_vec());
    expected.sort();

    let dir_fd = openat(
        CWD,
        dir.path(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;

    let mut buf = Vec::new();
    let mut found = Vec::new();
    let mut syscalls = 0usize;
    let mut midpoint_off = None;
    let min_buf = default_dir_buf_size();
    loop {
        let chunk = read_dir_chunk(dir_fd.as_fd(), &mut buf)?;
        if chunk.is_empty() {
            break;
        }
        syscalls += 1;
        for entry in chunk {
            if found.len() == 100 {
                midpoint_off = Some(entry.d_off);
            }
            found.push(entry.name.to_vec());
        }
        assert!(buf.capacity() >= min_buf);
    }
    found.sort();
    assert_eq!(found, expected);
    assert!(syscalls <= 4, "expected batched reads, got {syscalls}");

    let off = midpoint_off.ok_or("missing midpoint offset")?;
    assert_eq!(seek_dir(dir_fd.as_fd(), off)?, off);
    let mut resumed = 0usize;
    loop {
        let chunk = read_dir_chunk(dir_fd.as_fd(), &mut buf)?;
        if chunk.is_empty() {
            break;
        }
        resumed += chunk.count();
    }
    assert!(resumed > 0 && resumed < expected.len());

    let zero_reclen = [0u8; 24];
    assert!(matches!(
        DirChunk::parse(&zero_reclen),
        Err(DirReadError::MalformedRecord)
    ));
    let truncated = [0u8; 8];
    assert!(matches!(
        DirChunk::parse(&truncated),
        Err(DirReadError::MalformedRecord)
    ));
    let mut missing_nul = [b'x'; 24];
    missing_nul[16..18].copy_from_slice(&24u16.to_ne_bytes());
    assert!(matches!(
        DirChunk::parse(&missing_nul),
        Err(DirReadError::MalformedRecord)
    ));
    Ok(())
}

#[test]
fn direct_alignment_probing_rejects_zero_dioalign_and_exercises_io_wrappers() -> TestResult {
    let last = libc::off_t::MAX.unsigned_abs();
    assert_eq!(FileOffset::try_from(last)?.get(), last);
    assert_eq!(FileOffset::try_from(last + 1), Err(Errno::INVAL));
    assert_eq!(FileOffset::try_from(u64::MAX), Err(Errno::INVAL));
    assert_eq!(
        FileOffset::try_from(last - 4)?.advanced(5),
        Err(Errno::INVAL)
    );

    let dir = TempDir::new()?;
    let path = dir.path().join("io.bin");
    fs::write(&path, b"0123456789")?;
    let fd = openat(CWD, &path, OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())?;

    let buffered = Transfer::of(fd.as_fd(), false)?;
    assert!(!buffered.is_direct());
    assert_eq!(buffered.memory_alignment(), 1);
    assert_eq!(buffered.offset_alignment(), None);

    let direct = Transfer::of(fd.as_fd(), true)?;
    assert!(direct.is_direct());
    assert!(direct.memory_alignment() >= 512);
    let align = direct.offset_alignment().ok_or("missing direct align")?;
    assert_eq!(direct.piece_len() % align, 0);

    let mut stat_4kn = *HostAttr::of(fd.as_fd())?.raw();
    stat_4kn.stx_blksize = 4096;
    stat_4kn.stx_mask |= StatxFlags::DIOALIGN.bits();
    stat_4kn.stx_dio_mem_align = 4096;
    stat_4kn.stx_dio_offset_align = 4096;
    let t_4kn = Transfer::from_stat(&stat_4kn, true)?;
    assert_eq!(t_4kn.memory_alignment(), 4096);
    assert_eq!(t_4kn.offset_alignment(), Some(4096));
    assert!(t_4kn.continues_at(8192));
    assert!(!t_4kn.continues_at(512));

    let mut stat_512e = stat_4kn;
    stat_512e.stx_dio_mem_align = 512;
    stat_512e.stx_dio_offset_align = 512;
    let t_512e = Transfer::from_stat(&stat_512e, true)?;
    assert_eq!(t_512e.memory_alignment(), 512);
    assert_eq!(t_512e.offset_alignment(), Some(512));
    assert!(t_512e.continues_at(512));

    let mut stat_zero_dio = stat_4kn;
    stat_zero_dio.stx_dio_mem_align = 0;
    stat_zero_dio.stx_dio_offset_align = 0;
    let Err(unsupported) = Transfer::from_stat(&stat_zero_dio, true) else {
        return Err("expected DirectIoUnsupported".into());
    };
    assert_eq!(unsupported, TransferError::DirectIoUnsupported);
    assert_eq!(unsupported.as_errno(), Errno::INVAL);

    let mut stat_no_dio = stat_4kn;
    stat_no_dio.stx_mask &= !StatxFlags::DIOALIGN.bits();
    stat_no_dio.stx_dio_mem_align = 0;
    stat_no_dio.stx_dio_offset_align = 0;
    let t_fallback_blk = Transfer::from_stat(&stat_no_dio, true)?;
    assert_eq!(t_fallback_blk.memory_alignment(), 4096);

    stat_no_dio.stx_blksize = 300;
    let t_fallback_512 = Transfer::from_stat(&stat_no_dio, true)?;
    assert_eq!(t_fallback_512.memory_alignment(), 512);

    assert_eq!(pwrite(fd.as_fd(), b"AB", FileOffset::try_from(4)?)?, 2);
    assert_eq!(
        pwritev2_append(fd.as_fd(), &[IoSlice::new(b"XY")], ReadWriteFlags::empty())?,
        2
    );
    let mut out = [0u8; 16];
    let n = pread(fd.as_fd(), &mut out, FileOffset::ZERO)?;
    assert_eq!(&out[..n], b"0123AB6789XY");

    ftruncate(fd.as_fd(), FileOffset::try_from(6)?)?;
    assert_eq!(HostAttr::of(fd.as_fd())?.size(), 6);

    fallocate(
        fd.as_fd(),
        FallocateFlags::empty(),
        FileOffset::ZERO,
        FileOffset::try_from(4096)?,
    )?;
    fsync(fd.as_fd())?;
    fdatasync(fd.as_fd())?;
    Ok(())
}
