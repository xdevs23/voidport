// SPDX-License-Identifier: AGPL-3.0-only

use std::ffi::CString;
use std::future::Future;
use std::io::{Read, Write};
use std::num::NonZeroUsize;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::thread;
use std::time::Duration;

use rustix::fs::{AtFlags, Mode, OFlags, StatxFlags};
use rustix::io::Errno;
use tempfile::tempdir;
use voidport_actor::{FairKey, HealthSnapshot, IoPool, ManualHealth, PressureLevel, with_fair_key};
use voidport_rules::Name;

use super::TestResult;
use crate::{HostAttr, HostIo, IoUringReactor, PIN_FLAGS, SharedFd};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_io_uses_real_io_uring_for_read_write_and_fsync() -> TestResult {
    let pool = IoPool::new()?;
    let io = HostIo::new(pool.clone());
    assert!(io.is_io_uring());

    let reactor = io.reactor().ok_or("expected active io_uring reactor")?;
    let expected_shards = thread::available_parallelism().map_or(1, NonZeroUsize::get);
    assert_eq!(reactor.shard_count(), expected_shards);
    assert!(reactor.sq_entries() > 0);
    assert_eq!(io.pool().worker_count(), pool.worker_count());

    let dir = tempdir()?;
    let dirfd = Arc::new(OwnedFd::from(std::fs::File::open(dir.path())?));
    let fd = Arc::new(
        io.openat(
            Arc::clone(&dirfd),
            CString::new("sample.dat")?,
            OFlags::CREATE | OFlags::RDWR | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .await?,
    );

    let first = b"hello io_uring ".to_vec();
    let (buf_back, n1) = io.pwrite(Arc::clone(&fd), 0, first.clone()).await?;
    assert_eq!(n1, first.len());
    assert_eq!(buf_back, first);

    let second = b"reactor!".to_vec();
    let (buf_back2, n2) = io
        .pwrite(Arc::clone(&fd), u64::try_from(first.len())?, second.clone())
        .await?;
    assert_eq!(n2, second.len());
    assert_eq!(buf_back2, second);

    io.fsync(Arc::clone(&fd), true).await?;
    io.fsync(Arc::clone(&fd), false).await?;

    let mut expected = first;
    expected.extend_from_slice(&second);

    let full = io.pread(Arc::clone(&fd), 0, expected.len() + 64).await?;
    assert_eq!(full, expected);

    let eof = io
        .pread(Arc::clone(&fd), u64::try_from(expected.len())?, 32)
        .await?;
    assert_eq!(eof, Vec::<u8>::new());

    let reusable = vec![0u8; 8];
    let cap_before = reusable.capacity();
    let (filled, read_n) = io.pread_into(Arc::clone(&fd), 6, reusable).await?;
    assert_eq!(read_n, 8);
    assert_eq!(&filled[..read_n], b"io_uring");
    assert_eq!(filled.capacity(), cap_before);

    assert_eq!(
        io.pread(Arc::clone(&fd), u64::MAX, 4).await,
        Err(Errno::INVAL)
    );
    assert_eq!(
        io.pwrite(Arc::clone(&fd), u64::MAX, vec![1u8; 4]).await,
        Err(Errno::INVAL)
    );

    io.shutdown().await;
    pool.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_io_uses_real_io_uring_for_openat_statx_and_close() -> TestResult {
    let pool = IoPool::new()?;
    let io = HostIo::new(pool.clone());
    assert!(io.is_io_uring());

    let dir = tempdir()?;
    let dirfd = Arc::new(OwnedFd::from(std::fs::File::open(dir.path())?));

    let missing = io
        .openat(
            Arc::clone(&dirfd),
            CString::new("does-not-exist")?,
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .await;
    assert_eq!(missing.err(), Some(Errno::NOENT));

    let name = CString::new("meta.dat")?;
    let fd = Arc::new(
        io.openat(
            Arc::clone(&dirfd),
            name.clone(),
            OFlags::CREATE | OFlags::RDWR | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .await?,
    );
    let payload = b"statx-payload".to_vec();
    let (_, written) = io.pwrite(Arc::clone(&fd), 0, payload.clone()).await?;
    assert_eq!(written, payload.len());

    let named_stat = io
        .statx(
            Arc::clone(&dirfd),
            name,
            AtFlags::SYMLINK_NOFOLLOW,
            StatxFlags::BASIC_STATS,
        )
        .await?;
    assert_eq!(named_stat.stx_size, u64::try_from(payload.len())?);

    let empty_stat = io
        .statx(
            Arc::clone(&fd),
            CString::new("")?,
            AtFlags::EMPTY_PATH,
            StatxFlags::BASIC_STATS,
        )
        .await?;
    assert_eq!(empty_stat.stx_ino, named_stat.stx_ino);
    assert_eq!(empty_stat.stx_size, named_stat.stx_size);

    let missing_stat = io
        .statx(
            Arc::clone(&dirfd),
            CString::new("missing.dat")?,
            AtFlags::SYMLINK_NOFOLLOW,
            StatxFlags::BASIC_STATS,
        )
        .await;
    assert_eq!(missing_stat.err(), Some(Errno::NOENT));

    let owned_fd = Arc::into_inner(fd).ok_or("single fd owner")?;
    io.close(owned_fd).await?;

    let (mut read_end, write_end) = UnixStream::pair()?;
    io.close(OwnedFd::from(write_end)).await?;
    let mut probe = [0u8; 1];
    assert_eq!(read_end.read(&mut probe)?, 0);

    io.shutdown().await;
    pool.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn high_concurrency_exceeds_sq_ring_depth_with_batching() -> TestResult {
    let pool = IoPool::new()?;
    let io = HostIo::new(pool.clone());
    assert!(io.is_io_uring());

    let reactor = io.reactor().ok_or("expected active io_uring reactor")?;
    let total_ops = usize::try_from(reactor.sq_entries())? * reactor.shard_count() * 4;
    let block_len: usize = 64;

    let dir = tempdir()?;
    let dirfd = Arc::new(OwnedFd::from(std::fs::File::open(dir.path())?));
    let file_name = CString::new("concurrent.bin")?;
    let fd = Arc::new(
        io.openat(
            Arc::clone(&dirfd),
            file_name.clone(),
            OFlags::CREATE | OFlags::RDWR | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .await?,
    );

    let mut write_tasks = Vec::with_capacity(total_ops);
    for idx in 0..total_ops {
        let io_clone = io.clone();
        let fd_clone = Arc::clone(&fd);
        let offset = u64::try_from(idx * block_len)?;
        let marker = u8::try_from(idx % 251)?;
        let payload = vec![marker; block_len];
        write_tasks.push(tokio::spawn(async move {
            let (buf, written) = io_clone.pwrite(fd_clone, offset, payload).await?;
            assert_eq!(written, block_len);
            assert_eq!(buf.len(), block_len);
            Ok::<(), Errno>(())
        }));
    }
    for task in write_tasks {
        let res = task.await?;
        assert_eq!(res, Ok(()));
    }

    io.fsync(Arc::clone(&fd), true).await?;

    let mut read_tasks = Vec::with_capacity(total_ops);
    for idx in 0..total_ops {
        let io_clone = io.clone();
        let fd_clone = Arc::clone(&fd);
        let dirfd_clone = Arc::clone(&dirfd);
        let name_clone = file_name.clone();
        let offset = u64::try_from(idx * block_len)?;
        let expected_byte = u8::try_from(idx % 251)?;
        read_tasks.push(tokio::spawn(async move {
            let data = io_clone.pread(fd_clone, offset, block_len).await?;
            assert_eq!(data.len(), block_len);
            assert!(data.iter().all(|&b| b == expected_byte));
            let st = io_clone
                .statx(
                    dirfd_clone,
                    name_clone,
                    AtFlags::SYMLINK_NOFOLLOW,
                    StatxFlags::SIZE,
                )
                .await?;
            Ok::<u64, Errno>(st.stx_size)
        }));
    }
    let expected_size = u64::try_from(total_ops * block_len)?;
    for task in read_tasks {
        let size = task.await??;
        assert_eq!(size, expected_size);
    }

    io.shutdown().await;
    pool.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelled_caller_futures_keep_buffers_and_fds_safe() -> TestResult {
    let reactor = IoUringReactor::try_new()?;
    let dir = tempdir()?;
    let dirfd = Arc::new(OwnedFd::from(std::fs::File::open(dir.path())?));
    let name = CString::new("cancel.bin")?;
    let fd = Arc::new(
        reactor
            .openat(
                Arc::clone(&dirfd),
                name.clone(),
                OFlags::CREATE | OFlags::RDWR | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )
            .await?,
    );

    let initial = vec![0xABu8; 4096];
    let (_, written) = reactor.pwrite(Arc::clone(&fd), 0, initial.clone()).await?;
    assert_eq!(written, initial.len());

    let cancel_count = usize::try_from(reactor.sq_entries())? * 2;
    for idx in 0..cancel_count {
        let mut cx = Context::from_waker(Waker::noop());
        {
            let mut read_fut = std::pin::pin!(reactor.pread(Arc::clone(&fd), 0, 4096));
            let poll_r = read_fut.as_mut().poll(&mut cx);
            drop(poll_r);
        }
        {
            let mut open_fut = std::pin::pin!(reactor.openat(
                Arc::clone(&dirfd),
                name.clone(),
                OFlags::RDONLY | OFlags::CLOEXEC,
                Mode::empty(),
            ));
            let poll_o = open_fut.as_mut().poll(&mut cx);
            drop(poll_o);
        }
        {
            let fill = u8::try_from(idx % 200)?;
            let mut write_fut =
                std::pin::pin!(reactor.pwrite(Arc::clone(&fd), 0, vec![fill; 4096]));
            let poll_w = write_fut.as_mut().poll(&mut cx);
            drop(poll_w);
        }

        let r1 = reactor.clone();
        let fd1 = Arc::clone(&fd);
        let r_handle = tokio::spawn(async move { r1.pread(fd1, 0, 4096).await });
        r_handle.abort();
        drop(r_handle.await);
    }

    let final_payload = b"after-cancellations-ok".to_vec();
    let (_, n) = reactor
        .pwrite(Arc::clone(&fd), 0, final_payload.clone())
        .await?;
    assert_eq!(n, final_payload.len());
    let read_back = reactor
        .pread(Arc::clone(&fd), 0, final_payload.len())
        .await?;
    assert_eq!(read_back, final_payload);

    reactor.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_and_drop_drain_in_flight_operations_cleanly() -> TestResult {
    let reactor = IoUringReactor::try_new()?;
    let dir = tempdir()?;
    let dirfd = Arc::new(OwnedFd::from(std::fs::File::open(dir.path())?));
    let fd = Arc::new(
        reactor
            .openat(
                Arc::clone(&dirfd),
                CString::new("drain.bin")?,
                OFlags::CREATE | OFlags::RDWR | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )
            .await?,
    );

    let batch = usize::try_from(reactor.sq_entries())? * 2;
    let mut tasks = Vec::with_capacity(batch);
    for idx in 0..batch {
        let r = reactor.clone();
        let f = Arc::clone(&fd);
        let off = u64::try_from(idx * 16)?;
        tasks.push(tokio::spawn(async move {
            r.pwrite(f, off, vec![0x5Au8; 16]).await
        }));
    }

    tokio::task::yield_now().await;
    reactor.shutdown().await;

    for task in tasks {
        let outcome = task.await?;
        match outcome {
            Ok((_, n)) => assert_eq!(n, 16),
            Err(Errno::CANCELED) => {}
            Err(other) => return Err(format!("unexpected errno during shutdown: {other}").into()),
        }
    }

    assert_eq!(
        reactor.pread(Arc::clone(&fd), 0, 16).await,
        Err(Errno::CANCELED)
    );

    let dropped_reactor = IoUringReactor::try_new()?;
    let mut in_flight = Vec::with_capacity(32);
    for idx in 0..32usize {
        let r = dropped_reactor.clone();
        let f = Arc::clone(&fd);
        let off = u64::try_from(idx * 16)?;
        in_flight.push(tokio::spawn(async move {
            r.pwrite(f, off, vec![0x33u8; 16]).await
        }));
    }
    drop(dropped_reactor);
    for task in in_flight {
        let (_, n) = task.await??;
        assert_eq!(n, 16);
    }

    Ok(())
}

#[test]
fn host_io_outside_tokio_runtime_falls_back_to_pool() -> TestResult {
    let pool = IoPool::new()?;
    let io = HostIo::new(pool);
    assert!(!io.is_io_uring());
    assert!(io.reactor().is_none());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_io_range_reopen_and_attr_match_sync_ops() -> TestResult {
    let pool = IoPool::new()?;
    let io = HostIo::new(pool.clone());
    assert!(io.is_io_uring());

    let dir = tempdir()?;
    let dirfd = Arc::new(OwnedFd::from(std::fs::File::open(dir.path())?));
    let name = CString::new("range-reopen.bin")?;
    let fd = Arc::new(
        io.openat(
            Arc::clone(&dirfd),
            name.clone(),
            OFlags::CREATE | OFlags::RDWR | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .await?,
    );

    let buf = b"---hello world---".to_vec();
    let (returned, write_res) = io
        .pwrite_range(Arc::clone(&fd), 0, buf.clone(), 3..14)
        .await;
    assert_eq!(returned, buf);
    assert_eq!(write_res?, 11);

    let shared: SharedFd = fd.clone();
    let read_buf = vec![0xEEu8; 16];
    let (filled, n) = io.pread_range(shared, 6, read_buf, 2..7).await?;
    assert_eq!(n, 5);
    assert_eq!(&filled[..2], &[0xEE, 0xEE]);
    assert_eq!(&filled[2..7], b"world");
    assert_eq!(&filled[7..], &[0xEE; 9]);

    let pinned = Arc::new(
        io.openat(Arc::clone(&dirfd), name, PIN_FLAGS, Mode::empty())
            .await?,
    );
    let reopened = Arc::new(io.reopen(Arc::clone(&pinned), OFlags::RDONLY).await?);
    let reopened_bytes = io.pread(reopened, 0, 11).await?;
    assert_eq!(reopened_bytes, b"hello world");

    let attr_fd = HostAttr::of_io(&io, Arc::clone(&pinned)).await?;
    let child_name = Name::new(b"range-reopen.bin").map_err(|_| "valid name")?;
    let attr_child = HostAttr::of_child_io(&io, Arc::clone(&dirfd), &child_name).await?;
    assert_eq!(attr_fd.node_identity(), attr_child.node_identity());
    assert_eq!(attr_fd.size(), 11);

    io.shutdown().await;
    pool.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reactor_and_host_io_track_manual_health_transitions() -> TestResult {
    let initial = HealthSnapshot {
        online_cpus: 4,
        cpu_pressure: PressureLevel::Normal,
        memory_pressure: PressureLevel::Normal,
        io_pressure: PressureLevel::Normal,
        runnable_tasks: Some(1),
        system_threads: Some(64),
        process_threads: Some(8),
        task_headroom: Some(1024),
    };
    let (health, manual) = ManualHealth::new(initial);
    assert_eq!(health.sample_now().io_wq_max_workers(), [4, 4]);

    let pool = IoPool::new()?;
    let io = HostIo::with_health(pool.clone(), &health);
    assert!(io.is_io_uring());
    let reactor = IoUringReactor::try_new_with_health(&health)?;

    let dir = tempdir()?;
    let dirfd = Arc::new(OwnedFd::from(std::fs::File::open(dir.path())?));
    let file_name = CString::new("health-transitions.bin")?;
    let fd = Arc::new(
        io.openat(
            Arc::clone(&dirfd),
            file_name.clone(),
            OFlags::CREATE | OFlags::RDWR | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .await?,
    );

    let stages: [(PressureLevel, [u32; 2], &[u8]); 4] = [
        (PressureLevel::Normal, [4, 4], b"stage-0-normal  "),
        (PressureLevel::Elevated, [2, 2], b"stage-1-elevated"),
        (PressureLevel::Critical, [1, 1], b"stage-2-critical"),
        (PressureLevel::Normal, [4, 4], b"stage-3-restored"),
    ];
    let ops_per_stage = reactor.shard_count() * 2;

    for (idx, (level, expected_workers, chunk)) in stages.iter().enumerate() {
        manual.update(|snapshot| {
            snapshot.cpu_pressure = *level;
        });
        assert_eq!(health.sample_now().io_wq_max_workers(), *expected_workers);

        let stage_base = idx * ops_per_stage * chunk.len();
        let mut writes = Vec::with_capacity(ops_per_stage);
        for op_idx in 0..ops_per_stage {
            let io_clone = io.clone();
            let fd_clone = Arc::clone(&fd);
            let offset = u64::try_from(stage_base + op_idx * chunk.len())?;
            let payload = chunk.to_vec();
            writes.push(tokio::spawn(async move {
                let (_, written) = io_clone.pwrite(fd_clone, offset, payload).await?;
                Ok::<usize, Errno>(written)
            }));
        }
        for task in writes {
            assert_eq!(task.await??, chunk.len());
        }
        io.fsync(Arc::clone(&fd), true).await?;

        let expected_size = u64::try_from((idx + 1) * ops_per_stage * chunk.len())?;
        let mut reads = Vec::with_capacity(ops_per_stage);
        for op_idx in 0..ops_per_stage {
            let io_clone = io.clone();
            let reactor_clone = reactor.clone();
            let fd_clone = Arc::clone(&fd);
            let dirfd_clone = Arc::clone(&dirfd);
            let name_clone = file_name.clone();
            let offset = u64::try_from(stage_base + op_idx * chunk.len())?;
            let len = chunk.len();
            reads.push(tokio::spawn(async move {
                let via_io = io_clone.pread(Arc::clone(&fd_clone), offset, len).await?;
                let via_reactor = reactor_clone.pread(fd_clone, offset, len).await?;
                let st = reactor_clone
                    .statx(
                        dirfd_clone,
                        name_clone,
                        AtFlags::SYMLINK_NOFOLLOW,
                        StatxFlags::SIZE,
                    )
                    .await?;
                Ok::<(Vec<u8>, Vec<u8>, u64), Errno>((via_io, via_reactor, st.stx_size))
            }));
        }
        for task in reads {
            let (via_io, via_reactor, size) = task.await??;
            assert_eq!(via_io.as_slice(), *chunk);
            assert_eq!(via_reactor.as_slice(), *chunk);
            assert_eq!(size, expected_size);
        }
    }

    let owned_fd = Arc::into_inner(fd).ok_or("single fd owner")?;
    io.close(owned_fd).await?;

    reactor.shutdown().await;
    io.shutdown().await;
    pool.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fair_queue_serves_other_key_without_starving_behind_reactor_backlog() -> TestResult {
    let reactor = IoUringReactor::try_new()?;
    let shards = reactor.shard_count();
    let sq_entries = usize::try_from(reactor.sq_entries())?;

    let dir = tempdir()?;
    let dirfd = Arc::new(OwnedFd::from(std::fs::File::open(dir.path())?));
    let fast_fd = Arc::new(
        reactor
            .openat(
                Arc::clone(&dirfd),
                CString::new("fast.bin")?,
                OFlags::CREATE | OFlags::RDWR | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )
            .await?,
    );
    let payload = b"fair-key-2-payload".to_vec();
    let (_, written) = reactor
        .pwrite(Arc::clone(&fast_fd), 0, payload.clone())
        .await?;
    assert_eq!(written, payload.len());

    let mut flood_reads = Vec::with_capacity(shards);
    let mut flood_writes = Vec::with_capacity(shards);
    for _ in 0..shards {
        let (read_end, write_end) = UnixStream::pair()?;
        flood_reads.push(Arc::new(OwnedFd::from(read_end)));
        flood_writes.push(write_end);
    }

    let per_shard = sq_entries * 6;
    let total_flood = per_shard * shards;
    let mut noop_cx = Context::from_waker(Waker::noop());
    let mut flood_futs = Vec::with_capacity(total_flood);
    with_fair_key(FairKey::Session(1), async {
        for idx in 0..total_flood {
            let mut fut = Box::pin(reactor.pread(Arc::clone(&flood_reads[idx % shards]), 0, 1));
            assert!(matches!(fut.as_mut().poll(&mut noop_cx), Poll::Pending));
            flood_futs.push(fut);
        }
    })
    .await;

    let mut fast_futs = Vec::with_capacity(shards);
    let mut fast_ready = Vec::with_capacity(shards);
    with_fair_key(FairKey::Session(2), async {
        for _ in 0..shards {
            let mut fut = Box::pin(reactor.pread(Arc::clone(&fast_fd), 0, payload.len()));
            match fut.as_mut().poll(&mut noop_cx) {
                Poll::Ready(res) => fast_ready.push(res),
                Poll::Pending => fast_futs.push(fut),
            }
        }
    })
    .await;

    for write_end in &mut flood_writes {
        write_end.write_all(&[0x42u8; 2])?;
    }

    for ready in fast_ready {
        assert_eq!(ready?, payload);
    }
    let wait_limit = Duration::from_secs(5);
    tokio::time::timeout(wait_limit, async {
        for fut in fast_futs {
            assert_eq!(fut.await?, payload);
        }
        Ok::<(), Errno>(())
    })
    .await??;

    let mut bytes_read = 0usize;
    let mut remaining_flood = Vec::with_capacity(total_flood);
    for mut fut in flood_futs {
        match fut.as_mut().poll(&mut noop_cx) {
            Poll::Ready(res) => {
                let data = res?;
                assert_eq!(data, vec![0x42u8]);
                bytes_read += data.len();
            }
            Poll::Pending => remaining_flood.push(fut),
        }
    }
    assert!(remaining_flood.len() >= total_flood - shards * 2);

    drop(flood_writes);
    bytes_read += tokio::time::timeout(wait_limit, async {
        let mut extra = 0usize;
        for fut in remaining_flood {
            let data = fut.await?;
            assert!(data.len() <= 1);
            extra += data.len();
        }
        Ok::<usize, Errno>(extra)
    })
    .await??;
    assert_eq!(bytes_read, shards * 2);

    tokio::time::timeout(wait_limit, reactor.shutdown()).await?;
    Ok(())
}
