use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::FileExt as _;
use std::path::Path;
use std::sync::Barrier;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use serde_json::json;

use crate::cli::Common;
use crate::fsutil;
use crate::report::{self, Rep, Run};
use crate::size;

const MIB: f64 = 1024.0 * 1024.0;

/// The writer is paced so that the latency is the visibility latency, not
/// the depth of a queue that the readers drain. `writer_active_mib_per_second`
/// in the extras is the append rate without the pacing.
pub fn one_writer_many_readers(
    common: &Common,
    readers: usize,
    records: usize,
    record_bytes: usize,
    interval: Duration,
    timeout: Duration,
    poll: Duration,
) -> Result<Run> {
    anyhow::ensure!(readers > 0 && records > 0, "the scenario needs both");
    anyhow::ensure!(record_bytes >= 8, "a record carries its sequence number");
    let stream_bytes = size::product(records as u64, record_bytes as u64)?;
    anyhow::ensure!(
        stream_bytes.checked_mul(readers as u64).is_some(),
        "{readers} readers of {stream_bytes} bytes each read more than 64 bits"
    );
    let directory = fsutil::work_directory(&common.dir, "one-writer-many-readers")?;
    let path = directory.join("stream.bin");
    let params = json!({
        "readers": readers,
        "records": records,
        "record_bytes": record_bytes,
        "interval_ms": u64::try_from(interval.as_millis())?,
        "timeout_ms": u64::try_from(timeout.as_millis())?,
        "poll_us": u64::try_from(poll.as_micros())?,
    });

    report::drive("one-writer-many-readers", common, params, |_| {
        if path.exists() {
            fs::remove_file(&path).context("cannot clear the previous stream")?;
        }
        File::create(&path)
            .context("cannot create the stream")?
            .sync_all()
            .context("cannot fsync the stream")?;

        let stream = Stream {
            path: &path,
            record_bytes,
            stamps: (0..records).map(|_| AtomicU64::new(0)).collect(),
            ready: Barrier::new(readers + 1),
            base: Instant::now(),
        };

        let (visibility, timeouts, appends, active, reader_bytes) = thread::scope(|scope| {
            let polling: Vec<_> = (0..readers)
                .map(|_| scope.spawn(|| stream.poll(timeout, poll)))
                .collect();
            let writer = scope.spawn(|| stream.append(interval));

            let (appends, active) = writer
                .join()
                .map_err(|_| anyhow::anyhow!("the writer panicked"))??;
            let mut visibility = Vec::new();
            let mut timeouts = 0u64;
            let mut bytes = 0u64;
            for handle in polling {
                let (seen, missed, read) = handle
                    .join()
                    .map_err(|_| anyhow::anyhow!("a reader panicked"))??;
                visibility.extend(seen);
                timeouts += missed;
                bytes += read;
            }
            Ok::<_, anyhow::Error>((visibility, timeouts, appends, active, bytes))
        })?;

        let elapsed = stream.base.elapsed();
        let active_rate = if active > Duration::ZERO {
            report::to_float(stream_bytes)? / MIB / active.as_secs_f64()
        } else {
            0.0
        };
        Ok(Rep::new(elapsed, records as u64, stream_bytes)
            .with_latencies(visibility)
            .with_extra(json!({
                "readers": readers,
                "visibility_timeouts": timeouts,
                "writer_append_us": report::latency_value(&appends)?,
                "writer_active_mib_per_second": active_rate,
                "reader_bytes": reader_bytes,
                "reader_mib_per_second":
                    report::to_float(reader_bytes)? / MIB / elapsed.as_secs_f64(),
            })))
    })
}

/// The file one repetition appends to, the readers that poll it, and the
/// time each record became visible to be read.
struct Stream<'a> {
    path: &'a Path,
    record_bytes: usize,
    /// One for each record: 0 until the writer has appended it, then the
    /// nanoseconds after `base` that it took to append, plus one.
    stamps: Vec<AtomicU64>,
    /// Released when the writer and every reader are ready.
    ready: Barrier,
    base: Instant,
}

impl Stream<'_> {
    /// Returns the visibility latency of each record seen, the number of
    /// records not seen before the timeout, and the bytes read.
    fn poll(&self, timeout: Duration, poll: Duration) -> Result<(Vec<Duration>, u64, u64)> {
        let file = File::open(self.path).context("a reader cannot open the stream")?;
        let record_len = self.record_bytes as u64;
        let mut buffer = vec![0u8; self.record_bytes];
        let mut seen: Vec<Duration> = Vec::with_capacity(self.stamps.len());
        let mut missed = 0u64;
        let mut bytes = 0u64;
        let _leader = self.ready.wait();
        for (index, stamp) in self.stamps.iter().enumerate() {
            let number = index as u64;
            let offset = number * record_len;
            let deadline = Instant::now() + timeout;
            loop {
                if file.read_exact_at(&mut buffer, offset).is_ok() && sequence(&buffer) == number {
                    let at = self.base.elapsed();
                    let written = await_stamp(stamp);
                    seen.push(at.saturating_sub(written));
                    bytes += record_len;
                    break;
                }
                if Instant::now() >= deadline {
                    missed += 1;
                    break;
                }
                thread::sleep(poll);
            }
        }
        Ok((seen, missed, bytes))
    }

    /// Returns the duration of each append and their sum.
    fn append(&self, interval: Duration) -> Result<(Vec<Duration>, Duration)> {
        let mut file = OpenOptions::new()
            .append(true)
            .open(self.path)
            .context("the writer cannot open the stream")?;
        let mut record = fsutil::filler(self.record_bytes);
        let mut appends: Vec<Duration> = Vec::with_capacity(self.stamps.len());
        let mut active = Duration::ZERO;
        let _leader = self.ready.wait();
        for (index, stamp) in self.stamps.iter().enumerate() {
            record[..8].copy_from_slice(&(index as u64).to_le_bytes());
            let at = Instant::now();
            file.write_all(&record).context("cannot append a record")?;
            let took = at.elapsed();
            let nanos = u64::try_from(self.base.elapsed().as_nanos())
                .context("the run lasted longer than 64 bits of nanoseconds")?;
            stamp.store(nanos + 1, Ordering::Release);
            appends.push(took);
            active += took;
            if index + 1 < self.stamps.len() {
                thread::sleep(interval);
            }
        }
        Ok((appends, active))
    }
}

fn sequence(record: &[u8]) -> u64 {
    let mut head = [0u8; 8];
    head.copy_from_slice(&record[..8]);
    u64::from_le_bytes(head)
}

/// The store follows the write it timestamps, so a reader can observe the
/// data first. The window is a few instructions wide, so spinning avoids a
/// lock on the hot path.
fn await_stamp(stamp: &AtomicU64) -> Duration {
    loop {
        let nanos = stamp.load(Ordering::Acquire);
        if nanos != 0 {
            return Duration::from_nanos(nanos - 1);
        }
        std::hint::spin_loop();
    }
}

pub fn parallel_rw(
    common: &Common,
    threads: usize,
    ops_per_thread: usize,
    block_kib: usize,
    file_mib: u64,
) -> Result<Run> {
    anyhow::ensure!(threads > 0 && ops_per_thread > 0, "the scenario needs both");
    let block = size::kib(block_kib)?;
    let size = size::mib(file_mib)?;
    anyhow::ensure!(block > 0 && size >= block as u64, "the block must fit");
    let ops = size::product(threads as u64, ops_per_thread as u64)?;
    let bytes = size::product(size::product(ops, 2)?, block as u64)?;
    let directory = fsutil::work_directory(&common.dir, "parallel-rw")?;
    let paths = fsutil::populate(&directory, threads, size)?;
    let blocks = size / block as u64;
    let params = json!({
        "threads": threads,
        "ops_per_thread": ops_per_thread,
        "block_kib": block_kib,
        "file_mib": file_mib,
    });

    report::drive("parallel-rw", common, params, |_| {
        let ready = Barrier::new(threads + 1);
        let latencies = thread::scope(|scope| {
            let workers: Vec<_> = (0..threads)
                .map(|index| {
                    let ready = &ready;
                    let path = &paths[index];
                    scope.spawn(move || -> Result<Vec<Duration>> {
                        let file = OpenOptions::new()
                            .read(true)
                            .write(true)
                            .open(path)
                            .context("a worker cannot open its file")?;
                        let write = fsutil::filler(block);
                        let mut read = vec![0u8; block];
                        let mut rng = fsutil::Rng::new(0xA5A5 + index as u64);
                        let mut samples = Vec::with_capacity(ops_per_thread);
                        let _leader = ready.wait();
                        for _ in 0..ops_per_thread {
                            let at = Instant::now();
                            file.write_all_at(&write, rng.below(blocks) * block as u64)
                                .context("cannot write")?;
                            file.read_exact_at(&mut read, rng.below(blocks) * block as u64)
                                .context("cannot read")?;
                            samples.push(at.elapsed());
                        }
                        Ok(samples)
                    })
                })
                .collect();

            let _leader = ready.wait();
            let started = Instant::now();
            let mut samples = Vec::new();
            for worker in workers {
                samples.extend(
                    worker
                        .join()
                        .map_err(|_| anyhow::anyhow!("a worker panicked"))??,
                );
            }
            Ok::<_, anyhow::Error>((samples, started.elapsed()))
        })?;

        let (samples, elapsed) = latencies;
        Ok(Rep::new(elapsed, ops, bytes)
            .with_latencies(samples)
            .with_extra(json!({ "threads": threads })))
    })
}
