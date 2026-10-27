use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::FileExt as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use serde_json::json;

use crate::cli::Common;
use crate::fsutil;
use crate::report::{self, Rep, Run};
use crate::size;
use crate::threads::{self, Start, Ticket};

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

        let reading = (0..readers)
            .map(|_| File::open(&path).context("a reader cannot open the stream"))
            .collect::<Result<Vec<_>>>()?;
        let writing = OpenOptions::new()
            .append(true)
            .open(&path)
            .context("the writer cannot open the stream")?;
        let stream = &Stream::new(records, record_bytes);
        let (visibility, appends, elapsed) = thread::scope(|scope| {
            let mut start = Start::default();
            let polling = reading
                .into_iter()
                .map(|file| {
                    let ticket = start.ticket();
                    threads::spawn(scope, move || stream.poll(ticket, &file, timeout, poll))
                })
                .collect::<Result<Vec<_>>>()?;
            let ticket = start.ticket();
            let writer = threads::spawn(scope, move || stream.append(ticket, writing, interval))?;
            let base = start.go();

            let appends = threads::joined(writer, "the writer")?;
            let mut visibility = Vec::new();
            for reader in polling {
                visibility.extend(threads::joined(reader, "a reader")?);
            }
            Ok::<_, anyhow::Error>((visibility, appends, base.elapsed()))
        })?;

        let active: Duration = appends.iter().sum();
        let active_rate = if active > Duration::ZERO {
            report::to_float(stream_bytes)? / MIB / active.as_secs_f64()
        } else {
            0.0
        };
        let reader_bytes = visibility.len() as u64 * record_bytes as u64;
        let timeouts = readers * records - visibility.len();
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

/// The records one repetition appends, and when each one was appended.
struct Stream {
    record_bytes: usize,
    /// One for each record: 0 until the writer has appended it, then the
    /// nanoseconds after the start that it took to append, plus one.
    stamps: Vec<AtomicU64>,
    /// Set when the writer returns, so no reader waits for a record that
    /// will not come.
    ended: AtomicBool,
}

impl Stream {
    fn new(records: usize, record_bytes: usize) -> Self {
        Self {
            record_bytes,
            stamps: (0..records).map(|_| AtomicU64::new(0)).collect(),
            ended: AtomicBool::new(false),
        }
    }

    /// Returns the visibility latency of each record seen before its
    /// timeout.
    fn poll(
        &self,
        ticket: Ticket,
        file: &File,
        timeout: Duration,
        poll: Duration,
    ) -> Result<Vec<Duration>> {
        let record_len = self.record_bytes as u64;
        let mut buffer = vec![0u8; self.record_bytes];
        let mut seen: Vec<Duration> = Vec::with_capacity(self.stamps.len());
        let base = ticket.wait()?;
        for (index, stamp) in self.stamps.iter().enumerate() {
            let number = index as u64;
            let deadline = Instant::now() + timeout;
            loop {
                let ended = self.ended.load(Ordering::Acquire);
                if file.read_exact_at(&mut buffer, number * record_len).is_ok()
                    && sequence(&buffer) == number
                {
                    let at = base.elapsed();
                    if let Some(written) = self.appended(stamp) {
                        seen.push(at.saturating_sub(written));
                    }
                    break;
                }
                if ended || Instant::now() >= deadline {
                    break;
                }
                thread::sleep(poll);
            }
        }
        Ok(seen)
    }

    /// Returns the duration of each append.
    fn append(&self, ticket: Ticket, mut file: File, interval: Duration) -> Result<Vec<Duration>> {
        let _ends_the_stream = Ending(&self.ended);
        let mut record = fsutil::filler(self.record_bytes);
        let mut appends: Vec<Duration> = Vec::with_capacity(self.stamps.len());
        let base = ticket.wait()?;
        for (index, stamp) in self.stamps.iter().enumerate() {
            record[..8].copy_from_slice(&(index as u64).to_le_bytes());
            let at = Instant::now();
            file.write_all(&record).context("cannot append a record")?;
            let took = at.elapsed();
            let nanos = u64::try_from(base.elapsed().as_nanos())
                .context("the run lasted longer than 64 bits of nanoseconds")?;
            stamp.store(nanos + 1, Ordering::Release);
            appends.push(took);
            if index + 1 < self.stamps.len() {
                thread::sleep(interval);
            }
        }
        Ok(appends)
    }

    /// The store follows the write it timestamps, so a reader can observe
    /// the data first. The window is a few instructions wide, so spinning
    /// avoids a lock on the hot path. A writer that returned without the
    /// store leaves the record without a time.
    fn appended(&self, stamp: &AtomicU64) -> Option<Duration> {
        loop {
            let ended = self.ended.load(Ordering::Acquire);
            match stamp.load(Ordering::Acquire) {
                0 if ended => return None,
                0 => std::hint::spin_loop(),
                nanos => return Some(Duration::from_nanos(nanos - 1)),
            }
        }
    }
}

/// Sets its flag when dropped, whether the writer returns or unwinds.
struct Ending<'a>(&'a AtomicBool);

impl Drop for Ending<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

fn sequence(record: &[u8]) -> u64 {
    let mut head = [0u8; 8];
    head.copy_from_slice(&record[..8]);
    u64::from_le_bytes(head)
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
        let files = paths
            .iter()
            .map(|path| {
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(path)
                    .context("a worker cannot open its file")
            })
            .collect::<Result<Vec<_>>>()?;
        let (samples, elapsed) = thread::scope(|scope| {
            let mut start = Start::default();
            let workers = files
                .into_iter()
                .enumerate()
                .map(|(index, file)| {
                    let ticket = start.ticket();
                    threads::spawn(scope, move || -> Result<Vec<Duration>> {
                        let write = fsutil::filler(block);
                        let mut read = vec![0u8; block];
                        let mut rng = fsutil::Rng::new(0xA5A5 + index as u64);
                        let mut samples = Vec::with_capacity(ops_per_thread);
                        let _started = ticket.wait()?;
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
                .collect::<Result<Vec<_>>>()?;
            let started = start.go();

            let mut samples = Vec::new();
            for worker in workers {
                samples.extend(threads::joined(worker, "a worker")?);
            }
            Ok::<_, anyhow::Error>((samples, started.elapsed()))
        })?;

        Ok(Rep::new(elapsed, ops, bytes)
            .with_latencies(samples)
            .with_extra(json!({ "threads": threads })))
    })
}

#[cfg(test)]
mod tests {
    use voidport_test_host::TempDir;

    use super::*;
    use crate::scenario::tests::common;

    #[test]
    fn every_reader_sees_every_record_the_writer_appends() {
        let scratch = TempDir::new("bench-one-writer");
        let run = one_writer_many_readers(
            &common(&scratch),
            3,
            5,
            16,
            Duration::ZERO,
            Duration::from_secs(10),
            Duration::from_micros(100),
        )
        .expect("the scenario runs");
        for rep in &run.per_rep {
            assert_eq!((rep.ops, rep.bytes), (5, 5 * 16));
            assert_eq!(rep.extra["visibility_timeouts"], 0);
            assert_eq!(rep.extra["reader_bytes"], 3 * 5 * 16);
        }
    }

    #[test]
    fn parallel_rw_reports_the_operations_of_every_worker() {
        let scratch = TempDir::new("bench-parallel-rw");
        let run = parallel_rw(&common(&scratch), 3, 4, 4, 1).expect("the scenario runs");
        for rep in &run.per_rep {
            assert_eq!((rep.ops, rep.bytes), (12, 12 * 2 * 4096));
            assert!(rep.latency_us.is_some());
        }
    }
}
