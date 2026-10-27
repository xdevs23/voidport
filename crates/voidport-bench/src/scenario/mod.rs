mod concurrent;
mod file;
mod meta;

use std::time::Duration;

use anyhow::Result;

use crate::cli::{Common, Scenario};
use crate::report::Run;

pub fn run(scenario: &Scenario, common: &Common) -> Result<Run> {
    match *scenario {
        Scenario::SeqWrite {
            size_mib,
            chunk_kib,
        } => file::seq_write(common, size_mib, chunk_kib),
        Scenario::SeqRead {
            size_mib,
            chunk_kib,
        } => file::seq_read(common, size_mib, chunk_kib),
        Scenario::RandRead4k {
            size_mib,
            block_kib,
            ops,
        } => file::rand_read(common, size_mib, block_kib, ops),
        Scenario::SmallFiles { count, size_bytes } => meta::small_files(common, count, size_bytes),
        Scenario::BuildTree {
            dirs,
            files_per_dir,
            size_bytes,
        } => meta::build_tree(common, dirs, files_per_dir, size_bytes),
        Scenario::StatLoop { files, ops } => meta::stat_loop(common, files, ops),
        Scenario::ReaddirLoop { entries, listings } => {
            meta::readdir_loop(common, entries, listings)
        }
        Scenario::Walk {
            depth,
            fanout,
            files_per_dir,
        } => meta::walk(common, depth, fanout, files_per_dir),
        Scenario::OpenCloseLoop { files, ops } => meta::open_close_loop(common, files, ops),
        Scenario::OneWriterManyReaders {
            readers,
            records,
            record_bytes,
            interval_ms,
            timeout_ms,
            poll_us,
        } => concurrent::one_writer_many_readers(
            common,
            readers,
            records,
            record_bytes,
            Duration::from_millis(interval_ms),
            Duration::from_millis(timeout_ms),
            Duration::from_micros(poll_us),
        ),
        Scenario::ParallelRw {
            threads,
            ops_per_thread,
            block_kib,
            file_mib,
        } => concurrent::parallel_rw(common, threads, ops_per_thread, block_kib, file_mib),
    }
}

#[cfg(test)]
mod tests {
    use voidport_test_host::TempDir;

    use super::*;
    use crate::fsutil;

    pub(super) fn common(scratch: &TempDir) -> Common {
        Common {
            dir: scratch.path().to_path_buf(),
            label: "test".to_owned(),
            warmup: 1,
            reps: 2,
            drop_caches: false,
            json: None,
        }
    }

    #[test]
    fn a_size_too_large_to_count_fails_before_the_scenario_creates_anything() {
        let scratch = TempDir::new("bench-overflow");
        let common = common(&scratch);
        let stream = |readers, records| Scenario::OneWriterManyReaders {
            readers,
            records,
            record_bytes: 8,
            interval_ms: 0,
            timeout_ms: 0,
            poll_us: 0,
        };
        for scenario in [
            Scenario::SeqWrite {
                size_mib: u64::MAX,
                chunk_kib: 1,
            },
            Scenario::SeqRead {
                size_mib: 1,
                chunk_kib: usize::MAX,
            },
            Scenario::RandRead4k {
                size_mib: 1,
                block_kib: 4,
                ops: usize::MAX,
            },
            Scenario::SmallFiles {
                count: usize::MAX,
                size_bytes: 2,
            },
            Scenario::BuildTree {
                dirs: usize::MAX,
                files_per_dir: 2,
                size_bytes: 1,
            },
            Scenario::ReaddirLoop {
                entries: usize::MAX,
                listings: 2,
            },
            stream(1, usize::MAX),
            stream(usize::MAX, 2),
            Scenario::ParallelRw {
                threads: usize::MAX,
                ops_per_thread: 2,
                block_kib: 4,
                file_mib: 1,
            },
        ] {
            let name = scenario.name();
            drop(run(&scenario, &common).expect_err(name));
            assert!(
                !fsutil::work_path(scratch.path(), name).exists(),
                "{name} created its work directory"
            );
        }
    }
}
