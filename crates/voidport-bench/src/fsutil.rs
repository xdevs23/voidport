use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};

pub fn work_directory(base: &Path, scenario: &str) -> Result<PathBuf> {
    let path = work_path(base, scenario);
    if path.exists() {
        fs::remove_dir_all(&path).with_context(|| format!("cannot clear {}", path.display()))?;
    }
    fs::create_dir_all(&path).with_context(|| format!("cannot create {}", path.display()))?;
    Ok(path)
}

pub fn work_path(base: &Path, scenario: &str) -> PathBuf {
    base.join("voidport-bench").join(scenario)
}

/// Does not evict tmpfs contents, because tmpfs pages are the storage.
pub fn drop_caches() -> Result<()> {
    rustix::fs::sync();
    fs::write("/proc/sys/vm/drop_caches", b"3\n").context("cannot drop the page cache (needs root)")
}

pub fn write_file(path: &Path, size: u64, chunk: usize) -> Result<()> {
    let buffer = filler(chunk);
    let mut file =
        File::create(path).with_context(|| format!("cannot create {}", path.display()))?;
    let mut written = 0u64;
    while written < size {
        let take = clamp_chunk(chunk, size - written);
        file.write_all(&buffer[..take])
            .with_context(|| format!("cannot write {}", path.display()))?;
        written += take as u64;
    }
    file.sync_all()
        .with_context(|| format!("cannot fsync {}", path.display()))?;
    Ok(())
}

/// `chunk`, or what remains of a file when that is less.
pub fn clamp_chunk(chunk: usize, remaining: u64) -> usize {
    usize::try_from(remaining).map_or(chunk, |remaining| chunk.min(remaining))
}

pub fn populate(directory: &Path, count: usize, size: u64) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::with_capacity(count);
    for index in 0..count {
        let path = directory.join(format!("file-{index}"));
        write_file(&path, size, 64 * 1024)?;
        paths.push(path);
    }
    Ok(paths)
}

/// A buffer of non-zero bytes, so nothing measured can be a hole.
pub fn filler(size: usize) -> Vec<u8> {
    (0..251u8).cycle().take(size).map(|byte| byte | 1).collect()
}

/// The same seed gives every backend the same access pattern, and the
/// offsets are unpredictable to readahead heuristics.
#[derive(Debug)]
pub struct Rng {
    state: u64,
}

impl Rng {
    /// Seeds the generator; 0 is a fixed point of xorshift and is replaced.
    pub fn new(seed: u64) -> Self {
        Self {
            state: seed | 0x9E37_79B9_7F4A_7C15,
        }
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut state = self.state;
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        self.state = state;
        state.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// `bound` must be nonzero.
    pub fn below(&mut self, bound: u64) -> u64 {
        self.next_u64() % bound
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_generator_is_deterministic_and_bounded() {
        let first: Vec<u64> = (0..8)
            .scan(Rng::new(7), |rng, _| Some(rng.below(1024)))
            .collect();
        let second: Vec<u64> = (0..8)
            .scan(Rng::new(7), |rng, _| Some(rng.below(1024)))
            .collect();
        assert_eq!(first, second);
        assert!(first.iter().all(|value| *value < 1024));
        assert_ne!(first, vec![0; 8]);
    }

    #[test]
    fn a_chunk_is_cut_to_what_remains_of_the_file() {
        assert_eq!(clamp_chunk(10, 3), 3);
        assert_eq!(clamp_chunk(10, 10), 10);
        assert_eq!(clamp_chunk(10, u64::MAX), 10);
    }

    #[test]
    fn filler_never_writes_a_zero_byte() {
        assert!(filler(1024).iter().all(|byte| *byte != 0));
    }
}
