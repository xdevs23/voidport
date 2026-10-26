//! Sizes from the command line, multiplied out without wrapping.

use anyhow::{Context as _, Result};

pub fn kib(count: usize) -> Result<usize> {
    count
        .checked_mul(1024)
        .with_context(|| format!("{count} KiB do not fit 64 bits"))
}

pub fn mib(count: u64) -> Result<u64> {
    count
        .checked_mul(1024 * 1024)
        .with_context(|| format!("{count} MiB do not fit 64 bits"))
}

pub fn product(count: u64, each: u64) -> Result<u64> {
    count
        .checked_mul(each)
        .with_context(|| format!("{count} times {each} does not fit 64 bits"))
}
