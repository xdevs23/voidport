// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use rustix::fs::{FileType, Mode, OFlags};
use voidport_host::open::reopen;
use voidport_linux_limits::LIMITS;
use voidport_rules::{HostTarget, Name, NameError};

use crate::build::normalize_path;

/// # Errors
/// Returns [`NamesFileError`] if the file cannot be opened or read, is not a regular file,
/// exceeds the protocol line or name length limit, points outside `target`, or contains
/// an invalid entry name.
pub fn read_child_names(
    file: &Path,
    target: &HostTarget,
) -> Result<BTreeSet<Name>, NamesFileError> {
    let prefix = TargetPrefix::of(target);
    let lines = BoundedLines {
        reader: BufReader::new(open_regular_file(file)?),
        file,
        longest: prefix.longest_line(),
        number: 0,
    };
    lines
        .filter_map(|line| match line {
            Err(error) => Some(Err(error)),
            Ok((_, line)) if line.is_empty() => None,
            Ok((number, line)) => Some(prefix.child_name(file, number, line)),
        })
        .collect()
}

fn open_regular_file(file: &Path) -> Result<File, NamesFileError> {
    let unreadable = |source: rustix::io::Errno| NamesFileError::Unreadable {
        file: file.to_path_buf(),
        source: source.into(),
    };
    let located = rustix::fs::open(file, OFlags::PATH | OFlags::CLOEXEC, Mode::empty())
        .map_err(unreadable)?;
    let status = rustix::fs::fstat(&located).map_err(unreadable)?;
    if FileType::from_raw_mode(status.st_mode) != FileType::RegularFile {
        return Err(NamesFileError::NotRegularFile {
            file: file.to_path_buf(),
        });
    }
    reopen(located.as_fd(), OFlags::RDONLY)
        .map(File::from)
        .map_err(unreadable)
}

struct BoundedLines<'a> {
    reader: BufReader<File>,
    file: &'a Path,
    longest: usize,
    number: usize,
}

impl Iterator for BoundedLines<'_> {
    type Item = Result<(usize, Vec<u8>), NamesFileError>;

    fn next(&mut self) -> Option<Self::Item> {
        let mut line = Vec::new();
        let read_at_most = self.longest as u64 + 1;
        match self
            .reader
            .by_ref()
            .take(read_at_most)
            .read_until(b'\n', &mut line)
        {
            Err(source) => Some(Err(NamesFileError::Unreadable {
                file: self.file.to_path_buf(),
                source,
            })),
            Ok(0) => None,
            Ok(_) => {
                self.number += 1;
                if line.ends_with(b"\n") {
                    line.truncate(line.len() - 1);
                } else if line.len() > self.longest {
                    return Some(Err(NamesFileError::LineTooLong {
                        file: self.file.to_path_buf(),
                        line: self.number,
                        bound: self.longest,
                    }));
                }
                if line.ends_with(b"\r") {
                    line.truncate(line.len() - 1);
                }
                Some(Ok((self.number, line)))
            }
        }
    }
}

struct TargetPrefix<'a> {
    target: &'a HostTarget,
    prefix: Vec<u8>,
}

impl<'a> TargetPrefix<'a> {
    fn of(target: &'a HostTarget) -> Self {
        let normalized = normalize_path(Path::new(target.as_str()));
        let raw = normalized.as_os_str().as_bytes();
        let trimmed = raw
            .iter()
            .rposition(|&byte| byte != b'/')
            .map_or(&b""[..], |last| &raw[..=last]);
        let mut prefix = Vec::with_capacity(trimmed.len() + 1);
        prefix.extend_from_slice(trimmed);
        prefix.push(b'/');
        Self { target, prefix }
    }

    fn longest_line(&self) -> usize {
        self.prefix.len() + LIMITS.name_max as usize + 1
    }

    fn child_name(
        &self,
        file: &Path,
        number: usize,
        line: Vec<u8>,
    ) -> Result<Name, NamesFileError> {
        let start = if line.starts_with(&self.prefix) {
            self.prefix.len()
        } else if line.starts_with(b"/") {
            return Err(NamesFileError::OutsideTarget {
                file: file.to_path_buf(),
                line: number,
                entry: line,
                target: self.target.clone(),
            });
        } else {
            0
        };
        let name = &line[start..];
        if name.len() > LIMITS.name_max as usize {
            return Err(NamesFileError::NameTooLong {
                file: file.to_path_buf(),
                line: number,
                len: name.len(),
                bound: LIMITS.name_max,
            });
        }
        Name::new(name).map_err(|reason| NamesFileError::NotOneName {
            file: file.to_path_buf(),
            line: number,
            entry: line,
            reason,
        })
    }
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NamesFileError {
    #[error("cannot read names file {}", file.display())]
    Unreadable {
        file: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("names file {} is not a regular file", file.display())]
    NotRegularFile { file: PathBuf },
    #[error(
        "names file {}, line {line}: exceeds maximum line length of {bound} bytes",
        file.display()
    )]
    LineTooLong {
        file: PathBuf,
        line: usize,
        bound: usize,
    },
    #[error(
        "names file {}, line {line}: child name is {len} bytes (protocol limit is {bound})",
        file.display()
    )]
    NameTooLong {
        file: PathBuf,
        line: usize,
        len: usize,
        bound: u32,
    },
    #[error(
        "names file {}, line {line}: {:?} is outside target {target}",
        file.display(),
        String::from_utf8_lossy(entry)
    )]
    OutsideTarget {
        file: PathBuf,
        line: usize,
        entry: Vec<u8>,
        target: HostTarget,
    },
    #[error(
        "names file {}, line {line}: {:?} is not a valid child name: {reason}",
        file.display(),
        String::from_utf8_lossy(entry)
    )]
    NotOneName {
        file: PathBuf,
        line: usize,
        entry: Vec<u8>,
        reason: NameError,
    },
}
