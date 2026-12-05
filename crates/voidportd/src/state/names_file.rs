//! A names file lists the children a child allowlist admits, one per line: a
//! bare name, or a path directly under the target of the rule, so the
//! `store-paths` file of a Nix closure is read as it is. A line outside the
//! target, or one that is not a single name, refuses the whole file. Empty
//! lines are skipped, and a line may end in `\r\n` as well as in `\n`. A line
//! of spaces is a name, as it is to Linux.
//!
//! The file is read at every build of the namespace, and its names are kept in
//! the rule table only.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use rustix::fs::{FileType, Mode, OFlags};
use voidport_proto::limits::LIMITS;
use voidport_rules::{HostTarget, Name, NameError};

use crate::host::reopen;

/// Lines are read and validated as they arrive, so memory grows with the
/// names kept and never with the file read.
///
/// # Errors
///
/// [`NamesFileError::Unreadable`] for a file that cannot be opened or read,
/// [`NamesFileError::NotRegularFile`] for anything but a regular file,
/// [`NamesFileError::LineTooLong`] for a line no child name fits in, and the
/// error of the first line that does not name a child of `target`.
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

/// Located first through an `O_PATH` descriptor, which follows symlinks and
/// runs no open routine of a driver, so a device or a FIFO named as the names
/// file is refused by its type before anything opens it. The reopen for
/// reading goes to the inode that was checked, wherever the name points by
/// then.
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

/// Each line with its number and without its line ending. A line is read at
/// most one byte past `longest`, so a file without line breaks is refused as
/// soon as its first line outgrows every child name instead of being read
/// whole.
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

/// The target spelled with exactly one trailing `/`, so a target written with
/// or without one lists the same children.
struct TargetPrefix<'a> {
    target: &'a HostTarget,
    prefix: Vec<u8>,
}

impl<'a> TargetPrefix<'a> {
    fn of(target: &'a HostTarget) -> Self {
        let mut prefix = target.as_str().trim_end_matches('/').as_bytes().to_vec();
        prefix.push(b'/');
        Self { target, prefix }
    }

    /// A full path to a child of the longest name the wire carries, and the
    /// `\r` of a CRLF line ending.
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

/// An entry is kept as the bytes of its line, which need not be UTF-8, and
/// shown lossily.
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

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::fs::CWD;
    use std::os::unix::fs::symlink;
    use voidport_test_host::TempDir;

    fn store() -> HostTarget {
        HostTarget::new("/nix/store")
    }

    fn read(
        scratch: &TempDir,
        contents: &[u8],
        target: &HostTarget,
    ) -> Result<Vec<String>, NamesFileError> {
        let file = scratch.write("store-paths", contents);
        let names = read_child_names(&file, target)?;
        Ok(names.iter().map(ToString::to_string).collect())
    }

    fn name_max() -> usize {
        LIMITS.name_max as usize
    }

    #[test]
    fn full_paths_under_the_target_and_bare_names_are_both_child_names() {
        let scratch = TempDir::new("names-file");
        let names = read(
            &scratch,
            b"/nix/store/2p8x-glibc-2.40-66\n8m1q-bash-5.2p37\n/nix/store/2p8x-glibc-2.40-66\n",
            &store(),
        )
        .expect("every line names one child");
        assert_eq!(names, ["2p8x-glibc-2.40-66", "8m1q-bash-5.2p37"]);
    }

    #[test]
    fn an_empty_line_is_skipped_and_a_line_of_spaces_is_a_name() {
        let scratch = TempDir::new("names-file-spaces");
        let names = read(&scratch, b"\na\n\n   \n/nix/store/ \n\n", &store())
            .expect("every line that is not empty names one child");
        assert_eq!(names, [" ", "   ", "a"]);
    }

    #[test]
    fn crlf_line_endings_list_the_same_children_as_lf() {
        let scratch = TempDir::new("names-file-crlf");
        let lf = read(&scratch, b"/nix/store/a\nb\n\nc", &store()).expect("lf lines");
        let crlf = read(&scratch, b"/nix/store/a\r\nb\r\n\r\nc\r", &store()).expect("crlf lines");
        assert_eq!(lf, ["a", "b", "c"]);
        assert_eq!(crlf, lf);
    }

    #[test]
    fn a_target_with_a_trailing_separator_lists_the_same_children() {
        let scratch = TempDir::new("names-file-slash");
        for target in ["/nix/store/", "/nix/store//"] {
            let names = read(&scratch, b"/nix/store/a\nb", &HostTarget::new(target))
                .expect("every line names one child");
            assert_eq!(names, ["a", "b"], "{target}");
        }
        let root = read(&scratch, b"/nix\nstore\n", &HostTarget::new("/"))
            .expect("the root lists its children");
        assert_eq!(root, ["nix", "store"]);
    }

    #[test]
    fn a_line_outside_the_target_is_refused_naming_the_file_and_the_line() {
        let scratch = TempDir::new("names-file-outside");
        for outside in [&b"/etc/passwd"[..], b"/nix/store", b"/nix/storefront/x"] {
            let mut contents = b"bash\n".to_vec();
            contents.extend_from_slice(outside);
            let error = read(&scratch, &contents, &store()).expect_err("outside the target");
            assert!(
                matches!(&error, NamesFileError::OutsideTarget { line: 2, entry, .. } if entry == outside),
                "{error}"
            );
            let message = error.to_string();
            assert!(message.contains("store-paths"), "{message}");
            assert!(message.contains("line 2"), "{message}");
            assert!(message.contains("/nix/store"), "{message}");
        }
    }

    #[test]
    fn a_line_that_is_not_one_name_is_refused() {
        let scratch = TempDir::new("names-file-traversal");
        for (line, reason) in [
            (&b"../etc"[..], NameError::Separator),
            (b"a/b", NameError::Separator),
            (b"..", NameError::ParentDir),
            (b".", NameError::CurrentDir),
            (b"/nix/store/..", NameError::ParentDir),
            (b"/nix/store/a/b", NameError::Separator),
            (b"/nix/store/", NameError::Empty),
            (b"a\0b", NameError::Nul),
        ] {
            let error = read(&scratch, line, &store()).expect_err("not one name");
            assert!(
                matches!(&error, NamesFileError::NotOneName { line: 1, reason: found, .. } if *found == reason),
                "{}: {error}",
                String::from_utf8_lossy(line)
            );
        }
    }

    #[test]
    fn a_name_up_to_the_wire_bound_is_listed_and_one_byte_more_is_refused() {
        let scratch = TempDir::new("names-file-name-bound");
        let longest = "n".repeat(name_max());
        let names = read(
            &scratch,
            format!("/nix/store/{longest}\r\n{longest}\n").as_bytes(),
            &store(),
        )
        .expect("the longest name the wire carries");
        assert_eq!(names.as_slice(), std::slice::from_ref(&longest));

        for line in [format!("/nix/store/{longest}n"), format!("{longest}n")] {
            let error = read(&scratch, format!("a\n{line}\n").as_bytes(), &store())
                .expect_err("a name the wire cannot carry");
            assert!(
                matches!(
                    &error,
                    NamesFileError::NameTooLong { line: 2, len, bound, .. }
                        if *len == name_max() + 1 && *bound == LIMITS.name_max
                ),
                "{error}"
            );
        }
    }

    #[test]
    fn a_line_no_name_fits_in_is_refused_without_reading_it_whole() {
        let scratch = TempDir::new("names-file-line-bound");
        let longest = "/nix/store/".len() + name_max() + 1;
        let mut contents = b"a\n".to_vec();
        contents.resize(contents.len() + 64 * longest, b'x');
        contents.push(b'\n');
        let error = read(&scratch, &contents, &store()).expect_err("no name is that long");
        assert!(
            matches!(
                &error,
                NamesFileError::LineTooLong { line: 2, bound, .. } if *bound == longest
            ),
            "{error}"
        );
        assert!(error.to_string().contains("line 2"), "{error}");
    }

    #[test]
    fn a_fifo_is_refused_at_once_without_waiting_for_a_writer() {
        let scratch = TempDir::new("names-file-fifo");
        let fifo = scratch.join("store-paths");
        rustix::fs::mknodat(CWD, &fifo, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)
            .expect("a FIFO in the scratch directory");
        let error = read_child_names(&fifo, &store()).expect_err("a FIFO is not a names file");
        assert!(
            matches!(&error, NamesFileError::NotRegularFile { file } if *file == fifo),
            "{error}"
        );
    }

    #[test]
    fn a_directory_is_refused_as_not_a_regular_file() {
        let scratch = TempDir::new("names-file-directory");
        let directory = scratch.directory("store-paths");
        let error =
            read_child_names(&directory, &store()).expect_err("a directory is not a names file");
        assert!(
            matches!(&error, NamesFileError::NotRegularFile { file } if *file == directory),
            "{error}"
        );
        assert!(error.to_string().contains("store-paths"), "{error}");
    }

    #[test]
    fn a_symlink_is_followed_to_a_regular_file_and_refused_onto_anything_else() {
        let scratch = TempDir::new("names-file-symlink");
        let regular = scratch.write("closure/store-paths", b"/nix/store/a\nb\n");
        let fifo = scratch.join("fifo");
        rustix::fs::mknodat(CWD, &fifo, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)
            .expect("a FIFO in the scratch directory");
        let directory = scratch.directory("directory");
        let link_to = |name: &str, target: &Path| {
            let link = scratch.join(name);
            symlink(target, &link).expect("a symlink in the scratch directory");
            link
        };

        let names = read_child_names(&link_to("result", &regular), &store())
            .expect("a link to a regular file is read through");
        assert_eq!(
            names.iter().map(ToString::to_string).collect::<Vec<_>>(),
            ["a", "b"]
        );
        for (name, target) in [("to-fifo", &fifo), ("to-directory", &directory)] {
            let link = link_to(name, target);
            let error = read_child_names(&link, &store()).expect_err("not a regular file");
            assert!(
                matches!(&error, NamesFileError::NotRegularFile { file } if *file == link),
                "{name}: {error}"
            );
        }
    }

    #[test]
    fn a_names_file_is_read_through_a_blocking_descriptor_opened_for_reading() {
        let scratch = TempDir::new("names-file-descriptor");
        let file = scratch.write("store-paths", b"a\n");
        let opened = open_regular_file(&file).expect("a regular file opens");
        let flags = rustix::fs::fcntl_getfl(&opened).expect("the flags of the descriptor");
        assert!(!flags.contains(OFlags::NONBLOCK), "{flags:?}");
        assert!(!flags.contains(OFlags::PATH), "{flags:?}");
        assert_eq!(flags & OFlags::RWMODE, OFlags::RDONLY, "{flags:?}");
    }

    #[test]
    fn names_are_bytes_and_need_not_be_text() {
        let scratch = TempDir::new("names-file-bytes");
        let file = scratch.write("store-paths", b"/nix/store/a\xff\n");
        let names = read_child_names(&file, &store()).expect("a name is bytes");
        assert_eq!(
            names
                .into_iter()
                .map(|name| name.as_bytes().to_vec())
                .collect::<Vec<_>>(),
            [b"a\xff".to_vec()]
        );
    }

    #[test]
    fn a_missing_file_is_unreadable_and_names_its_path() {
        let scratch = TempDir::new("names-file-missing");
        let missing = scratch.join("absent");
        let error = read_child_names(&missing, &store()).expect_err("no such file");
        assert!(
            matches!(&error, NamesFileError::Unreadable { source, .. } if source.kind() == io::ErrorKind::NotFound),
            "{error}"
        );
        assert!(error.to_string().contains("absent"), "{error}");
    }
}
