// SPDX-License-Identifier: GPL-3.0-only

mod watch;

use std::fs::{File, Metadata};
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};

pub use watch::{Ended, LogWatch, Panicked, Report, Stopped, WatchError, WatchStep};

use crate::model::logs::RING;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogRead {
    pub path: PathBuf,
    pub lines: Vec<String>,
    pub trouble: Option<String>,
}

#[derive(Debug, Default)]
pub struct Tail {
    following: Option<Following>,
    watch: Option<LogWatch>,
}

impl Tail {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn follow(
        &mut self,
        path: &Path,
        report: impl Fn(Report) -> bool + Send + 'static,
    ) -> Result<LogRead, WatchError> {
        self.following = None;
        self.watch = Some(LogWatch::spawn(path, report)?);
        Ok(self.read(path))
    }

    pub fn stop(&mut self) -> Result<(), Stopped> {
        self.following = None;
        self.watch.take().map_or(Ok(()), LogWatch::stop)
    }

    pub fn read(&mut self, path: &Path) -> LogRead {
        if let Some(watch) = self.watch.as_ref().filter(|watch| watch.path() == path) {
            watch.clear();
        }
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => return self.give_up(path, &error),
        };
        let carried = self.following.take().and_then(|mut following| {
            (following.path == path && following.continues(&metadata)).then_some(following)
        });
        let mut following = match carried {
            Some(following) => following,
            None => match Following::open(path, &metadata) {
                Ok(following) => following,
                Err(error) => return self.give_up(path, &error),
            },
        };
        match following.read() {
            Ok(lines) => {
                self.following = Some(following);
                LogRead {
                    path: path.to_path_buf(),
                    lines,
                    trouble: None,
                }
            }
            Err(error) => self.give_up(path, &error),
        }
    }

    fn give_up(&mut self, path: &Path, error: &std::io::Error) -> LogRead {
        self.following = None;
        LogRead {
            path: path.to_path_buf(),
            lines: Vec::new(),
            trouble: Some(error.to_string()),
        }
    }
}

#[derive(Debug)]
struct Following {
    path: PathBuf,
    file: File,
    inode: u64,
    offset: u64,
    block: usize,
    partial: Vec<u8>,
    head: Vec<u8>,
}

const HEAD: usize = 64;

impl Following {
    fn open(path: &Path, metadata: &Metadata) -> std::io::Result<Self> {
        let file = File::open(path)?;
        let block = usize::try_from(metadata.blksize())
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?
            .max(1);
        let offset = entry(&file, metadata.len(), block)?;
        let head = head(&file)?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
            inode: metadata.ino(),
            offset,
            block,
            partial: Vec::new(),
            head,
        })
    }

    fn continues(&mut self, metadata: &Metadata) -> bool {
        if self.inode != metadata.ino() || metadata.len() < self.offset {
            return false;
        }
        match head(&self.file) {
            Ok(head) if head.starts_with(&self.head) => {
                self.head = head;
                true
            }
            _ => false,
        }
    }

    fn read(&mut self) -> std::io::Result<Vec<String>> {
        let mut buffer = vec![0_u8; self.block];
        let mut lines = Vec::new();
        loop {
            let taken = self.file.read_at(&mut buffer, self.offset)?;
            if taken == 0 {
                return Ok(lines);
            }
            self.offset += taken as u64;
            self.partial.extend_from_slice(&buffer[..taken]);
            while let Some(end) = self.partial.iter().position(|byte| *byte == b'\n') {
                let line = self.partial.drain(..=end).collect::<Vec<u8>>();
                let text = String::from_utf8_lossy(&line[..end])
                    .trim_end_matches('\r')
                    .to_owned();
                lines.push(text);
            }
            if lines.len() > RING {
                drop(lines.drain(..lines.len() - RING));
            }
        }
    }
}

fn entry(file: &File, len: u64, block: usize) -> std::io::Result<u64> {
    let mut buffer = vec![0_u8; block];
    let mut breaks = 0;
    let mut end = len;
    while end > 0 {
        let start = end.saturating_sub(block as u64);
        let wanted = usize::try_from(end - start)
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
        let read = &mut buffer[..wanted];
        file.read_exact_at(read, start)?;
        for (at, byte) in read.iter().enumerate().rev() {
            if *byte != b'\n' {
                continue;
            }
            breaks += 1;
            if breaks > RING {
                return Ok(start + at as u64 + 1);
            }
        }
        end = start;
    }
    Ok(0)
}

fn head(file: &File) -> std::io::Result<Vec<u8>> {
    let mut buffer = [0_u8; HEAD];
    let mut filled = 0;
    while filled < HEAD {
        match file.read_at(&mut buffer[filled..], filled as u64)? {
            0 => break,
            taken => filled += taken,
        }
    }
    Ok(buffer[..filled].to_vec())
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::sync::mpsc::{Receiver, TryRecvError, channel};

    use voidport_test_host::TempDir;

    use super::*;

    fn append(path: &Path, text: &str) {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .expect("log file opens");
        file.write_all(text.as_bytes()).expect("log file writes");
    }

    #[test]
    fn tail_reads_only_appended_lines() {
        let scratch = TempDir::new("incremental");
        let path = scratch.join("voidportd.log");
        append(&path, "first\nsecond\n");

        let mut tail = Tail::new();
        let read = tail.read(&path);
        assert_eq!(read.lines, vec!["first", "second"]);
        assert_eq!(read.trouble, None);
        assert_eq!(read.path, path);

        assert_eq!(tail.read(&path).lines, Vec::<String>::new());

        append(&path, "third\n");
        assert_eq!(tail.read(&path).lines, vec!["third"]);
    }

    #[test]
    fn partial_line_waits_for_newline() {
        let scratch = TempDir::new("partial");
        let path = scratch.join("voidportd.log");
        append(&path, "whole\npart");

        let mut tail = Tail::new();
        assert_eq!(tail.read(&path).lines, vec!["whole"]);
        append(&path, "ial\n");
        assert_eq!(tail.read(&path).lines, vec!["partial"]);
    }

    #[test]
    fn truncation_and_rotation_reopen_file() {
        let scratch = TempDir::new("rotation");
        let path = scratch.join("voidportd.log");
        append(&path, "before\n");
        let mut tail = Tail::new();
        assert_eq!(tail.read(&path).lines, vec!["before"]);

        std::fs::write(&path, "after the truncation\n").expect("truncates");
        assert_eq!(tail.read(&path).lines, vec!["after the truncation"]);

        std::fs::write(&path, "").expect("empties");
        assert_eq!(tail.read(&path).lines, Vec::<String>::new());
        append(&path, "after the emptying\n");
        assert_eq!(tail.read(&path).lines, vec!["after the emptying"]);

        std::fs::rename(&path, scratch.join("voidportd.log.1")).expect("rotates");
        append(&path, "after the rotation\n");
        assert_eq!(tail.read(&path).lines, vec!["after the rotation"]);
    }

    #[test]
    fn missing_file_reports_trouble_until_created() {
        let scratch = TempDir::new("missing");
        let path = scratch.join("elsewhere.log");

        let mut tail = Tail::new();
        let read = tail.read(&path);
        assert_eq!(read.lines, Vec::<String>::new());
        assert!(read.trouble.is_some());
        assert_eq!(read.path, path);

        append(&path, "here now\n");
        let read = tail.read(&path);
        assert_eq!(read.trouble, None);
        assert_eq!(read.lines, vec!["here now"]);
    }

    #[test]
    fn large_file_starts_at_trailing_ring_lines() {
        let scratch = TempDir::new("large");
        let path = scratch.join("voidportd.log");
        let lines: Vec<String> = (0..RING + 500).map(|line| format!("line {line}")).collect();
        append(&path, &format!("{}\n", lines.join("\n")));
        append(&path, "half a line");

        let read = Tail::new().read(&path);
        assert_eq!(read.lines, lines[lines.len() - RING..]);
    }

    #[test]
    fn short_file_starts_at_beginning() {
        let scratch = TempDir::new("short");
        let path = scratch.join("voidportd.log");
        append(&path, "first\nsecond\n");
        assert_eq!(Tail::new().read(&path).lines, vec!["first", "second"]);
    }

    fn followed(tail: &mut Tail, path: &Path) -> Receiver<Report> {
        let (report, reports) = channel();
        let read = tail
            .follow(path, move |change| report.send(change).is_ok())
            .expect("watch starts");
        assert_eq!(read.path, path);
        reports
    }

    fn expect_changed(reports: &Receiver<Report>) {
        match reports.recv().expect("watch running") {
            Report::Changed => {}
            other => panic!("unexpected watch report: {other:?}"),
        }
    }

    #[test]
    fn write_triggers_change_event() {
        let scratch = TempDir::new("watch-write");
        let path = scratch.join("voidportd.log");
        append(&path, "first\n");
        let mut tail = Tail::new();
        let reports = followed(&mut tail, &path);
        append(&path, "second\n");
        expect_changed(&reports);
        assert_eq!(tail.read(&path).lines, vec!["second"]);
        tail.stop().expect("watch stops");
    }

    #[test]
    fn burst_writes_coalesce_to_one_pending_event() {
        let scratch = TempDir::new("watch-pending");
        let path = scratch.join("voidportd.log");
        append(&path, "first\n");
        let mut tail = Tail::new();
        let reports = followed(&mut tail, &path);
        for line in 0..10 {
            append(&path, &format!("burst {line}\n"));
        }
        expect_changed(&reports);
        assert_eq!(tail.read(&path).lines.len(), 10);
        append(&path, "after the read\n");
        expect_changed(&reports);
        assert!(matches!(reports.try_recv(), Err(TryRecvError::Empty)));
        tail.stop().expect("watch stops");
    }

    #[test]
    fn log_file_created_under_missing_directory_emits_changes() {
        let scratch = TempDir::new("watch-appear");
        let directory = scratch.join("logs");
        let path = directory.join("voidportd.log");
        let mut tail = Tail::new();
        let reports = followed(&mut tail, &path);
        std::fs::create_dir(&directory).expect("directory");
        expect_changed(&reports);
        assert!(tail.read(&path).trouble.is_some());
        append(&path, "here now\n");
        expect_changed(&reports);
        assert_eq!(tail.read(&path).lines, vec!["here now"]);
        tail.stop().expect("watch stops");
    }

    #[test]
    fn rotated_log_file_keeps_emitting_changes() {
        let scratch = TempDir::new("watch-rotate");
        let path = scratch.join("voidportd.log");
        append(&path, "before\n");
        let mut tail = Tail::new();
        let reports = followed(&mut tail, &path);
        std::fs::rename(&path, scratch.join("voidportd.log.1")).expect("rotates");
        expect_changed(&reports);
        assert!(tail.read(&path).trouble.is_some());
        append(&path, "after the rotation\n");
        expect_changed(&reports);
        assert_eq!(tail.read(&path).lines, vec!["after the rotation"]);
        tail.stop().expect("watch stops");
    }

    #[test]
    fn permanent_watch_error_ends_watch_thread() {
        let mut tail = Tail::new();
        let reports = followed(&mut tail, Path::new("/"));
        match reports.recv().expect("thread reports end") {
            Report::Ended(Ended::Failed(error)) => assert_eq!(error.shortage(), None),
            other => panic!("expected failed end: {other:?}"),
        }
        tail.stop().expect("stopped cleanly");
    }

    #[test]
    fn each_watch_step_formats_distinct_message_with_path() {
        let texts: Vec<String> = [
            WatchStep::CreateWake,
            WatchStep::CreateWatch,
            WatchStep::AddWatch,
            WatchStep::ReadWatch,
            WatchStep::Poll,
        ]
        .into_iter()
        .map(|step| {
            WatchError::File {
                path: PathBuf::from("/var/log/voidportd.log"),
                step,
                source: rustix::io::Errno::INVAL,
            }
            .to_string()
        })
        .collect();
        for text in &texts {
            assert!(text.contains("/var/log/voidportd.log"), "{text}");
        }
        let unique: std::collections::BTreeSet<&String> = texts.iter().collect();
        assert_eq!(unique.len(), texts.len());
    }

    #[test]
    fn stop_and_refollow_enters_file_cleanly() {
        let scratch = TempDir::new("watch-refollow");
        let path = scratch.join("voidportd.log");
        append(&path, "first\n");
        let mut tail = Tail::new();
        let _reports = followed(&mut tail, &path);
        tail.stop().expect("stops");
        append(&path, "second\n");
        let read = tail.follow(&path, |_| true).expect("follows again");
        assert_eq!(read.lines, vec!["first", "second"]);
        tail.stop().expect("stops");
    }
}
