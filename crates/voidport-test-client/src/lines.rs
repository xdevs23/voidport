use std::io::{BufRead as _, BufReader, Read};
use std::sync::mpsc::{self, Receiver, SendError};
use std::thread::{self, JoinHandle};

use voidport_test_support::recv_unless;

use crate::cleanup_failed;

/// The lines of a pipe, read on a thread of its own, so that a test waiting
/// for a line that never comes fails once the writer ends instead of hanging.
/// The thread reads until the pipe ends, so a pipe nobody reads cannot block
/// its writer on a full buffer. Its drop joins the thread, which returns once
/// every writer of the pipe has closed it, so the owner ends the writing
/// process first.
#[derive(Debug)]
pub struct Lines {
    lines: Receiver<String>,
    reading: Option<JoinHandle<Result<(), SendError<String>>>>,
}

impl Lines {
    #[must_use]
    pub fn read(pipe: impl Read + Send + 'static) -> Self {
        let (sender, lines) = mpsc::channel();
        // The receiver outlives the thread, because the drop joins the thread
        // first, so a test that stopped reading still has the rest drained.
        let reading = thread::spawn(move || {
            BufReader::new(pipe)
                .lines()
                .map_while(Result::ok)
                .try_for_each(|line| sender.send(line))
        });
        Self {
            lines,
            reading: Some(reading),
        }
    }

    /// The next line, or `None` once every writer of the pipe has closed it.
    #[must_use]
    pub fn next(&self) -> Option<String> {
        self.lines.recv().ok()
    }

    /// [`Self::next`] for a line that only comes while something else runs,
    /// such as a server the writer of the pipe talks to: a writer that lost it
    /// may keep the pipe open and say nothing more.
    ///
    /// # Panics
    ///
    /// Panics once `ended` reports that the other program ended before the line
    /// arrived.
    #[must_use]
    pub fn next_unless(&self, ended: impl Fn() -> bool) -> Option<String> {
        recv_unless(&self.lines, ended)
    }
}

impl Drop for Lines {
    fn drop(&mut self) {
        match self.reading.take().map(JoinHandle::join) {
            None | Some(Ok(Ok(()))) => {}
            Some(Ok(Err(SendError(line)))) => {
                cleanup_failed(format_args!("the line {line:?} of a pipe found no reader"));
            }
            Some(Err(_)) => cleanup_failed("the thread that read the lines of a pipe panicked"),
        }
    }
}
