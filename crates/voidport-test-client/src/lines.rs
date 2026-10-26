use std::io::{BufRead as _, BufReader, Read};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::cleanup_failed;

/// The lines of a pipe, read on a thread of its own, so that a test waiting
/// for a line that never comes fails at its deadline instead of hanging. The
/// thread reads until the pipe ends, so a pipe nobody reads cannot block its
/// writer on a full buffer. Its drop joins the thread, which returns once every
/// writer of the pipe has closed it, so the owner ends the writing process
/// first.
#[derive(Debug)]
pub struct Lines {
    lines: Receiver<String>,
    reading: Option<JoinHandle<()>>,
}

impl Lines {
    #[must_use]
    pub fn read(pipe: impl Read + Send + 'static) -> Self {
        let (sender, lines) = mpsc::channel();
        let reading = thread::spawn(move || {
            for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                // A test that stopped reading still has the rest drained.
                let _test_stopped_reading = sender.send(line);
            }
        });
        Self {
            lines,
            reading: Some(reading),
        }
    }

    /// # Errors
    ///
    /// [`RecvTimeoutError::Timeout`] where no line came within `timeout`, and
    /// [`RecvTimeoutError::Disconnected`] where the pipe ended.
    pub fn next_within(&self, timeout: Duration) -> Result<String, RecvTimeoutError> {
        self.lines.recv_timeout(timeout)
    }
}

impl Drop for Lines {
    fn drop(&mut self) {
        if let Some(reading) = self.reading.take()
            && reading.join().is_err()
        {
            cleanup_failed("the thread that read the lines of a pipe panicked");
        }
    }
}
