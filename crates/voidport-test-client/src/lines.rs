use std::io::{BufRead as _, BufReader, Read};
use std::sync::mpsc::{self, Receiver, SendError};
use std::thread::{self, JoinHandle};

use voidport_test_support::recv_unless;

use crate::cleanup_failed;

#[derive(Debug)]
pub struct Lines {
    lines: Receiver<String>,
    reading: Option<JoinHandle<Result<(), SendError<String>>>>,
}

impl Lines {
    #[must_use]
    pub fn read(pipe: impl Read + Send + 'static) -> Self {
        let (sender, lines) = mpsc::channel();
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

    #[must_use]
    pub fn next(&self) -> Option<String> {
        self.lines.recv().ok()
    }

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
