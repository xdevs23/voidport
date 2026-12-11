use std::io::{self, PipeReader, PipeWriter};
use std::os::fd::{AsFd as _, BorrowedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

pub fn stop() -> io::Result<(Stop, Stopper)> {
    let (reader, writer) = io::pipe()?;
    let requested = Arc::new(AtomicBool::new(false));
    Ok((
        Stop {
            requested: Arc::clone(&requested),
            pipe: reader,
        },
        Stopper {
            requested,
            _pipe: writer,
        },
    ))
}

#[derive(Debug)]
pub struct Stop {
    requested: Arc<AtomicBool>,
    pipe: PipeReader,
}

impl Stop {
    pub(crate) fn is_requested(&self) -> bool {
        self.requested.load(Ordering::Acquire)
    }

    pub(crate) fn pipe(&self) -> BorrowedFd<'_> {
        self.pipe.as_fd()
    }
}

#[derive(Debug)]
pub struct Stopper {
    requested: Arc<AtomicBool>,
    _pipe: PipeWriter,
}

impl Drop for Stopper {
    fn drop(&mut self) {
        self.requested.store(true, Ordering::Release);
    }
}
