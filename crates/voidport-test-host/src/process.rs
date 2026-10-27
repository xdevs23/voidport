use std::process::Child;

use crate::{TempDir, cleanup_failed};

pub fn kill_and_reap(child: &mut Child) {
    if let Err(error) = child.kill().and_then(|()| child.wait()) {
        cleanup_failed(format_args!(
            "the process {} is not ended: {error}",
            child.id()
        ));
    }
}

/// A program the test started, killed if the test ends before it exits, so
/// that no mount a test leaves behind remains busy. A program that writes into
/// a directory of the test, such as a server, is reaped before its directory
/// is released.
#[derive(Debug)]
pub struct KilledOnDrop {
    pub child: Child,
    _directory: Option<TempDir>,
}

impl KilledOnDrop {
    #[must_use]
    pub fn new(child: Child) -> Self {
        Self {
            child,
            _directory: None,
        }
    }

    #[must_use]
    pub fn writing_into(child: Child, directory: &TempDir) -> Self {
        Self {
            child,
            _directory: Some(directory.clone()),
        }
    }
}

impl Drop for KilledOnDrop {
    fn drop(&mut self) {
        kill_and_reap(&mut self.child);
    }
}
