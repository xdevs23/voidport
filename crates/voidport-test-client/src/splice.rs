use std::fs::File;
use std::io::{self, Read as _};

use rustix::pipe::{SpliceFlags, pipe, splice};

const CHUNK: usize = 64 * 1024;

/// Moves `file` from its start to its end into a pipe with splice and drains
/// the pipe, as coreutils `cat` does when it writes to a pipe. The offset of
/// the descriptor is left as it was.
///
/// # Errors
///
/// Returns the error of the pipe, the splice or the read from the pipe.
pub fn through_a_pipe(file: &File) -> io::Result<()> {
    let (from_pipe, into_pipe) = pipe()?;
    let mut from_pipe = File::from(from_pipe);
    let mut chunk = vec![0u8; CHUNK];
    let mut offset = 0;
    loop {
        let moved = splice(
            file,
            Some(&mut offset),
            &into_pipe,
            None,
            CHUNK,
            SpliceFlags::empty(),
        )?;
        if moved == 0 {
            return Ok(());
        }
        from_pipe.read_exact(&mut chunk[..moved])?;
    }
}
