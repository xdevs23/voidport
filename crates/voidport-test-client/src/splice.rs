use std::fs::File;
use std::io::{self, Read as _};

use rustix::pipe::{SpliceFlags, pipe, splice};

const CHUNK: usize = 64 * 1024;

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
