//! The defaults of the mount options and the name of the hidden guardian
//! command, which the command line and the library both use. `build.rs`
//! compiles this file for the manual page as well, so it depends on nothing
//! but the standard library.

use std::num::NonZeroUsize;

pub const DISPATCH_THREADS: NonZeroUsize = NonZeroUsize::new(1).expect("1 is not zero");

pub const GUARDIAN_COMMAND: &str = "guardian";
