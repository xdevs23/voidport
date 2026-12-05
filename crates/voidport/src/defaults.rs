//! The name of the hidden guardian command, which the command line and the
//! library both use. `build.rs` compiles this file for the manual page as
//! well, so it depends on nothing but the standard library.

pub const GUARDIAN_COMMAND: &str = "guardian";
