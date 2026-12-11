#![forbid(unsafe_code)]
#![no_std]

#[cfg(test)]
extern crate std;

pub mod attr;
pub mod chain;
pub mod error;
pub mod fixed;
pub mod frame;
pub mod length;
pub mod limits;
mod macros;
pub mod message;
pub mod opcode;
pub mod ops;
pub mod piece;
pub mod stream;
pub mod table;

pub const PROTOCOL_VERSION: u32 = 8;
