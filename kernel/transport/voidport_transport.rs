// SPDX-License-Identifier: GPL-2.0
//! Kernel stream I/O, virtio filesystem devices, cancellable handshakes and
//! their task ownership.
//! The filesystem module links this kbuild crate.

#![no_std]
#![feature(allocator_api, arbitrary_self_types)]

const __LOG_PREFIX: &[u8] = b"voidport\0";

pub mod clock;
mod compound_head;
mod dial_failure;
pub mod errno;
pub mod handshake;
pub mod network;
pub mod pages;
pub mod part;
pub mod socket;
pub mod task;
pub mod thread;
pub mod virtio;
pub mod wire;

#[path = "../compat.rs"]
pub mod compat;
