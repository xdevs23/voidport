// SPDX-License-Identifier: GPL-2.0

#![no_std]
#![feature(allocator_api, arbitrary_self_types)]

const __LOG_PREFIX: &[u8] = b"voidport\0";

mod alloc_tag;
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
pub mod workqueue;
