// SPDX-License-Identifier: GPL-2.0

extern crate wire_zerocopy as zerocopy;

use kernel::prelude::*;

#[cfg(not(CONFIG_64BIT))]
compile_error!("voidport supports 64-bit kernels only");

mod ahead;
mod aops;
mod buffer;
mod cleanup;
mod compat;
mod connection;
mod dax;
mod device_number;
mod diag;
mod dir;
mod direct;
mod fault;
mod file_mapping;
mod file_ops;
mod folio;
mod fs;
mod grants;
mod grow_vec;
mod handle;
mod inode;
mod inode_kind;
mod inode_ops;
mod inodes;
mod killable_condvar;
mod listing;
mod lock;
mod mapping;
mod mount;
mod namespace;
mod node;
mod ops;
mod parts;
mod pool;
mod random;
mod readahead;
mod rwsem;
mod session;
mod setattr;
mod settle;
mod stats;
mod superblock;
mod uncached_mapping;
mod vfs;
mod vtable;
mod write;
mod writeback;
mod xattr;

use voidport_transport::{clock, errno, handshake, part, socket, task, thread, virtio, wire};

module! {
    type: Voidport,
    name: "voidport",
    authors: ["voidport"],
    description: "voidport native filesystem over a kernel TCP or unix stream or a virtio device",
    license: "GPL",
}

struct Voidport {
    _stats: stats::Published,
    _driver: virtio::Driver,
}

impl kernel::Module for Voidport {
    fn init(module: &'static ThisModule) -> Result<Self> {
        let published = stats::publish()?;
        // SAFETY: called once at module load, with the module being loaded.
        let driver = unsafe { virtio::Driver::register(module.as_ptr())? };
        // SAFETY: called once at module load, before any mount, with the
        // module being loaded, stored in the type's `owner` field.
        unsafe { fs::register(module.as_ptr())? };
        Ok(Voidport {
            _stats: published,
            _driver: driver,
        })
    }
}

impl Drop for Voidport {
    fn drop(&mut self) {
        // SAFETY: called once at module unload; the kernel guarantees no mount
        // of this type remains, because it refuses to unload a filesystem
        // module with a live superblock.
        unsafe { fs::unregister() };
    }
}
