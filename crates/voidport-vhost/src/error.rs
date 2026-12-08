use std::io;

use vm_memory::GuestRegionCollectionError;
use vm_memory::mmap::MmapRegionError;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{regions} regions of guest memory came with {files} files")]
    UnpairedRegions { regions: usize, files: usize },
    #[error("a region of guest memory lies past the end of the address space")]
    RegionPastEnd,
    #[error("the regions of guest memory overlap")]
    CollectRegions(#[source] GuestRegionCollectionError),
    #[error("a region of guest memory overlaps a region whose file cannot be mapped")]
    UnmappedOverlap,
    #[error("guest memory region to remove was not found")]
    RemoveRegion(#[source] GuestRegionCollectionError),
    #[error("the size or the alignment of a queue is not one virtio allows")]
    Queue(#[source] virtio_queue::Error),
    #[error(
        "a part of a queue lies outside the guest memory the device mapped. Usually the \
         device left the guest RAM unmapped because its file is not sealed against \
         shrinking, such as a regular file. Back the guest RAM with the QEMU object \
         memory-backend-memfd, which creates a sealed memory file by default"
    )]
    QueueOutsideMemory,
    #[error("the record of chains in flight could not be made")]
    CreateInflight(#[source] io::Error),
    #[error("a record of chains in flight was asked for queues the device cannot have")]
    InflightQueues,
    #[error("the record of chains in flight would lie past the end of the address space")]
    InflightPastEnd,
    #[error("the record of chains in flight is shorter than its queues")]
    InflightTooShort,
    #[error("the file of the record of chains in flight cannot be mapped")]
    InflightFile(#[source] Unmappable),
    #[error("the record of chains in flight could not be mapped")]
    MapInflight(#[source] MmapRegionError),
}

/// Why a tag and a number of request queues make no configuration of a
/// virtio-fs device.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum FsConfigError {
    #[error("the tag of a virtio-fs device is empty")]
    EmptyTag,
    #[error(
        "the tag of a virtio-fs device has {len} bytes, more than the {} it can hold",
        crate::device::FS_TAG_LEN
    )]
    LongTag { len: usize },
    #[error("the tag of a virtio-fs device contains a NUL byte")]
    NulInTag,
    #[error("a virtio-fs device needs at least one request queue")]
    NoRequestQueue,
}

/// Why a file handed over by a frontend cannot be mapped safely. A mapping
/// past the end of its file raises `SIGBUS` at the first access there, which
/// ends the whole process.
#[derive(Debug, thiserror::Error)]
pub enum Unmappable {
    #[error("the size or the seals of the file could not be read")]
    Inspect(#[source] io::Error),
    #[error("the file is not a regular file, so the device cannot check where the file ends")]
    NotRegularFile,
    #[error("the part to be mapped runs past the end of the file")]
    PastEnd,
    #[error("the memory file lacks the seal against shrinking")]
    Shrinkable,
    /// A regular file on a file system without seals, such as a shared file
    /// another device maps into a window.
    #[error(
        "the file is on a file system that does not support seals, so any process with the \
         file open for writing can shrink it"
    )]
    Unsealable,
    /// The file passed the checks above, yet `mmap` failed on it, as it does
    /// on the file of a device that reports a length.
    #[error("the mmap call on the file failed")]
    Map(#[source] MmapRegionError),
}
