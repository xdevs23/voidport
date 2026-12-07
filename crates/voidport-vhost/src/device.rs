//! What the device offers a frontend: what voidport's protocol needs and
//! nothing else. A queue is whatever index the frontend sets up, and its size is
//! the size the frontend gives.

use std::num::NonZeroU32;

use vhost::vhost_user::{Error, VhostUserProtocolFeatures, VhostUserVirtioFeatures};
use virtio_bindings::virtio_config::VIRTIO_F_VERSION_1;
use virtio_bindings::virtio_ring::{VIRTIO_RING_F_EVENT_IDX, VIRTIO_RING_F_INDIRECT_DESC};

use crate::backend::Result;
use crate::error::FsConfigError;

pub(crate) const FEATURES: u64 = (1 << VIRTIO_F_VERSION_1)
    | (1 << VIRTIO_RING_F_INDIRECT_DESC)
    | (1 << VIRTIO_RING_F_EVENT_IDX)
    | VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits();

/// The parts of vhost-user every voidport device offers. A frontend that
/// takes `CONFIGURE_MEM_SLOTS` adds and removes the regions of guest memory one
/// at a time, so the regions it maps into the shared memory window of a device
/// do not count against the regions a single `SET_MEM_TABLE` message carries.
pub const PROTOCOL_FEATURES: VhostUserProtocolFeatures = VhostUserProtocolFeatures::REPLY_ACK
    .union(VhostUserProtocolFeatures::INFLIGHT_SHMFD)
    .union(VhostUserProtocolFeatures::CONFIGURE_MEM_SLOTS);

/// Maximum guest memory regions advertised for `GET_MAX_MEM_SLOTS`: bounded
/// only by signed 32-bit `int` (which vhost frontends such as QEMU use for
/// `vhost_backend_memslots_limit`) so the backend adds no cap of its own.
pub(crate) const MEMORY_SLOTS: u64 = 0x7fff_ffff;

/// How many queues a frontend can set up: as many as a kick and a call can be
/// given for, since their messages give the queue in eight bits.
pub const QUEUES: u16 = 1 << u8::BITS;

/// The length of the tag in `struct virtio_fs_config`, from
/// `include/uapi/linux/virtio_fs.h` of Linux 7.2.10, checked 2026-12-03.
pub(crate) const FS_TAG_LEN: usize = 36;

/// The shared memory region a virtio-fs device maps file ranges into,
/// `VIRTIO_FS_SHMCAP_ID_CACHE` of `include/uapi/linux/virtio_fs.h` of Linux
/// 7.2.10, checked 2026-12-03.
pub const FS_CACHE_SHMID: u8 = 0;

const FS_CONFIG_LEN: usize = FS_TAG_LEN + size_of::<u32>();

/// The configuration space of a virtio-fs device, `struct virtio_fs_config`:
/// the tag the guest mounts the device by, padded with zero bytes, and the
/// number of request queues, little-endian.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FsConfig {
    tag: [u8; FS_TAG_LEN],
    request_queues: NonZeroU32,
}

impl FsConfig {
    /// # Errors
    ///
    /// [`FsConfigError`] when the tag is empty, longer than [`FS_TAG_LEN`]
    /// bytes or holds a NUL byte, or the device would have no request queue.
    pub fn new(tag: &str, request_queues: u32) -> std::result::Result<Self, FsConfigError> {
        let bytes = tag.as_bytes();
        if bytes.is_empty() {
            return Err(FsConfigError::EmptyTag);
        }
        if bytes.contains(&0) {
            return Err(FsConfigError::NulInTag);
        }
        let mut padded = [0; FS_TAG_LEN];
        padded
            .get_mut(..bytes.len())
            .ok_or(FsConfigError::LongTag { len: bytes.len() })?
            .copy_from_slice(bytes);
        let Some(request_queues) = NonZeroU32::new(request_queues) else {
            return Err(FsConfigError::NoRequestQueue);
        };
        Ok(Self {
            tag: padded,
            request_queues,
        })
    }

    #[must_use]
    pub fn request_queues(&self) -> NonZeroU32 {
        self.request_queues
    }

    /// The `size` bytes of the configuration space from `offset`, as a
    /// frontend reads them.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParam`] when the range does not lie within the
    /// configuration space.
    pub fn read(&self, offset: u32, size: u32) -> Result<Vec<u8>> {
        let mut space = [0; FS_CONFIG_LEN];
        let (tag, queues) = space.split_at_mut(FS_TAG_LEN);
        tag.copy_from_slice(&self.tag);
        queues.copy_from_slice(&self.request_queues.get().to_le_bytes());
        let start = usize::try_from(offset).map_err(|_| Error::InvalidParam)?;
        let len = usize::try_from(size).map_err(|_| Error::InvalidParam)?;
        start
            .checked_add(len)
            .and_then(|end| space.get(start..end))
            .map(<[u8]>::to_vec)
            .ok_or(Error::InvalidParam)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_space_holds_the_padded_tag_and_the_queue_count_in_little_endian() {
        let config = FsConfig::new("voidport-0", 3).expect("a valid config");
        let space = config.read(0, 40).expect("the whole space");
        let mut tag = b"voidport-0".to_vec();
        tag.resize(36, 0);
        assert_eq!(&space[..36], &tag[..]);
        assert_eq!(&space[36..], &3u32.to_le_bytes());
        assert_eq!(config.request_queues().get(), 3);
    }

    #[test]
    fn a_frontend_reads_any_part_of_the_space_and_nothing_past_it() {
        let config = FsConfig::new("t", 0x0102_0304).expect("a valid config");
        assert_eq!(config.read(36, 4).expect("the queue count"), [4, 3, 2, 1]);
        assert_eq!(config.read(0, 1).expect("the tag"), b"t");
        assert_eq!(config.read(1, 2).expect("padding"), [0, 0]);
        assert_eq!(config.read(40, 0).expect("nothing"), Vec::<u8>::new());
        for (offset, size) in [(0, 41), (37, 4), (41, 0), (u32::MAX, 1), (1, u32::MAX)] {
            assert!(
                matches!(config.read(offset, size), Err(Error::InvalidParam)),
                "{offset}+{size}"
            );
        }
    }

    #[test]
    fn a_tag_of_exactly_the_tag_length_fills_the_tag_without_padding() {
        let tag = "a".repeat(FS_TAG_LEN);
        let config = FsConfig::new(&tag, 1).expect("a tag that fits");
        assert_eq!(
            config.read(0, 36).expect("the tag"),
            tag.as_bytes().to_vec()
        );
    }

    #[test]
    fn a_tag_or_queue_count_the_guest_cannot_use_is_refused() {
        assert_eq!(FsConfig::new("", 1), Err(FsConfigError::EmptyTag));
        assert_eq!(
            FsConfig::new(&"a".repeat(37), 1),
            Err(FsConfigError::LongTag { len: 37 })
        );
        assert_eq!(FsConfig::new("a\0b", 1), Err(FsConfigError::NulInTag));
        assert_eq!(
            FsConfig::new("voidport-0", 0),
            Err(FsConfigError::NoRequestQueue)
        );
    }
}
