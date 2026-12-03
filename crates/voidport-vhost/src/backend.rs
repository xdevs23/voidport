//! The vhost-user messages a voidport device handles, and the refusal of every
//! other one. The server and the keeper are each the backend of the same
//! device, and the [`Handler`] around either rejects the messages for parts of
//! vhost-user the device does not offer and checks the numbers of a message
//! before the [`Backend`] gets it.

use std::fs::File;

use vhost::vhost_user::message::{
    VhostTransferStateDirection, VhostTransferStatePhase, VhostUserConfigFlags, VhostUserInflight,
    VhostUserLog, VhostUserMemoryRegion, VhostUserShMemConfig, VhostUserSharedMsg,
    VhostUserSingleMemoryRegion, VhostUserVringAddrFlags, VhostUserVringState,
};
use vhost::vhost_user::{
    Error, GpuBackend, VhostUserBackendReqHandlerMut, VhostUserProtocolFeatures,
};

use crate::device::{FEATURES, PROTOCOL_FEATURES};
use crate::memory::Translations;
use crate::queue::Layout;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Address {
    /// The bits of the flags of the message, which the device has no use
    /// for.
    pub flags: u32,
    pub descriptors: u64,
    pub used: u64,
    pub available: u64,
    /// Where the frontend wants writes to guest memory logged, which the
    /// device does not offer.
    pub log: u64,
}

impl Address {
    #[must_use]
    pub fn layout(&self, translations: &Translations) -> Option<Layout> {
        Some(Layout {
            descriptors: translations.guest_address(self.descriptors)?,
            available: translations.guest_address(self.available)?,
            used: translations.guest_address(self.used)?,
        })
    }
}

/// The messages a voidport device handles. Every queue index is one a kick and
/// a call can be given for, and every size and position fits a split queue.
pub trait Backend {
    /// # Errors
    ///
    /// The error the frontend is sent.
    fn set_owner(&mut self) -> Result<()>;

    /// The frontend has let go of the device, which stops every queue.
    ///
    /// # Errors
    ///
    /// The error the frontend is sent.
    fn reset_owner(&mut self) -> Result<()>;

    /// # Errors
    ///
    /// The error the frontend is sent.
    fn set_features(&mut self, features: u64) -> Result<()>;

    /// The guest memory, as `regions` each mapped from the file at the same
    /// position in `files`.
    ///
    /// # Errors
    ///
    /// The error the frontend is sent.
    fn set_mem_table(&mut self, regions: &[VhostUserMemoryRegion], files: Vec<File>) -> Result<()>;

    /// # Errors
    ///
    /// The error the frontend is sent.
    fn set_vring_num(&mut self, index: u8, size: u16) -> Result<()>;

    /// # Errors
    ///
    /// The error the frontend is sent.
    fn set_vring_addr(&mut self, index: u8, address: Address) -> Result<()>;

    /// The next chain the driver makes available on queue `index` is at
    /// position `base` of its available ring.
    ///
    /// # Errors
    ///
    /// The error the frontend is sent.
    fn set_vring_base(&mut self, index: u8, base: u16) -> Result<()>;

    /// Stops queue `index`, and returns the position of the next chain the
    /// driver makes available, which a later start goes on from.
    ///
    /// # Errors
    ///
    /// The error the frontend is sent.
    fn get_vring_base(&mut self, index: u8) -> Result<u16>;

    /// # Errors
    ///
    /// The error the frontend is sent.
    fn set_vring_kick(&mut self, index: u8, kick: File) -> Result<()>;

    /// The device signals the driver of queue `index` through `call`, or
    /// through nothing.
    ///
    /// # Errors
    ///
    /// The error the frontend is sent.
    fn set_vring_call(&mut self, index: u8, call: Option<File>) -> Result<()>;

    /// The device reports an error of queue `index` through `err`, or
    /// through nothing.
    ///
    /// # Errors
    ///
    /// The error the frontend is sent.
    fn set_vring_err(&mut self, index: u8, err: Option<File>) -> Result<()>;

    /// Queue `index` handles the chains of the driver, or stops handling
    /// them without stopping.
    ///
    /// # Errors
    ///
    /// The error the frontend is sent.
    fn set_vring_enable(&mut self, index: u8, enable: bool) -> Result<()>;

    /// A new record of chains in flight for the queues `description` gives,
    /// with the description of it and its file. A backend that makes no
    /// record rejects the message.
    ///
    /// # Errors
    ///
    /// The error the frontend is sent.
    fn get_inflight_fd(
        &mut self,
        _description: &VhostUserInflight,
    ) -> Result<(VhostUserInflight, File)> {
        not_offered()
    }

    /// The record of chains in flight `description` gives, in `file`.
    ///
    /// # Errors
    ///
    /// The error the frontend is sent.
    fn set_inflight_fd(&mut self, description: &VhostUserInflight, file: File) -> Result<()>;

    /// The parts of vhost-user the backend offers. A backend that offers more
    /// than [`PROTOCOL_FEATURES`] handles the messages of what it adds.
    fn protocol_features(&self) -> VhostUserProtocolFeatures {
        PROTOCOL_FEATURES
    }

    /// The parts the frontend takes of [`Self::protocol_features`].
    ///
    /// # Errors
    ///
    /// The error the frontend is sent.
    fn set_protocol_features(&mut self, _features: u64) -> Result<()> {
        Ok(())
    }

    /// Stops every queue and forgets the state the frontend set up, while
    /// the frontend stays the owner.
    ///
    /// # Errors
    ///
    /// The error the frontend is sent.
    fn reset_device(&mut self) -> Result<()> {
        not_offered()
    }

    /// # Errors
    ///
    /// The error the frontend is sent.
    fn get_queue_num(&mut self) -> Result<u64> {
        not_offered()
    }

    /// The `size` bytes of the configuration space of the device from
    /// `offset`.
    ///
    /// # Errors
    ///
    /// The error the frontend is sent.
    fn get_config(
        &mut self,
        _offset: u32,
        _size: u32,
        _flags: VhostUserConfigFlags,
    ) -> Result<Vec<u8>> {
        not_offered()
    }

    /// # Errors
    ///
    /// The error the frontend is sent.
    fn get_shmem_config(&mut self) -> Result<VhostUserShMemConfig> {
        not_offered()
    }

    /// The channel on which the backend sends its own requests to the
    /// frontend. A backend that sends none drops it.
    fn set_backend_req_fd(&mut self, _backend: vhost::vhost_user::Backend) {}
}

/// The reply to a message for a part of vhost-user the device does not
/// offer.
///
/// # Errors
///
/// Always.
pub fn not_offered<T>() -> Result<T> {
    Err(Error::InvalidOperation("not offered by the device"))
}

pub fn failed(error: impl std::error::Error + Send + Sync + 'static) -> Error {
    Error::ReqHandlerError(std::io::Error::other(error))
}

#[derive(Debug)]
pub struct Handler<B> {
    backend: B,
    owned: bool,
}

impl<B> Handler<B> {
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            owned: false,
        }
    }

    pub fn backend(&mut self) -> &mut B {
        &mut self.backend
    }
}

/// The queue `index` of a message, which a kick and a call can be given for.
fn queue(index: u32) -> Result<u8> {
    u8::try_from(index).map_err(|_| Error::InvalidParam)
}

fn sixteen_bits(value: u32) -> Result<u16> {
    u16::try_from(value).map_err(|_| Error::InvalidParam)
}

impl<B: Backend> VhostUserBackendReqHandlerMut for Handler<B> {
    fn set_owner(&mut self) -> Result<()> {
        if self.owned {
            return Err(Error::InvalidOperation("the device already has a frontend"));
        }
        self.owned = true;
        self.backend.set_owner()
    }

    fn reset_owner(&mut self) -> Result<()> {
        self.owned = false;
        self.backend.reset_owner()
    }

    fn reset_device(&mut self) -> Result<()> {
        self.backend.reset_device()
    }

    fn get_features(&mut self) -> Result<u64> {
        Ok(FEATURES)
    }

    fn set_features(&mut self, features: u64) -> Result<()> {
        if features & !FEATURES != 0 {
            return Err(Error::InvalidParam);
        }
        self.backend.set_features(features)
    }

    fn set_mem_table(&mut self, regions: &[VhostUserMemoryRegion], files: Vec<File>) -> Result<()> {
        self.backend.set_mem_table(regions, files)
    }

    fn set_vring_num(&mut self, index: u32, num: u32) -> Result<()> {
        self.backend
            .set_vring_num(queue(index)?, sixteen_bits(num)?)
    }

    fn set_vring_addr(
        &mut self,
        index: u32,
        flags: VhostUserVringAddrFlags,
        descriptor: u64,
        used: u64,
        available: u64,
        log: u64,
    ) -> Result<()> {
        let address = Address {
            flags: flags.bits(),
            descriptors: descriptor,
            used,
            available,
            log,
        };
        self.backend.set_vring_addr(queue(index)?, address)
    }

    fn set_vring_base(&mut self, index: u32, base: u32) -> Result<()> {
        self.backend
            .set_vring_base(queue(index)?, sixteen_bits(base)?)
    }

    fn get_vring_base(&mut self, index: u32) -> Result<VhostUserVringState> {
        let position = self.backend.get_vring_base(queue(index)?)?;
        Ok(VhostUserVringState::new(index, u32::from(position)))
    }

    fn set_vring_kick(&mut self, index: u8, fd: Option<File>) -> Result<()> {
        // Without a descriptor the frontend asks for kicks in messages, which
        // the device does not offer.
        let kick = fd.ok_or(Error::InvalidParam)?;
        self.backend.set_vring_kick(index, kick)
    }

    fn set_vring_call(&mut self, index: u8, fd: Option<File>) -> Result<()> {
        self.backend.set_vring_call(index, fd)
    }

    fn set_vring_err(&mut self, index: u8, fd: Option<File>) -> Result<()> {
        self.backend.set_vring_err(index, fd)
    }

    fn get_protocol_features(&mut self) -> Result<VhostUserProtocolFeatures> {
        Ok(self.backend.protocol_features())
    }

    fn set_protocol_features(&mut self, features: u64) -> Result<()> {
        if features & !self.backend.protocol_features().bits() != 0 {
            return Err(Error::InvalidParam);
        }
        self.backend.set_protocol_features(features)
    }

    fn get_queue_num(&mut self) -> Result<u64> {
        self.backend.get_queue_num()
    }

    fn set_vring_enable(&mut self, index: u32, enable: bool) -> Result<()> {
        self.backend.set_vring_enable(queue(index)?, enable)
    }

    fn get_config(
        &mut self,
        offset: u32,
        size: u32,
        flags: VhostUserConfigFlags,
    ) -> Result<Vec<u8>> {
        self.backend.get_config(offset, size, flags)
    }

    fn set_backend_req_fd(&mut self, backend: vhost::vhost_user::Backend) {
        self.backend.set_backend_req_fd(backend);
    }

    fn set_config(
        &mut self,
        _offset: u32,
        _buf: &[u8],
        _flags: VhostUserConfigFlags,
    ) -> Result<()> {
        not_offered()
    }

    fn set_gpu_socket(&mut self, _gpu_backend: GpuBackend) -> Result<()> {
        not_offered()
    }

    fn get_shared_object(&mut self, _uuid: VhostUserSharedMsg) -> Result<File> {
        not_offered()
    }

    fn get_inflight_fd(
        &mut self,
        inflight: &VhostUserInflight,
    ) -> Result<(VhostUserInflight, File)> {
        self.backend.get_inflight_fd(inflight)
    }

    fn set_inflight_fd(&mut self, inflight: &VhostUserInflight, file: File) -> Result<()> {
        self.backend.set_inflight_fd(inflight, file)
    }

    fn get_max_mem_slots(&mut self) -> Result<u64> {
        not_offered()
    }

    fn add_mem_region(&mut self, _region: &VhostUserSingleMemoryRegion, _fd: File) -> Result<()> {
        not_offered()
    }

    fn remove_mem_region(&mut self, _region: &VhostUserSingleMemoryRegion) -> Result<()> {
        not_offered()
    }

    fn set_device_state_fd(
        &mut self,
        _direction: VhostTransferStateDirection,
        _phase: VhostTransferStatePhase,
        _fd: File,
    ) -> Result<Option<File>> {
        not_offered()
    }

    fn check_device_state(&mut self) -> Result<()> {
        not_offered()
    }

    fn get_shmem_config(&mut self) -> Result<VhostUserShMemConfig> {
        self.backend.get_shmem_config()
    }

    fn set_log_base(&mut self, _log: &VhostUserLog, _file: File) -> Result<()> {
        not_offered()
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::os::unix::net::UnixStream;

    use vhost::vhost_user::VhostUserFrontendReqHandler as _;
    use vhost::vhost_user::message::{BackendReq, VhostUserMMap};

    use super::*;

    type Offer = VhostUserProtocolFeatures;

    /// A backend that offers only what every voidport device offers.
    struct Plain;

    /// A backend that offers a configuration space, queues and a shared memory
    /// region, and records what reaches it.
    #[derive(Default)]
    struct Offering {
        taken: Option<u64>,
        resets: usize,
        channel: Option<vhost::vhost_user::Backend>,
    }

    impl Offering {
        const OFFER: Offer = PROTOCOL_FEATURES
            .union(Offer::CONFIG)
            .union(Offer::SHMEM)
            .union(Offer::BACKEND_REQ);
    }

    macro_rules! queue_messages_unused {
        () => {
            fn set_owner(&mut self) -> Result<()> {
                Ok(())
            }
            fn reset_owner(&mut self) -> Result<()> {
                Ok(())
            }
            fn set_features(&mut self, _features: u64) -> Result<()> {
                Ok(())
            }
            fn set_mem_table(
                &mut self,
                _regions: &[VhostUserMemoryRegion],
                _files: Vec<File>,
            ) -> Result<()> {
                Ok(())
            }
            fn set_vring_num(&mut self, _index: u8, _size: u16) -> Result<()> {
                Ok(())
            }
            fn set_vring_addr(&mut self, _index: u8, _address: Address) -> Result<()> {
                Ok(())
            }
            fn set_vring_base(&mut self, _index: u8, _base: u16) -> Result<()> {
                Ok(())
            }
            fn get_vring_base(&mut self, _index: u8) -> Result<u16> {
                Ok(0)
            }
            fn set_vring_kick(&mut self, _index: u8, _kick: File) -> Result<()> {
                Ok(())
            }
            fn set_vring_call(&mut self, _index: u8, _call: Option<File>) -> Result<()> {
                Ok(())
            }
            fn set_vring_err(&mut self, _index: u8, _err: Option<File>) -> Result<()> {
                Ok(())
            }
            fn set_vring_enable(&mut self, _index: u8, _enable: bool) -> Result<()> {
                Ok(())
            }
            fn set_inflight_fd(
                &mut self,
                _description: &VhostUserInflight,
                _file: File,
            ) -> Result<()> {
                Ok(())
            }
        };
    }

    impl Backend for Plain {
        queue_messages_unused!();
    }

    impl Backend for Offering {
        queue_messages_unused!();

        fn protocol_features(&self) -> VhostUserProtocolFeatures {
            Self::OFFER
        }

        fn set_protocol_features(&mut self, features: u64) -> Result<()> {
            self.taken = Some(features);
            Ok(())
        }

        fn reset_device(&mut self) -> Result<()> {
            self.resets += 1;
            Ok(())
        }

        fn get_queue_num(&mut self) -> Result<u64> {
            Ok(3)
        }

        fn get_config(
            &mut self,
            offset: u32,
            size: u32,
            _flags: VhostUserConfigFlags,
        ) -> Result<Vec<u8>> {
            Ok(vec![u8::try_from(offset).unwrap_or(u8::MAX); size as usize])
        }

        fn get_shmem_config(&mut self) -> Result<VhostUserShMemConfig> {
            Ok(VhostUserShMemConfig::new(1, &[1 << 21]))
        }

        fn set_backend_req_fd(&mut self, backend: vhost::vhost_user::Backend) {
            self.channel = Some(backend);
        }
    }

    #[test]
    fn a_backend_offers_only_the_common_features_unless_it_adds_its_own() {
        let mut plain = Handler::new(Plain);
        assert_eq!(
            plain.get_protocol_features().expect("an offer"),
            PROTOCOL_FEATURES
        );
        assert!(
            plain
                .set_protocol_features(PROTOCOL_FEATURES.bits())
                .is_ok()
        );
        assert!(matches!(
            plain.set_protocol_features(Offer::CONFIG.bits()),
            Err(Error::InvalidParam)
        ));
        assert!(plain.reset_device().is_err());
        assert!(plain.get_queue_num().is_err());
        assert!(
            plain
                .get_config(0, 4, VhostUserConfigFlags::empty())
                .is_err()
        );
        assert!(plain.get_shmem_config().is_err());

        let mut offering = Handler::new(Offering::default());
        assert_eq!(
            offering.get_protocol_features().expect("an offer"),
            Offering::OFFER
        );
        assert!(matches!(
            offering.set_protocol_features(Offer::MQ.bits()),
            Err(Error::InvalidParam)
        ));
        assert_eq!(
            offering.backend().taken,
            None,
            "a refused set never arrives"
        );
        let taken = Offer::CONFIG.union(Offer::SHMEM).bits();
        assert!(offering.set_protocol_features(taken).is_ok());
        assert_eq!(offering.backend().taken, Some(taken));
    }

    #[test]
    fn the_messages_of_an_offered_part_reach_the_backend() {
        let mut offering = Handler::new(Offering::default());
        assert_eq!(offering.get_queue_num().expect("a count"), 3);
        assert_eq!(
            offering
                .get_config(5, 2, VhostUserConfigFlags::empty())
                .expect("a config"),
            [5, 5]
        );
        let shmem = offering.get_shmem_config().expect("a region");
        assert_eq!(shmem.nregions, 1);
        assert_eq!(shmem.memory_sizes[0], 1 << 21);
        assert!(offering.reset_device().is_ok());
        assert_eq!(offering.backend().resets, 1);
    }

    #[test]
    fn the_backend_channel_reaches_the_backend() {
        let (ours, mut theirs) = UnixStream::pair().expect("a socket pair");
        let mut offering = Handler::new(Offering::default());
        offering.set_backend_req_fd(vhost::vhost_user::Backend::from_stream(ours));
        let channel = offering
            .backend()
            .channel
            .as_ref()
            .expect("the channel the frontend handed over");
        channel.set_shmem_flag(true);
        let _sent_without_reply = channel
            .shmem_unmap(&VhostUserMMap::default())
            .expect("a request on the channel");
        let mut request = [0; 4];
        theirs
            .read_exact(&mut request)
            .expect("the request arrives at the end the frontend kept");
        assert_eq!(
            u32::from_le_bytes(request),
            u32::from(BackendReq::SHMEM_UNMAP)
        );
    }
}
