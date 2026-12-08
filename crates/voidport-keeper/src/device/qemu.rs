use std::fs::File;
use std::sync::Arc;

use vhost::VhostBackend as _;
use vhost::vhost_user::message::{
    VhostUserConfigFlags, VhostUserInflight, VhostUserMemoryRegion, VhostUserShMemConfig,
};
use vhost::vhost_user::{Error, VhostUserFrontend as _, VhostUserProtocolFeatures};
use vmm_sys_util::eventfd::{EFD_CLOEXEC, EventFd};
use voidport_vhost::backend::{Address, Backend, Result, failed, not_offered};
use voidport_vhost::device::PROTOCOL_FEATURES;
use voidport_vhost::eventfd;

use super::{Device, Forwarded, hand_window, window_files};
use crate::memory::Memory;
use crate::record::Record;
use crate::server::eventfd_of;

/// What a device with a configuration space offers QEMU: the space, and the
/// number of its queues.
const FS_CONFIG_OFFER: VhostUserProtocolFeatures =
    VhostUserProtocolFeatures::CONFIG.union(VhostUserProtocolFeatures::MQ);

/// What a device with a window offers QEMU: the region of the window, the
/// backend channel the maps of voidportd arrive on, and a reset that keeps
/// the owner, after which QEMU sends no map until the device runs again.
const WINDOW_OFFER: VhostUserProtocolFeatures = VhostUserProtocolFeatures::SHMEM
    .union(VhostUserProtocolFeatures::BACKEND_REQ)
    .union(VhostUserProtocolFeatures::BACKEND_SEND_FD)
    .union(VhostUserProtocolFeatures::RESET_DEVICE);

impl Device {
    /// The keeper forgets the ranges of the window, since QEMU emptied it,
    /// and voidportd stops its queues and drops its backend channel, which is
    /// handed to it again.
    fn reset(&mut self) {
        if let Some(window) = &self.window {
            window.reset();
        }
        let _forwarded = self.forward(|frontend| frontend.reset_owner());
        if self.owned {
            let _forwarded = self.forward(|frontend| frontend.set_owner());
        }
        self.reset_rings();
        let Some(server) = self.server.as_mut() else {
            return;
        };
        if let Err(error) = hand_window(self.window.as_mut(), server) {
            tracing::warn!(%error, "voidportd did not take the window channel again, the keeper ends its sessions on the device");
            self.lose();
        }
    }
}

impl Backend for Device {
    fn set_owner(&mut self) -> Result<()> {
        self.owned = true;
        let _forwarded = self.forward(|frontend| frontend.set_owner());
        Ok(())
    }

    fn reset_owner(&mut self) -> Result<()> {
        self.owned = false;
        self.reset();
        Ok(())
    }

    fn reset_device(&mut self) -> Result<()> {
        self.reset();
        Ok(())
    }

    fn protocol_features(&self) -> VhostUserProtocolFeatures {
        let mut offered = PROTOCOL_FEATURES;
        if self.fs_config.is_some() {
            offered |= FS_CONFIG_OFFER;
        }
        if self.window.is_some() {
            offered |= WINDOW_OFFER;
        }
        offered
    }

    fn set_protocol_features(&mut self, features: u64) -> Result<()> {
        self.protocol = features;
        Ok(())
    }

    fn get_config(
        &mut self,
        offset: u32,
        size: u32,
        _flags: VhostUserConfigFlags,
    ) -> Result<Vec<u8>> {
        self.fs_config
            .as_ref()
            .map_or_else(not_offered, |config| config.read(offset, size))
    }

    /// The queue of urgent requests and the request queues.
    fn get_queue_num(&mut self) -> Result<u64> {
        self.fs_config.as_ref().map_or_else(not_offered, |config| {
            Ok(1 + u64::from(config.request_queues().get()))
        })
    }

    fn get_shmem_config(&mut self) -> Result<VhostUserShMemConfig> {
        self.window.as_ref().map_or_else(not_offered, |window| {
            Ok(VhostUserShMemConfig::new(1, &[window.byte_len()]))
        })
    }

    fn set_backend_req_fd(&mut self, backend: vhost::vhost_user::Backend) {
        if let Some(window) = &self.window {
            window.attach(
                backend,
                VhostUserProtocolFeatures::from_bits_truncate(self.protocol),
            );
        }
    }

    fn set_features(&mut self, features: u64) -> Result<()> {
        self.features = Some(features);
        let _forwarded = self.forward(|frontend| frontend.set_features(features));
        Ok(())
    }

    fn set_mem_table(&mut self, regions: &[VhostUserMemoryRegion], files: Vec<File>) -> Result<()> {
        let memory =
            Memory::map(regions, files, window_files(self.window.as_ref())).map_err(failed)?;
        let handed = memory.regions();
        let previous = self.memory.replace(memory);
        if !handed.is_empty() {
            let _forwarded = self.forward(|frontend| frontend.set_mem_table(&handed));
            return Ok(());
        }
        // The vhost-user library refuses to send a table without regions, so
        // voidportd drops the regions it was handed one at a time.
        for region in previous.iter().flat_map(Memory::regions) {
            if !matches!(
                self.forward(|frontend| frontend.remove_mem_region(&region)),
                Forwarded::Replied(())
            ) {
                break;
            }
        }
        Ok(())
    }

    fn add_mem_region(&mut self, region: &VhostUserMemoryRegion, file: File) -> Result<()> {
        let added = self
            .memory
            .get_or_insert_with(Memory::default)
            .add(region, file, window_files(self.window.as_ref()))
            .map_err(failed)?;
        if let Some(handed) = added {
            let _forwarded = self.forward(|frontend| frontend.add_mem_region(&handed));
        }
        Ok(())
    }

    fn remove_mem_region(&mut self, region: &VhostUserMemoryRegion) -> Result<()> {
        let removed = self
            .memory
            .as_mut()
            .ok_or(Error::InvalidParam)?
            .remove(region)
            .map_err(failed)?;
        if let Some(removed) = removed {
            let _forwarded = self.forward(|frontend| frontend.remove_mem_region(&removed.info()));
        }
        Ok(())
    }

    fn set_vring_num(&mut self, index: u8, size: u16) -> Result<()> {
        self.ring(index).set_size(size);
        let _forwarded = self.forward(|frontend| frontend.set_vring_num(usize::from(index), size));
        Ok(())
    }

    fn set_vring_addr(&mut self, index: u8, address: Address) -> Result<()> {
        let Self { memory, rings, .. } = self;
        let memory = memory.as_ref().ok_or(Error::InvalidParam)?;
        let ring = rings.entry(index).or_default();
        if !ring.set_address(address, memory) {
            return Err(Error::InvalidParam);
        }
        if let Some(config) = ring.config() {
            let _forwarded =
                self.forward(|frontend| frontend.set_vring_addr(usize::from(index), &config));
        }
        Ok(())
    }

    fn set_vring_base(&mut self, index: u8, base: u16) -> Result<()> {
        self.ring(index).set_base(base);
        let _forwarded = self.forward(|frontend| frontend.set_vring_base(usize::from(index), base));
        Ok(())
    }

    fn get_vring_base(&mut self, index: u8) -> Result<u16> {
        if let Some(window) = &self.window {
            window.stop();
        }
        let stopped = self.forward(|frontend| frontend.get_vring_base(usize::from(index)));
        if let Forwarded::Replied(position) = stopped {
            // voidportd stopped the queue at that position, after it put back
            // every chain it had in flight, and accesses the queue no more.
            let ring = self.ring(index);
            ring.release(index);
            ring.set_base(u16::try_from(position).map_err(|_| Error::InvalidParam)?);
        }
        Ok(self.ring(index).stop())
    }

    fn set_vring_kick(&mut self, index: u8, kick: File) -> Result<()> {
        eventfd::read_without_blocking(&kick).map_err(Error::ReqHandlerError)?;
        let handed = eventfd_of(&kick).map_err(Error::ReqHandlerError)?;
        let connected = self.connected();
        if connected && let Some(size) = self.ring(index).size() {
            self.cover(index, size).map_err(failed)?;
        }
        let features = self.features();
        let Self { memory, rings, .. } = self;
        let memory = memory.as_ref().ok_or(Error::InvalidParam)?;
        let ring = rings.entry(index).or_default();
        if connected {
            ring.start_for_voidportd(kick, memory, features)
        } else {
            ring.start(kick, memory, features)
        }
        .map_err(failed)?;
        if connected && let Some(record) = &self.record {
            let record = Arc::clone(record.inflight());
            self.ring(index).track_in(&record);
        }
        let _forwarded =
            self.forward(|frontend| frontend.set_vring_kick(usize::from(index), &handed));
        if let Some(window) = &self.window {
            window.start();
        }
        Ok(())
    }

    fn set_vring_call(&mut self, index: u8, call: Option<File>) -> Result<()> {
        if self.connected() {
            // Without a descriptor nobody is to be signalled, which voidportd
            // learns from an eventfd nobody reads.
            let handed = match &call {
                Some(call) => eventfd_of(call),
                None => EventFd::new(EFD_CLOEXEC),
            }
            .map_err(Error::ReqHandlerError)?;
            let _forwarded =
                self.forward(|frontend| frontend.set_vring_call(usize::from(index), &handed));
        }
        self.ring(index).set_call(call);
        Ok(())
    }

    fn set_vring_err(&mut self, index: u8, err: Option<File>) -> Result<()> {
        if self.connected()
            && let Some(err) = &err
        {
            let handed = eventfd_of(err).map_err(Error::ReqHandlerError)?;
            let _forwarded =
                self.forward(|frontend| frontend.set_vring_err(usize::from(index), &handed));
        }
        self.ring(index).set_err(err);
        Ok(())
    }

    fn set_vring_enable(&mut self, index: u8, enable: bool) -> Result<()> {
        self.ring(index).set_enabled(enable);
        let _forwarded =
            self.forward(|frontend| frontend.set_vring_enable(usize::from(index), enable));
        Ok(())
    }

    fn get_inflight_fd(
        &mut self,
        description: &VhostUserInflight,
    ) -> Result<(VhostUserInflight, File)> {
        let record =
            Record::create(description.num_queues, description.queue_size).map_err(failed)?;
        let reply = (
            *record.description(),
            record.file().try_clone().map_err(Error::ReqHandlerError)?,
        );
        self.hand_record(record);
        Ok(reply)
    }

    fn set_inflight_fd(&mut self, description: &VhostUserInflight, file: File) -> Result<()> {
        let record = Record::map(description, file).map_err(failed)?;
        self.hand_record(record);
        Ok(())
    }
}
