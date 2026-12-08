use std::collections::BTreeMap;
use std::fs::File;
use std::sync::Arc;

use vhost::vhost_user::message::{VhostUserInflight, VhostUserMemoryRegion, VhostUserShMemConfig};
use vhost::vhost_user::{Error, VhostUserProtocolFeatures};
use voidport_vhost::backend::{Address, Backend, Result, failed};
use voidport_vhost::device::PROTOCOL_FEATURES;
use voidport_vhost::inflight::Inflight;
use voidport_vhost::memory::{self, MemoryChange, RegionTable};
use voidport_vhost::queue::Features;

use super::dax::DaxShmem;
use super::guest::Mapped;
use super::ring::{Ring, Serving};
use crate::data::window_files::WindowFiles;

/// What the device offers beyond the common features: the backend channel,
/// on which a window map of a channel goes to the frontend.
const OFFERED: VhostUserProtocolFeatures = PROTOCOL_FEATURES
    .union(VhostUserProtocolFeatures::BACKEND_REQ)
    .union(VhostUserProtocolFeatures::BACKEND_SEND_FD)
    .union(VhostUserProtocolFeatures::SHMEM);

#[derive(Debug)]
pub(super) struct Device {
    serving: Serving,
    features: Features,
    protocol: VhostUserProtocolFeatures,
    mapped: Arc<Mapped>,
    region_table: RegionTable,
    in_flight: Option<Arc<Inflight>>,
    rings: BTreeMap<u8, Ring>,
    window: Arc<DaxShmem>,
    /// The files mapped into the windows, whose regions of guest memory are
    /// left unmapped ([`voidport_vhost::window_files`]).
    window_files: Arc<WindowFiles>,
}

impl Device {
    pub(super) fn new(
        serving: Serving,
        window: Arc<DaxShmem>,
        window_files: Arc<WindowFiles>,
    ) -> Self {
        Self {
            serving,
            features: Features::default(),
            protocol: VhostUserProtocolFeatures::empty(),
            mapped: Arc::default(),
            region_table: RegionTable::default(),
            in_flight: None,
            rings: BTreeMap::new(),
            window,
            window_files,
        }
    }

    pub(super) fn stop(&mut self) {
        let memory = self.mapped.get();
        for (index, ring) in &mut self.rings {
            if let Err(error) = ring.stop(&memory) {
                tracing::warn!(index, %error, "a queue stopped with chains in flight");
            }
        }
        self.rings.clear();
        self.window.detach();
    }

    fn ring(&mut self, index: u8) -> &mut Ring {
        self.rings.entry(index).or_default()
    }

    /// The guest memory as a region added or removed left it.
    fn replace_memory(&self, change: MemoryChange) {
        if let MemoryChange::Mapped(memory) = change {
            self.mapped.replace(memory);
        }
    }
}

impl Backend for Device {
    fn set_owner(&mut self) -> Result<()> {
        Ok(())
    }

    fn reset_owner(&mut self) -> Result<()> {
        self.stop();
        Ok(())
    }

    fn set_features(&mut self, features: u64) -> Result<()> {
        self.features = Features::acked(features);
        Ok(())
    }

    fn set_mem_table(&mut self, regions: &[VhostUserMemoryRegion], files: Vec<File>) -> Result<()> {
        let (memory, table) =
            memory::map(regions, files, self.window_files.as_ref()).map_err(failed)?;
        self.mapped.replace(memory);
        self.region_table = table;
        Ok(())
    }

    fn add_mem_region(&mut self, region: &VhostUserMemoryRegion, file: File) -> Result<()> {
        let added = memory::add_region(
            &self.mapped.get(),
            &mut self.region_table,
            region,
            file,
            self.window_files.as_ref(),
        )
        .map_err(failed)?;
        self.replace_memory(added);
        Ok(())
    }

    fn remove_mem_region(&mut self, region: &VhostUserMemoryRegion) -> Result<()> {
        let removed = memory::remove_region(&self.mapped.get(), &mut self.region_table, region)
            .map_err(failed)?;
        self.replace_memory(removed);
        Ok(())
    }

    fn set_vring_num(&mut self, index: u8, size: u16) -> Result<()> {
        self.ring(index).set_size(size);
        Ok(())
    }

    fn set_vring_addr(&mut self, index: u8, address: Address) -> Result<()> {
        let layout = address
            .layout(self.region_table.translations())
            .ok_or(Error::InvalidParam)?;
        self.ring(index).set_layout(layout);
        Ok(())
    }

    fn set_vring_base(&mut self, index: u8, base: u16) -> Result<()> {
        self.ring(index).set_base(base);
        Ok(())
    }

    fn get_vring_base(&mut self, index: u8) -> Result<u16> {
        let memory = self.mapped.get();
        self.ring(index).stop(&memory).map_err(failed)
    }

    fn set_vring_kick(&mut self, index: u8, kick: File) -> Result<()> {
        let (mapped, features) = (Arc::clone(&self.mapped), self.features);
        let record = self.in_flight.clone();
        let Self { rings, serving, .. } = self;
        let ring = rings.entry(index).or_default();
        let in_flight = record
            .zip(ring.size())
            .and_then(|(record, size)| record.slot(u32::from(index), size));
        ring.start(kick, &mapped, features, serving, in_flight)
            .map_err(failed)
    }

    fn set_vring_call(&mut self, index: u8, call: Option<File>) -> Result<()> {
        self.ring(index).set_call(call);
        Ok(())
    }

    fn set_vring_err(&mut self, index: u8, err: Option<File>) -> Result<()> {
        self.ring(index).set_err(err);
        Ok(())
    }

    fn set_vring_enable(&mut self, index: u8, enable: bool) -> Result<()> {
        self.ring(index).enable(enable);
        Ok(())
    }

    fn set_inflight_fd(&mut self, inflight: &VhostUserInflight, file: File) -> Result<()> {
        let record = Inflight::map(inflight, file).map_err(failed)?;
        self.in_flight = Some(Arc::new(record));
        Ok(())
    }

    fn protocol_features(&self) -> VhostUserProtocolFeatures {
        OFFERED
    }

    fn set_protocol_features(&mut self, features: u64) -> Result<()> {
        self.protocol = VhostUserProtocolFeatures::from_bits_truncate(features);
        Ok(())
    }

    /// The window belongs to the frontend, which sets its size itself: the
    /// device has no region of its own to report.
    fn get_shmem_config(&mut self) -> Result<VhostUserShMemConfig> {
        Ok(VhostUserShMemConfig::new(0, &[]))
    }

    fn set_backend_req_fd(&mut self, backend: vhost::vhost_user::Backend) {
        self.window.attach(backend, self.protocol);
    }
}
