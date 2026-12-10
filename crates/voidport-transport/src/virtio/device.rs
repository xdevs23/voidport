// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;
use std::fs::File;
use std::sync::Arc;

use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot};
use vhost::vhost_user::message::{
    VhostTransferStateDirection, VhostTransferStatePhase, VhostUserConfigFlags, VhostUserInflight,
    VhostUserLog, VhostUserMemoryRegion, VhostUserShMemConfig, VhostUserSharedMsg,
    VhostUserSingleMemoryRegion, VhostUserVringAddrFlags, VhostUserVringState,
};
use vhost::vhost_user::{
    Error, GpuBackend, VhostUserBackendReqHandler, VhostUserBackendReqHandlerMut,
    VhostUserProtocolFeatures,
};
use voidport_vhost::backend::{Address, Backend, Handler, Result, failed};
use voidport_vhost::device::PROTOCOL_FEATURES;
use voidport_vhost::inflight::Inflight;
use voidport_vhost::memory::{self, MemoryChange, RegionTable};
use voidport_vhost::queue::Features;
use voidport_vhost::window_files::WindowFiles;

use super::dax::DaxShmemBackend;
use super::guest::MappedWriter;
use super::ring::{Ring, Serving};

pub const BASE_PROTOCOL_FEATURES: VhostUserProtocolFeatures = PROTOCOL_FEATURES
    .union(VhostUserProtocolFeatures::BACKEND_REQ)
    .union(VhostUserProtocolFeatures::BACKEND_SEND_FD)
    .union(VhostUserProtocolFeatures::RESET_DEVICE);

pub struct Device {
    serving: Serving,
    features: Features,
    protocol: VhostUserProtocolFeatures,
    mapped: MappedWriter,
    region_table: RegionTable,
    in_flight: Option<Arc<Inflight>>,
    rings: BTreeMap<u8, Ring>,
    dax: DaxShmemBackend,
    dax_window_len: u64,
    window_files: Arc<dyn WindowFiles + Send + Sync>,
}

impl std::fmt::Debug for Device {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Device")
            .field("features", &self.features)
            .field("protocol", &self.protocol)
            .field("rings", &self.rings.len())
            .field("dax_window_len", &self.dax_window_len)
            .finish_non_exhaustive()
    }
}

impl Device {
    #[must_use]
    pub fn new(
        serving: Serving,
        dax: DaxShmemBackend,
        window_files: Arc<dyn WindowFiles + Send + Sync>,
        dax_window_len: u64,
    ) -> Self {
        Self {
            serving,
            features: Features::default(),
            protocol: VhostUserProtocolFeatures::empty(),
            mapped: MappedWriter::new(),
            region_table: RegionTable::default(),
            in_flight: None,
            rings: BTreeMap::new(),
            dax,
            dax_window_len,
            window_files,
        }
    }

    pub fn reset_all(&mut self, detach_backend: bool) {
        let memory = self.mapped.get();
        let runtime = self.serving.runtime.clone();
        let rings = std::mem::take(&mut self.rings);
        let dax = self.dax.clone();
        let channels = self.serving.channels.clone();
        run_blocking_on(&runtime, async move {
            for (index, mut ring) in rings {
                if let Err(error) = ring.stop(Arc::clone(&memory)).await {
                    tracing::warn!(index, %error, "virtqueue stopped with chains in flight");
                }
            }
            channels.reset().await;
            if detach_backend {
                dax.detach().await;
            }
        });
        self.features = Features::default();
        self.in_flight = None;
        self.region_table = RegionTable::default();
        self.mapped.clear();
        if detach_backend {
            self.protocol = VhostUserProtocolFeatures::empty();
        }
    }

    fn ring(&mut self, index: u8) -> &mut Ring {
        self.rings.entry(index).or_default()
    }

    fn replace_memory(&mut self, change: MemoryChange) {
        if let MemoryChange::Mapped(memory) = change {
            self.mapped.replace(memory);
        }
    }
}

fn run_blocking_on<F: std::future::Future>(runtime: &Handle, fut: F) -> F::Output {
    if Handle::try_current().is_ok() {
        tokio::task::block_in_place(|| runtime.block_on(fut))
    } else {
        runtime.block_on(fut)
    }
}

impl Backend for Device {
    fn set_owner(&mut self) -> Result<()> {
        Ok(())
    }

    fn reset_owner(&mut self) -> Result<()> {
        self.reset_all(true);
        Ok(())
    }

    fn reset_device(&mut self) -> Result<()> {
        self.reset_all(false);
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
        let current = self.mapped.get();
        let added = memory::add_region(
            &current,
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
        let current = self.mapped.get();
        let removed =
            memory::remove_region(&current, &mut self.region_table, region).map_err(failed)?;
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
        let runtime = self.serving.runtime.clone();
        let ring = self.ring(index);
        run_blocking_on(&runtime, ring.stop(memory)).map_err(failed)
    }

    fn set_vring_kick(&mut self, index: u8, kick: File) -> Result<()> {
        let mapped = self.mapped.reader();
        let features = self.features;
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
        if self.dax_window_len > 0 {
            BASE_PROTOCOL_FEATURES | VhostUserProtocolFeatures::SHMEM
        } else {
            BASE_PROTOCOL_FEATURES
        }
    }

    fn set_protocol_features(&mut self, features: u64) -> Result<()> {
        self.protocol = VhostUserProtocolFeatures::from_bits_truncate(features);
        Ok(())
    }

    fn get_shmem_config(&mut self) -> Result<VhostUserShMemConfig> {
        if self.dax_window_len > 0 {
            Ok(VhostUserShMemConfig::new(1, &[self.dax_window_len]))
        } else {
            Ok(VhostUserShMemConfig::new(0, &[]))
        }
    }

    fn set_backend_req_fd(&mut self, backend: vhost::vhost_user::Backend) {
        self.dax.attach(backend, self.protocol);
    }
}

type DeviceTask = Box<dyn FnOnce(&mut Handler<Device>) + Send>;

pub(crate) struct DeviceProxy {
    tx: mpsc::UnboundedSender<DeviceTask>,
}

impl DeviceProxy {
    pub(crate) fn spawn(
        mut handler: Handler<Device>,
        runtime: &Handle,
    ) -> (Arc<Self>, tokio::task::JoinHandle<()>) {
        let (tx, mut rx) = mpsc::unbounded_channel::<DeviceTask>();
        let join = runtime.spawn_blocking(move || {
            while let Some(task) = rx.blocking_recv() {
                task(&mut handler);
            }
            handler.backend().reset_all(true);
        });
        (Arc::new(Self { tx }), join)
    }

    fn call<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Handler<Device>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(Box::new(move |handler| {
                if reply_tx.send(f(handler)).is_err() {
                    tracing::trace!("vhost-user proxy caller dropped before reply");
                }
            }))
            .map_err(|_| Error::BackendInternalError)?;
        reply_rx
            .blocking_recv()
            .unwrap_or(Err(Error::BackendInternalError))
    }

    pub(crate) fn shutdown(&self) {
        if let Err(error) = self.call(|handler| {
            handler.backend().reset_all(true);
            Ok(())
        }) {
            tracing::debug!(%error, "vhost-user device already stopped");
        }
    }
}

macro_rules! proxy_methods {
    ($(fn $name:ident(&self $(, $arg:ident: $ty:ty)*) -> Result<$ret:ty>;)*) => {
        $(
            fn $name(&self $(, $arg: $ty)*) -> Result<$ret> {
                self.call(move |h| h.$name($($arg),*))
            }
        )*
    };
    (ref; $(fn $name:ident(&self, $first:ident: &$first_ty:ty $(, $arg:ident: $ty:ty)*) -> Result<$ret:ty>;)*) => {
        $(
            fn $name(&self, $first: &$first_ty $(, $arg: $ty)*) -> Result<$ret> {
                let copy = *$first;
                self.call(move |h| h.$name(&copy $(, $arg)*))
            }
        )*
    };
}

impl VhostUserBackendReqHandler for DeviceProxy {
    proxy_methods! {
        fn set_owner(&self) -> Result<()>;
        fn reset_owner(&self) -> Result<()>;
        fn reset_device(&self) -> Result<()>;
        fn get_features(&self) -> Result<u64>;
        fn set_features(&self, features: u64) -> Result<()>;
        fn set_vring_num(&self, index: u32, num: u32) -> Result<()>;
        fn set_vring_addr(
            &self,
            index: u32,
            flags: VhostUserVringAddrFlags,
            descriptor: u64,
            used: u64,
            available: u64,
            log: u64
        ) -> Result<()>;
        fn set_vring_base(&self, index: u32, base: u32) -> Result<()>;
        fn get_vring_base(&self, index: u32) -> Result<VhostUserVringState>;
        fn set_vring_kick(&self, index: u8, fd: Option<File>) -> Result<()>;
        fn set_vring_call(&self, index: u8, fd: Option<File>) -> Result<()>;
        fn set_vring_err(&self, index: u8, fd: Option<File>) -> Result<()>;
        fn get_protocol_features(&self) -> Result<VhostUserProtocolFeatures>;
        fn set_protocol_features(&self, features: u64) -> Result<()>;
        fn get_queue_num(&self) -> Result<u64>;
        fn set_vring_enable(&self, index: u32, enable: bool) -> Result<()>;
        fn get_config(&self, offset: u32, size: u32, flags: VhostUserConfigFlags) -> Result<Vec<u8>>;
        fn set_gpu_socket(&self, gpu_backend: GpuBackend) -> Result<()>;
        fn get_shared_object(&self, uuid: VhostUserSharedMsg) -> Result<File>;
        fn get_max_mem_slots(&self) -> Result<u64>;
        fn set_device_state_fd(
            &self,
            direction: VhostTransferStateDirection,
            phase: VhostTransferStatePhase,
            fd: File
        ) -> Result<Option<File>>;
        fn check_device_state(&self) -> Result<()>;
        fn get_shmem_config(&self) -> Result<VhostUserShMemConfig>;
    }

    fn set_mem_table(&self, ctx: &[VhostUserMemoryRegion], files: Vec<File>) -> Result<()> {
        let regions = ctx.to_vec();
        self.call(move |h| h.set_mem_table(&regions, files))
    }

    fn set_config(&self, offset: u32, buf: &[u8], flags: VhostUserConfigFlags) -> Result<()> {
        let data = buf.to_vec();
        self.call(move |h| h.set_config(offset, &data, flags))
    }

    fn set_backend_req_fd(&self, backend: vhost::vhost_user::Backend) {
        if let Err(error) = self.call(move |h| {
            h.set_backend_req_fd(backend);
            Ok(())
        }) {
            tracing::warn!(%error, "failed to attach vhost-user backend request channel");
        }
    }

    proxy_methods! {
        ref;
        fn get_inflight_fd(&self, inflight: &VhostUserInflight) -> Result<(VhostUserInflight, File)>;
        fn set_inflight_fd(&self, inflight: &VhostUserInflight, file: File) -> Result<()>;
        fn add_mem_region(&self, region: &VhostUserSingleMemoryRegion, fd: File) -> Result<()>;
        fn remove_mem_region(&self, region: &VhostUserSingleMemoryRegion) -> Result<()>;
        fn set_log_base(&self, log: &VhostUserLog, file: File) -> Result<()>;
    }
}
