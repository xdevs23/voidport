// SPDX-License-Identifier: GPL-2.0

use core::cmp::Ordering;
use core::mem::offset_of;
use core::num::NonZeroUsize;
use core::ptr::NonNull;

use kernel::bindings;
use kernel::error::to_result;
use kernel::page::PAGE_SIZE;
use kernel::prelude::*;
use kernel::rbtree::{RBTree, RBTreeNodeReservation};
use kernel::revocable::Revocable;
use kernel::sync::atomic::{Atomic, Relaxed};
use kernel::sync::{global_lock, Arc};
use kernel::types::Opaque;
use voidport_bindings as generated;
use voidport_proto::chain::{ChainId, ChainKind, ChannelNumber};
use voidport_proto::frame::FRAME_HEADER_LEN;

mod chain;
mod queue;
mod shm;
mod vdev;

pub use chain::{Chain, DirectOutcome, DirectReturn, Next, Reply, Returned};
pub use queue::Room;
pub use shm::{
    ChannelWindow, ExtentHolder, ExtentSpan, HolderRegistration, LentExtent, ShmWindow,
    WindowExtent,
};

use chain::Mailbox;
use queue::Queue;
use vdev::{config_u32, VirtioDevice};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    Interruptible,
    Always,
}

const TAG_LEN: usize = offset_of!(generated::virtio_fs_config, num_request_queues)
    - offset_of!(generated::virtio_fs_config, tag);

const TAG_PREFIX: &[u8] = b"voidport-";

const CACHE_SHMID: u8 = {
    assert!(generated::VIRTIO_FS_SHMCAP_ID_CACHE == 0);
    0
};

#[derive(Clone, Copy, Debug)]
pub struct Tag {
    bytes: [u8; TAG_LEN],
    len: usize,
}

impl PartialEq for Tag {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for Tag {}

impl PartialOrd for Tag {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Tag {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl Tag {
    pub fn new(name: &[u8]) -> Result<Self> {
        if name.is_empty() || name.len() > TAG_LEN || name.contains(&0) {
            return Err(EINVAL);
        }
        let mut bytes = [0u8; TAG_LEN];
        bytes[..name.len()].copy_from_slice(name);
        Ok(Self {
            bytes,
            len: name.len(),
        })
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    fn of(vdev: &VirtioDevice) -> Result<Self> {
        let mut bytes = [0u8; TAG_LEN];
        const OFFSET: u32 = config_u32(offset_of!(generated::virtio_fs_config, tag));
        vdev.read_config(OFFSET, &mut bytes)?;
        let len = bytes.iter().position(|&byte| byte == 0).unwrap_or(TAG_LEN);
        bytes[len..].fill(0);
        Ok(Self { bytes, len })
    }

    pub fn is_voidport(&self) -> bool {
        self.as_bytes().starts_with(TAG_PREFIX)
    }
}

pub(super) struct OwnedWorkqueue(NonNull<bindings::workqueue_struct>);

// SAFETY: kernel workqueues are thread-safe to enqueue onto and destroy once
// the last `Arc<OwnedWorkqueue>` drops after all devices are removed.
unsafe impl Send for OwnedWorkqueue {}
// SAFETY: as above.
unsafe impl Sync for OwnedWorkqueue {}

impl OwnedWorkqueue {
    fn new() -> Result<Arc<Self>> {
        let tag = crate::alloc_tag::alloc_tag!(c"Driver::register");
        // SAFETY: allocates a workqueue, or returns null.
        let workqueue = crate::alloc_tag::alloc_hooks(tag, || unsafe {
            bindings::alloc_workqueue_noprof(
                c"voidport".as_ptr().cast(),
                bindings::wq_flags_WQ_UNBOUND | bindings::wq_flags_WQ_MEM_RECLAIM,
                DEFAULT_MAX_ACTIVE,
            )
        });
        let workqueue = NonNull::new(workqueue).ok_or(ENOMEM)?;
        Ok(Arc::new(Self(workqueue), GFP_KERNEL)?)
    }

    pub(super) fn queue(&self) -> &kernel::workqueue::Queue {
        // SAFETY: `self.0` is a live workqueue owned by `OwnedWorkqueue` for
        // at least as long as `&self`.
        unsafe { kernel::workqueue::Queue::from_raw(self.0.as_ptr()) }
    }
}

impl Drop for OwnedWorkqueue {
    fn drop(&mut self) {
        // SAFETY: `self.0` was returned by `alloc_workqueue_noprof`, and
        // `OwnedWorkqueue` drops only after the driver unregistered and every
        // queue flushed and dropped its reference.
        unsafe { bindings::destroy_workqueue(self.0.as_ptr()) };
    }
}

struct ActiveRegistry {
    workqueue: Arc<OwnedWorkqueue>,
    devices: RBTree<Tag, Arc<Device>>,
}

global_lock! {
    // SAFETY: `Driver::register` initializes the lock once, before it
    // registers the driver, whose callbacks are the only other users.
    unsafe(uninit) static REGISTRY: Mutex<Option<ActiveRegistry>> = None;
}

static ID_TABLE: [generated::virtio_device_id; 2] = [
    generated::virtio_device_id {
        device: generated::VIRTIO_ID_FS,
        vendor: generated::VIRTIO_DEV_ANY_ID,
    },
    generated::virtio_device_id {
        device: 0,
        vendor: 0,
    },
];

struct Record(Opaque<generated::virtio_driver>);

// SAFETY: the fields are set before registration. Afterwards only the driver
// core changes the bookkeeping of the record, under its own locks.
unsafe impl Sync for Record {}

static RECORD: Record = Record(Opaque::new(generated::virtio_driver {
    driver: bindings::device_driver {
        name: c"voidport".as_ptr().cast(),
        ..pin_init::zeroed()
    },
    id_table: ID_TABLE.as_ptr(),
    validate: Some(validate),
    probe: Some(probe),
    remove: Some(remove),
    ..pin_init::zeroed()
}));

const DEFAULT_MAX_ACTIVE: c_int = 0;

pub struct Driver {
    workqueue: Option<Arc<OwnedWorkqueue>>,
}

impl Driver {
    /// # Safety
    ///
    /// Called once per module load.
    pub unsafe fn register(owner: *mut bindings::module) -> Result<Self> {
        // SAFETY: this runs once, before the driver can probe a device.
        unsafe { REGISTRY.init() };
        let workqueue = OwnedWorkqueue::new()?;
        *REGISTRY.lock() = Some(ActiveRegistry {
            workqueue: workqueue.clone(),
            devices: RBTree::new(),
        });
        // SAFETY: the record is complete and lives as long as the module,
        // which unregisters it before it goes.
        let registered =
            to_result(unsafe { generated::__register_virtio_driver(RECORD.0.get(), owner) });
        if registered.is_err() {
            drop(REGISTRY.lock().take());
        }
        registered.map(|()| Self {
            workqueue: Some(workqueue),
        })
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        // SAFETY: the driver is registered. Unregistering it removes every
        // device it has.
        unsafe { generated::unregister_virtio_driver(RECORD.0.get()) };
        let drained = REGISTRY.lock().take();
        drop(drained);
        drop(self.workqueue.take());
    }
}

/// # Safety
///
/// `vdev` is a device of the ID table that the bus offers this driver.
unsafe extern "C" fn validate(vdev: *mut generated::virtio_device) -> c_int {
    // SAFETY: the bus passes a device it offers this driver.
    let tag = unsafe { VirtioDevice::new(vdev) }.and_then(Tag::of);
    match tag {
        Ok(tag) if tag.is_voidport() => 0,
        Ok(_) => ENODEV.to_errno(),
        Err(error) => error.to_errno(),
    }
}

/// # Safety
///
/// `vdev` is a device that `validate` accepted, which the bus is probing.
unsafe extern "C" fn probe(vdev: *mut generated::virtio_device) -> c_int {
    let workqueue = match REGISTRY.lock().as_ref() {
        Some(registry) => registry.workqueue.clone(),
        None => return ENODEV.to_errno(),
    };
    // SAFETY: the bus passes a device that it is probing.
    let probed = unsafe { VirtioDevice::new(vdev) }.and_then(|vdev| {
        // SAFETY: as above.
        unsafe { Device::probe(vdev, &workqueue) }
    });
    match probed {
        Ok(()) => 0,
        Err(error) => error.to_errno(),
    }
}

/// # Safety
///
/// `vdev` is a device this driver probed, which the bus removes.
unsafe extern "C" fn remove(vdev: *mut generated::virtio_device) {
    let removed = {
        let mut registry = REGISTRY.lock();
        // SAFETY: `vdev` is bound to this driver, so `driver_data` holds the
        // `Device` registered in `REGISTRY` by `start`.
        let ptr = unsafe { VirtioDevice::from_raw(vdev) }
            .driver_data()
            .cast::<Device>()
            .cast_const();
        if ptr.is_null() {
            None
        } else {
            // SAFETY: `REGISTRY` is locked and owns an `Arc<Device>` for every
            // bound device until `remove` below.
            let tag = unsafe { (*ptr).tag };
            registry
                .as_mut()
                .and_then(|active| active.devices.remove(&tag))
        }
    };
    if let Some(device) = removed {
        device.shutdown();
    }
}

/// # Safety
///
/// `vq` is a queue of a device of this driver.
unsafe extern "C" fn returned(vq: *mut generated::virtqueue) {
    // SAFETY: the virtio core passes a queue of a device of this driver.
    let (vdev, index) = unsafe { ((*vq).vdev, (*vq).index) };
    // SAFETY: as above, so `vdev` is a device that `probe` accepted.
    let device = unsafe { VirtioDevice::from_raw(vdev) }
        .driver_data()
        .cast::<Device>()
        .cast_const();
    if device.is_null() {
        return;
    }
    // SAFETY: the driver data of the device points to its `Device` from
    // before the device is ready until after the reset that ends the
    // callbacks, and the driver has a reference to the `Device` for that
    // time.
    let device = unsafe { &*device };
    let Some(queue) = device.queues.get(index as usize) else {
        return;
    };
    queue.schedule();
}

pub(super) struct BoundDevice {
    vdev: NonNull<VirtioDevice>,
    pub(super) vqs: KVec<*mut generated::virtqueue>,
}

// SAFETY: `vdev` and `vqs` are accessed only through virtio core operations
// synchronized by driver locks and revoked before the bus unbinds the device.
unsafe impl Send for BoundDevice {}
// SAFETY: as above.
unsafe impl Sync for BoundDevice {}

impl Drop for BoundDevice {
    fn drop(&mut self) {
        // SAFETY: `BoundDevice` is constructed only after `find_vqs` succeeds,
        // and dropped either on probe failure before `ready()` or via
        // `Revocable::revoke` in `Device::shutdown` after all queues have been
        // retired and drained and the device has been reset.
        unsafe { self.vdev.as_ref().del_vqs() };
    }
}

#[pin_data]
pub(crate) struct Device {
    tag: Tag,
    queues: KVec<Arc<Queue>>,
    request_queues: NonZeroUsize,
    request_capacity: NonZeroUsize,
    longest: usize,
    indirect: bool,
    channels: Atomic<u64>,
    reset: Arc<Mailbox>,
    shm: Option<Arc<ShmWindow>>,
    #[pin]
    vdev: Revocable<BoundDevice>,
}

fn slots_for(indirect: bool, descriptors: usize) -> usize {
    if indirect {
        descriptors.min(1)
    } else {
        descriptors
    }
}

fn request_capacity(request_slots: usize, request_queues: NonZeroUsize, indirect: bool) -> usize {
    let per_frame = slots_for(
        indirect,
        Chain::fixed_descriptors(FRAME_HEADER_LEN, FRAME_HEADER_LEN),
    );
    let per_close = slots_for(indirect, Chain::fixed_descriptors(0, 0));
    let reserve = request_queues.get().saturating_mul(per_close);
    request_slots
        .saturating_sub(reserve)
        .checked_div(per_frame)
        .unwrap_or(0)
}

impl Device {
    pub(crate) fn find(tag: &Tag) -> Option<Arc<Self>> {
        REGISTRY.lock().as_ref()?.devices.get(tag).cloned()
    }

    pub(crate) fn wait_reset(&self) -> Result {
        self.reset.wait_idle()
    }

    pub(crate) fn shm_window(&self) -> Option<Arc<ShmWindow>> {
        self.shm.clone()
    }

    pub(crate) fn open(self: &Arc<Self>) -> Result<Channel> {
        let number = ChannelNumber(self.channels.fetch_add(1, Relaxed) + 1);
        let channel = Channel {
            device: self.clone(),
            number,
            mailbox: Mailbox::new(number, self.shm.clone())?,
        };
        let close = channel.new_chain(ChainKind::Close, &[], 0)?;
        channel.mailbox.keep_close(close);
        Ok(channel)
    }

    pub(crate) fn request_queue_capacity(&self) -> usize {
        self.request_capacity.get()
    }

    fn slots(&self, descriptors: usize) -> usize {
        slots_for(self.indirect, descriptors)
    }

    fn request_queues_from_here(&self) -> (&Queue, impl Iterator<Item = &Queue>) {
        // SAFETY: reads the number of the CPU of the current task.
        let cpu = unsafe { bindings::raw_smp_processor_id() } as usize;
        let count = self.request_queues.get();
        let first = self.queues.len() - count;
        let at = move |step: usize| &*self.queues[first + (cpu + step) % count];
        (at(0), (0..count).map(at))
    }

    fn high_priority(&self) -> &Queue {
        &self.queues[0]
    }

    /// # Safety
    ///
    /// `vdev` is a device of this driver that the bus is probing.
    unsafe fn probe(vdev: &VirtioDevice, workqueue: &Arc<OwnedWorkqueue>) -> Result {
        let tag = Tag::of(vdev)?;
        const REQUESTS: u32 =
            config_u32(offset_of!(generated::virtio_fs_config, num_request_queues));
        let requests = vdev.read_config_le32(REQUESTS)?;
        let count = usize::try_from(requests)
            .ok()
            .and_then(|requests| requests.checked_add(1))
            .ok_or(EINVAL)?;
        let mut vqs = KVec::from_elem(core::ptr::null_mut(), count, GFP_KERNEL)?;
        let mut info = KVec::with_capacity(count, GFP_KERNEL)?;
        for _ in 0..count {
            info.push(
                generated::virtqueue_info {
                    name: c"voidport".as_ptr().cast(),
                    callback: Some(returned),
                    ctx: false,
                },
                GFP_KERNEL,
            )?;
        }
        // SAFETY: the bus is probing the device, as the caller promises.
        unsafe { vdev.find_vqs(&mut vqs, &mut info) }?;
        let bound = BoundDevice {
            vdev: NonNull::from(vdev),
            vqs,
        };
        // SAFETY: the queues were just found on the device.
        unsafe { Self::start(bound, tag, workqueue) }
    }

    /// # Safety
    ///
    /// `bound` holds the queues just found on the device, which no one uses yet.
    unsafe fn start(bound: BoundDevice, tag: Tag, workqueue: &Arc<OwnedWorkqueue>) -> Result {
        let request_queues = bound
            .vqs
            .len()
            .checked_sub(1)
            .and_then(NonZeroUsize::new)
            .or_else(|| NonZeroUsize::new(bound.vqs.len()))
            .ok_or(EINVAL)?;
        let first_request = bound.vqs.len() - request_queues.get();
        let mut queues = KVec::with_capacity(bound.vqs.len(), GFP_KERNEL)?;
        let mut longest = usize::MAX;
        let mut request_slots = 0usize;
        for (index, &vq) in bound.vqs.iter().enumerate() {
            // SAFETY: the queue was found on the device.
            let size = unsafe { generated::virtqueue_get_vring_size(vq) } as usize;
            longest = longest.min(size);
            if index >= first_request {
                request_slots = request_slots.saturating_add(size);
            }
            queues.push(Queue::new(vq, workqueue.clone())?, GFP_KERNEL)?;
        }
        // SAFETY: `bound.vdev` is the live device being probed.
        let indirect = unsafe { bound.vdev.as_ref() }
            .has_feature::<{ generated::VIRTIO_RING_F_INDIRECT_DESC }>();
        let request_capacity =
            NonZeroUsize::new(request_capacity(request_slots, request_queues, indirect))
                .ok_or(EINVAL)?;
        if longest < Chain::fixed_descriptors(0, 0) {
            return Err(EINVAL);
        }
        // SAFETY: `bound.vdev` is the live device being probed.
        let shm = unsafe { bound.vdev.as_ref() }
            .shm_region(CACHE_SHMID)
            .and_then(map_cache_window);
        let reset_mailbox = Mailbox::new(ChannelNumber(0), None)?;
        let device = Arc::pin_init(
            pin_init!(Device {
                tag,
                queues,
                request_queues,
                request_capacity,
                longest,
                indirect,
                channels: Atomic::new(0),
                reset: reset_mailbox,
                shm,
                vdev <- Revocable::new(bound),
            }),
            GFP_KERNEL,
        )?;
        let reset = Chain::new(ChainId(0), ChannelNumber(0), ChainKind::Reset, &[], 0, None)?;
        let reservation = RBTreeNodeReservation::new(GFP_KERNEL)?;
        let mut registry = REGISTRY.lock();
        let Some(active) = registry.as_mut() else {
            return Err(ENODEV);
        };
        if active.devices.get(&tag).is_some() {
            return Err(EEXIST);
        }
        {
            let Some(bound) = device.vdev.try_access() else {
                return Err(ENODEV);
            };
            // SAFETY: the device is not ready, so no callback runs yet, and
            // `bound` keeps `vdev` live. From here on, every path shuts down
            // the device before it drops `device`, clearing `driver_data` after
            // the reset that ends the callbacks.
            unsafe {
                bound
                    .vdev
                    .as_ref()
                    .set_driver_data(core::ptr::from_ref::<Device>(&device).cast_mut().cast());
                bound.vdev.as_ref().ready();
            }
        }
        let added = device
            .high_priority()
            .room(
                &device.reset,
                ChainKind::Reset,
                device.slots(reset.descriptors()),
                Wait::Always,
            )
            .and_then(|room| room.make_available(reset));
        if let Err(error) = added {
            drop(registry);
            drop(reservation);
            device.shutdown();
            return Err(error);
        }
        let replaced = active.devices.insert(reservation.into_node(tag, device));
        drop(registry);
        drop(replaced);
        Ok(())
    }

    fn shutdown(&self) {
        if self.vdev.try_access().is_none() {
            return;
        }
        for queue in &self.queues {
            queue.retire();
        }
        if let Some(window) = &self.shm {
            window.revoke();
        }
        let Some(vdev) = self.vdev.try_access().map(|bound| bound.vdev) else {
            return;
        };
        // SAFETY: `virtio_reset_device` may sleep, so the RCU guard from
        // `try_access` cannot be held across it. Only `shutdown` revokes
        // `self.vdev` below, so `vdev` stays bound and live during reset.
        unsafe { vdev.as_ref().reset() };
        if let Some(bound) = self.vdev.try_access() {
            // SAFETY: the reset ended every queue callback and `bound` keeps
            // `vdev` live while clearing `driver_data`.
            unsafe { bound.vdev.as_ref().set_driver_data(core::ptr::null_mut()) };
        }
        for (index, queue) in self.queues.iter().enumerate() {
            // SAFETY: `queue.retire()` has returned, the device is reset so
            // no callback runs, and `self.vdev` stays live until revoked below.
            unsafe { queue.give_back_all(&self.vdev, index) };
        }
        if !self.vdev.revoke() {
            pr_warn!("virtio device was already revoked\n");
        }
    }
}

fn map_cache_window(region: generated::virtio_shm_region) -> Option<Arc<ShmWindow>> {
    ShmWindow::map(&region)
        .inspect_err(|error| pr_warn!("failed to map virtio DAX window: {:?}\n", error))
        .ok()
}

pub struct Channel {
    device: Arc<Device>,
    number: ChannelNumber,
    mailbox: Arc<Mailbox>,
}

impl Channel {
    pub fn frame(&self, frame: &[u8], reply_len: usize) -> Result<Chain> {
        self.new_chain(ChainKind::Frame, frame, reply_len)
    }

    pub fn listen(&self, reply_len: usize) -> Result<Chain> {
        self.new_chain(ChainKind::Listen, &[], reply_len)
    }

    fn new_chain(&self, kind: ChainKind, frame: &[u8], reply_len: usize) -> Result<Chain> {
        let (id, spare) = self.mailbox.next_chain(kind);
        Chain::new(id, self.number, kind, frame, reply_len, spare)
    }

    pub fn set_direct(&self, direct: Arc<dyn DirectReturn>) {
        self.mailbox.set_direct(direct);
    }

    pub fn data_room(&self, frame_len: usize, reply_len: usize) -> Result<usize> {
        let fixed = Chain::fixed_descriptors(frame_len, reply_len);
        self.device.longest.checked_sub(fixed).ok_or(EIO)
    }

    pub fn data_room_bytes(&self, frame_len: usize, reply_len: usize) -> Result<usize> {
        self.data_room(frame_len, reply_len)
            .map(|pages| pages.saturating_mul(PAGE_SIZE))
    }

    pub fn room(&self, descriptors: usize, wait: Wait) -> Result<Room<'_>> {
        if descriptors > self.device.longest {
            return Err(EIO);
        }
        let slots = self.device.slots(descriptors);
        let (here, queues) = self.device.request_queues_from_here();
        for queue in queues {
            if let Some(room) = queue.free_room(&self.mailbox, ChainKind::Frame, slots, wait)? {
                return Ok(room);
            }
        }
        here.room(&self.mailbox, ChainKind::Frame, slots, wait)
    }

    pub fn listen_room(&self, descriptors: usize, wait: Wait) -> Result<Room<'_>> {
        self.room_on(
            self.device.high_priority(),
            ChainKind::Listen,
            descriptors,
            wait,
        )
    }

    fn room_on<'a>(
        &'a self,
        queue: &'a Queue,
        kind: ChainKind,
        descriptors: usize,
        wait: Wait,
    ) -> Result<Room<'a>> {
        if descriptors > self.device.longest {
            return Err(EIO);
        }
        queue.room(&self.mailbox, kind, self.device.slots(descriptors), wait)
    }

    pub fn request_queue_capacity(&self) -> usize {
        self.device.request_queue_capacity()
    }

    pub fn window(&self) -> Option<ChannelWindow> {
        self.mailbox.window()
    }

    pub fn next(&self, wait: Wait) -> Result<Next> {
        self.mailbox.next(wait)
    }

    pub fn shut(&self) {
        let close = self.mailbox.shut();
        for queue in &self.device.queues {
            queue.wake();
        }
        let Some(mut close) = close else {
            return;
        };
        let (here, queues) = self.device.request_queues_from_here();
        for queue in queues {
            let Some(remaining) = queue.try_enqueue_close(&self.mailbox, close) else {
                return;
            };
            close = remaining;
        }
        here.enqueue_close(&self.mailbox, close);
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        self.shut();
    }
}
