// SPDX-License-Identifier: GPL-2.0

use core::mem::offset_of;
use core::num::NonZeroUsize;
use core::ptr::{null_mut, NonNull};
use core::sync::atomic::AtomicPtr;
use core::sync::atomic::Ordering::{Acquire, Release};

use kernel::bindings;
use kernel::error::to_result;
use kernel::page::PAGE_SIZE;
use kernel::prelude::*;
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tag {
    bytes: [u8; TAG_LEN],
    len: usize,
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
        Ok(Self { bytes, len })
    }

    pub fn is_voidport(&self) -> bool {
        self.as_bytes().starts_with(TAG_PREFIX)
    }
}

global_lock! {
    // SAFETY: `Driver::register` initializes the lock once, before it
    // registers the driver, whose callbacks are the only other users.
    unsafe(uninit) static DEVICES: Mutex<KVec<Arc<Device>>> = KVec::new();
}

static WORKQUEUE: AtomicPtr<bindings::workqueue_struct> = AtomicPtr::new(null_mut());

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

pub struct Driver(());

impl Driver {
    /// # Safety
    ///
    /// Called once per module load.
    pub unsafe fn register(owner: *mut bindings::module) -> Result<Self> {
        // SAFETY: this runs once, before the driver can probe a device.
        unsafe { DEVICES.init() };
        let tag = crate::alloc_tag::alloc_tag!(c"Driver::register");
        // SAFETY: allocates a workqueue, or returns null.
        let workqueue = crate::alloc_tag::alloc_hooks(tag, || unsafe {
            bindings::alloc_workqueue_noprof(
                c"voidport".as_ptr().cast(),
                bindings::wq_flags_WQ_UNBOUND | bindings::wq_flags_WQ_MEM_RECLAIM,
                DEFAULT_MAX_ACTIVE,
            )
        });
        if workqueue.is_null() {
            return Err(ENOMEM);
        }
        WORKQUEUE.store(workqueue, Release);
        // SAFETY: the record is complete and lives as long as the module,
        // which unregisters it before it goes.
        let registered =
            to_result(unsafe { generated::__register_virtio_driver(RECORD.0.get(), owner) });
        if registered.is_err() {
            // SAFETY: the driver has no device, so nothing queues work on the
            // workqueue.
            unsafe { bindings::destroy_workqueue(WORKQUEUE.swap(null_mut(), Acquire)) };
        }
        registered.map(|()| Self(()))
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        // SAFETY: the driver is registered. Unregistering it removes every
        // device it has.
        unsafe { generated::unregister_virtio_driver(RECORD.0.get()) };
        drop(core::mem::take(&mut *DEVICES.lock()));
        // SAFETY: the removal reset every device, which ended the queue
        // callbacks, so nothing queues work on the workqueue any more.
        unsafe { bindings::destroy_workqueue(WORKQUEUE.swap(null_mut(), Acquire)) };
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
    // SAFETY: the bus passes a device that it is probing.
    let probed = unsafe { VirtioDevice::new(vdev) }.and_then(|vdev| {
        // SAFETY: as above.
        unsafe { Device::probe(vdev) }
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
        let mut devices = DEVICES.lock();
        let index = devices
            .iter()
            .position(|device| device.vdev.as_ptr().cast() == vdev);
        index.and_then(|index| devices.remove(index).ok())
    };
    if let Some(device) = removed {
        device.remove();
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

pub(crate) struct Device {
    vdev: NonNull<VirtioDevice>,
    tag: Tag,
    queues: KVec<Arc<Queue>>,
    request_queues: NonZeroUsize,
    request_slots: usize,
    longest: usize,
    indirect: bool,
    channels: Atomic<u64>,
    reset: Arc<Mailbox>,
    shm: Option<Arc<ShmWindow>>,
}

// SAFETY: the device record is used only through the virtio core, which
// locks what it changes, and each queue is used under the lock of the queue.
unsafe impl Send for Device {}
// SAFETY: as above.
unsafe impl Sync for Device {}

impl Device {
    /// # Safety
    ///
    /// The bus has not removed the device yet.
    unsafe fn vdev(&self) -> &VirtioDevice {
        // SAFETY: the device is live until the bus removes it, as the caller
        // ensures.
        unsafe { self.vdev.as_ref() }
    }

    pub(crate) fn find(tag: &Tag) -> Option<Arc<Self>> {
        DEVICES
            .lock()
            .iter()
            .find(|device| device.tag == *tag)
            .cloned()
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

    pub(crate) fn request_queue_slots(&self) -> usize {
        self.request_slots
    }

    pub(crate) fn request_queue_capacity(&self) -> usize {
        let per_frame = self.slots(Chain::fixed_descriptors(FRAME_HEADER_LEN, FRAME_HEADER_LEN));
        let per_close = self.slots(Chain::fixed_descriptors(0, 0));
        let reserve = self.request_queues.get().saturating_mul(per_close);
        self.request_queue_slots()
            .saturating_sub(reserve)
            .checked_div(per_frame)
            .unwrap_or(0)
            .max(1)
    }

    fn slots(&self, descriptors: usize) -> usize {
        if self.indirect {
            descriptors.min(1)
        } else {
            descriptors
        }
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
    unsafe fn probe(vdev: &VirtioDevice) -> Result {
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
        // SAFETY: the queues were just found on the device.
        let started = unsafe { Self::start(vdev, tag, &vqs) };
        if started.is_err() {
            // SAFETY: nothing of the device has used the queues.
            unsafe { vdev.del_vqs() };
        }
        started
    }

    /// # Safety
    ///
    /// `vqs` are the queues just found on `vdev`, which no one uses yet.
    unsafe fn start(vdev: &VirtioDevice, tag: Tag, vqs: &[*mut generated::virtqueue]) -> Result {
        let request_queues = vqs
            .len()
            .checked_sub(1)
            .and_then(NonZeroUsize::new)
            .or_else(|| NonZeroUsize::new(vqs.len()))
            .ok_or(EINVAL)?;
        let first_request = vqs.len() - request_queues.get();
        let mut queues = KVec::with_capacity(vqs.len(), GFP_KERNEL)?;
        let mut longest = usize::MAX;
        let mut request_slots = 0usize;
        for (index, &vq) in vqs.iter().enumerate() {
            // SAFETY: the queue was found on the device.
            let size = unsafe { generated::virtqueue_get_vring_size(vq) } as usize;
            longest = longest.min(size);
            if index >= first_request {
                request_slots = request_slots.saturating_add(size);
            }
            queues.push(Queue::new(vq)?, GFP_KERNEL)?;
        }
        let shm = vdev.shm_region(CACHE_SHMID).and_then(map_cache_window);
        let device = Arc::new(
            Device {
                vdev: NonNull::from(vdev),
                tag,
                queues,
                request_queues,
                request_slots,
                longest,
                indirect: vdev.has_feature::<{ generated::VIRTIO_RING_F_INDIRECT_DESC }>(),
                channels: Atomic::new(0),
                reset: Mailbox::new(ChannelNumber(0), None)?,
                shm,
            },
            GFP_KERNEL,
        )?;
        let reset = Chain::new(ChainId(0), ChannelNumber(0), ChainKind::Reset, &[], 0, None)?;
        let mut devices = DEVICES.lock();
        if devices.iter().any(|existing| existing.tag == tag) {
            return Err(EEXIST);
        }
        devices.reserve(1, GFP_KERNEL)?;
        // SAFETY: the device is not ready, so no callback runs yet. From here
        // on, every path stops the device before it drops `device`, and the
        // stop clears the driver data after the reset that ends the
        // callbacks.
        unsafe { vdev.set_driver_data(core::ptr::from_ref::<Device>(&device).cast_mut().cast()) };
        // SAFETY: the queues are set up and the callbacks find them.
        unsafe { vdev.ready() };
        let added = device
            .high_priority()
            .room(
                &device.reset,
                ChainKind::Reset,
                device.slots(reset.descriptors()),
                Wait::Always,
            )
            .and_then(|room| room.make_available(reset));
        let published = added.and_then(|()| {
            devices
                .push_within_capacity(device.clone())
                .map_err(|_| ENOMEM)
        });
        if published.is_err() {
            drop(devices);
            device.stop();
        }
        published
    }

    fn stop(&self) {
        self.retire_queues();
        self.reset_device();
    }

    fn retire_queues(&self) {
        for queue in &self.queues {
            queue.retire();
        }
    }

    fn reset_device(&self) {
        // SAFETY: the device is bound to this driver until it is removed. The
        // reset ends the callbacks, so none reads the driver data after it is
        // cleared.
        unsafe {
            self.vdev().reset();
            self.vdev().set_driver_data(core::ptr::null_mut());
        }
        for queue in &self.queues {
            queue.give_back_all();
        }
    }

    fn remove(&self) {
        self.retire_queues();
        if let Some(window) = &self.shm {
            window.revoke();
        }
        self.reset_device();
        // SAFETY: the device is bound to this driver until it is removed. It
        // uses no chain any more, and no task uses a queue that is retired.
        unsafe { self.vdev().del_vqs() };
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
