// SPDX-License-Identifier: GPL-2.0

//! The virtio filesystem devices that speak the voidport protocol, and the
//! channels opened on them by the connections of a mount.
//!
//! The device owns the pages of a chain until it returns the chain. A chain has
//! a reference to every page it lists. The data of a write from kernel memory,
//! whose pages may have no count of references, is copied into pages allocated
//! for the chain. The close chain of a channel is made available once the
//! device has returned the hello of the channel, so the close never overtakes
//! the hello that opens the channel.
//!
//! The listen chains, which the device keeps until it has a notification, and
//! the reset chain go on the high-priority queue. The chains of requests go on
//! the request queues, so a listen chain never holds a descriptor a request
//! waits for. A device without a request queue has every chain on its
//! high-priority queue.

use core::mem::offset_of;
use core::num::NonZeroUsize;
use core::ptr::{null_mut, NonNull};
use core::sync::atomic::AtomicPtr;
use core::sync::atomic::Ordering::{Acquire, Release};

use kernel::bindings;
use kernel::error::to_result;
use kernel::prelude::*;
use kernel::sync::atomic::{Atomic, Relaxed};
use kernel::sync::{global_lock, Arc};
use kernel::types::Opaque;
use voidport_bindings as generated;
use voidport_proto::chain::{ChainId, ChainKind, ChannelNumber};

mod chain;
mod queue;
mod shm;
mod vdev;

pub use chain::{Chain, Reply, Returned};
pub use queue::Room;
pub use shm::{
    ChannelWindow, ExtentHolder, ExtentSpan, HolderRegistration, LentExtent, ShmWindow,
    WindowExtent,
};

use chain::Mailbox;
use queue::Queue;
use vdev::{config_u32, VirtioDevice};

/// What else, besides what is waited for, ends a wait on a device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    /// A signal, with `ERESTARTSYS`.
    Interruptible,
    /// Nothing but the removal of the device.
    Always,
}

/// How many bytes the configuration of a virtio filesystem device has for its
/// tag.
const TAG_LEN: usize = offset_of!(generated::virtio_fs_config, num_request_queues)
    - offset_of!(generated::virtio_fs_config, tag);

const TAG_PREFIX: &[u8] = b"voidport-";

/// The id of the shared memory region of a virtio filesystem device that is
/// its DAX window. The build fails if the id does not fit the parameter of
/// the transport.
const CACHE_SHMID: u8 = {
    assert!(generated::VIRTIO_FS_SHMCAP_ID_CACHE == 0);
    0
};

/// The tag of a virtio filesystem device, by which a mount selects the
/// device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tag {
    bytes: [u8; TAG_LEN],
    len: usize,
}

impl Tag {
    /// The tag `name`, which is not empty, contains no NUL and fits the
    /// configuration of a device.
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

    /// The bytes of the tag.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// The tag of the virtio filesystem device `vdev`, whose configuration
    /// pads it with NULs.
    fn of(vdev: &VirtioDevice) -> Result<Self> {
        let mut bytes = [0u8; TAG_LEN];
        const OFFSET: u32 = config_u32(offset_of!(generated::virtio_fs_config, tag));
        vdev.read_config(OFFSET, &mut bytes)?;
        let len = bytes.iter().position(|&byte| byte == 0).unwrap_or(TAG_LEN);
        Ok(Self { bytes, len })
    }

    /// Whether a device with this tag is one for this driver.
    pub fn is_voidport(&self) -> bool {
        self.as_bytes().starts_with(TAG_PREFIX)
    }
}

global_lock! {
    // SAFETY: `Driver::register` initializes the lock once, before it
    // registers the driver, whose callbacks are the only other users.
    unsafe(uninit) static DEVICES: Mutex<KVec<Arc<Device>>> = KVec::new();
}

/// The workqueue on which the queues of every device give returned chains
/// back. `Driver::register` allocates it before it registers the driver, and
/// the drop of the driver destroys it once the driver is unregistered.
static WORKQUEUE: AtomicPtr<bindings::workqueue_struct> = AtomicPtr::new(null_mut());

/// The table ends with an entry of zeros.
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

/// The `max_active` of a workqueue that selects the default of the kernel,
/// `WQ_DFL_ACTIVE`.
const DEFAULT_MAX_ACTIVE: c_int = 0;

/// The registration of the driver, which ends when it is dropped.
pub struct Driver(());

impl Driver {
    /// Registers the driver for `owner`, the module being loaded.
    ///
    /// # Safety
    ///
    /// Called once per module load.
    pub unsafe fn register(owner: *mut bindings::module) -> Result<Self> {
        // SAFETY: this runs once, before the driver can probe a device.
        unsafe { DEVICES.init() };
        // An unbound workqueue, with a rescuer thread that runs its work when
        // memory is too short to start a new worker.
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
        // Unregistering removed all devices but left the vector buffer
        // allocated, which kmemleak reports once the module unloads.
        drop(core::mem::take(&mut *DEVICES.lock()));
        // SAFETY: the removal reset every device, which ended the queue
        // callbacks, so nothing queues work on the workqueue any more.
        unsafe { bindings::destroy_workqueue(WORKQUEUE.swap(null_mut(), Acquire)) };
    }
}

/// Accepts a device whose tag is one for this driver, and declines any other
/// one, which the next driver for the device ID can then bind.
///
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

/// Runs in interrupt context. The work of the queue gives every returned chain
/// back to the channel it belongs to.
///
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
    // The virtio core numbers the queues in the order in which the driver
    // asked for them, which is the order of `queues`.
    let Some(queue) = device.queues.get(index as usize) else {
        return;
    };
    queue.schedule();
}

/// A virtio filesystem device of this driver.
pub(crate) struct Device {
    /// The device that the bus has bound to this driver, until it removes
    /// it.
    vdev: NonNull<VirtioDevice>,
    tag: Tag,
    /// The high-priority queue, then every request queue.
    queues: KVec<Arc<Queue>>,
    /// How many queues carry the chains of requests: the last ones of
    /// `queues`, which are the request queues, or the high-priority queue on a
    /// device that has no request queue. The count is never zero, so choosing
    /// a queue by the remainder of a division by it cannot divide by zero.
    request_queues: NonZeroUsize,
    /// The most descriptors one chain uses: the size of the smallest queue.
    longest: usize,
    /// Whether the queues add a chain as one indirect descriptor, which
    /// points to a table of the descriptors of the chain.
    indirect: bool,
    /// The number of the last channel opened on the device.
    channels: Atomic<u64>,
    /// Where the device returns the reset chain, which ends the channels
    /// that an earlier driver left open.
    reset: Arc<Mailbox>,
    /// The DAX window, on a device that has one.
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

    /// The device with `tag`, if the driver has one.
    pub(crate) fn find(tag: &Tag) -> Option<Arc<Self>> {
        DEVICES
            .lock()
            .iter()
            .find(|device| device.tag == *tag)
            .cloned()
    }

    /// Waits until the device has returned the reset chain: until then a
    /// hello may arrive on a channel that an earlier driver left open. A
    /// signal ends the wait.
    pub(crate) fn wait_reset(&self) -> Result {
        self.reset.wait_idle()
    }

    /// The DAX window of the device, which every mount on it shares, or
    /// `None` on a device without one.
    pub(crate) fn shm_window(&self) -> Option<Arc<ShmWindow>> {
        self.shm.clone()
    }

    /// Opens a channel with a number no channel of this driver had on the
    /// device.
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

    /// How many free descriptors of a queue a chain of `descriptors` needs:
    /// the one that points to its indirect table, on a device that uses
    /// indirect descriptors, and otherwise one for each descriptor of the
    /// chain.
    fn slots(&self, descriptors: usize) -> usize {
        if self.indirect {
            descriptors.min(1)
        } else {
            descriptors
        }
    }

    /// The queue of requests of the CPU of the current task.
    fn queue_here(&self) -> &Queue {
        self.request_queues_from_here().0
    }

    /// The queue of requests of the CPU of the current task, and every queue
    /// of requests from it on, in the order of the queues.
    fn request_queues_from_here(&self) -> (&Queue, impl Iterator<Item = &Queue>) {
        // SAFETY: reads the number of the CPU of the current task.
        let cpu = unsafe { bindings::raw_smp_processor_id() } as usize;
        let count = self.request_queues.get();
        let first = self.queues.len() - count;
        let at = move |step: usize| &*self.queues[first + (cpu + step) % count];
        (at(0), (0..count).map(at))
    }

    /// The queue of the listen chains and of the reset chain.
    fn high_priority(&self) -> &Queue {
        &self.queues[0]
    }

    /// Sets up `vdev`: its queues, the device of the driver, and the reset
    /// chain that ends the channels that an earlier driver left open.
    ///
    /// # Safety
    ///
    /// `vdev` is a device of this driver that the bus is probing.
    unsafe fn probe(vdev: &VirtioDevice) -> Result {
        let tag = Tag::of(vdev)?;
        const REQUESTS: u32 =
            config_u32(offset_of!(generated::virtio_fs_config, num_request_queues));
        let requests = vdev.read_config_le32(REQUESTS)?;
        // The high-priority queue comes before the request queues.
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

    /// Builds the device of the driver over the queues `vqs` of `vdev`,
    /// makes it ready, makes the reset chain available and publishes the
    /// device for dials. A device that fails after it was made ready is
    /// stopped, and the caller deletes the queues.
    ///
    /// # Safety
    ///
    /// `vqs` are the queues just found on `vdev`, which no one uses yet.
    unsafe fn start(vdev: &VirtioDevice, tag: Tag, vqs: &[*mut generated::virtqueue]) -> Result {
        // The high-priority queue comes before the request queues.
        let request_queues = vqs
            .len()
            .checked_sub(1)
            .and_then(NonZeroUsize::new)
            .or_else(|| NonZeroUsize::new(vqs.len()))
            .ok_or(EINVAL)?;
        let mut queues = KVec::with_capacity(vqs.len(), GFP_KERNEL)?;
        let mut longest = usize::MAX;
        for &vq in vqs {
            // SAFETY: the queue was found on the device.
            let size = unsafe { generated::virtqueue_get_vring_size(vq) } as usize;
            longest = longest.min(size);
            queues.push(Queue::new(vq)?, GFP_KERNEL)?;
        }
        let shm = vdev.shm_region(CACHE_SHMID).and_then(map_cache_window);
        let device = Arc::new(
            Device {
                vdev: NonNull::from(vdev),
                tag,
                queues,
                request_queues,
                longest,
                indirect: vdev.has_feature::<{ generated::VIRTIO_RING_F_INDIRECT_DESC }>(),
                channels: Atomic::new(0),
                reset: Mailbox::new(ChannelNumber(0), None)?,
                shm,
            },
            GFP_KERNEL,
        )?;
        // A reset belongs to no channel, and nothing looks for its number.
        let reset = Chain::new(ChainId(0), ChannelNumber(0), ChainKind::Reset, &[], 0)?;
        // The device is published once the reset chain is available, so no
        // dial finds it before.
        let mut devices = DEVICES.lock();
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
        // The room for the device was reserved above.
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

    /// Ends the use of the queues: no chain is made available on them any
    /// more, the reset ends the use of every chain by the device, and each
    /// chain goes back to the channel it belongs to.
    fn stop(&self) {
        self.retire_queues();
        self.reset_device();
    }

    /// Makes no chain available on the queues any more.
    fn retire_queues(&self) {
        for queue in &self.queues {
            queue.retire();
        }
    }

    /// Resets the device, which ends its use of every chain, and gives each
    /// chain back to the channel it belongs to.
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

    /// The window is revoked after the queues are retired and before the
    /// reset: every extent a mount mapped or pinned is zapped from every page
    /// table and given up, and the window is unmapped from kernel memory, so
    /// no mount reaches the memory of the device once the bus removed it.
    ///
    /// A map made available before the queues were retired may still be with
    /// the device, which returns its chain only at the reset, so the
    /// revocation drops its extent without waiting for it. The reset then
    /// returns the chain, and the map finds its mount revoked and its extent
    /// gone, and only gives up the extent, without touching the window. An
    /// unmap whose zaps already ended may wait behind such a map, so the
    /// revocation drops its extent without waiting too, and the unmap finds
    /// the extent gone once the reset lets it return.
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

/// The DAX window of a device mapped from `region`, or `None` when it cannot
/// be mapped, which leaves the mounts on the device without one.
fn map_cache_window(region: generated::virtio_shm_region) -> Option<Arc<ShmWindow>> {
    ShmWindow::map(&region)
        .inspect_err(|error| pr_warn!("failed to map virtio DAX window: {:?}\n", error))
        .ok()
}

/// One connection of a session on a device: chains of one channel number,
/// and where the device returns them.
pub struct Channel {
    device: Arc<Device>,
    number: ChannelNumber,
    mailbox: Arc<Mailbox>,
}

impl Channel {
    /// A frame chain of this channel that contains `frame`, with `reply_len`
    /// bytes of reply area.
    pub fn frame(&self, frame: &[u8], reply_len: usize) -> Result<Chain> {
        self.new_chain(ChainKind::Frame, frame, reply_len)
    }

    /// A listen chain of this channel, into which the device writes one
    /// notification of at most `reply_len` bytes.
    pub fn listen(&self, reply_len: usize) -> Result<Chain> {
        self.new_chain(ChainKind::Listen, &[], reply_len)
    }

    fn new_chain(&self, kind: ChainKind, frame: &[u8], reply_len: usize) -> Result<Chain> {
        let id = self.mailbox.next_id();
        Chain::new(id, self.number, kind, frame, reply_len)
    }

    /// How many parts of data a chain of this channel can list besides a
    /// frame of `frame_len` bytes and a reply area of `reply_len` bytes.
    /// `EIO` when not even those fit a chain of the device.
    pub fn data_room(&self, frame_len: usize, reply_len: usize) -> Result<usize> {
        let fixed = Chain::fixed_descriptors(frame_len, reply_len);
        self.device.longest.checked_sub(fixed).ok_or(EIO)
    }

    /// Room on the queue of this CPU for a frame chain of `descriptors`, once
    /// the queue has enough free descriptors for it, with the wait given by
    /// `wait`. `EIO` for more descriptors than a chain of the device can use,
    /// and `ENOTCONN` once the channel is shut, also during the wait.
    ///
    /// A queue of this CPU without room is not waited for while the queue of
    /// another CPU has room: the chain goes there, since the device returns
    /// each chain to its channel whatever queue carried it.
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

    /// Room on the high-priority queue for a listen chain of `descriptors`,
    /// as [`Channel::room`] describes.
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

    /// The DAX window of the device as this channel uses it, or `None` on a
    /// device without one.
    pub fn window(&self) -> Option<ChannelWindow> {
        self.mailbox.window()
    }

    /// The next chain of this channel that the device returned, with the
    /// wait for one given by `wait`. `None` once the channel is shut and the
    /// device has returned every chain of it.
    pub fn next(&self, wait: Wait) -> Result<Option<Returned>> {
        self.mailbox.next(wait)
    }

    /// Ends the channel: no chain is made available on it any more, every
    /// wait for room of a chain of it ends, and [`Channel::next`] returns
    /// `None` once the device has returned every chain of it. The close chain
    /// follows the hello of the channel.
    pub fn shut(&self) {
        let close = self.mailbox.shut();
        for queue in &self.device.queues {
            queue.wake();
        }
        let Some(close) = close else {
            return;
        };
        // A device being removed makes no chain available any more, and its
        // reset ends the channel.
        let queue = self.device.queue_here();
        let room = self.room_on(queue, ChainKind::Close, close.descriptors(), Wait::Always);
        if let Ok(room) = room {
            room.add_close(close);
        }
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        self.shut();
    }
}
