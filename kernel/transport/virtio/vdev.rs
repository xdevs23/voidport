// SPDX-License-Identifier: GPL-2.0
//! The record of a virtio device and the operations its transport provides,
//! as the inline functions of `linux/virtio_config.h` use them.

use core::ptr::null_mut;

use kernel::bindings;
use kernel::error::to_result;
use kernel::prelude::*;
use kernel::task::might_sleep;
use kernel::types::Opaque;
use voidport_bindings as generated;

/// `value`, an offset into the configuration of a device or a length of a
/// field of it, in the type of the parameters of the virtio core. The build
/// fails where a constant does not fit.
pub(super) const fn config_u32(value: usize) -> c_uint {
    assert!(value <= c_uint::MAX as usize);
    value as c_uint
}

/// The sizes of the fields that the driver reads from the configuration of a
/// device.
const BYTE: c_uint = config_u32(size_of::<u8>());
const LE32: c_uint = config_u32(size_of::<u32>());

/// The operations of the transport that the driver calls, each of which
/// every transport sets.
#[derive(Clone, Copy)]
struct Operations {
    get: unsafe extern "C" fn(*mut generated::virtio_device, c_uint, *mut c_void, c_uint),
    get_status: unsafe extern "C" fn(*mut generated::virtio_device) -> u8,
    set_status: unsafe extern "C" fn(*mut generated::virtio_device, u8),
    find_vqs: unsafe extern "C" fn(
        *mut generated::virtio_device,
        c_uint,
        *mut *mut generated::virtqueue,
        *mut generated::virtqueue_info,
        *mut generated::irq_affinity,
    ) -> c_int,
    del_vqs: unsafe extern "C" fn(*mut generated::virtio_device),
}

impl Operations {
    /// The operations of `config`, or `None` when the transport left one of
    /// them unset.
    fn of(config: &generated::virtio_config_ops) -> Option<Self> {
        Some(Self {
            get: config.get?,
            get_status: config.get_status?,
            set_status: config.set_status?,
            find_vqs: config.find_vqs?,
            del_vqs: config.del_vqs?,
        })
    }
}

/// A virtio device that the bus offers this driver or has bound to it.
///
/// # Invariants
///
/// The record is live, and its transport has set every one of the
/// `Operations`.
#[repr(transparent)]
pub(super) struct VirtioDevice(Opaque<generated::virtio_device>);

impl VirtioDevice {
    /// The device `vdev`, or ENODEV when its transport lacks an operation
    /// that the driver calls.
    ///
    /// # Safety
    ///
    /// `vdev` is a device that the bus offers this driver or has bound to
    /// it, for as long as `'a`.
    pub(super) unsafe fn new<'a>(vdev: *mut generated::virtio_device) -> Result<&'a Self> {
        // SAFETY: the record is live for `'a`, as the caller ensures, and so
        // is the table of operations set by its transport.
        let config = unsafe { &*(*vdev).config };
        Operations::of(config).ok_or(ENODEV)?;
        // SAFETY: as above, and the check above makes the type invariant
        // true.
        Ok(unsafe { Self::from_raw(vdev) })
    }

    /// # Safety
    ///
    /// `vdev` is a device that `new` accepted, which the bus has bound to
    /// this driver for as long as `'a`.
    pub(super) unsafe fn from_raw<'a>(vdev: *mut generated::virtio_device) -> &'a Self {
        // SAFETY: `Self` is a transparent wrapper of the record, which is
        // live for `'a`, as the caller ensures.
        unsafe { &*vdev.cast() }
    }

    pub(super) fn as_raw(&self) -> *mut generated::virtio_device {
        self.0.get()
    }

    fn config(&self) -> &generated::virtio_config_ops {
        // SAFETY: the record is live, by the type invariant, and so is the
        // table of operations, which the transport provides for as long as
        // the device exists.
        unsafe { &*(*self.as_raw()).config }
    }

    fn ops(&self) -> Operations {
        let ops = Operations::of(self.config());
        // SAFETY: the transport has set every operation, by the type
        // invariant.
        unsafe { ops.unwrap_unchecked() }
    }

    fn generation(&self) -> u32 {
        self.config().generation.map_or(0, |generation| {
            // SAFETY: the device is live, by the type invariant.
            unsafe { generation(self.as_raw()) }
        })
    }

    /// Fills `bytes` from the configuration of the device, from `offset` on,
    /// one byte at a time, and reads again while the configuration changes.
    pub(super) fn read_config(&self, offset: u32, bytes: &mut [u8]) -> Result {
        let len = u32::try_from(bytes.len()).map_err(|_| EINVAL)?;
        let _end = offset.checked_add(len).ok_or(EINVAL)?;
        let get = self.ops().get;
        might_sleep();
        let mut generation = self.generation();
        loop {
            let read = generation;
            for (byte, at) in bytes.iter_mut().zip(offset..) {
                // SAFETY: the device is live, by the type invariant, and
                // `byte` has room for the one byte read.
                unsafe { get(self.as_raw(), at, core::ptr::from_mut(byte).cast(), BYTE) };
            }
            generation = self.generation();
            if generation == read {
                return Ok(());
            }
        }
    }

    /// The little-endian 32-bit field at `offset` of the configuration of the
    /// device, read in one access.
    pub(super) fn read_config_le32(&self, offset: u32) -> Result<u32> {
        let get = self.ops().get;
        let mut bytes = [0u8; size_of::<u32>()];
        might_sleep();
        // SAFETY: the device is live, by the type invariant, and `bytes` has
        // room for the field.
        unsafe { get(self.as_raw(), offset, bytes.as_mut_ptr().cast(), LE32) };
        Ok(u32::from_le_bytes(bytes))
    }

    /// Whether the device and the driver negotiated the feature `BIT`.
    pub(super) fn has_feature<const BIT: u32>(&self) -> bool {
        const { assert!(BIT < generated::VIRTIO_FEATURES_BITS) };
        if BIT < generated::VIRTIO_TRANSPORT_F_START {
            // SAFETY: the device is live, by the type invariant.
            unsafe { generated::virtio_check_driver_offered_feature(self.as_raw(), BIT) };
        }
        // SAFETY: the device is live, by the type invariant, and the bus
        // negotiated the features before it offered the device.
        let features = unsafe { (*self.as_raw()).__bindgen_anon_1.features_array.as_ref() };
        features[(BIT / u64::BITS) as usize] & (1 << (BIT % u64::BITS)) != 0
    }

    /// The shared memory region `id` of the device, or `None` when its
    /// transport has no shared memory regions or the device has no region
    /// `id`.
    pub(super) fn shm_region(&self, id: u8) -> Option<generated::virtio_shm_region> {
        let get_shm_region = self.config().get_shm_region?;
        let mut region = generated::virtio_shm_region { addr: 0, len: 0 };
        // SAFETY: the device is live, by the type invariant, and `region` is
        // a record the transport fills.
        unsafe { get_shm_region(self.as_raw(), &mut region, id) }.then_some(region)
    }

    /// Finds a queue for each entry of `info`, and stores it in the same
    /// entry of `vqs`.
    ///
    /// # Safety
    ///
    /// The bus is probing the device, which has no queues yet.
    pub(super) unsafe fn find_vqs(
        &self,
        vqs: &mut [*mut generated::virtqueue],
        info: &mut [generated::virtqueue_info],
    ) -> Result {
        if vqs.len() != info.len() {
            return Err(EINVAL);
        }
        let count = c_uint::try_from(vqs.len()).map_err(|_| EINVAL)?;
        let find_vqs = self.ops().find_vqs;
        // SAFETY: the bus is probing the device, as the caller ensures, and
        // both arrays have `count` entries.
        to_result(unsafe {
            find_vqs(
                self.as_raw(),
                count,
                vqs.as_mut_ptr(),
                info.as_mut_ptr(),
                null_mut(),
            )
        })
    }

    /// Tells the device that the driver is ready, after which the queue
    /// callbacks run.
    ///
    /// # Safety
    ///
    /// The queue callbacks find everything they use.
    pub(super) unsafe fn ready(&self) {
        const DRIVER_OK: u8 = generated::VIRTIO_CONFIG_S_DRIVER_OK as u8;
        let ops = self.ops();
        // SAFETY: the device is live, by the type invariant.
        let status = unsafe { (ops.get_status)(self.as_raw()) };
        // SAFETY: a warning needs no context.
        unsafe { bindings::WARN_ON(status & DRIVER_OK != 0) };
        // SAFETY: the device is live, by the type invariant, and the queue
        // callbacks find everything they use, as the caller ensures.
        unsafe { (ops.set_status)(self.as_raw(), status | DRIVER_OK) };
    }

    /// Resets the device, which ends its use of every queue and every queue
    /// callback.
    ///
    /// # Safety
    ///
    /// The bus has bound the device to this driver.
    pub(super) unsafe fn reset(&self) {
        // SAFETY: the device is live, by the type invariant, and bound to
        // this driver, as the caller ensures.
        unsafe { generated::virtio_reset_device(self.as_raw()) };
    }

    /// Points the record of the device at the data of the driver for it.
    ///
    /// # Safety
    ///
    /// No queue callback of the device runs.
    pub(super) unsafe fn set_driver_data(&self, data: *mut c_void) {
        // SAFETY: the device is live, by the type invariant, and no callback
        // reads the pointer while it changes, as the caller ensures.
        unsafe { (*self.as_raw()).priv_ = data };
    }

    /// The data of the driver for the device.
    pub(super) fn driver_data(&self) -> *mut c_void {
        // SAFETY: the device is live, by the type invariant, and the pointer
        // changes only while no queue callback runs.
        unsafe { (*self.as_raw()).priv_ }
    }

    /// Deletes the queues of the device.
    ///
    /// # Safety
    ///
    /// The device uses no queue any more, and no task does either.
    pub(super) unsafe fn del_vqs(&self) {
        // SAFETY: the device is live, by the type invariant, and nothing uses
        // its queues, as the caller ensures.
        unsafe { (self.ops().del_vqs)(self.as_raw()) };
    }
}
