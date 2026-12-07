// SPDX-License-Identifier: GPL-2.0
//! Notification of changes of the network devices and the IPv4 addresses of
//! one network namespace.
//!
//! `kernel::` has no safe wrapper for either notifier chain, so the watch
//! registers its blocks through the C functions itself.

use core::mem::offset_of;

use kernel::alloc::AllocError;
use kernel::bindings;
use kernel::error::to_result;
use kernel::prelude::*;
use kernel::types::Opaque;
use voidport_bindings as generated;

use crate::socket::Network;

/// Why a network watch could not be made.
#[derive(Debug)]
pub enum WatchError {
    /// No memory for the watch.
    Allocation,
    /// The notifier chain of the network devices did not take the watch.
    Devices(Error),
    /// The notifier chain of the IPv4 addresses did not take the watch.
    Addresses(Error),
}

impl From<AllocError> for WatchError {
    fn from(_carries_nothing: AllocError) -> Self {
        Self::Allocation
    }
}

/// Calls `changed` on every change of a network device or an IPv4 address in
/// the namespace `network`, until it is dropped. `changed` may sleep, and
/// runs with the locks of the networking core held. Registering replays the
/// devices of the namespace, and dropping replays their removal, so `changed`
/// also runs within both.
pub struct NetworkWatch<'a, F: Fn() + Sync + 'static> {
    network: &'a Network,
    devices: Opaque<bindings::notifier_block>,
    addresses: Opaque<bindings::notifier_block>,
    changed: F,
}

impl<'a, F: Fn() + Sync + 'static> NetworkWatch<'a, F> {
    /// Registers the watch at a fixed address.
    pub(crate) fn new(network: &'a Network, changed: F) -> impl PinInit<Self, WatchError> {
        let watch = Self {
            network,
            devices: block(devices_changed::<F>),
            addresses: block(addresses_changed::<F>),
            changed,
        };
        let net = network.as_ptr().cast::<generated::net>();
        let register = move |slot: *mut Self| -> core::result::Result<(), WatchError> {
            // SAFETY: the initializer hands a slot that is valid for writes.
            unsafe { slot.write(watch) };
            // SAFETY: the slot was just written.
            let (devices, addresses) = unsafe { ((*slot).devices.get(), (*slot).addresses.get()) };
            // SAFETY: the blocks are at a fixed address, and their callbacks
            // use the watch there until the drop of the watch, or the failure
            // below, unregisters them. The namespace is live while the watch
            // borrows its reference.
            let registered =
                to_result(unsafe { generated::register_netdevice_notifier_net(net, devices) })
                    .map_err(WatchError::Devices)
                    .and_then(|()| {
                        // SAFETY: as above.
                        let registered =
                            to_result(unsafe { generated::register_inetaddr_notifier(addresses) })
                                .map_err(WatchError::Addresses);
                        if registered.is_err() {
                            // SAFETY: registered above. Unregistering waits
                            // for its callbacks, so none runs once the slot is
                            // given up.
                            let _registered_so_it_succeeds = unsafe {
                                generated::unregister_netdevice_notifier_net(net, devices)
                            };
                        }
                        registered
                    });
            if registered.is_err() {
                // SAFETY: written above, no block is registered, and the slot
                // is given up uninitialized.
                unsafe { core::ptr::drop_in_place(&raw mut (*slot).changed) };
            }
            registered
        };
        // SAFETY: `register` initializes the slot when it succeeds, and when
        // it fails, nothing is registered and nothing needs dropping.
        unsafe { pin_init::pin_init_from_closure(register) }
    }
}

impl<F: Fn() + Sync + 'static> Drop for NetworkWatch<'_, F> {
    fn drop(&mut self) {
        // SAFETY: a watch exists only once both blocks are registered.
        // Unregistering waits for the callbacks of a block, so none runs once
        // `changed` is dropped after this.
        let _registered_so_it_succeeds =
            unsafe { generated::unregister_inetaddr_notifier(self.addresses.get()) };
        // SAFETY: as above, and the namespace is live while the watch borrows
        // its reference.
        let _registered_so_it_succeeds = unsafe {
            generated::unregister_netdevice_notifier_net(
                self.network.as_ptr().cast(),
                self.devices.get(),
            )
        };
    }
}

type Callback = unsafe extern "C" fn(*mut bindings::notifier_block, c_ulong, *mut c_void) -> c_int;

fn block(callback: Callback) -> Opaque<bindings::notifier_block> {
    Opaque::new(bindings::notifier_block {
        notifier_call: Some(callback),
        ..pin_init::zeroed()
    })
}

/// The watch whose block is at `offset` within it.
///
/// # Safety
///
/// `block` is a registered block of a [`NetworkWatch<F>`] at `offset`.
unsafe fn watch_of<'a, F: Fn() + Sync + 'static>(
    block: *mut bindings::notifier_block,
    offset: usize,
) -> &'a NetworkWatch<'a, F> {
    // SAFETY: per the caller's contract, the watch contains the block at
    // `offset` and is alive while the block is registered.
    unsafe { &*block.byte_sub(offset).cast::<NetworkWatch<'a, F>>() }
}

/// # Safety
///
/// The netdevice chain of the namespace of a watch calls it with the
/// `devices` block of that watch.
unsafe extern "C" fn devices_changed<F: Fn() + Sync + 'static>(
    block: *mut bindings::notifier_block,
    _event: c_ulong,
    _device: *mut c_void,
) -> c_int {
    // SAFETY: per this function's contract.
    let watch = unsafe { watch_of::<F>(block, offset_of!(NetworkWatch<'static, F>, devices)) };
    (watch.changed)();
    bindings::NOTIFY_DONE as c_int
}

/// The inetaddr chain reports the addresses of every namespace, so the
/// callback passes on only those of the namespace of the watch.
///
/// # Safety
///
/// The inetaddr chain calls it with the `addresses` block of a watch and the
/// `struct in_ifaddr` it reports.
unsafe extern "C" fn addresses_changed<F: Fn() + Sync + 'static>(
    block: *mut bindings::notifier_block,
    _event: c_ulong,
    address: *mut c_void,
) -> c_int {
    // SAFETY: per this function's contract.
    let watch = unsafe { watch_of::<F>(block, offset_of!(NetworkWatch<'static, F>, addresses)) };
    // SAFETY: per this function's contract.
    if unsafe { in_namespace(address.cast_const().cast(), watch.network) } {
        (watch.changed)();
    }
    bindings::NOTIFY_DONE as c_int
}

/// Whether the device that has `address` is in `network`.
///
/// The label of an address is the name of its device, followed by `:` and an
/// alias where it has one. A name is unique within a namespace and contains no
/// `:`, so the device of that name in `network` is the device of the address
/// only when the device is in `network`.
///
/// # Safety
///
/// `address` points to the `struct in_ifaddr` that the inetaddr chain
/// reports, within that report.
unsafe fn in_namespace(address: *const generated::in_ifaddr, network: &Network) -> bool {
    // SAFETY: per the caller's contract, the address and its `in_device` are
    // live within the report.
    let (device, mut name) = unsafe { ((*(*address).ifa_dev).dev, (*address).ifa_label) };
    if let Some(alias) = name.iter_mut().find(|byte| **byte == ALIAS_SEPARATOR) {
        *alias = 0;
    }
    let _read = kernel::sync::rcu::read_lock();
    // SAFETY: the namespace is live while the watch borrows its reference,
    // the label ends with a NUL within its array, and the RCU read lock is
    // held for the lookup, whose result is only compared.
    let named = unsafe { generated::dev_get_by_name_rcu(network.as_ptr().cast(), name.as_ptr()) };
    named == device
}

const ALIAS_SEPARATOR: c_char = b':' as c_char;
