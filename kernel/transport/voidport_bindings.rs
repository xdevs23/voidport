// SPDX-License-Identifier: GPL-2.0

#![no_std]

use kernel::bindings::*;
use pin_init::{MaybeZeroable, Zeroable};

include!(env!("VOIDPORT_TRANSPORT_BINDINGS"));
