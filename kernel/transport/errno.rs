// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::error::Error;

fn of(errno: u32) -> Error {
    Error::from_errno(-(errno as i32))
}

pub(crate) fn enotconn() -> Error {
    of(bindings::ENOTCONN)
}

pub fn econnreset() -> Error {
    of(bindings::ECONNRESET)
}

pub(crate) fn econnrefused() -> Error {
    of(bindings::ECONNREFUSED)
}

pub fn eproto() -> Error {
    of(bindings::EPROTO)
}

pub fn estale() -> Error {
    of(bindings::ESTALE)
}

pub fn enodata() -> Error {
    of(bindings::ENODATA)
}

pub fn enolck() -> Error {
    of(bindings::ENOLCK)
}

pub fn enametoolong() -> Error {
    of(bindings::ENAMETOOLONG)
}

pub(crate) fn eafnosupport() -> Error {
    of(bindings::EAFNOSUPPORT)
}

pub fn einprogress() -> Error {
    of(bindings::EINPROGRESS)
}

pub fn eopnotsupp() -> Error {
    of(bindings::EOPNOTSUPP)
}
