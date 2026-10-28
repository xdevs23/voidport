//! The syscalls take a path, not a descriptor, because the descriptor of a node
//! is `O_PATH`, which the `f*xattr` calls reject. The path is the
//! `/proc/self/fd` entry of the node, as in [`super::open::reopen`].
//!
//! The names a guest may touch are checked against [`voidport_rules::xattr`]
//! before a call reaches this layer.

use std::os::fd::BorrowedFd;

use rustix::io::Errno;

use super::open::proc_path;

/// # Errors
///
/// Returns the host errno, including `ENODATA` for an absent attribute. A
/// present empty value returns zero, not `ENODATA`.
pub fn size(fd: BorrowedFd<'_>, name: &[u8]) -> Result<usize, Errno> {
    rustix::fs::getxattr(proc_path(fd).as_str(), name, &mut [0u8; 0][..])
}

/// # Errors
///
/// Returns the host errno, including `EEXIST`/`ENODATA` for the create and
/// replace flags.
pub fn set(
    fd: BorrowedFd<'_>,
    name: &[u8],
    value: &[u8],
    flags: rustix::fs::XattrFlags,
) -> Result<(), Errno> {
    rustix::fs::setxattr(proc_path(fd).as_str(), name, value, flags)
}

/// # Errors
///
/// Returns the host errno.
pub fn remove(fd: BorrowedFd<'_>, name: &[u8]) -> Result<(), Errno> {
    rustix::fs::removexattr(proc_path(fd).as_str(), name)
}

/// # Errors
///
/// Returns the host errno: `ERANGE` for a value longer than `into`, and
/// `ENODATA` for a missing attribute.
pub fn get_into(fd: BorrowedFd<'_>, name: &[u8], into: &mut [u8]) -> Result<usize, Errno> {
    rustix::fs::getxattr(proc_path(fd).as_str(), name, into)
}

/// # Errors
///
/// Returns the host errno: `ERANGE` for a list longer than `into`.
pub fn list_into(fd: BorrowedFd<'_>, into: &mut [u8]) -> Result<usize, Errno> {
    rustix::fs::listxattr(proc_path(fd).as_str(), into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;
    use voidport_test_host::TempDir;

    fn value(fd: BorrowedFd<'_>, name: &[u8]) -> Result<Vec<u8>, Errno> {
        let mut value = [0u8; 16];
        let read = get_into(fd, name, &mut value)?;
        Ok(value[..read].to_vec())
    }

    fn names(fd: BorrowedFd<'_>) -> Vec<Vec<u8>> {
        let mut list = [0u8; 64];
        let listed = list_into(fd, &mut list).expect("listable");
        let mut names: Vec<Vec<u8>> = list[..listed]
            .split(|byte| *byte == 0)
            .filter(|name| !name.is_empty())
            .map(<[u8]>::to_vec)
            .collect();
        names.sort();
        names
    }

    #[test]
    fn values_round_trip_through_a_pinned_descriptor() {
        let scratch = TempDir::new("xattr");
        let file = scratch.write("file", b"x");
        let pinned = rustix::fs::openat(
            rustix::fs::CWD,
            &file,
            rustix::fs::OFlags::PATH,
            rustix::fs::Mode::empty(),
        )
        .expect("the file pins");
        let fd = pinned.as_fd();

        // Some filesystems (tmpfs before 6.6, for instance) refuse user
        // xattrs; the round trip is only meaningful where they are supported.
        let Ok(()) = set(fd, b"user.first", b"one", rustix::fs::XattrFlags::empty()) else {
            return;
        };
        set(fd, b"user.second", b"two", rustix::fs::XattrFlags::empty()).expect("settable");
        assert_eq!(value(fd, b"user.first").expect("readable"), b"one");
        assert_eq!(
            names(fd),
            vec![b"user.first".to_vec(), b"user.second".to_vec()]
        );

        remove(fd, b"user.first").expect("removable");
        assert_eq!(value(fd, b"user.first").expect_err("gone"), Errno::NODATA);
        assert_eq!(size(fd, b"user.first"), Err(Errno::NODATA));
        assert_eq!(size(fd, b"user.second"), Ok(3));
        set(fd, b"user.second", b"", rustix::fs::XattrFlags::empty()).expect("empty value");
        assert_eq!(size(fd, b"user.second"), Ok(0));
        assert_eq!(names(fd), vec![b"user.second".to_vec()]);
    }
}
