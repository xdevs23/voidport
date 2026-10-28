//! A failed bind of the holder as it crosses the pair, so `listener-add`
//! fails with the same text that a bind in the serving process itself would
//! give.

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use voidport_control::VsockPort;

use crate::data::listener::ListenerError;
use crate::socket::BindError;

#[derive(Debug, Serialize, Deserialize)]
pub(super) enum BindFailure {
    Tcp {
        address: SocketAddr,
        cause: Cause,
    },
    UnixNoFileName {
        path: PathBuf,
    },
    UnixInUse {
        path: PathBuf,
    },
    UnixNotASocket {
        path: PathBuf,
    },
    UnixIo {
        path: PathBuf,
        cause: Cause,
    },
    Vsock {
        cid: u32,
        port: VsockPort,
        cause: Cause,
    },
}

/// An I/O error by its errno, or by its kind and text where it has none, such
/// as a unix path too long for a socket address.
#[derive(Debug, Serialize, Deserialize)]
pub(super) enum Cause {
    Os(i32),
    Other { kind: IoErrorKind, text: String },
}

/// Declares [`IoErrorKind`] with the given kinds of `io::ErrorKind`.
macro_rules! io_error_kinds {
    ($($kind:ident),* $(,)?) => {
        /// `io::ErrorKind` in a form that crosses the pair.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
        pub(super) enum IoErrorKind {
            $($kind,)*
            /// A kind that is not stable in this release of Rust. It reads
            /// back as `Other`.
            Unlisted,
        }

        impl From<io::ErrorKind> for IoErrorKind {
            fn from(kind: io::ErrorKind) -> Self {
                match kind {
                    $(io::ErrorKind::$kind => Self::$kind,)*
                    _ => Self::Unlisted,
                }
            }
        }

        impl From<IoErrorKind> for io::ErrorKind {
            fn from(kind: IoErrorKind) -> Self {
                match kind {
                    $(IoErrorKind::$kind => Self::$kind,)*
                    IoErrorKind::Unlisted => Self::Other,
                }
            }
        }
    };
}

// The stable variants of `enum ErrorKind` in Rust 1.98.1, checked 2026-10-28:
// https://github.com/rust-lang/rust/blob/1.98.1/library/core/src/io/error.rs
io_error_kinds!(
    NotFound,
    PermissionDenied,
    ConnectionRefused,
    ConnectionReset,
    HostUnreachable,
    NetworkUnreachable,
    ConnectionAborted,
    NotConnected,
    AddrInUse,
    AddrNotAvailable,
    NetworkDown,
    BrokenPipe,
    AlreadyExists,
    WouldBlock,
    NotADirectory,
    IsADirectory,
    DirectoryNotEmpty,
    ReadOnlyFilesystem,
    StaleNetworkFileHandle,
    InvalidInput,
    InvalidData,
    TimedOut,
    WriteZero,
    StorageFull,
    NotSeekable,
    QuotaExceeded,
    FileTooLarge,
    ResourceBusy,
    ExecutableFileBusy,
    Deadlock,
    CrossesDevices,
    TooManyLinks,
    InvalidFilename,
    ArgumentListTooLong,
    Interrupted,
    Unsupported,
    UnexpectedEof,
    OutOfMemory,
    Other,
);

impl From<ListenerError> for BindFailure {
    fn from(error: ListenerError) -> Self {
        match error {
            ListenerError::Tcp { address, source } => Self::Tcp {
                address,
                cause: source.into(),
            },
            ListenerError::Unix(BindError::NoFileName { path }) => Self::UnixNoFileName { path },
            ListenerError::Unix(BindError::InUse { path }) => Self::UnixInUse { path },
            ListenerError::Unix(BindError::NotASocket { path }) => Self::UnixNotASocket { path },
            ListenerError::Unix(BindError::Io { path, source }) => Self::UnixIo {
                path,
                cause: source.into(),
            },
            ListenerError::Vsock { cid, port, source } => Self::Vsock {
                cid,
                port,
                cause: source.into(),
            },
        }
    }
}

impl From<BindFailure> for ListenerError {
    fn from(failure: BindFailure) -> Self {
        match failure {
            BindFailure::Tcp { address, cause } => Self::Tcp {
                address,
                source: cause.into(),
            },
            BindFailure::UnixNoFileName { path } => Self::Unix(BindError::NoFileName { path }),
            BindFailure::UnixInUse { path } => Self::Unix(BindError::InUse { path }),
            BindFailure::UnixNotASocket { path } => Self::Unix(BindError::NotASocket { path }),
            BindFailure::UnixIo { path, cause } => Self::Unix(BindError::Io {
                path,
                source: cause.into(),
            }),
            BindFailure::Vsock { cid, port, cause } => Self::Vsock {
                cid,
                port,
                source: cause.into(),
            },
        }
    }
}

impl From<io::Error> for Cause {
    fn from(error: io::Error) -> Self {
        match error.raw_os_error() {
            Some(errno) => Self::Os(errno),
            None => Self::Other {
                kind: error.kind().into(),
                text: error.to_string(),
            },
        }
    }
}

impl From<Cause> for io::Error {
    fn from(cause: Cause) -> Self {
        match cause {
            Cause::Os(errno) => Self::from_raw_os_error(errno),
            Cause::Other { kind, text } => Self::new(kind.into(), text),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::render;

    #[test]
    fn a_failure_reads_as_the_same_error_after_the_pair() {
        let path = PathBuf::from("/run/voidport/data.sock");
        let failures = [
            ListenerError::Tcp {
                address: "127.0.0.1:9000".parse().expect("an address"),
                source: io::Error::from_raw_os_error(libc::EADDRINUSE),
            },
            ListenerError::Unix(BindError::NoFileName { path: path.clone() }),
            ListenerError::Unix(BindError::InUse { path: path.clone() }),
            ListenerError::Unix(BindError::NotASocket { path: path.clone() }),
            ListenerError::Unix(BindError::Io {
                path,
                source: io::Error::new(io::ErrorKind::InvalidInput, "a path too long"),
            }),
            ListenerError::Vsock {
                cid: 3,
                port: VsockPort::from(1024),
                source: io::Error::from_raw_os_error(libc::EADDRNOTAVAIL),
            },
        ];
        for error in failures {
            let rendered = render(&error);
            let kind = io_kind(&error);
            let wire = serde_json::to_vec(&BindFailure::from(error)).expect("encodes");
            let failure =
                ListenerError::from(serde_json::from_slice::<BindFailure>(&wire).expect("decodes"));
            assert_eq!(render(&failure), rendered);
            assert_eq!(io_kind(&failure), kind, "{rendered}");
        }
    }

    fn io_kind(error: &ListenerError) -> Option<io::ErrorKind> {
        match error {
            ListenerError::Tcp { source, .. }
            | ListenerError::Unix(BindError::Io { source, .. })
            | ListenerError::Vsock { source, .. } => Some(source.kind()),
            ListenerError::Unix(
                BindError::NoFileName { .. }
                | BindError::InUse { .. }
                | BindError::NotASocket { .. },
            ) => None,
        }
    }
}
