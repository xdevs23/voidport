use std::fmt;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

pub const ANY_CID: u32 = u32::MAX;

pub const ANY_PORT: u32 = u32::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(from = "u32", into = "u32")]
pub enum VsockPort {
    Any,
    Number(NonZeroU32),
}

impl VsockPort {
    #[must_use]
    pub fn is_kernel_wildcard(self) -> bool {
        matches!(self, Self::Number(port) if port.get() == ANY_PORT)
    }
}

impl From<u32> for VsockPort {
    fn from(port: u32) -> Self {
        NonZeroU32::new(port).map_or(Self::Any, Self::Number)
    }
}

impl From<VsockPort> for u32 {
    fn from(port: VsockPort) -> Self {
        match port {
            VsockPort::Any => 0,
            VsockPort::Number(port) => port.get(),
        }
    }
}

impl fmt::Display for VsockPort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", u32::from(*self))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "transport", rename_all = "lowercase", deny_unknown_fields)]
pub enum Listener {
    Tcp {
        addr: SocketAddr,
    },
    Unix {
        path: PathBuf,
    },
    Vsock {
        #[serde(default = "any_cid")]
        cid: u32,
        port: VsockPort,
    },
    #[serde(rename = "vhost-user")]
    VhostUser {
        path: PathBuf,
    },
}

impl Listener {
    #[must_use]
    pub fn vsock(port: u32) -> Self {
        Self::Vsock {
            cid: any_cid(),
            port: port.into(),
        }
    }

    #[must_use]
    pub fn transport(&self) -> &'static str {
        match self {
            Self::Tcp { .. } => "tcp",
            Self::Unix { .. } => "unix",
            Self::Vsock { .. } => "vsock",
            Self::VhostUser { .. } => "vhost-user",
        }
    }
}

const fn any_cid() -> u32 {
    ANY_CID
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_listener_is_one_shape_on_the_wire_and_in_the_file() {
        let cases = [
            (
                Listener::Tcp {
                    addr: "127.0.0.1:9000".parse().expect("valid address"),
                },
                r#"{"transport":"tcp","addr":"127.0.0.1:9000"}"#,
            ),
            (
                Listener::Unix {
                    path: PathBuf::from("/run/voidport/data.sock"),
                },
                r#"{"transport":"unix","path":"/run/voidport/data.sock"}"#,
            ),
            (
                Listener::Vsock {
                    cid: 3,
                    port: 1024.into(),
                },
                r#"{"transport":"vsock","cid":3,"port":1024}"#,
            ),
            (
                Listener::vsock(0),
                r#"{"transport":"vsock","cid":4294967295,"port":0}"#,
            ),
            (
                Listener::VhostUser {
                    path: PathBuf::from("/run/voidport/vhost-user.sock"),
                },
                r#"{"transport":"vhost-user","path":"/run/voidport/vhost-user.sock"}"#,
            ),
        ];
        for (listener, encoded) in cases {
            assert_eq!(
                serde_json::to_string(&listener).expect("serializable"),
                encoded
            );
            assert_eq!(
                serde_json::from_str::<Listener>(encoded).expect("parses"),
                listener
            );
        }
    }

    #[test]
    fn port_0_is_any_and_only_the_kernel_wildcard_is_marked() {
        assert_eq!(VsockPort::from(0), VsockPort::Any);
        assert_eq!(u32::from(VsockPort::Any), 0);
        assert!(!VsockPort::Any.is_kernel_wildcard());
        for number in [1, 65_535, 65_536, ANY_PORT - 1, ANY_PORT] {
            let port = VsockPort::from(number);
            assert_ne!(port, VsockPort::Any, "{number}");
            assert_eq!(u32::from(port), number);
            assert_eq!(port.to_string(), number.to_string());
            assert_eq!(port.is_kernel_wildcard(), number == ANY_PORT, "{number}");
        }
    }

    #[test]
    fn an_unnamed_cid_is_the_wildcard_and_a_misspelled_field_is_refused() {
        assert_eq!(
            serde_json::from_str::<Listener>(r#"{"transport":"vsock","port":1024}"#)
                .expect("parses"),
            Listener::vsock(1024)
        );
        assert_eq!(Listener::vsock(1024).transport(), "vsock");
        assert!(
            serde_json::from_str::<Listener>(r#"{"transport":"tcp","address":"127.0.0.1:1"}"#)
                .is_err()
        );
        assert!(serde_json::from_str::<Listener>(r#"{"transport":"pigeon"}"#).is_err());
    }
}
