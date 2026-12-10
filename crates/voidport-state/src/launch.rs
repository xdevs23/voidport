// SPDX-License-Identifier: AGPL-3.0-only

use std::fmt;
use std::net::SocketAddr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use percent_encoding::{AsciiSet, CONTROLS, percent_encode};
use voidport_control::{ANY_CID, NamespaceName};

// Linux UAPI `VMADDR_CID_HOST` from `linux/vm_sockets.h`.
const VMADDR_CID_HOST: u32 = 2;

pub const SECURITY_SECTION: &str = "the Security section of the voidport README";

const AUTHORITY: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b':')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'|');

const SEGMENT: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}');

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Transport {
    Tcp,
    Unix,
    Vsock,
    VhostUser,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Endpoint {
    Tcp(SocketAddr),
    Unix(PathBuf),
    Vsock { cid: u32, port: u32 },
    VhostUser(PathBuf),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountCommand {
    pub transport: Transport,
    pub url: String,
    pub mountpoint: PathBuf,
}

impl fmt::Display for MountCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "voidport mount {} {}",
            self.url,
            self.mountpoint.display()
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchSummary {
    pub namespace: NamespaceName,
    pub mounts: Vec<MountCommand>,
    pub control_socket: PathBuf,
    pub plaintext_tcp: bool,
}

impl LaunchSummary {
    #[must_use]
    pub fn new(namespace: &NamespaceName, endpoints: &[Endpoint], control_socket: &Path) -> Self {
        let mountpoint = PathBuf::from("/mnt").join(namespace.as_str());
        let mounts: Vec<MountCommand> = endpoints
            .iter()
            .filter_map(|endpoint| mount_command(namespace, endpoint, &mountpoint))
            .collect();
        Self {
            namespace: namespace.clone(),
            control_socket: control_socket.to_path_buf(),
            plaintext_tcp: mounts.iter().any(|mount| mount.transport == Transport::Tcp),
            mounts,
        }
    }

    #[must_use]
    pub fn auth_note(&self) -> Option<String> {
        self.plaintext_tcp.then(|| {
            format!(
                "auth is \"none\": anything that can connect to the tcp listener can mount \
                 this namespace. See {SECURITY_SECTION}."
            )
        })
    }

    #[must_use]
    pub fn control_command(&self) -> String {
        format!(
            "voidport-ctl --socket {} info",
            self.control_socket.display()
        )
    }
}

fn mount_command(
    namespace: &NamespaceName,
    endpoint: &Endpoint,
    mountpoint: &Path,
) -> Option<MountCommand> {
    let (transport, authority) = match endpoint {
        Endpoint::Tcp(address) => (Transport::Tcp, format!("voidport://{address}")),
        Endpoint::Unix(path) => (
            Transport::Unix,
            format!(
                "voidport+unix://{}",
                percent_encode(path.as_os_str().as_bytes(), AUTHORITY)
            ),
        ),
        Endpoint::Vsock { cid, port } => {
            let dialled = if *cid == ANY_CID {
                VMADDR_CID_HOST
            } else {
                *cid
            };
            (
                Transport::Vsock,
                format!("voidport+vsock://{dialled}:{port}"),
            )
        }
        Endpoint::VhostUser(_) => return None,
    };
    Some(MountCommand {
        transport,
        url: format!(
            "{authority}/@{}",
            percent_encode(namespace.as_str().as_bytes(), SEGMENT)
        ),
        mountpoint: mountpoint.to_path_buf(),
    })
}

impl fmt::Display for LaunchSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "namespace \"{}\" is being served.", self.namespace)?;
        writeln!(f)?;
        writeln!(f, "Mount from client:")?;
        for mount in &self.mounts {
            writeln!(f, "    {mount}")?;
        }
        writeln!(f)?;
        writeln!(f, "Reconfigure from this machine:")?;
        writeln!(f, "    {}", self.control_command())?;
        if let Some(note) = self.auth_note() {
            writeln!(f)?;
            write!(f, "{note}")?;
        }
        Ok(())
    }
}
