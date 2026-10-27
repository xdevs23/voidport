#![forbid(unsafe_code)]

pub mod fixture;
pub mod wire;

use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use voidportd::state::Environment;

pub use voidport_test_support::{
    ControlClient, RunningServer, TempDir, daemon_config, descriptor_flags, grants_leases,
    open_descriptors,
};

/// A fixed identity, so what the sentinels resolve to does not depend on who runs
/// the suite.
#[must_use]
pub fn environment(state_dir: &Path) -> Environment {
    Environment::new(4242, 4243, state_dir)
}

#[must_use]
pub fn permission_bits(mode: u32) -> u32 {
    mode & 0o7777
}

/// # Panics
///
/// Panics where the path does not exist.
#[must_use]
pub fn host_permissions(path: &Path) -> u32 {
    permission_bits(fs::metadata(path).expect("the host entry exists").mode())
}

pub trait Dial {
    fn dial(&self) -> wire::WireClient;

    fn mount(&self, namespace: &str, subpath: &str) -> wire::WireClient;
}

impl Dial for RunningServer {
    fn dial(&self) -> wire::WireClient {
        wire::WireClient::tcp(self.data_tcp()).expect("the data listener accepts connections")
    }

    /// Panics if the handshake fails: the tests that expect it to fail do the
    /// handshake themselves.
    fn mount(&self, namespace: &str, subpath: &str) -> wire::WireClient {
        let mut client = self.dial();
        if let Err(status) = client.hello(namespace, subpath) {
            panic!("mounting {namespace}{subpath} failed: {status}");
        }
        client
    }
}
