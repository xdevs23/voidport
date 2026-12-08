pub(crate) mod cache;
pub(crate) mod conn;
pub(crate) mod delegation;
pub mod descriptor_budget;
pub(crate) mod handle;
pub(crate) mod host_paths;
pub(crate) mod ids;
pub(crate) mod ino;
pub(crate) mod leases;
pub(crate) mod listener;
pub(crate) mod locks;
pub(crate) mod node;
pub(crate) mod open;
pub(crate) mod ops;
pub(crate) mod pool;
pub(crate) mod recall;
#[cfg(test)]
pub(crate) mod rig;
pub(crate) mod server;
pub(crate) mod session;
pub(crate) mod sessions;
pub mod subscribe;
pub(crate) mod token;
pub(crate) mod unnamed;
mod virtio;
pub(crate) mod vsock;
pub(crate) mod window_files;
pub(crate) mod wire;

pub(crate) use descriptor_budget::DescriptorBudget;
pub use listener::{Endpoint, SocketTransport, Transport};

#[cfg(test)]
pub(crate) mod tests {
    /// Whether `future` still waits after it was polled once.
    pub(crate) async fn pending(future: &mut (impl Future + Unpin)) -> bool {
        tokio::select! {
            biased;
            _ = future => false,
            () = std::future::ready(()) => true,
        }
    }
}
