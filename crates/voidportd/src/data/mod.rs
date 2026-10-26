pub mod cache;
pub mod conn;
pub mod delegation;
pub mod descriptor_budget;
pub mod handle;
pub mod ids;
pub mod ino;
pub mod leases;
pub mod listener;
pub mod locks;
pub mod node;
pub mod ops;
pub mod pool;
pub mod recall;
#[cfg(test)]
pub(crate) mod rig;
pub mod server;
pub mod session;
pub mod sessions;
pub mod subscribe;
pub mod token;
mod virtio;
pub mod vsock;
pub mod wire;

pub use descriptor_budget::{DescriptorBudget, NodePin};
pub use listener::{
    BoundListener, DataListeners, Endpoint, ListenerError, SocketTransport, Transport,
};
pub use server::{DataPlane, Identity};
pub use session::{Peer, Session};
pub use sessions::Sessions;
pub use subscribe::{NotificationQueue, Subscribers};

/// Whether `future` still waits after it was polled once.
#[cfg(test)]
pub(crate) async fn pending(future: &mut (impl Future + Unpin)) -> bool {
    tokio::select! {
        biased;
        _ = future => false,
        () = std::future::ready(()) => true,
    }
}
