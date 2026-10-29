//! The joined source watches the `memory.events` files of the process's cgroup
//! and its ancestors, and the memory stalls reported by Linux pressure stall
//! information.

use std::future::Future;
use std::sync::Arc;

use crate::{Memory, cgroup, psi};

/// Every source of memory pressure outside the process runs together. A source
/// that is absent or fails does not stop the others.
pub fn press_on_outside_pressure(memory: Arc<Memory>) -> impl Future<Output = ()> + Send + 'static {
    let events = cgroup::press_on_memory_events(Arc::clone(&memory));
    let stalls = psi::press_on_stalls(memory);
    async move {
        let ((), ()) = tokio::join!(events, stalls);
    }
}
