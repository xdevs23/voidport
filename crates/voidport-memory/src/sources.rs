//! The joined source watches the `memory.events` files of the process's cgroup
//! and its ancestors, and the memory stalls reported by Linux pressure stall
//! information.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::{Memory, cgroup, psi};

/// A memory together with the source that raises its pressure when memory
/// pressure comes from outside the process.
pub struct PressuredMemory {
    memory: Arc<Memory>,
    outside: Pin<Box<dyn Future<Output = ()> + Send>>,
}

impl fmt::Debug for PressuredMemory {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PressuredMemory")
            .field("memory", &self.memory)
            .finish_non_exhaustive()
    }
}

impl PressuredMemory {
    /// A fresh host memory with every source of memory pressure outside the
    /// process. The cgroup is resolved and watched at this call.
    #[must_use]
    pub fn host_wide() -> Self {
        let memory = Memory::host();
        let outside = press_on_outside_pressure(Arc::clone(&memory));
        Self::with_source(memory, outside)
    }

    /// Pairs `memory` with a caller-supplied outside-pressure source, which
    /// runs for as long as the memory is in use and raises pressure in it.
    #[must_use]
    pub fn with_source(
        memory: Arc<Memory>,
        outside: impl Future<Output = ()> + Send + 'static,
    ) -> Self {
        Self {
            memory,
            outside: Box::pin(outside),
        }
    }

    #[must_use]
    pub fn memory(&self) -> &Arc<Memory> {
        &self.memory
    }

    /// The memory, and the source to run for as long as the memory is in use.
    pub fn into_parts(self) -> (Arc<Memory>, impl Future<Output = ()> + Send + 'static) {
        (self.memory, self.outside)
    }
}

/// Every source of memory pressure outside the process runs together. A source
/// that is absent or fails does not stop the others.
fn press_on_outside_pressure(memory: Arc<Memory>) -> impl Future<Output = ()> + Send + 'static {
    let events = cgroup::press_on_memory_events(Arc::clone(&memory));
    let stalls = psi::press_on_stalls(memory);
    async move {
        let ((), ()) = tokio::join!(events, stalls);
    }
}
