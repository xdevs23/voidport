//! The joined source watches the `memory.events` files of the process's cgroup
//! and its ancestors, and the memory stalls reported by Linux pressure stall
//! information.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::{Memory, cgroup, psi};

/// A memory together with the source that raises its pressure when memory
/// pressure comes from outside the process. Both are built by one
/// constructor, so the source always raises the pressure in this memory.
pub struct PressuredMemory {
    memory: Arc<Memory>,
    outside: Pin<Box<dyn Future<Output = ()> + Send>>,
}

impl PressuredMemory {
    /// A fresh host memory with every source of memory pressure outside the
    /// process.
    #[must_use]
    pub fn host_wide() -> Self {
        let memory = Memory::host();
        let outside = Box::pin(press_on_outside_pressure(Arc::clone(&memory)));
        Self { memory, outside }
    }

    /// `memory` with a source that never raises its pressure. A test process
    /// builds its memory here, so the pressure in it rises only inside the
    /// test process, and load elsewhere on the host cannot change the outcome
    /// of a test.
    #[must_use]
    pub fn isolated(memory: Arc<Memory>) -> Self {
        Self {
            memory,
            outside: Box::pin(std::future::pending()),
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
