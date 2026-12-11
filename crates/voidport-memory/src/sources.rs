use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::{Memory, cgroup, psi};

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
    #[must_use]
    pub fn host_wide() -> Self {
        let memory = Memory::host();
        let outside = press_on_outside_pressure(Arc::clone(&memory));
        Self::with_source(memory, outside)
    }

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

    pub fn into_parts(self) -> (Arc<Memory>, impl Future<Output = ()> + Send + 'static) {
        (self.memory, self.outside)
    }
}

fn press_on_outside_pressure(memory: Arc<Memory>) -> impl Future<Output = ()> + Send + 'static {
    let events = cgroup::press_on_memory_events(Arc::clone(&memory));
    let stalls = psi::press_on_stalls(memory);
    async move {
        let ((), ()) = tokio::join!(events, stalls);
    }
}
