use std::future::Future;
use std::sync::Arc;

use crate::{Memory, cgroup, psi};

/// Every source of memory pressure outside the process, run together. A source
/// that is absent or fails leaves the others running.
pub fn press_on_outside_pressure(memory: Arc<Memory>) -> impl Future<Output = ()> + Send + 'static {
    until_both_end(
        cgroup::press_on_memory_events(Arc::clone(&memory)),
        psi::press_on_stalls(memory),
    )
}

async fn until_both_end(
    first: impl Future<Output = ()> + Send,
    second: impl Future<Output = ()> + Send,
) {
    let ((), ()) = tokio::join!(first, second);
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::oneshot;

    #[tokio::test]
    async fn a_missing_psi_source_leaves_the_memory_events_watch_running() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let events_file = scratch.path().join("memory.events");
        std::fs::write(&events_file, "").expect("the events file is written");
        let changes = cgroup::watch(std::slice::from_ref(&events_file))
            .expect("an inotify instance")
            .expect("the events file is watched");
        let memory = Memory::host();
        let events_memory = Arc::clone(&memory);
        let events = async move {
            let Err(error) = cgroup::press_on_changes(changes, &events_memory).await;
            panic!("the memory.events watch ended: {error}");
        };
        let stalls_memory = Arc::clone(&memory);
        let stalls_path = scratch.path().join("missing");
        let (stalls_ended, ended) = oneshot::channel();
        let stalls = async move {
            psi::press_on_stalls_at(stalls_memory, stalls_path).await;
            stalls_ended
                .send(())
                .expect("the test waits for the PSI source to end");
        };
        let mut sources = std::pin::pin!(until_both_end(events, stalls));

        tokio::select! {
            () = &mut sources => panic!("the joined sources ended with PSI"),
            result = ended => result.expect("the PSI source reports its end"),
        }
        let pressure = memory.pressure();
        std::fs::write(&events_file, "high 1\n").expect("the events file is written");
        tokio::select! {
            () = &mut sources => panic!("the joined sources ended after the write"),
            () = pressure => {}
        }
    }
}
