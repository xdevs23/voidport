// SPDX-License-Identifier: AGPL-3.0-only

use tokio::sync::watch;
use voidport_actor::{IoPool, MemoryHandle};
pub use voidport_host::confine_arenas;

#[derive(Clone, Debug)]
pub(crate) struct ReleaseSignal {
    tx: watch::Sender<u64>,
}

impl ReleaseSignal {
    #[must_use]
    pub(crate) fn new() -> (Self, watch::Receiver<u64>) {
        let (tx, rx) = watch::channel(0u64);
        (Self { tx }, rx)
    }

    pub(crate) fn notify(&self) {
        self.tx.send_modify(|seq| *seq = seq.wrapping_add(1));
    }
}

pub(crate) async fn run_reclaim(
    memory: MemoryHandle,
    io_pool: IoPool,
    mut released: watch::Receiver<u64>,
    mut stop: watch::Receiver<bool>,
) {
    let mut sub = memory.subscribe_reclaim();
    loop {
        tokio::select! {
            biased;
            _ = stop.wait_for(|stopped| *stopped) => return,
            level = sub.next_reclaim() => {
                if level.is_none() {
                    return;
                }
            }
            changed = released.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
        if io_pool
            .spawn(|| {
                if voidport_host::trim_heap() {
                    tracing::trace!("trimmed allocator heap");
                }
            })
            .await
            .is_err()
        {
            return;
        }
        sub.report_reclaimed();
    }
}
