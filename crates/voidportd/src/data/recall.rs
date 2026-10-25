use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use tokio::sync::Notify;
use voidport_proto::ops::recall::Grants;
use voidport_session::Window;

use crate::data::subscribe::NotificationQueue;

#[derive(Debug, Default)]
pub struct Recalls {
    state: Mutex<State>,
    idle: Notify,
    delivery: Notify,
}

#[derive(Debug, Default)]
struct State {
    last: u64,
    route: Option<Arc<NotificationQueue>>,
    open: BTreeMap<u64, RecallNotice>,
    grant: Grant,
}

/// A recall as the guest gets it, again after a later subscription.
#[derive(Clone, Copy, Debug)]
pub struct RecallNotice {
    pub node_id: u64,
    pub recall: u64,
    pub covers: Grants,
}

#[derive(Clone, Copy, Debug)]
struct Renewed {
    at: Instant,
    window: Window,
}

#[derive(Clone, Copy, Debug, Default)]
enum Grant {
    #[default]
    Never,
    Window(Renewed),
    /// The last renewal granted no window. The window granted before still
    /// bounds the pages the guest cached under it.
    Withheld(Renewed),
    /// The guest relinquished every page it caches and fills none, so no
    /// window bounds anything, and no renewal grants one.
    Relinquished,
}

/// Whether a recall can be delivered to the guest within a window, which a
/// lease needs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Delivery {
    Possible,
    /// Once the guest subscribes or renews its window again.
    Pending,
    Impossible,
}

impl Recalls {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    pub fn send(&self, node_id: u64, covers: Grants) -> u64 {
        let mut state = self.locked();
        state.last += 1;
        let notice = RecallNotice {
            node_id,
            recall: state.last,
            covers,
        };
        state.open.insert(notice.recall, notice);
        if let Some(queue) = &state.route {
            queue.recall(&notice);
        }
        notice.recall
    }

    pub fn close(&self, recall: u64) {
        let mut state = self.locked();
        state.open.remove(&recall);
        if state.open.is_empty() {
            self.idle.notify_waiters();
        }
    }

    pub fn route(&self, queue: Option<&Arc<NotificationQueue>>) {
        let mut state = self.locked();
        state.route = queue.cloned();
        if let Some(queue) = queue {
            for recall in state.open.values() {
                queue.recall(recall);
            }
        }
        self.delivery.notify_waiters();
    }

    pub async fn renew(&self, window: Window) -> Option<Window> {
        loop {
            let idle = self.idle.notified();
            tokio::pin!(idle);
            idle.as_mut().enable();
            {
                let mut state = self.locked();
                if matches!(state.grant, Grant::Relinquished) {
                    return None;
                }
                if state.open.is_empty() {
                    let at = Instant::now();
                    state.grant = Grant::Window(Renewed { at, window });
                    self.delivery.notify_waiters();
                    return Some(window);
                }
            }
            idle.await;
        }
    }

    pub fn relinquish(&self) {
        self.locked().grant = Grant::Relinquished;
        self.delivery.notify_waiters();
    }

    /// A renewal granted no window. The window granted before still bounds
    /// the pages the guest cached under it.
    pub fn withhold(&self) {
        let mut state = self.locked();
        if let Grant::Window(renewed) = state.grant {
            state.grant = Grant::Withheld(renewed);
        }
        self.delivery.notify_waiters();
    }

    #[must_use]
    pub fn granted(&self) -> bool {
        matches!(self.locked().grant, Grant::Window(_))
    }

    /// A session that never subscribed, one that relinquished its pages, and
    /// one whose window was withheld never renews its window.
    #[must_use]
    pub fn delivery(&self) -> Delivery {
        let state = self.locked();
        let routed = state.route.is_some();
        match (routed, state.grant) {
            (_, Grant::Relinquished | Grant::Withheld(_)) | (false, Grant::Never) => {
                Delivery::Impossible
            }
            (true, Grant::Never) => Delivery::Pending,
            (true, Grant::Window(renewed)) if renewed.at.elapsed() < renewed.window.length() => {
                Delivery::Possible
            }
            (_, Grant::Window(_)) => Delivery::Pending,
        }
    }

    /// Signalled whenever [`Self::delivery`] may return another value.
    #[must_use]
    pub fn delivery_changes(&self) -> &Notify {
        &self.delivery
    }

    #[must_use]
    pub fn window_passed(&self) -> Instant {
        match self.locked().grant {
            Grant::Window(renewed) | Grant::Withheld(renewed) => {
                renewed.window.surely_passed_from(renewed.at)
            }
            Grant::Never | Grant::Relinquished => Instant::now(),
        }
    }

    fn locked(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn a_lease_can_come_while_the_guest_may_still_renew_a_window() {
        let recalls = Recalls::new();
        assert_eq!(
            recalls.delivery(),
            Delivery::Impossible,
            "a session never subscribed"
        );
        recalls.route(Some(&NotificationQueue::new()));
        assert_eq!(
            recalls.delivery(),
            Delivery::Pending,
            "before the first renewal"
        );
        let window = Window::new(Duration::from_secs(60), Duration::from_secs(1));
        recalls.renew(window.expect("a window")).await;
        assert_eq!(recalls.delivery(), Delivery::Possible);
        recalls.route(None);
        assert_eq!(
            recalls.delivery(),
            Delivery::Pending,
            "until the next subscription"
        );
        recalls.withhold();
        assert_eq!(
            recalls.delivery(),
            Delivery::Impossible,
            "a withheld renewal"
        );
        recalls.relinquish();
        assert_eq!(recalls.delivery(), Delivery::Impossible);
    }
}
