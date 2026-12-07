use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fmt;
use std::ops::Bound;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Instant;

use tokio::sync::Notify;
use voidport_proto::ops::recall::Grants;
use voidport_session::Window;

use crate::data::leases::{LeaseTask, Leases};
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
    route: Option<Route>,
    open: BTreeMap<u64, Open>,
    grant: Grant,
}

/// The queue the recalls of the session are written through.
#[derive(Debug)]
struct Route {
    queue: Arc<NotificationQueue>,
    /// The last recall the writer of the queue read.
    read: u64,
}

impl Route {
    fn goes_through(&self, queue: &Arc<NotificationQueue>) -> bool {
        Arc::ptr_eq(&self.queue, queue)
    }
}

#[derive(Debug)]
struct Open {
    notice: RecallNotice,
    holder: Weak<dyn RecallHolder>,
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

/// What a recall was sent for, which ends it once the guest replied or the
/// window granted to the guest has surely passed.
pub trait RecallHolder: Send + Sync + fmt::Debug {
    /// Returns whether `recall` was the open recall of the holder.
    fn settle(self: Arc<Self>, recall: u64, replied: bool) -> bool;
}

/// A recall the guest has not replied to. It closes, and its deadline ends,
/// when it is dropped.
#[derive(Debug)]
pub struct OpenRecall {
    recalls: Arc<Recalls>,
    id: u64,
    _deadline: LeaseTask,
}

impl OpenRecall {
    /// Sends a recall of the kinds that `covers` lists for node `node_id`.
    pub fn send<H: RecallHolder + 'static>(
        recalls: &Arc<Recalls>,
        leases: &Leases,
        holder: &Arc<H>,
        node_id: u64,
        covers: Grants,
    ) -> Self {
        let holder: Weak<H> = Arc::downgrade(holder);
        let (id, passed) = recalls.send(node_id, covers, holder);
        let expiring = Arc::clone(recalls);
        let deadline = leases.spawn(async move {
            tokio::time::sleep_until(tokio::time::Instant::from_std(passed)).await;
            expiring.expired(id);
        });
        Self {
            recalls: Arc::clone(recalls),
            id,
            _deadline: deadline,
        }
    }

    #[must_use]
    pub fn is(&self, recall: u64) -> bool {
        self.id == recall
    }
}

impl Drop for OpenRecall {
    fn drop(&mut self) {
        self.recalls.close(self.id);
    }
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

    /// Returns the id of the recall and the instant by which the window
    /// granted to the guest has surely passed. One lock acquisition reads
    /// both and records the open recall, and `Self::renew` grants zero
    /// windows while a recall is open.
    fn send(&self, node_id: u64, covers: Grants, holder: Weak<dyn RecallHolder>) -> (u64, Instant) {
        let mut state = self.locked();
        state.last += 1;
        let notice = RecallNotice {
            node_id,
            recall: state.last,
            covers,
        };
        // A BTreeMap insert cannot return an error, so a refusal of its node
        // aborts the process.
        match state.open.entry(notice.recall) {
            Entry::Vacant(vacant) => {
                let _open = vacant.insert(Open { notice, holder });
            }
            Entry::Occupied(_) => {
                tracing::error!(recall = notice.recall, "a recall id was sent twice");
            }
        }
        if let Some(route) = &state.route {
            route.queue.owe_recalls();
        }
        (notice.recall, state.window_passed())
    }

    /// The next open recall the writer of `queue` has not yet read, in the order
    /// they were sent, while `queue` is the route.
    pub fn take_owed(&self, queue: &Arc<NotificationQueue>) -> Option<RecallNotice> {
        let mut state = self.locked();
        let State { route, open, .. } = &mut *state;
        let route = route.as_mut().filter(|route| route.goes_through(queue))?;
        let mut owed = open
            .range((Bound::Excluded(route.read), Bound::Unbounded))
            .map(|(_, open)| open.notice);
        let notice = owed.next()?;
        if owed.next().is_some() {
            queue.owe_recalls();
        }
        route.read = notice.recall;
        Some(notice)
    }

    /// A reply to a recall that is closed already is no error: a guest replies
    /// again to a recall sent again after a resubscription.
    pub fn replied(&self, recall: u64) {
        if let Some((_, holder)) = self.holder(recall) {
            let _was_open = holder.settle(recall, true);
        }
    }

    fn expired(&self, recall: u64) {
        if let Some((node_id, holder)) = self.holder(recall)
            && holder.settle(recall, false)
        {
            tracing::warn!(
                node_id,
                "the guest did not reply to a recall within the window granted to it, so the change on the host went on without it"
            );
        }
    }

    fn holder(&self, recall: u64) -> Option<(u64, Arc<dyn RecallHolder>)> {
        let state = self.locked();
        let open = state.open.get(&recall)?;
        Some((open.notice.node_id, open.holder.upgrade()?))
    }

    fn close(&self, recall: u64) {
        let mut state = self.locked();
        drop(state.open.remove(&recall));
        if state.open.is_empty() {
            self.idle.notify_waiters();
        }
    }

    /// Every open recall is sent again through a new route.
    pub fn route(&self, queue: Option<&Arc<NotificationQueue>>) {
        let mut state = self.locked();
        state.route = queue.map(|queue| Route {
            queue: Arc::clone(queue),
            read: 0,
        });
        if let Some(queue) = queue
            && !state.open.is_empty()
        {
            queue.owe_recalls();
        }
        self.delivery.notify_waiters();
    }

    /// Wakes the connection of the route, which takes the owed names from the
    /// node table of the session as it writes them.
    pub fn owe_names(&self) {
        if let Some(route) = &self.locked().route {
            route.queue.owe_names();
        }
    }

    #[must_use]
    pub fn routes_to(&self, queue: &Arc<NotificationQueue>) -> bool {
        self.locked()
            .route
            .as_ref()
            .is_some_and(|route| route.goes_through(queue))
    }

    pub async fn renew(&self, window: Window) -> Option<Window> {
        loop {
            let idle = self.idle.notified();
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

    /// Returns once no recall is open, or once none can reach the guest any
    /// more, since the session has no route.
    pub async fn answered(&self) {
        loop {
            let idle = self.idle.notified();
            let rerouted = self.delivery.notified();
            {
                let state = self.locked();
                if state.open.is_empty() || state.route.is_none() {
                    return;
                }
            }
            tokio::select! {
                () = idle => {}
                () = rerouted => {}
            }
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
            (true, Grant::Window(renewed)) if renewed.at.elapsed() < renewed.window.length() => {
                Delivery::Possible
            }
            (true, Grant::Never) | (_, Grant::Window(_)) => Delivery::Pending,
        }
    }

    /// Signalled whenever [`Self::delivery`] may return another value.
    #[must_use]
    pub fn delivery_changes(&self) -> &Notify {
        &self.delivery
    }

    #[must_use]
    pub fn window_passed(&self) -> Instant {
        self.locked().window_passed()
    }

    fn locked(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl State {
    fn window_passed(&self) -> Instant {
        match self.grant {
            Grant::Window(renewed) | Grant::Withheld(renewed) => {
                renewed.window.surely_passed_from(renewed.at)
            }
            Grant::Never | Grant::Relinquished => Instant::now(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::data::rig::renew_window;
    use crate::data::subscribe::Wake;
    use crate::data::tests::pending;

    #[derive(Debug)]
    struct Nobody;

    impl RecallHolder for Nobody {
        fn settle(self: Arc<Self>, _recall: u64, _replied: bool) -> bool {
            false
        }
    }

    #[tokio::test]
    async fn the_writer_of_the_route_reads_the_open_recalls_in_their_order() {
        let recalls = Recalls::new();
        let queue = NotificationQueue::new();
        let send = |node_id| recalls.send(node_id, Grants::NONE, Weak::<Nobody>::new()).0;
        let taken = |queue| recalls.take_owed(queue).map(|notice| notice.node_id);
        let _first = send(1);
        recalls.route(Some(&queue));
        let second = send(2);
        let _third = send(3);
        recalls.close(second);

        assert!(matches!(queue.next().await, Wake::RecallsOwed));
        assert_eq!(taken(&queue), Some(1));
        assert_eq!(taken(&queue), Some(3), "a closed recall is not sent");
        assert_eq!(taken(&queue), None);
        let other = NotificationQueue::new();
        assert_eq!(taken(&other), None, "only the route reads");
        recalls.route(Some(&queue));
        assert_eq!(
            taken(&queue),
            Some(1),
            "a new route is owed every open recall"
        );
    }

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
        let _window = recalls.renew(window.expect("a window")).await;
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

    fn send(recalls: &Recalls, node_id: u64) -> (u64, Instant) {
        recalls.send(node_id, Grants::PAGES, Weak::<Nobody>::new())
    }

    const LENGTH: Duration = Duration::from_secs(60);

    /// A session that renewed a window of [`LENGTH`].
    async fn renewed() -> Arc<Recalls> {
        let recalls = Recalls::new();
        recalls.route(Some(&NotificationQueue::new()));
        renew_window(&recalls, LENGTH).await;
        recalls
    }

    /// A renewal woken by the close of a recall runs only once the closing
    /// task yields, and that task may open the next recall first. This checks
    /// the deadline a recall opens with, not the interleaving of two threads
    /// between reading the deadline and recording the recall, which the one
    /// lock acquisition rules out.
    #[tokio::test]
    async fn a_woken_renewal_does_not_move_the_deadline_of_a_recall_opened_before_it_runs() {
        let recalls = renewed().await;
        let held = recalls.window_passed();
        let (first, due) = send(&recalls, 1);
        assert_eq!(due, held);
        let mut renewal = Box::pin(renew_window(&recalls, LENGTH));
        assert!(
            pending(&mut renewal).await,
            "`renew` waits while a recall is open"
        );

        recalls.close(first);
        let (second, due) = send(&recalls, 2);
        assert_eq!(
            due, held,
            "the window granted before still bounds the guest"
        );
        assert!(
            pending(&mut renewal).await,
            "the renewal woken by the close waits for the recall opened before the renewal ran"
        );
        assert_eq!(recalls.window_passed(), held);
        recalls.close(second);
        renewal.await;
    }
}
