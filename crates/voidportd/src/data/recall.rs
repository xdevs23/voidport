use std::collections::BTreeMap;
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
    /// `Recalls` locks this only while `state` is unlocked.
    lapsables: Mutex<Lapsables>,
    idle: Notify,
    delivery: Notify,
}

#[derive(Debug, Default)]
struct State {
    last: u64,
    route: Option<Route>,
    open: BTreeMap<u64, Open>,
    /// Counts the `Lapse` guards alive.
    giving_up: usize,
    grant: Grant,
    /// `Recalls::expired` sets this when a recall expires unanswered, and
    /// `Recalls::give_up_lapsed` then gives up every lease and delegation of
    /// the session. The server grants the session zero leases and zero
    /// delegations until the guest replies to a recall or subscribes again.
    lapsed: bool,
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
    /// The first of `Recalls::replied` and `Recalls::expired` removes this to
    /// settle the recall.
    holder: Option<Weak<dyn RecallHolder>>,
}

/// A recall as the guest gets it, again after a later subscription.
#[derive(Clone, Copy, Debug)]
pub struct RecallNotice {
    pub node_id: u64,
    pub recall: u64,
    pub covers: Covers,
}

/// What the guest gives up before it replies to a recall.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Covers {
    /// What it caches under these grants.
    Grants(Grants),
    /// The ranges of the file it maps into the window of its device that map
    /// a byte at or past this offset.
    WindowFrom(u64),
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
    /// The last renewal granted no window. The window granted before, if
    /// any, still bounds the pages the guest cached under it.
    Withheld(Option<Renewed>),
    /// The guest relinquished every page it caches and fills none, so no
    /// window bounds anything, and no renewal grants one.
    Relinquished,
}

/// What a recall was sent for, which ends it once the guest replied or the
/// window granted to the guest has surely passed.
pub trait RecallHolder: Send + Sync + fmt::Debug {
    fn settle(self: Arc<Self>, recall: u64, replied: bool);
}

/// A cache or a delegation of a session, which gives up the lease or the
/// delegation without a recall when the session lapses.
pub trait Lapsable: Send + Sync + fmt::Debug {
    fn lapsed(self: Arc<Self>);
}

/// The live caches and delegations of a session, by registration key.
#[derive(Debug, Default)]
struct Lapsables {
    last: u64,
    live: BTreeMap<u64, Weak<dyn Lapsable>>,
}

/// Removes a cache or a delegation from the `Recalls` of the session on drop.
#[derive(Debug)]
pub struct LapseRegistration {
    recalls: Arc<Recalls>,
    key: u64,
}

impl Drop for LapseRegistration {
    fn drop(&mut self) {
        drop(self.recalls.locked_lapsables().live.remove(&self.key));
    }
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
    /// Sends a recall of what `covers` names of node `node_id`.
    pub fn send<H: RecallHolder + 'static>(
        recalls: &Arc<Recalls>,
        leases: &Leases,
        holder: &Arc<H>,
        node_id: u64,
        covers: Covers,
    ) -> Self {
        let holder: Weak<H> = Arc::downgrade(holder);
        let (id, passed) = recalls.send(node_id, covers, holder);
        let expiring = Arc::clone(recalls);
        let deadline = leases.spawn(async move {
            tokio::time::sleep_until(tokio::time::Instant::from_std(passed)).await;
            if let Some(lapse) = expiring.expired(id) {
                expiring.give_up_lapsed();
                drop(lapse);
            }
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

/// Blocks renewals while the server gives up every lease and delegation of a
/// lapsed session, as an open recall does. A window granted later then covers
/// only pages the guest caches after the give-up.
#[must_use]
struct Lapse<'a>(&'a Recalls);

impl Drop for Lapse<'_> {
    fn drop(&mut self) {
        let mut state = self.0.locked();
        state.giving_up -= 1;
        if state.idle() {
            self.0.idle.notify_waiters();
        }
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

    /// Registers `lapsable` until the returned registration drops.
    #[must_use]
    pub fn register(self: &Arc<Self>, lapsable: Weak<dyn Lapsable>) -> LapseRegistration {
        let mut lapsables = self.locked_lapsables();
        lapsables.last += 1;
        let key = lapsables.last;
        drop(lapsables.live.insert(key, lapsable));
        LapseRegistration {
            recalls: Arc::clone(self),
            key,
        }
    }

    /// Returns the id of the recall and the instant by which the window
    /// granted to the guest has surely passed. One lock acquisition reads
    /// both and records the open recall, and `Self::renew` grants zero
    /// windows while a recall is open. A recall sent while the session is
    /// lapsed is due at once: the guest let a recall pass unanswered already,
    /// so the server waits for no window before it goes on without the guest.
    fn send(&self, node_id: u64, covers: Covers, holder: Weak<dyn RecallHolder>) -> (u64, Instant) {
        let mut state = self.locked();
        state.last += 1;
        let notice = RecallNotice {
            node_id,
            recall: state.last,
            covers,
        };
        // A BTreeMap insert cannot return an error, so a refusal of its node
        // aborts the process.
        if let Some(replaced) = state.open.insert(
            notice.recall,
            Open {
                notice,
                holder: Some(holder),
            },
        ) {
            tracing::error!(
                recall = replaced.notice.recall,
                "a recall id was sent twice"
            );
        }
        if let Some(route) = &state.route {
            route.queue.owe_recalls();
        }
        let passed = if state.lapsed {
            Instant::now()
        } else {
            state.window_passed()
        };
        (notice.recall, passed)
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
    /// again to a recall sent again after a resubscription, and late to one
    /// that expired. A reply to any recall the session sent ends a lapse.
    pub fn replied(&self, recall: u64) {
        let holder = {
            let mut state = self.locked();
            if (1..=state.last).contains(&recall) {
                self.recover(&mut state);
            }
            state.take_holder(recall)
        };
        if let Some((_, holder)) = holder {
            holder.settle(recall, true);
        }
    }

    /// Lapses the session unless a reply or a close settled `recall` first.
    fn expired(&self, recall: u64) -> Option<Lapse<'_>> {
        let (node_id, holder, lapse) = {
            let mut state = self.locked();
            let (node_id, holder) = state.take_holder(recall)?;
            state.giving_up += 1;
            state.lapsed = true;
            self.delivery.notify_waiters();
            (node_id, holder, Lapse(self))
        };
        tracing::warn!(
            node_id,
            "the guest did not reply to a recall within the window granted to it, so the change on the host went on without it"
        );
        holder.settle(recall, false);
        Some(lapse)
    }

    /// Calls `Lapsable::lapsed` on every live cache and delegation of the
    /// session.
    fn give_up_lapsed(&self) {
        let lapsables: Vec<_> = self
            .locked_lapsables()
            .live
            .values()
            .filter_map(Weak::upgrade)
            .collect();
        for lapsable in lapsables {
            lapsable.lapsed();
        }
    }

    fn recover(&self, state: &mut State) {
        if std::mem::take(&mut state.lapsed) {
            self.delivery.notify_waiters();
        }
    }

    fn close(&self, recall: u64) {
        let mut state = self.locked();
        drop(state.open.remove(&recall));
        if state.idle() {
            self.idle.notify_waiters();
        }
    }

    /// Every open recall is sent again through a new route, which ends a
    /// lapse.
    pub fn route(&self, queue: Option<&Arc<NotificationQueue>>) {
        let mut state = self.locked();
        state.route = queue.map(|queue| Route {
            queue: Arc::clone(queue),
            read: 0,
        });
        if let Some(queue) = queue {
            self.recover(&mut state);
            if !state.open.is_empty() {
                queue.owe_recalls();
            }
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

    /// Grants `window` once zero recalls are open, unless the guest
    /// relinquished the pages. A renewal grants the window also while the session is
    /// lapsed, and leaves the lapse in place: the guest stops renewing after a
    /// renewal without a window.
    pub async fn renew(&self, window: Window) -> Option<Window> {
        loop {
            let idle = self.idle.notified();
            {
                let mut state = self.locked();
                if matches!(state.grant, Grant::Relinquished) {
                    return None;
                }
                if state.idle() {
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

    /// A renewal granted no window. The window granted before, if any, still
    /// bounds the pages the guest cached under it.
    pub fn withhold(&self) {
        let mut state = self.locked();
        match state.grant {
            Grant::Never => state.grant = Grant::Withheld(None),
            Grant::Window(renewed) => state.grant = Grant::Withheld(Some(renewed)),
            Grant::Withheld(_) | Grant::Relinquished => {}
        }
        self.delivery.notify_waiters();
    }

    #[must_use]
    pub fn granted(&self) -> bool {
        let state = self.locked();
        !state.lapsed && matches!(state.grant, Grant::Window(_))
    }

    /// `Delivery::Impossible` also while the session is lapsed, since the
    /// last recall the server sent expired unanswered.
    #[must_use]
    pub fn delivery(&self) -> Delivery {
        let state = self.locked();
        if state.lapsed {
            Delivery::Impossible
        } else {
            state.delivery_without_lapse()
        }
    }

    /// Returns whether `Self::delivery` returns `Delivery::Impossible` also
    /// after the end of a lapse.
    #[must_use]
    pub fn delivery_lost(&self) -> bool {
        self.locked().delivery_without_lapse() == Delivery::Impossible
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

    fn locked_lapsables(&self) -> MutexGuard<'_, Lapsables> {
        self.lapsables
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl State {
    /// Zero recalls are open and zero `Lapse` guards are alive, so a renewal
    /// may grant a window.
    fn idle(&self) -> bool {
        self.open.is_empty() && self.giving_up == 0
    }

    /// A session that never subscribed, a session that relinquished the pages,
    /// and a session with a withheld window never renew a window again.
    fn delivery_without_lapse(&self) -> Delivery {
        match (self.route.is_some(), self.grant) {
            (_, Grant::Relinquished | Grant::Withheld(_)) | (false, Grant::Never) => {
                Delivery::Impossible
            }
            (true, Grant::Window(renewed)) if renewed.at.elapsed() < renewed.window.length() => {
                Delivery::Possible
            }
            (true, Grant::Never) | (_, Grant::Window(_)) => Delivery::Pending,
        }
    }

    fn window_passed(&self) -> Instant {
        match self.grant {
            Grant::Window(renewed) | Grant::Withheld(Some(renewed)) => {
                renewed.window.surely_passed_from(renewed.at)
            }
            Grant::Never | Grant::Withheld(None) | Grant::Relinquished => Instant::now(),
        }
    }

    /// Removes the holder of `recall` while the recall is open and the holder
    /// lives, and returns it with the node of the recall.
    fn take_holder(&mut self, recall: u64) -> Option<(u64, Arc<dyn RecallHolder>)> {
        let open = self.open.get_mut(&recall)?;
        Some((open.notice.node_id, open.holder.take()?.upgrade()?))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::data::rig::{renew_window, window};
    use crate::data::subscribe::Wake;
    use crate::data::tests::pending;

    #[derive(Debug)]
    struct Nobody;

    impl RecallHolder for Nobody {
        fn settle(self: Arc<Self>, _recall: u64, _replied: bool) {}
    }

    /// Records every settle call as the recall id and whether the guest
    /// replied.
    #[derive(Debug, Default)]
    struct Settles(Mutex<Vec<(u64, bool)>>);

    impl Settles {
        fn calls(&self) -> Vec<(u64, bool)> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }
    }

    impl RecallHolder for Settles {
        fn settle(self: Arc<Self>, recall: u64, replied: bool) {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((recall, replied));
        }
    }

    /// Counts every `Lapsable::lapsed` call.
    #[derive(Debug, Default)]
    struct Lapses(Mutex<usize>);

    impl Lapses {
        fn count(&self) -> usize {
            *self.0.lock().unwrap_or_else(PoisonError::into_inner)
        }
    }

    impl Lapsable for Lapses {
        fn lapsed(self: Arc<Self>) {
            *self.0.lock().unwrap_or_else(PoisonError::into_inner) += 1;
        }
    }

    #[tokio::test]
    async fn the_writer_of_the_route_reads_the_open_recalls_in_their_order() {
        let recalls = Recalls::new();
        let queue = NotificationQueue::new();
        let send = |node_id| {
            recalls
                .send(node_id, Covers::Grants(Grants::NONE), Weak::<Nobody>::new())
                .0
        };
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
        recalls.send(
            node_id,
            Covers::Grants(Grants::PAGES),
            Weak::<Nobody>::new(),
        )
    }

    /// Opens a recall that `holder` settles.
    fn open(recalls: &Recalls, holder: &Arc<Settles>, node_id: u64) -> u64 {
        let holder: Weak<Settles> = Arc::downgrade(holder);
        recalls
            .send(node_id, Covers::Grants(Grants::PAGES), holder)
            .0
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

    #[tokio::test]
    async fn a_recall_answered_in_time_does_not_lapse_the_session() {
        let recalls = renewed().await;
        let recall = open(&recalls, &Arc::default(), 1);
        recalls.close(recall);

        assert!(
            recalls.expired(recall).is_none(),
            "a closed recall is not due"
        );
        assert_eq!(recalls.delivery(), Delivery::Possible);
    }

    /// Lets `recall` go unanswered until the window has surely passed.
    fn expire(recalls: &Recalls, recall: u64) {
        drop(
            recalls
                .expired(recall)
                .expect("the open recall lapses the session"),
        );
        recalls.close(recall);
    }

    /// A recall of the session goes unanswered until the window has surely
    /// passed.
    fn lapse(recalls: &Recalls) {
        let holder = Arc::default();
        expire(recalls, open(recalls, &holder, 1));
    }

    #[tokio::test]
    async fn a_lapsed_session_keeps_renewing_its_window_and_takes_nothing_under_it() {
        let recalls = renewed().await;
        lapse(&recalls);
        assert_eq!(
            recalls.renew(window(LENGTH)).await,
            Some(window(LENGTH)),
            "the server grants the renewals"
        );
        assert_eq!(recalls.delivery(), Delivery::Impossible);
        assert!(!recalls.granted());

        recalls.replied(u64::MAX);
        assert_eq!(
            recalls.delivery(),
            Delivery::Impossible,
            "a reply to a recall the session never sent does not end the lapse"
        );
        recalls.route(None);
        assert_eq!(
            recalls.delivery(),
            Delivery::Impossible,
            "nor does the end of the subscription"
        );
    }

    #[tokio::test]
    async fn no_renewal_is_granted_while_a_lapse_gives_up_the_leases_of_the_session() {
        let recalls = renewed().await;
        let holder = Arc::default();
        let recall = open(&recalls, &holder, 1);
        let mut renewal = Box::pin(renew_window(&recalls, LENGTH));
        assert!(pending(&mut renewal).await);

        let giving_up = recalls.expired(recall);
        recalls.close(recall);
        assert!(
            pending(&mut renewal).await,
            "the renewal waits for the give-up"
        );
        drop(giving_up);
        renewal.await;
    }

    #[tokio::test]
    async fn a_renewal_that_granted_no_window_neither_ends_a_lapse_nor_keeps_one_from_starting() {
        let lapsed = renewed().await;
        lapse(&lapsed);
        lapsed.withhold();
        renew_window(&lapsed, LENGTH).await;
        assert_eq!(lapsed.delivery(), Delivery::Impossible);

        let withheld = renewed().await;
        withheld.withhold();
        lapse(&withheld);
        renew_window(&withheld, LENGTH).await;
        assert_eq!(withheld.delivery(), Delivery::Impossible);
    }

    /// Ends a lapse with a reply to `recall` or a new subscription.
    type Recover = fn(&Recalls, u64);

    const RECOVERIES: [(&str, Recover); 2] = [
        ("a late reply", |recalls, recall| recalls.replied(recall)),
        ("a new subscription", |recalls, _| {
            recalls.route(Some(&NotificationQueue::new()));
        }),
    ];

    #[tokio::test]
    async fn the_end_of_a_lapse_leaves_a_withheld_window_withheld() {
        for (recovery, recover) in RECOVERIES {
            let holder = Arc::default();
            let withheld_first = renewed().await;
            withheld_first.withhold();
            let recall = open(&withheld_first, &holder, 1);
            expire(&withheld_first, recall);
            recover(&withheld_first, recall);
            assert_eq!(
                withheld_first.delivery(),
                Delivery::Impossible,
                "withhold, lapse, then {recovery}"
            );
            assert!(
                !withheld_first.granted(),
                "withhold, lapse, then {recovery}"
            );

            let lapsed_first = renewed().await;
            let recall = open(&lapsed_first, &holder, 1);
            expire(&lapsed_first, recall);
            lapsed_first.withhold();
            recover(&lapsed_first, recall);
            assert_eq!(
                lapsed_first.delivery(),
                Delivery::Impossible,
                "lapse, withhold, then {recovery}"
            );
            assert!(!lapsed_first.granted(), "lapse, withhold, then {recovery}");
        }
    }

    #[tokio::test]
    async fn the_end_of_a_lapse_restores_a_window_renewed_meanwhile() {
        for (recovery, recover) in RECOVERIES {
            let holder = Arc::default();
            let recalls = renewed().await;
            let recall = open(&recalls, &holder, 1);
            expire(&recalls, recall);
            renew_window(&recalls, LENGTH).await;
            assert!(!recalls.granted());
            recover(&recalls, recall);
            assert_eq!(recalls.delivery(), Delivery::Possible, "after {recovery}");
            assert!(recalls.granted(), "after {recovery}");
        }
    }

    #[tokio::test]
    async fn a_reply_before_the_deadline_settles_the_recall_once_and_lapses_nothing() {
        let recalls = renewed().await;
        let holder = Arc::default();
        let recall = open(&recalls, &holder, 1);
        recalls.replied(recall);
        assert!(recalls.expired(recall).is_none());
        recalls.replied(recall);
        assert_eq!(holder.calls(), [(recall, true)]);
        assert_eq!(recalls.delivery(), Delivery::Possible);
    }

    #[tokio::test]
    async fn an_expired_recall_settles_once_and_a_late_reply_only_ends_the_lapse() {
        let recalls = renewed().await;
        let holder = Arc::default();
        let recall = open(&recalls, &holder, 1);
        let lapse = recalls.expired(recall).expect("the recall expires");
        assert!(
            recalls.expired(recall).is_none(),
            "the first expiry removed the holder"
        );
        drop(lapse);
        recalls.replied(recall);
        assert_eq!(holder.calls(), [(recall, false)]);
        assert_eq!(recalls.delivery(), Delivery::Possible);
    }

    #[tokio::test]
    async fn a_recall_whose_holder_dropped_lapses_nothing() {
        let recalls = renewed().await;
        let recall = open(&recalls, &Arc::default(), 1);
        assert!(recalls.expired(recall).is_none());
        assert_eq!(recalls.delivery(), Delivery::Possible);
    }

    #[tokio::test]
    async fn a_lapse_visits_every_live_registration_of_the_session_only() {
        let recalls = renewed().await;
        let other = renewed().await;
        let lapsables: [Arc<Lapses>; 3] = Default::default();
        let [registered, unregistered, elsewhere] = lapsables.each_ref();
        let registration = recalls.register(Arc::downgrade(registered) as Weak<dyn Lapsable>);
        drop(recalls.register(Arc::downgrade(unregistered) as Weak<dyn Lapsable>));
        let other_registration = other.register(Arc::downgrade(elsewhere) as Weak<dyn Lapsable>);

        recalls.give_up_lapsed();
        assert_eq!(lapsables.each_ref().map(|lapses| lapses.count()), [1, 0, 0]);
        drop((registration, other_registration));
    }

    #[tokio::test]
    async fn a_recall_sent_while_the_session_is_lapsed_is_due_at_once() {
        let recalls = renewed().await;
        lapse(&recalls);
        renew_window(&recalls, LENGTH).await;
        let (_, due) = send(&recalls, 2);
        assert!(
            due <= Instant::now(),
            "the window renewed during the lapse does not bound the recall"
        );
    }

    #[test]
    fn a_renewal_withheld_before_any_window_was_granted_leaves_no_delivery() {
        let recalls = Recalls::new();
        recalls.route(Some(&NotificationQueue::new()));
        recalls.withhold();
        assert_eq!(recalls.delivery(), Delivery::Impossible);
        assert!(
            recalls.window_passed() <= Instant::now(),
            "no window bounds a recall"
        );
    }
}
