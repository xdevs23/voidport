//! A recall that goes unanswered until the window granted to the guest has
//! surely passed lapses the session. `Recalls::renew` grants zero windows
//! while a recall is open, so the window covering every lease of the session
//! has passed, and the server gives up every lease at once, without a recall.
//! The server grants the session zero leases until the guest replies to a
//! recall or subscribes again.

use std::path::Path;
use std::time::Duration;

use voidport_memory::Memory;
use voidport_proto::ops::recall::Recall;
use voidport_test_host::TempDir;

use super::super::contend::Claim;
use super::super::*;
use super::{ServedLeases, WINDOW, cached, ends, postponed, uncached};
use crate::data::descriptor_budget::DescriptorBudget;
use crate::data::locks::FileLocks;
use crate::data::recall::RecallHolder;
use crate::data::rig::{pinned_path, renew_window, sent_recall};
use crate::data::subscribe::NotificationQueue;
use crate::data::tests::pending;

/// The window that `Guest::start` renews for guests that leave recalls
/// unanswered. The paused test clock runs ahead to the recall deadline, while
/// `Recalls` measures windows on the host clock. A window shorter than
/// [`WINDOW`] lets the windows renewed later outlast that deadline.
const UNANSWERED_WINDOW: Duration = Duration::from_secs(5);

/// A server session whose guest renewed a window of `length`.
struct Guest {
    queue: Arc<NotificationQueue>,
    recalls: Arc<Recalls>,
    locks: FileLocks,
}

impl Guest {
    async fn start(length: Duration) -> Self {
        let queue = NotificationQueue::new();
        let recalls = Recalls::new();
        recalls.route(Some(&queue));
        renew_window(&recalls, length).await;
        Self {
            queue,
            recalls,
            locks: FileLocks::new(&Memory::host()),
        }
    }

    /// Creates a `FileCache` for the file at `path` as node `node_id`.
    fn cache(
        &self,
        leases: &Arc<Leases>,
        path: &Path,
        coverage: Coverage,
        node_id: u64,
    ) -> Opener<'_> {
        let (pinned, identity) = pinned_path(path);
        Opener {
            cache: FileCache::new(node_id, identity, coverage, &self.recalls, leases),
            pinned,
            locks: &self.locks,
        }
    }

    async fn recalled(&self) -> Recall {
        sent_recall(&self.recalls, &self.queue).await
    }
}

struct Opener<'a> {
    cache: Arc<FileCache>,
    pinned: NodeFd,
    locks: &'a FileLocks,
}

impl Opener<'_> {
    fn open(&self, flags: OFlags) -> Result<Grant, Unserved> {
        self.cache.open(&self.pinned, flags, self.locks, &mut None)
    }
}

/// A server session that writes the files. The session never subscribes, so
/// the server grants it zero leases.
struct Writer {
    recalls: Arc<Recalls>,
    locks: FileLocks,
}

impl Writer {
    fn new() -> Self {
        Self {
            recalls: Recalls::new(),
            locks: FileLocks::new(&Memory::host()),
        }
    }

    fn open(&self, leases: &Arc<Leases>, path: &Path) -> Result<Grant, Unserved> {
        let (pinned, identity) = pinned_path(path);
        FileCache::new(0, identity, Coverage::HostLease, &self.recalls, leases).open(
            &pinned,
            OFlags::RDWR,
            &self.locks,
            &mut None,
        )
    }

    /// Opens `path` without waiting for another session that has a lease on
    /// it.
    fn opens_at_once(&self, leases: &Arc<Leases>, path: &Path) -> Grant {
        self.open(leases, path)
            .unwrap_or_else(|_| panic!("the writer opens without waiting"))
    }
}

/// `writer` opens `path` for writing while `stuck` has a lease on `path`, and
/// waits until the recall sent to `stuck` expires unanswered. Returns the
/// recall.
async fn lapse(leases: &Arc<Leases>, stuck: &Guest, writer: &Writer, path: &Path) -> Recall {
    let Err(Unserved::Postponed(recalling)) = writer.open(leases, path) else {
        panic!("the writer waits for the recall of the read lease");
    };
    let recall = stuck.recalled().await;
    recalling
        .ended()
        .await
        .expect("the recall closes once the window has surely passed");
    recall
}

/// Whether a request through `grant`, a handle that caches the pages, fails
/// at once.
async fn fails(grant: &Grant) -> bool {
    ends(&postponed(grant.io())).await == Err(Errno::IO)
}

/// `writer` opens `path` for writing, which breaks the lease of `guest`, and
/// `guest` replies to the recall. Returns the grant of `writer`. While the
/// grant lives, `opener.cache` is in `Lease::Waiting` with a watch.
async fn break_lease(
    leases: &Arc<Leases>,
    guest: &Guest,
    opener: &Opener<'_>,
    writer: &Writer,
    path: &Path,
) -> Grant {
    let Err(Unserved::Postponed(recalling)) = writer.open(leases, path) else {
        panic!("the writer waits for the recall of the read lease");
    };
    let recall = guest.recalled().await;
    guest.recalls.replied(recall.recall.get());
    recalling.ended().await.expect("the guest replied");
    let written = writer.opens_at_once(leases, path);
    assert!(matches!(
        opener.cache.locked().lease,
        Lease::Waiting { watch: Ok(_), .. }
    ));
    written
}

#[tokio::test(start_paused = true)]
async fn an_unanswered_recall_gives_up_every_lease_and_every_kept_page_of_the_session_at_once() {
    let leases = ServedLeases::start(DescriptorBudget::new(8));
    let scratch = TempDir::new("lapse-every-lease");
    let paths: Vec<_> = (1..=5)
        .map(|file| scratch.write(&format!("file-{file}"), b"data"))
        .collect();
    let kept_path = scratch.write("immutable", b"data");
    let stuck = Guest::start(UNANSWERED_WINDOW).await;
    let openers: Vec<_> = (1..)
        .zip(&paths)
        .map(|(node_id, path)| stuck.cache(&leases.leases, path, Coverage::HostLease, node_id))
        .collect();
    let grants: Vec<_> = openers
        .iter()
        .map(|opener| cached(opener.open(OFlags::RDONLY)))
        .collect();
    let kept = stuck.cache(&leases.leases, &kept_path, Coverage::Immutable, 6);
    drop(cached(kept.open(OFlags::RDONLY)));
    assert!(
        openers.iter().all(|opener| opener.cache.leased()),
        "the session leases every file"
    );
    assert!(
        kept.cache.leased(),
        "the guest caches the pages of the closed immutable file"
    );
    let writer = Writer::new();

    let unanswered = lapse(&leases.leases, &stuck, &writer, &paths[0]).await;
    assert_eq!(
        unanswered.node_id.get(),
        1,
        "the server recalls the written file"
    );
    for (opener, path) in openers.iter().zip(&paths) {
        assert!(
            !opener.cache.leased(),
            "the server gives up the lease on {path:?}"
        );
    }
    assert!(
        !kept.cache.leased(),
        "the server gives up the immutable pages"
    );
    let written: Vec<_> = paths[1..]
        .iter()
        .chain([&kept_path])
        .map(|path| writer.opens_at_once(&leases.leases, path))
        .collect();
    assert!(
        pending(&mut Box::pin(stuck.queue.next())).await,
        "the server sends zero other recalls"
    );
    for (grant, path) in grants.iter().zip(&paths) {
        assert!(
            fails(grant).await,
            "a request through a handle that cached the pages of {path:?} fails"
        );
    }
    drop((written, grants));
}

/// After the lapse, the guest of `stuck` renews the window and opens a file.
/// Until `recover` ends the lapse, the opens cache zero pages and a request
/// through a previously cached handle fails. That request then retakes the
/// lease, and the guest replies to the recall.
async fn takes_no_lease_until(recover: impl FnOnce(&Guest, &Recall)) {
    let leases = ServedLeases::start(DescriptorBudget::new(8));
    let scratch = TempDir::new("lapse-sticky");
    let recalled = scratch.write("recalled", b"data");
    let stuck = Guest::start(UNANSWERED_WINDOW).await;
    let opener = stuck.cache(&leases.leases, &recalled, Coverage::HostLease, 1);
    let grant = cached(opener.open(OFlags::RDONLY));
    let unanswered = lapse(&leases.leases, &stuck, &Writer::new(), &recalled).await;

    let fresh = stuck.cache(
        &leases.leases,
        &scratch.write("fresh", b"data"),
        Coverage::HostLease,
        2,
    );
    for renewal in ["first", "second"] {
        renew_window(&stuck.recalls, WINDOW).await;
        drop(uncached(fresh.open(OFlags::RDONLY)));
        assert!(
            !fresh.cache.leased(),
            "the server grants the lapsed session zero leases after the {renewal} renewal"
        );
        assert!(fails(&grant).await);
    }

    recover(&stuck, &unanswered);
    drop(cached(fresh.open(OFlags::RDONLY)));
    assert!(fresh.cache.leased());
    let request = postponed(grant.io());
    let settling = stuck.recalled().await;
    assert_eq!(settling.node_id.get(), 1, "the session retakes the lease");
    stuck.recalls.replied(settling.recall.get());
    request
        .ended()
        .await
        .expect("the request continues under the lease");
    assert!(opener.cache.leased());
}

#[tokio::test(start_paused = true)]
async fn a_lapsed_session_takes_no_lease_until_its_guest_replies_late() {
    takes_no_lease_until(|stuck, unanswered| stuck.recalls.replied(unanswered.recall.get())).await;
}

#[tokio::test(start_paused = true)]
async fn a_lapsed_session_takes_no_lease_until_its_guest_subscribes_again() {
    takes_no_lease_until(|stuck, _| stuck.recalls.route(Some(&stuck.queue))).await;
}

#[tokio::test(start_paused = true)]
async fn a_session_whose_guest_replies_keeps_its_leases_beside_a_lapsed_one() {
    let leases = ServedLeases::start(DescriptorBudget::new(8));
    let scratch = TempDir::new("lapse-beside");
    let recalled = scratch.write("recalled", b"data");
    let shared = scratch.write("shared", b"data");
    let stuck = Guest::start(UNANSWERED_WINDOW).await;
    let healthy = Guest::start(WINDOW).await;
    let stuck_openers = [(1, &recalled), (2, &shared)]
        .map(|(node_id, path)| stuck.cache(&leases.leases, path, Coverage::HostLease, node_id));
    let stuck_grants = stuck_openers
        .each_ref()
        .map(|opener| cached(opener.open(OFlags::RDONLY)));
    let healthy_shared = healthy.cache(&leases.leases, &shared, Coverage::HostLease, 2);
    let healthy_grant = cached(healthy_shared.open(OFlags::RDONLY));
    let writer = Writer::new();

    let unanswered = lapse(&leases.leases, &stuck, &writer, &recalled).await;
    assert_eq!(
        unanswered.node_id.get(),
        1,
        "the server recalls the written file"
    );
    assert!(stuck_openers.iter().all(|opener| !opener.cache.leased()));
    assert!(
        healthy_shared.cache.leased(),
        "the other session still has the lease"
    );
    assert_eq!(healthy.recalls.delivery(), Delivery::Possible);
    let own = healthy.cache(
        &leases.leases,
        &scratch.write("own", b"data"),
        Coverage::HostLease,
        3,
    );
    drop(cached(own.open(OFlags::RDONLY)));
    assert!(own.cache.leased(), "the other session gets new leases");

    let Err(Unserved::Postponed(recalling)) = writer.open(&leases.leases, &shared) else {
        panic!("the writer waits for the recall sent to the other session");
    };
    let recall = healthy.recalled().await;
    assert_eq!(recall.node_id.get(), 2);
    healthy.recalls.replied(recall.recall.get());
    recalling.ended().await.expect("the guest replied");
    drop(writer.opens_at_once(&leases.leases, &shared));
    assert_eq!(healthy.recalls.delivery(), Delivery::Possible);
    drop((healthy_grant, stuck_grants));
}

#[tokio::test(start_paused = true)]
async fn a_withheld_window_fails_a_request_through_a_cached_handle_at_once() {
    let leases = ServedLeases::start(DescriptorBudget::new(8));
    let scratch = TempDir::new("lapse-withheld");
    let path = scratch.write("file", b"data");
    let guest = Guest::start(WINDOW).await;
    let opener = guest.cache(&leases.leases, &path, Coverage::HostLease, 1);
    let grant = cached(opener.open(OFlags::RDONLY));
    let written = break_lease(&leases.leases, &guest, &opener, &Writer::new(), &path).await;

    guest.recalls.withhold();
    assert!(fails(&grant).await);
    drop((written, grant));
}

/// The test calls `RecallHolder::settle` instead of `Recalls::expired`, so the
/// session never lapses and `FileCache::lapsed` never ends the lease.
#[tokio::test(start_paused = true)]
async fn an_unanswered_settling_recall_gives_up_the_lease_at_once() {
    let leases = ServedLeases::start(DescriptorBudget::new(8));
    let scratch = TempDir::new("lapse-settle");
    for (node_id, coverage) in [(1, Coverage::HostLease), (2, Coverage::Immutable)] {
        let path = scratch.write(&format!("file-{node_id}"), b"data");
        let guest = Guest::start(WINDOW).await;
        let opener = guest.cache(&leases.leases, &path, coverage, node_id);
        let grant = cached(opener.open(OFlags::RDONLY));
        {
            let mut state = opener.cache.locked();
            let Lease::Held { file, .. } = std::mem::take(&mut state.lease) else {
                panic!("the open leases the file");
            };
            opener.cache.recall_on(&mut state, file, Then::Settle);
        }
        let recall = guest.recalled().await;

        Arc::clone(&opener.cache).settle(recall.recall.get(), false);
        let state = opener.cache.locked();
        assert!(
            matches!(state.lease, Lease::Waiting { .. }),
            "{coverage:?}: the cached handle waits for the next lease"
        );
        assert_eq!(
            matches!(state.remains, Some(Remains::Unanswered)),
            coverage == Coverage::Immutable,
            "{coverage:?}: the next open drops the pages of an immutable file"
        );
        drop(state);
        drop(grant);
    }
}

/// The late reply arrives after the subscription ended, so `Recalls::delivery`
/// returns `Delivery::Pending` until the guest subscribes again. A claim before
/// that would open a recall whose deadline already passed.
#[tokio::test(start_paused = true)]
async fn a_request_after_the_end_of_a_lapse_waits_for_delivery_before_it_retakes_the_lease() {
    let leases = ServedLeases::start(DescriptorBudget::new(8));
    let scratch = TempDir::new("lapse-pending");
    let path = scratch.write("file", b"data");
    let stuck = Guest::start(UNANSWERED_WINDOW).await;
    let opener = stuck.cache(&leases.leases, &path, Coverage::HostLease, 1);
    let grant = cached(opener.open(OFlags::RDONLY));
    let unanswered = lapse(&leases.leases, &stuck, &Writer::new(), &path).await;
    stuck.recalls.route(None);
    stuck.recalls.replied(unanswered.recall.get());
    assert_eq!(stuck.recalls.delivery(), Delivery::Pending);

    let request = postponed(grant.io());
    let mut ended = Box::pin(request.ended());
    assert!(
        pending(&mut ended).await,
        "the request waits instead of failing"
    );
    assert!(
        !opener.cache.leased(),
        "the session has zero leases before the next subscription"
    );
    assert_eq!(
        stuck.recalls.delivery(),
        Delivery::Pending,
        "the session does not lapse again"
    );

    renew_window(&stuck.recalls, WINDOW).await;
    stuck.recalls.route(Some(&stuck.queue));
    let settling = stuck.recalled().await;
    assert_eq!(settling.node_id.get(), 1, "the session retakes the lease");
    ended.await.expect("the request continues under the lease");
    stuck.recalls.replied(settling.recall.get());
    assert!(opener.cache.leased());
    assert_eq!(stuck.recalls.delivery(), Delivery::Possible);
}

/// The writer blocks the lease on `parked` until the lapse. Then a request
/// through the cached handle fails, and the request through the uncached
/// handle continues once the session recovers.
#[tokio::test(start_paused = true)]
async fn a_lapse_fails_parked_cached_requests_and_resumes_parked_uncached_ones_after_recovery() {
    let leases = ServedLeases::start(DescriptorBudget::new(8));
    let scratch = TempDir::new("lapse-parked");
    let parked_path = scratch.write("parked", b"data");
    let recalled_path = scratch.write("recalled", b"data");
    let stuck = Guest::start(UNANSWERED_WINDOW).await;
    let parked = stuck.cache(&leases.leases, &parked_path, Coverage::HostLease, 1);
    let recalled = stuck.cache(&leases.leases, &recalled_path, Coverage::HostLease, 2);
    let cached_grant = cached(parked.open(OFlags::RDONLY));
    drop(cached(recalled.open(OFlags::RDONLY)));
    let writer = Writer::new();
    let written = break_lease(&leases.leases, &stuck, &parked, &writer, &parked_path).await;
    let uncached_grant = uncached(parked.open(OFlags::RDONLY));
    let cached_request = postponed(cached_grant.io());
    let uncached_request = postponed(uncached_grant.io());
    assert!(pending(&mut Box::pin(cached_request.ended())).await);
    assert!(
        parked.cache.locked().lease.claimed().is_some(),
        "the session claims the lease that the writer blocks"
    );

    let unanswered = lapse(&leases.leases, &stuck, &writer, &recalled_path).await;
    assert_eq!(
        ends(&cached_request).await,
        Err(Errno::IO),
        "the parked request through the cached handle fails"
    );
    drop(cached_request);
    assert_eq!(
        parked.cache.locked().lease.claimed(),
        None,
        "the lapse clears the claim"
    );
    let healthy = Guest::start(WINDOW).await;
    let healthy_parked = healthy.cache(&leases.leases, &parked_path, Coverage::HostLease, 1);
    assert!(
        healthy_parked
            .cache
            .claim(Kind::Write, Claim::Contending)
            .is_ok(),
        "the lapsed session blocks zero claims of other sessions"
    );
    drop(healthy_parked);
    let mut uncached_ended = Box::pin(uncached_request.ended());
    assert!(
        pending(&mut uncached_ended).await,
        "the request through the uncached handle waits"
    );

    drop(written);
    renew_window(&stuck.recalls, WINDOW).await;
    stuck.recalls.replied(unanswered.recall.get());
    let settling = stuck.recalled().await;
    assert_eq!(
        settling.node_id.get(),
        1,
        "the session retakes the lease on the parked file"
    );
    uncached_ended
        .await
        .expect("the request through the uncached handle continues");
    stuck.recalls.replied(settling.recall.get());
    drop(uncached_grant.io().expect("the request reads the file"));
    drop((uncached_grant, cached_grant));
}

/// A request retakes the lease without waiting for it, and the writer blocks
/// `take_claimed`, so the claim outlives the request.
#[tokio::test(start_paused = true)]
async fn a_lapse_clears_a_claim_that_no_request_waits_for() {
    let leases = ServedLeases::start(DescriptorBudget::new(8));
    let scratch = TempDir::new("lapse-idle-claim");
    let claimed_path = scratch.write("claimed", b"data");
    let recalled_path = scratch.write("recalled", b"data");
    let stuck = Guest::start(UNANSWERED_WINDOW).await;
    let claimed = stuck.cache(&leases.leases, &claimed_path, Coverage::HostLease, 1);
    let recalled = stuck.cache(&leases.leases, &recalled_path, Coverage::HostLease, 2);
    let grant = cached(claimed.open(OFlags::RDONLY));
    drop(cached(recalled.open(OFlags::RDONLY)));
    let writer = Writer::new();
    let written = break_lease(&leases.leases, &stuck, &claimed, &writer, &claimed_path).await;
    claimed.cache.retake(&mut claimed.cache.locked());
    assert!(claimed.cache.locked().lease.claimed().is_some());

    let unanswered = lapse(&leases.leases, &stuck, &writer, &recalled_path).await;
    assert_eq!(
        unanswered.node_id.get(),
        2,
        "the server recalls the written file"
    );
    assert_eq!(claimed.cache.locked().lease.claimed(), None);
    drop((written, grant));
}

#[tokio::test(start_paused = true)]
async fn an_immutable_file_open_across_a_lapse_drops_the_pages_at_the_next_open() {
    let leases = ServedLeases::start(DescriptorBudget::new(8));
    let scratch = TempDir::new("lapse-immutable-open");
    let immutable_path = scratch.write("immutable", b"data");
    let recalled_path = scratch.write("recalled", b"data");
    let stuck = Guest::start(UNANSWERED_WINDOW).await;
    let immutable = stuck.cache(&leases.leases, &immutable_path, Coverage::Immutable, 1);
    let recalled = stuck.cache(&leases.leases, &recalled_path, Coverage::HostLease, 2);
    let grant = cached(immutable.open(OFlags::RDONLY));
    assert_eq!(grant.pages(), Pages::Kept);
    drop(cached(recalled.open(OFlags::RDONLY)));

    let unanswered = lapse(&leases.leases, &stuck, &Writer::new(), &recalled_path).await;
    assert!(!immutable.cache.leased());
    drop(grant);
    renew_window(&stuck.recalls, WINDOW).await;
    stuck.recalls.replied(unanswered.recall.get());
    let grant = cached(immutable.open(OFlags::RDONLY));
    assert_eq!(grant.pages(), Pages::Taken);
    drop(grant);
}

/// The tries for the request through the uncached handle wait across the lapse
/// for `Until::Deliverable`, and that wait holds the cache. A withheld window
/// ends the renewals of the guest for good, so the tries end, and the request
/// waits until the server stops.
#[tokio::test(start_paused = true)]
async fn a_withheld_window_ends_the_tries_that_wait_across_a_lapse() {
    let leases = ServedLeases::start(DescriptorBudget::new(8));
    let scratch = TempDir::new("lapse-withheld-tries");
    let parked_path = scratch.write("parked", b"data");
    let recalled_path = scratch.write("recalled", b"data");
    let stuck = Guest::start(UNANSWERED_WINDOW).await;
    let parked = stuck.cache(&leases.leases, &parked_path, Coverage::HostLease, 1);
    let recalled = stuck.cache(&leases.leases, &recalled_path, Coverage::HostLease, 2);
    let cached_grant = cached(parked.open(OFlags::RDONLY));
    drop(cached(recalled.open(OFlags::RDONLY)));
    let writer = Writer::new();
    let written = break_lease(&leases.leases, &stuck, &parked, &writer, &parked_path).await;
    let uncached_grant = uncached(parked.open(OFlags::RDONLY));
    let request = postponed(uncached_grant.io());
    let mut ended = Box::pin(request.ended());
    assert!(pending(&mut ended).await);
    assert_eq!(
        lapse(&leases.leases, &stuck, &writer, &recalled_path)
            .await
            .node_id
            .get(),
        2,
        "the server recalls the written file"
    );
    tokio::task::yield_now().await;
    let holders = Arc::strong_count(&parked.cache);

    stuck.recalls.withhold();
    assert!(stuck.recalls.delivery_lost());
    tokio::task::yield_now().await;
    assert_eq!(
        Arc::strong_count(&parked.cache),
        holders - 1,
        "the tries end and drop their wait for `Until::Deliverable`"
    );
    assert!(
        pending(&mut ended).await,
        "the request through the uncached handle waits until the server stops"
    );
    drop((written, uncached_grant, cached_grant));
}

/// The open of the uncached handle claims the lease that the writer blocks,
/// and the request through the cached handle waits for it. Once that request
/// is gone and the window is withheld, the claim ends, whether the drop of the
/// request or the first try of the tries that the request started sees the
/// withheld window first.
#[tokio::test(start_paused = true)]
async fn a_claim_that_no_request_waits_for_ends_once_the_window_is_withheld() {
    for withheld_before_the_drop in [true, false] {
        let leases = ServedLeases::start(DescriptorBudget::new(8));
        let scratch = TempDir::new("lapse-withheld-claim");
        let path = scratch.write("file", b"data");
        let guest = Guest::start(WINDOW).await;
        let opener = guest.cache(&leases.leases, &path, Coverage::HostLease, 1);
        let cached_grant = cached(opener.open(OFlags::RDONLY));
        let writer = Writer::new();
        let written = break_lease(&leases.leases, &guest, &opener, &writer, &path).await;
        let uncached_grant = uncached(opener.open(OFlags::RDONLY));
        let request = postponed(cached_grant.io());
        assert!(pending(&mut Box::pin(request.ended())).await);
        assert!(opener.cache.locked().lease.claimed().is_some());

        if withheld_before_the_drop {
            guest.recalls.withhold();
            drop(request);
        } else {
            drop(request);
            guest.recalls.withhold();
            assert!(
                opener.cache.locked().lease.claimed().is_some(),
                "the claim outlives the request until the next try"
            );
            tokio::task::yield_now().await;
        }
        assert!(
            matches!(
                opener.cache.locked().lease,
                Lease::Waiting {
                    claimed: false,
                    retrying: None,
                    ..
                }
            ),
            "withheld before the drop: {withheld_before_the_drop}"
        );
        let other = Guest::start(WINDOW).await;
        let other_opener = other.cache(&leases.leases, &path, Coverage::HostLease, 1);
        assert!(
            other_opener
                .cache
                .claim(Kind::Write, Claim::Yielding)
                .is_ok(),
            "withheld before the drop: {withheld_before_the_drop}: the session blocks zero \
             claims of other sessions"
        );
        drop((written, uncached_grant, cached_grant));
    }
}
