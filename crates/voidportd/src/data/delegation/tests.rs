use std::os::fd::AsFd;
use std::time::Duration;

use voidport_proto::ops::recall::Recall;
use voidport_test_host::TempDir;

use super::*;
use crate::data::descriptor_budget::DescriptorBudget;
use crate::data::leases::{Coverage, LeaseThread, Leases};
use crate::data::rig::{pinned_file, pinned_path, renew_window, sent_recall};
use crate::data::subscribe::NotificationQueue;
use crate::data::tests::pending;
use crate::data::unnamed::NodeFd;

struct Rig {
    thread: LeaseThread,
    scratch: TempDir,
    queue: Arc<NotificationQueue>,
    recalls: Arc<Recalls>,
    pinned: NodeFd,
    identity: NodeIdentity,
    delegation: Arc<Delegation>,
}

async fn rig(name: &str, renewed: bool) -> Rig {
    let thread = LeaseThread::start(DescriptorBudget::new(4), tokio::runtime::Handle::current())
        .expect("the lease thread starts");
    let scratch = TempDir::new(name);
    let (pinned, identity) = pinned_file(&scratch, "file");
    let queue = NotificationQueue::new();
    let recalls = Recalls::new();
    recalls.route(Some(&queue));
    if renewed {
        renew_window(&recalls, Duration::from_secs(60)).await;
    }
    let delegation = Delegation::new(1, identity, Coverage::HostLease, &recalls, thread.leases());
    Rig {
        thread,
        scratch,
        queue,
        recalls,
        pinned,
        identity,
        delegation,
    }
}

impl Rig {
    /// The state of a delegation the kernel granted, which the bookkeeping
    /// reads from the kernel only at a break, in a holding of its own.
    fn held(&self, delegation: &Arc<Delegation>) -> Holding {
        let slot = delegation
            .leases
            .delegation_slot(delegation)
            .expect("a slot");
        let description = Description::open(self.pinned.as_fd(), OFlags::RDONLY).expect("readable");
        let file = LeaseFile::new(&delegation.leases, description, Some(slot), delegation);
        let mut guarded = delegation.locked();
        guarded.takes += 1;
        let holding = Holding(guarded.takes);
        guarded.state = State::held(Placed::Host(file), holding);
        holding
    }

    async fn recall_sent(&self) -> Recall {
        sent_recall(&self.recalls, &self.queue).await
    }

    async fn sent_nothing(&self) -> bool {
        pending(&mut Box::pin(self.queue.next())).await
    }
}

#[tokio::test]
async fn a_recall_covers_what_was_granted_and_the_reply_gives_the_delegation_up() {
    let rig = rig("delegation-recall", true).await;
    let held = rig.held(&rig.delegation);
    assert!(
        rig.delegation
            .record_grant(held, Grant::Attributes, || true)
    );
    assert!(rig.delegation.record_grant(held, Grant::OwnName, || true));

    rig.delegation.recall();
    let recall = rig.recall_sent().await;
    assert_eq!(recall.node_id.get(), 1);
    assert_eq!(
        Grants::from_wire(recall.covers),
        Grants::ATTRIBUTES | Grants::NAMES,
        "the recall covers everything granted"
    );
    assert!(
        !rig.delegation
            .record_grant(held, Grant::Attributes, || true),
        "nothing is granted while the recall runs"
    );
    let id = recall.recall.get();
    rig.recalls.replied(id + 1);
    assert!(rig.delegation.held(), "another recall is not this one");
    rig.recalls.replied(id);
    assert!(!rig.delegation.held(), "the reply gives the delegation up");
}

#[tokio::test]
async fn a_delegation_nothing_was_granted_under_is_given_up_without_a_recall() {
    let rig = rig("delegation-ungranted", true).await;
    let held = rig.held(&rig.delegation);
    assert!(
        !rig.delegation
            .record_grant(held, Grant::Attributes, || false),
        "a grant read under a namespace replaced since is not made"
    );
    rig.delegation.recall();
    assert!(!rig.delegation.held());
    assert!(rig.sent_nothing().await, "no recall is sent");
}

#[tokio::test]
async fn a_name_is_granted_under_both_delegations_or_under_neither() {
    let rig = rig("delegation-both", true).await;
    let directory = Delegation::new(
        2,
        rig.identity,
        Coverage::HostLease,
        &rig.recalls,
        rig.thread.leases(),
    );
    let entry = rig.held(&rig.delegation);
    let names = |directory_held, entry_held| {
        [
            Under {
                delegation: &directory,
                holding: directory_held,
                grant: Grant::EntryName {
                    of_a_directory: false,
                },
            },
            Under {
                delegation: &rig.delegation,
                holding: entry_held,
                grant: Grant::OwnName,
            },
        ]
    };
    assert!(
        !grant_under(&names(entry, entry), || true),
        "the directory is not delegated"
    );
    rig.delegation.recall();
    assert!(
        rig.sent_nothing().await,
        "the entry recorded no grant, so nothing is recalled"
    );

    let entry = rig.held(&rig.delegation);
    let held = rig.held(&directory);
    assert!(
        !grant_under(&names(held, entry), || false),
        "the namespace was replaced since the read"
    );
    assert!(grant_under(&names(held, entry), || true));
    directory.recall();
    assert_eq!(rig.recall_sent().await.node_id.get(), 2);
}

#[tokio::test]
async fn a_grant_read_under_an_earlier_holding_is_not_recorded_under_a_later_one() {
    let rig = rig("delegation-holding", true).await;
    let read_under = rig.held(&rig.delegation);
    rig.delegation.relinquish();
    let held = rig.held(&rig.delegation);
    assert_ne!(read_under, held);
    assert!(
        !rig.delegation
            .record_grant(read_under, Grant::Attributes, || true),
        "the delegation was given up and taken again since the read"
    );
    rig.delegation.recall();
    assert!(rig.sent_nothing().await, "nothing was granted to recall");
}

#[tokio::test]
async fn a_relinquished_delegation_is_given_up_and_its_recall_closed() {
    let rig = rig("delegation-relinquish", true).await;
    let held = rig.held(&rig.delegation);
    assert!(
        rig.delegation
            .record_grant(held, Grant::Attributes, || true)
    );
    rig.delegation.relinquish();
    assert!(!rig.delegation.held());
    assert!(rig.sent_nothing().await, "no recall is sent");

    let held = rig.held(&rig.delegation);
    assert!(
        rig.delegation
            .record_grant(held, Grant::Attributes, || true)
    );
    rig.delegation.recall();
    let recall = rig.recall_sent().await;
    assert_eq!(Grants::from_wire(recall.covers), Grants::ATTRIBUTES);
    rig.delegation.relinquish();
    assert!(!rig.delegation.held());
    let mut renewal = Box::pin(renew_window(&rig.recalls, Duration::from_secs(60)));
    assert!(
        !pending(&mut renewal).await,
        "a renewal waits for no open recall"
    );
}

/// The leases run on the test runtime with a paused clock, so the recall
/// deadline passes once every other task waits.
#[tokio::test(start_paused = true)]
async fn an_unanswered_recall_gives_up_every_delegation_of_the_session_without_a_recall() {
    let rig = rig("delegation-lapse", true).await;
    let (leases, serving) =
        Leases::serve_here(DescriptorBudget::new(4), tokio::runtime::Handle::current())
            .expect("the leases start");
    let serving = tokio::spawn(serving);
    let (other_pinned, other_identity) = pinned_file(&rig.scratch, "other");
    let delegate = |node_id, identity| {
        Delegation::new(
            node_id,
            identity,
            Coverage::HostLease,
            &rig.recalls,
            &leases,
        )
    };
    let (recalled, other) = (delegate(1, rig.identity), delegate(2, other_identity));
    for delegation in [&recalled, &other] {
        let held = rig.held(delegation);
        assert!(delegation.record_grant(held, Grant::Attributes, || true));
    }

    recalled.recall();
    assert_eq!(rig.recall_sent().await.node_id.get(), 1);
    recalled.recall_settled().await;
    assert!(!recalled.held());
    assert!(
        !other.held(),
        "the server gives up the other delegation as well"
    );
    assert!(rig.sent_nothing().await, "without a recall");
    assert_eq!(
        other.acquire(other_pinned.as_fd(), None),
        None,
        "the server grants the lapsed session zero delegations"
    );
    serving.abort();
}

#[tokio::test]
async fn a_guest_whose_recalls_cannot_be_delivered_gets_no_delegation() {
    let rig = rig("delegation-unrenewed", false).await;
    assert_eq!(rig.delegation.acquire(rig.pinned.as_fd(), None), None);
    assert!(
        matches!(rig.delegation.locked().state, State::Free),
        "no delegation is tried before the first renewal"
    );
}

#[tokio::test]
async fn a_change_of_the_records_recalls_the_grants_of_the_file_in_every_session() {
    let rig = rig("delegation-records", true).await;
    let other = Delegation::new(
        2,
        rig.identity,
        Coverage::HostLease,
        &rig.recalls,
        rig.thread.leases(),
    );
    for delegation in [&rig.delegation, &other] {
        let held = rig.held(delegation);
        assert!(delegation.record_grant(held, Grant::Attributes, || true));
    }

    rig.thread.leases().recall_delegations(rig.identity);
    let recalled = [rig.recall_sent().await, rig.recall_sent().await];
    let mut nodes = recalled.map(|recall| recall.node_id.get());
    nodes.sort_unstable();
    assert_eq!(nodes, [1, 2]);
}

#[tokio::test]
async fn a_change_of_the_mounts_recalls_every_grant_and_holds_off_new_ones() {
    let rig = rig("delegation-mounts", true).await;
    let leases = rig.thread.leases();
    let held = rig.held(&rig.delegation);
    let seen = leases.mount_changes();
    assert!(rig.delegation.record_grant(held, Grant::OwnName, || true));

    leases.mounts_changed();
    assert!(!leases.mounts_settled(seen), "the table changed");
    let recall = rig.recall_sent().await;
    assert_eq!(Grants::from_wire(recall.covers), Grants::NAMES);
    let seen = leases.mount_changes();
    assert!(
        !leases.mounts_settled(seen),
        "nothing is granted while the recall is open"
    );
    rig.recalls.replied(recall.recall.get());
    assert!(leases.mounts_settled(seen), "the guest replied");
}

#[tokio::test]
async fn an_own_change_gives_up_a_delegation_that_granted_only_names_of_files_without_a_recall() {
    let rig = rig("delegation-own-change-names", true).await;
    let held = rig.held(&rig.delegation);
    let file_name = Grant::EntryName {
        of_a_directory: false,
    };
    assert!(rig.delegation.record_grant(held, file_name, || true));
    assert!(rig.delegation.record_grant(held, Grant::OwnName, || true));

    let change = rig.delegation.give_way_to_own_change();
    assert!(!rig.delegation.held(), "the delegation is given up");
    assert!(rig.sent_nothing().await, "no recall is sent");
    assert_eq!(
        rig.delegation.acquire(rig.pinned.as_fd(), None),
        None,
        "the delegation is not taken again while the change runs"
    );
    drop(change);
    assert_eq!(rig.delegation.locked().own_changes, 0, "the change ended");
}

/// The host renames or removes a directory entry without breaking the
/// delegation of that entry, so only the delegation of its directory covers
/// its name.
#[tokio::test]
async fn an_own_change_keeps_a_delegation_that_granted_the_name_of_a_directory() {
    let rig = rig("delegation-own-change-directory-name", true).await;
    let held = rig.held(&rig.delegation);
    let directory_name = Grant::EntryName {
        of_a_directory: true,
    };
    assert!(rig.delegation.record_grant(held, directory_name, || true));

    let change = rig.delegation.give_way_to_own_change();
    assert!(
        rig.delegation.held(),
        "the change breaks it, so the guest drops the name first"
    );
    assert!(
        rig.sent_nothing().await,
        "no recall is sent before the break"
    );
    drop(change);
}

#[tokio::test]
async fn an_own_change_keeps_a_delegation_that_granted_attributes() {
    let rig = rig("delegation-own-change-attributes", true).await;
    let held = rig.held(&rig.delegation);
    assert!(
        rig.delegation
            .record_grant(held, Grant::Attributes, || true)
    );

    let change = rig.delegation.give_way_to_own_change();
    assert!(
        rig.delegation.held(),
        "the change breaks it, so the guest drops the attributes first"
    );
    assert!(
        rig.sent_nothing().await,
        "no recall is sent before the break"
    );
    drop(change);
}

/// One session of a directory whose delegation the host grants.
struct DirectorySession {
    queue: Arc<NotificationQueue>,
    recalls: Arc<Recalls>,
    delegation: Arc<Delegation>,
}

impl DirectorySession {
    async fn new(node_id: u64, identity: NodeIdentity, thread: &LeaseThread) -> Self {
        let queue = NotificationQueue::new();
        let recalls = Recalls::new();
        recalls.route(Some(&queue));
        renew_window(&recalls, Duration::from_secs(60)).await;
        let delegation = Delegation::new(
            node_id,
            identity,
            Coverage::HostLease,
            &recalls,
            thread.leases(),
        );
        Self {
            queue,
            recalls,
            delegation,
        }
    }
}

/// A directory the session changes is given up first, so the change waits
/// for no recall to the session that makes it, and the delegation of another
/// session is recalled before the change goes ahead.
#[tokio::test]
async fn an_own_change_waits_for_no_recall_of_its_session_and_recalls_the_others() {
    let thread = LeaseThread::start(DescriptorBudget::new(4), tokio::runtime::Handle::current())
        .expect("the lease thread starts");
    let scratch = TempDir::new("delegation-own-change-directory");
    let (pinned, identity) = pinned_path(&scratch.join(""));
    let own = DirectorySession::new(1, identity, &thread).await;
    let other = DirectorySession::new(2, identity, &thread).await;
    let Some(own_held) = own.delegation.acquire(pinned.as_fd(), None) else {
        assert_eq!(
            other.delegation.acquire(pinned.as_fd(), None),
            None,
            "the host delegates the directory to no session"
        );
        return;
    };
    let other_held = other
        .delegation
        .acquire(pinned.as_fd(), None)
        .expect("the host delegates the directory to the other session too");
    let file_name = Grant::EntryName {
        of_a_directory: false,
    };
    for (session, held) in [(&own, own_held), (&other, other_held)] {
        assert!(session.delegation.record_grant(held, file_name, || true));
    }

    let change = own.delegation.give_way_to_own_change();
    let made = scratch.join("made");
    let mkdir = tokio::task::spawn_blocking(move || {
        rustix::fs::mkdir(&made, rustix::fs::Mode::from_raw_mode(0o755))
    });
    let recall = sent_recall(&other.recalls, &other.queue).await;
    assert_eq!(recall.node_id.get(), 2, "the other session is recalled");
    other.recalls.replied(recall.recall.get());
    mkdir
        .await
        .expect("the change runs to its end")
        .expect("the directory is made");
    drop(change);
    assert!(
        pending(&mut Box::pin(own.queue.next())).await,
        "the session that made the change is not recalled"
    );
    assert!(!own.delegation.held());
}

#[tokio::test]
async fn an_immutable_delegation_is_held_beside_a_host_writer_and_never_placed_on_the_host() {
    let rig = rig("delegation-immutable-held", true).await;
    let path = rig.scratch.join("file");
    let writer = rustix::fs::open(&path, OFlags::WRONLY, rustix::fs::Mode::empty())
        .expect("the host writer opens");
    assert_eq!(
        rig.delegation.acquire(rig.pinned.as_fd(), None),
        None,
        "the host delegates nothing beside its writer"
    );
    let immutable = Delegation::new(
        2,
        rig.identity,
        Coverage::Immutable,
        &rig.recalls,
        rig.thread.leases(),
    );

    let held = immutable
        .acquire(rig.pinned.as_fd(), None)
        .expect("an immutable delegation is held");
    assert!(immutable.record_grant(held, Grant::Attributes, || true));
    assert!(immutable.record_grant(held, Grant::OwnName, || true));
    assert!(
        matches!(
            &immutable.locked().state,
            State::Delegated(delegated) if matches!(delegated.placed, Placed::Server { .. })
        ),
        "nothing is placed on the host"
    );
    drop(writer);
    assert!(rig.sent_nothing().await, "the host writer recalls nothing");
}

#[tokio::test]
async fn a_change_of_the_server_recalls_the_grants_under_an_immutable_delegation() {
    let rig = rig("delegation-immutable-recalled", true).await;
    let held = rig.held(&rig.delegation);
    assert!(
        rig.delegation
            .record_grant(held, Grant::Attributes, || true)
    );
    let immutable = Delegation::new(
        2,
        rig.identity,
        Coverage::Immutable,
        &rig.recalls,
        rig.thread.leases(),
    );
    let held = immutable
        .acquire(rig.pinned.as_fd(), None)
        .expect("an immutable delegation is held");
    assert!(immutable.record_grant(held, Grant::OwnName, || true));

    let recalling = rig
        .thread
        .leases()
        .recall_immutable_delegations(rig.identity);
    assert!(
        matches!(recalling.as_slice(), [only] if Arc::ptr_eq(only, &immutable)),
        "the change waits for the recall of the immutable one only"
    );
    let recall = rig.recall_sent().await;
    assert_eq!(
        recall.node_id.get(),
        2,
        "only the immutable one is recalled"
    );
    assert_eq!(Grants::from_wire(recall.covers), Grants::NAMES);
    assert!(rig.sent_nothing().await);
    assert!(
        rig.delegation.held(),
        "the host delegation is left to the host to break"
    );
    assert_eq!(
        immutable.acquire(rig.pinned.as_fd(), None),
        None,
        "nothing is granted while the recall runs"
    );
    assert!(immutable.recalling());
    rig.recalls.replied(recall.recall.get());
    immutable.recall_settled().await;
    assert!(
        immutable.acquire(rig.pinned.as_fd(), None).is_some(),
        "it is taken again after the reply"
    );
}

#[tokio::test]
async fn a_change_of_the_server_holds_back_an_immutable_delegation_until_it_ends() {
    let rig = rig("delegation-immutable-held-back", true).await;
    let immutable = Delegation::new(
        2,
        rig.identity,
        Coverage::Immutable,
        &rig.recalls,
        rig.thread.leases(),
    );
    let change = rig.thread.leases().count_writer(rig.identity);

    assert_eq!(
        immutable.acquire(rig.pinned.as_fd(), None),
        None,
        "nothing is granted while the change runs"
    );
    drop(change);
    assert!(
        immutable.acquire(rig.pinned.as_fd(), None).is_some(),
        "it is taken once the change ended"
    );
}

#[tokio::test]
async fn an_immutable_delegation_is_recalled_by_the_stop_of_the_server() {
    let rig = rig("delegation-immutable-stopped", true).await;
    let immutable = Delegation::new(
        2,
        rig.identity,
        Coverage::Immutable,
        &rig.recalls,
        rig.thread.leases(),
    );
    let held = immutable
        .acquire(rig.pinned.as_fd(), None)
        .expect("an immutable delegation is held");
    assert!(immutable.record_grant(held, Grant::OwnName, || true));

    let leases = Arc::clone(rig.thread.leases());
    let stopped = tokio::spawn(async move { leases.recall_all().await });
    let recall = rig.recall_sent().await;
    assert_eq!(recall.node_id.get(), 2);
    rig.recalls.replied(recall.recall.get());
    stopped.await.expect("the stop ends");
    assert_eq!(
        immutable.acquire(rig.pinned.as_fd(), None),
        None,
        "nothing is granted once the server stops"
    );
}

#[tokio::test]
async fn a_delegation_placed_after_a_change_of_the_server_was_counted_is_given_up() {
    let rig = rig("delegation-placed-under-change", true).await;
    let change = rig.thread.leases().count_writer(rig.identity);

    let mut guarded = rig.delegation.locked();
    let asked = rig
        .delegation
        .place(&mut guarded.state, rig.pinned.as_fd(), Holding(1), None);
    drop(guarded);
    asked.give_back();
    assert!(!rig.delegation.held(), "nothing is held during the change");
    let writer = rustix::fs::open(
        rig.scratch.join("file"),
        OFlags::WRONLY | OFlags::NONBLOCK,
        rustix::fs::Mode::empty(),
    )
    .expect("no delegation is left on the host for the change to break");
    drop(writer);
    drop(change);
    assert!(
        rig.delegation.acquire(rig.pinned.as_fd(), None).is_some(),
        "the host delegates the file once the change ended"
    );
    rig.delegation.relinquish();
}

/// The box for a held delegation is allocated before the host places the
/// delegation, so where the host refuses the box, nothing is placed on the
/// host.
#[test]
fn a_refused_box_leaves_the_delegation_free_with_nothing_placed_on_the_host() {
    voidport_test_host::alone_on_a_runtime(async || {
        let rig = rig("delegation-refused-box", true).await;
        let refusal = crate::tests::ALLOC.refusal();
        refusal.refuse(&[voidport_test_alloc::Allocations::Exactly(
            std::alloc::Layout::new::<[Delegated; 1]>(),
        )]);
        let refused = rig.delegation.acquire(rig.pinned.as_fd(), None);
        refusal.lift();
        assert_eq!(refused, None);
        assert_eq!(refusal.refused(), 1, "the box of the delegation");
        assert!(matches!(rig.delegation.locked().state, State::Free));
        let host_file = Description::open(rig.pinned.as_fd(), OFlags::RDONLY).expect("readable");
        assert!(
            host_lease::is_undelegated(host_file.fd()),
            "nothing is placed on the host"
        );
        drop(host_file);
        assert!(
            rig.delegation.acquire(rig.pinned.as_fd(), None).is_some(),
            "the next request takes the delegation"
        );
    });
}
