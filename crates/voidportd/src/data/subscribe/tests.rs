use super::*;
use voidport_proto::opcode::notifications;

/// Whether the fan-out feeds the subscriber `id` through `queue`.
pub(crate) fn feeds(subscribers: &Subscribers, id: u64, queue: &Arc<NotificationQueue>) -> bool {
    subscribers
        .locked()
        .get(&id)
        .is_some_and(|subscriber| Arc::ptr_eq(&subscriber.queue, queue))
}

fn entry(mode: EffectiveMode, kind: ShareKind) -> ShareEntry {
    ShareEntry { mode, kind }
}

fn set(entries: &[(&str, EffectiveMode, ShareKind)]) -> Arc<ShareSet> {
    Arc::new(
        entries
            .iter()
            .map(|(path, mode, kind)| ((*path).to_owned(), entry(*mode, *kind)))
            .collect(),
    )
}

fn opcode(frame: &[u8]) -> u16 {
    u16::from_le_bytes([frame[0], frame[1]])
}

fn delta(sent: &Arc<ShareSet>, latest: &Arc<ShareSet>) -> Delta {
    Delta {
        sent: Arc::clone(sent),
        latest: Arc::clone(latest),
    }
}

/// The opcodes of the notifications of `changes`, each encoded in a frame of
/// [`SHARE_CHANGE_LONGEST`] bytes.
fn change_opcodes<'a>(changes: impl Iterator<Item = ShareChange<'a>>) -> Vec<u16> {
    let mut frame = vec![0u8; SHARE_CHANGE_LONGEST];
    changes
        .map(|change| {
            let len = change.frame(&mut frame).expect("every change encodes");
            assert!(len <= SHARE_CHANGE_LONGEST);
            opcode(&frame[..len])
        })
        .collect()
}

async fn is_idle(queue: &NotificationQueue) -> bool {
    let mut next = std::pin::pin!(queue.next());
    std::future::poll_fn(|cx| std::task::Poll::Ready(next.as_mut().poll(cx).is_pending())).await
}

async fn snapshot_of(queue: &NotificationQueue) -> Snapshot {
    match queue.next().await {
        Wake::Shares(ShareUpdate::Snapshot(snapshot)) => snapshot,
        other => panic!("a snapshot, not {other:?}"),
    }
}

async fn delta_of(queue: &NotificationQueue) -> Delta {
    match queue.next().await {
        Wake::Shares(ShareUpdate::Delta(delta)) => delta,
        other => panic!("a difference, not {other:?}"),
    }
}

async fn ended(queue: &NotificationQueue) -> bool {
    matches!(
        queue.next().await,
        Wake::Shares(ShareUpdate::Ended(frame)) if opcode(&frame) == notifications::SHARE_ENDED
    )
}

#[test]
fn a_difference_names_exactly_what_changed() {
    let before = set(&[
        ("/a", EffectiveMode::Rw, ShareKind::Directory),
        ("/b", EffectiveMode::Ro, ShareKind::Unknown),
    ]);
    let after = set(&[
        ("/b", EffectiveMode::Rw, ShareKind::Unknown),
        ("/c", EffectiveMode::Ro, ShareKind::File),
    ]);
    let diff = delta(&before, &after);
    let changes: Vec<ShareChange<'_>> = diff.changes().collect();
    assert_eq!(
        changes,
        vec![
            ShareChange::Removed("/a"),
            ShareChange::Changed("/b", entry(EffectiveMode::Rw, ShareKind::Unknown)),
            ShareChange::Added("/c", entry(EffectiveMode::Ro, ShareKind::File)),
        ]
    );
    assert_eq!(
        change_opcodes(changes.into_iter()),
        vec![
            notifications::SHARE_REMOVED,
            notifications::SHARE_CHANGED,
            notifications::SHARE_ADDED,
        ]
    );
    assert_eq!(delta(&after, &after).changes().count(), 0);
}

#[test]
fn a_snapshot_is_bracketed_by_a_begin_and_an_end_even_when_empty() {
    for entries in [
        set(&[("/a", EffectiveMode::Rw, ShareKind::Directory)]),
        Arc::default(),
    ] {
        let snapshot = Snapshot(entries);
        let begin = snapshot.begin().expect("the begin encodes");
        assert_eq!(opcode(&begin), notifications::SHARE_SNAPSHOT_BEGIN);
        let end = Snapshot::end().expect("the end encodes");
        assert_eq!(opcode(&end), notifications::SHARE_SNAPSHOT_END);
    }
}

#[test]
fn every_entry_of_a_large_snapshot_fits_its_piece() {
    let long = "b".repeat(3000);
    let entries: Arc<ShareSet> = (0..2000)
        .map(|index| {
            (
                format!("/{index:06}{long}"),
                entry(EffectiveMode::Rw, ShareKind::Directory),
            )
        })
        .collect::<ShareSet>()
        .into();
    let snapshot = Snapshot(Arc::clone(&entries));
    assert_eq!(snapshot.count(), entries.len());
    let mut piece = vec![0u8; size_of::<ShareEntryHeader>() + LIMITS.path_max as usize];
    for (path, entry) in snapshot.entries() {
        let len = encode_entry(path, entry, &mut piece).expect("an entry fits its piece");
        assert_eq!(len, size_of::<ShareEntryHeader>() + path.len());
    }
}

/// A namespace admits a shared path up to the path bound of the wire, so a
/// path of exactly that length is framed by every share notification.
#[test]
fn a_path_at_the_wire_bound_is_framed_by_every_share_notification() {
    use voidport_proto::limits::Part;

    let bound = LIMITS.bound(Part::Path).expect("a path is bounded") as usize;
    let longest = format!("/{}", "c".repeat(bound - 1));
    let at = |mode| set(&[(longest.as_str(), mode, ShareKind::Directory)]);
    let (none, rw, ro) = (
        Arc::<ShareSet>::default(),
        at(EffectiveMode::Rw),
        at(EffectiveMode::Ro),
    );
    let steps = [delta(&none, &rw), delta(&rw, &ro), delta(&ro, &none)];
    assert_eq!(
        change_opcodes(steps.iter().flat_map(Delta::changes)),
        vec![
            notifications::SHARE_ADDED,
            notifications::SHARE_CHANGED,
            notifications::SHARE_REMOVED,
        ]
    );

    let snapshot = Snapshot(rw);
    let mut piece = vec![0u8; size_of::<ShareEntryHeader>() + bound];
    for (path, entry) in snapshot.entries() {
        assert_eq!(
            encode_entry(path, entry, &mut piece),
            Some(size_of::<ShareEntryHeader>() + bound)
        );
    }
}

/// A consumer that reads nothing while the shares change gets one difference,
/// from the set it was sent to the set published last, and the queue keeps no
/// set in between.
#[tokio::test]
async fn a_writer_that_falls_behind_sends_one_difference_to_the_latest_set() {
    let queue = NotificationQueue::new();
    let opening = set(&[("/kept", EffectiveMode::Rw, ShareKind::Directory)]);
    queue.open(Arc::clone(&opening));
    assert_eq!(snapshot_of(&queue).await.count(), 1);

    let published: Vec<Arc<ShareSet>> = (0..64)
        .map(|count| {
            let paths: Vec<String> = (0..=count).map(|index| format!("/added/{index}")).collect();
            let mut entries: Vec<(&str, EffectiveMode, ShareKind)> = paths
                .iter()
                .map(|path| (path.as_str(), EffectiveMode::Ro, ShareKind::File))
                .collect();
            entries.push(("/kept", EffectiveMode::Rw, ShareKind::Directory));
            set(&entries)
        })
        .collect();
    for entries in &published {
        queue.publish(Arc::clone(entries));
    }
    let latest = published.last().expect("published");
    for earlier in &published[..published.len() - 1] {
        assert_eq!(
            Arc::strong_count(earlier),
            1,
            "a set superseded before the writer took it is not kept"
        );
    }

    let caught_up = delta_of(&queue).await;
    assert!(Arc::ptr_eq(&caught_up.sent, &opening));
    assert!(Arc::ptr_eq(&caught_up.latest, latest));
    assert_eq!(caught_up.changes().count(), 64);
    assert!(is_idle(&queue).await, "the writer has the latest set");
}

#[tokio::test]
async fn publishing_an_equal_set_leaves_the_writer_idle() {
    let queue = NotificationQueue::new();
    let entries = [("/a", EffectiveMode::Rw, ShareKind::Directory)];
    queue.open(set(&entries));
    assert_eq!(snapshot_of(&queue).await.count(), 1);
    queue.publish(set(&entries));
    assert!(is_idle(&queue).await);
}

#[tokio::test]
async fn a_queue_without_a_subscription_ignores_a_publish() {
    let queue = NotificationQueue::new();
    queue.publish(set(&[("/a", EffectiveMode::Rw, ShareKind::Directory)]));
    assert!(is_idle(&queue).await);
}

/// The end outranks every change the writer has not taken, also a snapshot it
/// never sent: a consumer left without the end would wait forever.
#[tokio::test]
async fn the_end_of_a_stream_supersedes_what_the_writer_has_not_taken() {
    let queue = NotificationQueue::new();
    queue.open(set(&[("/a", EffectiveMode::Rw, ShareKind::Directory)]));
    queue.finish(ended_frame(SHARE_END_NAMESPACE_REMOVED));
    assert!(ended(&queue).await);
    assert!(is_idle(&queue).await);

    queue.open(Arc::default());
    assert_eq!(snapshot_of(&queue).await.count(), 0);
    queue.publish(set(&[("/b", EffectiveMode::Ro, ShareKind::File)]));
    queue.finish(ended_frame(SHARE_END_NAMESPACE_REMOVED));
    assert!(ended(&queue).await);
    assert!(is_idle(&queue).await);
}

/// A re-registration replaces the difference the writer has not taken with a
/// snapshot of the current set.
#[tokio::test]
async fn a_registration_again_sends_a_snapshot_of_the_current_set() {
    let queue = NotificationQueue::new();
    queue.open(Arc::default());
    assert_eq!(snapshot_of(&queue).await.count(), 0);
    queue.publish(set(&[("/a", EffectiveMode::Rw, ShareKind::Directory)]));
    let current = set(&[
        ("/a", EffectiveMode::Rw, ShareKind::Directory),
        ("/b", EffectiveMode::Ro, ShareKind::File),
    ]);
    queue.open(Arc::clone(&current));
    assert_eq!(snapshot_of(&queue).await.count(), current.len());
    assert!(is_idle(&queue).await);
}

#[tokio::test]
async fn recalls_go_ahead_of_the_shares_and_removed_names_after_them() {
    let queue = NotificationQueue::new();
    queue.owe_names();
    queue.open(Arc::default());
    queue.owe_recalls();
    assert!(matches!(queue.next().await, Wake::RecallsOwed));
    assert_eq!(snapshot_of(&queue).await.count(), 0);
    assert!(matches!(queue.next().await, Wake::NamesOwed));
    assert!(is_idle(&queue).await);
}

#[tokio::test]
async fn a_subscribe_that_lost_the_race_to_a_deletion_gets_the_ended_stream() {
    let queue = NotificationQueue::new();
    let subscribers = Subscribers::new();
    let registry = Registry::new();
    let name = NamespaceName::new("gone").expect("a valid name");

    subscribers.register(7, &name, &NamespacePath::root(), &queue, &registry);

    assert!(
        !subscribers.is_subscribed(7),
        "nothing may stay registered against a namespace that is gone"
    );
    assert!(
        ended(&queue).await,
        "the consumer is told the stream is over, not left waiting"
    );
    assert!(is_idle(&queue).await);
}
