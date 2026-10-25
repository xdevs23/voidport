use super::*;
use crate::fuse::pages::tests::{Dropper, Grant, pausing, plain};

fn kept(failing: usize) -> (Arc<KeptGrants>, Arc<Dropper>) {
    kept_with(plain(failing).0)
}

fn kept_with(dropper: Dropper) -> (Arc<KeptGrants>, Arc<Dropper>) {
    let (notifications, dropper) = dropper.attached();
    (Arc::new(KeptGrants::new(notifications)), dropper)
}

#[tokio::test]
async fn a_reply_to_a_request_sent_before_a_lapse_caches_nothing() {
    let (kept, _) = kept(0);
    let before = kept.epoch();
    drop(kept.lapse());
    assert_eq!(kept.keep_attributes(7, before), Kept::Asked);
    assert_eq!(kept.keep_name(before, Grants::NAMES), Kept::Asked);

    let after = kept.epoch();
    assert_eq!(kept.keep_attributes(7, after), Kept::UntilRecalled);
    assert_eq!(kept.keep_name(after, Grants::NAMES), Kept::UntilRecalled);
}

#[tokio::test(start_paused = true)]
async fn a_failed_drop_of_attributes_is_tried_again_before_the_recall_ends() {
    let (kept, dropper) = kept(2);
    kept.drop_attributes(7).await;
    assert_eq!(dropper.grants(), [Grant::Attributes(7); 3]);
}

#[tokio::test]
async fn a_node_whose_drop_failed_remains_for_the_next_one() {
    let (kept, dropper) = kept(1);
    let epoch = kept.epoch();
    assert_eq!(kept.keep_attributes(7, epoch), Kept::UntilRecalled);
    assert!(kept.try_drop_all().await.is_err());
    kept.try_drop_all().await.expect("the drop succeeds");
    kept.try_drop_all().await.expect("the drop succeeds");
    assert_eq!(
        dropper.grants(),
        [
            Grant::Attributes(7),
            Grant::Attributes(7),
            Grant::Names,
            Grant::Names
        ],
        "the attributes are dropped again after the failure, and then no more"
    );
}

#[tokio::test]
async fn a_node_kept_again_during_its_drop_remains_kept() {
    let (dropper, mut pauses, _) = pausing(7);
    let (kept, dropper) = kept_with(dropper);
    assert_eq!(kept.keep_attributes(7, kept.epoch()), Kept::UntilRecalled);
    let dropping = tokio::spawn({
        let kept = Arc::clone(&kept);
        async move { kept.drop_attributes(7).await }
    });
    pauses.started.recv().await.expect("the drop starts");
    assert_eq!(kept.keep_attributes(7, kept.epoch()), Kept::UntilRecalled);
    pauses.go.send(()).expect("the drop ends");
    dropping.await.expect("the drop ends");

    let lapsing = tokio::spawn({
        let kept = Arc::clone(&kept);
        async move { kept.try_drop_all().await }
    });
    pauses
        .started
        .recv()
        .await
        .expect("the lapse drops the node again");
    pauses.go.send(()).expect("the drop ends");
    lapsing
        .await
        .expect("the drops end")
        .expect("the drops succeed");
    assert_eq!(
        dropper.grants(),
        [Grant::Attributes(7), Grant::Attributes(7), Grant::Names]
    );
}
