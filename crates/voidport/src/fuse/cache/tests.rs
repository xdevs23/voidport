use std::time::Duration;

use rustix::io::Errno;
use voidport_fuse::Access;
use voidport_session::Window;

use super::*;
use crate::fuse::invalidate::Invalidate;
use crate::fuse::pages::tests::{
    Dropper, Grant, GuardianEnd, feed, pausing, pausing_names, pending, plain,
};
use crate::fuse::tests::mounted;
use crate::guardian::{Event, receive};

fn cache(dropper: Dropper) -> (Arc<MountCache>, Arc<Dropper>, GuardianEnd) {
    let (feed, guardian) = feed();
    let (cache, dropper) = cache_with(feed, dropper);
    (cache, dropper, guardian)
}

fn cache_with(feed: Arc<Feed>, dropper: Dropper) -> (Arc<MountCache>, Arc<Dropper>) {
    let made = MountCache::new(feed, FileIo::Direct, Memory::host());
    let cache = Arc::new(made.expect("the first thread that sends drops"));
    let dropper = Arc::new(dropper);
    cache
        .notifications
        .attach(Arc::clone(&dropper) as Arc<dyn Invalidate>);
    (cache, dropper)
}

fn granted() -> Granted {
    Granted {
        window: Window::new(Duration::from_secs(10), Duration::from_secs(5)),
        generation: 1,
    }
}

async fn lapsed(cache: &Arc<MountCache>) {
    let (lapse, dropping) = cache.lapse().await;
    dropping.await.expect("the drops end");
    drop(lapse);
}

#[tokio::test(start_paused = true)]
async fn a_recall_drops_only_what_it_covers_and_holds_reads_only_for_pages() {
    let (cache, dropper, _guardian) = cache(plain(0).0);
    let held = cache.recall(7, Grants::ATTRIBUTES | Grants::NAMES).await;
    assert!(held.is_none(), "nothing holds the reads");
    assert_eq!(dropper.grants(), [Grant::Attributes(7), Grant::Names]);
    assert!(dropper.drops().is_empty(), "no page is dropped");

    let held = cache.recall(7, Grants::PAGES).await;
    assert!(held.is_some(), "the reads wait for the reply");
    assert_eq!(dropper.drops(), [(7, 0, None)]);
    assert_eq!(
        dropper.grants(),
        [Grant::Attributes(7), Grant::Names],
        "a recall of pages drops no grant"
    );
}

#[tokio::test(start_paused = true)]
async fn a_name_is_dropped_again_only_after_the_kernel_lacked_memory_for_it() {
    let dropper = plain(0).0.dropping_names_with([
        Err(Errno::NOMEM),
        Err(Errno::NOMEM),
        Ok(()),
        Err(Errno::NOTDIR),
    ]);
    let (cache, dropper, _guardian) = cache(dropper);
    for (parent, name) in [(4, b"gone".as_slice()), (9, b"refused"), (5, b"also gone")] {
        cache.drop_removed_name(parent, name.to_vec()).await;
    }
    assert_eq!(
        dropper.names(),
        [
            (4, b"gone".to_vec()),
            (4, b"gone".to_vec()),
            (4, b"gone".to_vec()),
            (9, b"refused".to_vec()),
            (5, b"also gone".to_vec()),
        ],
        "a name refused for another reason is sent once"
    );
    assert!(dropper.grants().is_empty(), "no grant is dropped");
}

fn queue_removed_name(cache: &MountCache, parent: u64, name: &[u8]) -> Option<DirectoryTask> {
    let removed = RemovedName { parent, name };
    Memory::host()
        .optional(|attempt| cache.queue_removed_name(removed, attempt))
        .expect("the host gives the room")
}

#[tokio::test]
async fn the_names_removed_in_one_directory_are_dropped_one_at_a_time_and_each_once() {
    let (dropper, mut pauses) = pausing_names(4);
    let (cache, dropper, _guardian) = cache(dropper);
    let task = queue_removed_name(&cache, 4, b"a").expect("the first name starts a task");
    let dropping = tokio::spawn({
        let cache = Arc::clone(&cache);
        async move { cache.drop_removed_names(task).await }
    });
    pauses.started.recv().await.expect("the drop of a starts");

    let storm: Vec<Vec<u8>> = (0..1000).map(|n: u32| n.to_string().into_bytes()).collect();
    for name in storm.iter().chain(&storm) {
        assert!(
            queue_removed_name(&cache, 4, name).is_none(),
            "the task of the directory drops the names behind the first"
        );
    }
    for _ in 0..=storm.len() {
        pauses.go.send(()).expect("a drop waits");
    }
    dropping.await.expect("the task ends once none waits");

    let mut names = dropper.names();
    names.sort();
    let mut each_once: Vec<(u64, Vec<u8>)> = storm.into_iter().map(|name| (4, name)).collect();
    each_once.push((4, b"a".to_vec()));
    each_once.sort();
    assert_eq!(
        names, each_once,
        "a name removed twice while it waited is dropped once"
    );
    assert_eq!(dropper.most_name_drops_at_once(), 1);
    assert!(
        queue_removed_name(&cache, 4, b"a").is_some(),
        "a name after the end of the task starts another"
    );
}

#[tokio::test(start_paused = true)]
async fn a_recall_whose_drops_the_kernel_refuses_for_good_is_answered_after_one_try_of_each() {
    let (cache, dropper, _guardian) = cache(plain(2).0.failing_with(Errno::NODEV));
    let held = cache.recall(7, Grants::ATTRIBUTES | Grants::PAGES).await;
    assert!(held.is_some(), "the reads wait for the reply");
    assert_eq!(dropper.grants(), [Grant::Attributes(7)]);
    assert_eq!(dropper.drops(), [(7, 0, None)]);
}

#[tokio::test(start_paused = true)]
async fn a_kernel_that_cannot_expire_names_caches_none_and_is_sent_no_expiry() {
    let (cache, dropper, _guardian) = cache(plain(0).0.without_name_expiry());
    let epoch = cache.kept().epoch();
    assert_eq!(cache.kept().keep_name(epoch, Grants::NAMES), Kept::Asked);
    drop(cache.recall(7, Grants::NAMES).await);
    lapsed(&cache).await;
    assert_eq!(dropper.grants(), Vec::new());
}

#[tokio::test(start_paused = true)]
async fn grants_are_kept_only_outside_a_lapse_which_drops_them() {
    let (feed, guardian) = feed();
    let (cache, dropper) = cache_with(Arc::clone(&feed), plain(0).0);
    let epoch = cache.kept().epoch();
    assert_eq!(
        cache.kept().keep_name(epoch, Grants::NAMES),
        Kept::UntilRecalled
    );
    assert_eq!(
        cache.kept().keep_name(epoch, Grants::ATTRIBUTES),
        Kept::Asked
    );
    assert_eq!(
        cache.keep_attributes(7, epoch, Grants::ATTRIBUTES).await,
        Kept::UntilRecalled
    );
    assert_eq!(
        cache.keep_attributes(8, epoch, Grants::NAMES).await,
        Kept::Asked
    );

    let (lapse, dropping) = cache.lapse().await;
    let during = cache.kept().epoch();
    assert_eq!(
        cache.keep_attributes(9, during, Grants::ATTRIBUTES).await,
        Kept::Asked
    );
    assert_eq!(cache.kept().keep_name(during, Grants::NAMES), Kept::Asked);
    dropping.await.expect("the drops end");
    drop(lapse);
    assert_eq!(dropper.grants(), [Grant::Attributes(7), Grant::Names]);
    lapsed(&cache).await;
    assert_eq!(
        dropper.grants(),
        [Grant::Attributes(7), Grant::Names, Grant::Names],
        "the attributes are dropped once"
    );

    feed.close();
    feed.written(u64::MAX).await;
    let told = std::iter::from_fn(|| receive(&guardian).expect("a message"));
    assert!(
        told.collect::<Vec<_>>().contains(&Event::Cached(7)),
        "the guardian has the node whose attributes are cached"
    );
}

#[tokio::test(start_paused = true)]
async fn a_forgotten_node_has_no_attributes_to_drop() {
    let (cache, dropper, _guardian) = cache(plain(0).0);
    cache.pages.looked_up(7).await;
    let epoch = cache.kept().epoch();
    assert_eq!(
        cache.keep_attributes(7, epoch, Grants::ATTRIBUTES).await,
        Kept::UntilRecalled
    );
    cache.forget(7, 1);
    lapsed(&cache).await;
    assert_eq!(dropper.grants(), [Grant::Names]);
}

#[tokio::test(start_paused = true)]
async fn an_ending_mount_drops_what_it_cached_under_grants() {
    let (cache, dropper, _guardian) = cache(plain(0).0);
    let epoch = cache.kept().epoch();
    assert_eq!(
        cache.keep_attributes(7, epoch, Grants::ATTRIBUTES).await,
        Kept::UntilRecalled
    );
    let (_held, nodes) = cache.hold();
    assert!(cache.shown_gone(nodes, false).await);
    assert_eq!(dropper.grants(), [Grant::Attributes(7), Grant::Names]);
}

#[tokio::test(start_paused = true)]
async fn the_block_of_an_ending_mount_outlasts_a_renewal() {
    let (cache, _, _guardian) = cache(plain(0).0);
    let mut window = PageWindow::new(|| ());
    window.granted(&cache, granted(), window.now()).await;

    let (ended, _) = cache.hold();
    let renewal = tokio::time::sleep(Duration::from_secs(20));
    window.until_lapsed(&cache, renewal).await;
    window.granted(&cache, granted(), window.now()).await;
    let mut read = Box::pin(cache.pages.fill(8, 0, 4096, Access::PageCache));
    assert!(
        pending(&mut read).await,
        "a renewal after a lapse does not unblock the reads"
    );
    drop(ended);
    read.await;
}

#[tokio::test(start_paused = true)]
async fn a_lapse_lets_the_renewal_go_on_while_a_drop_waits_for_a_locked_page() {
    let (dropper, mut pauses, _) = pausing(7);
    let (cache, _, _guardian) = cache(dropper);
    cache.pages.fill(7, 0, 4096, Access::PageCache).await;
    let mut window = PageWindow::new(|| ());
    window.granted(&cache, granted(), window.now()).await;

    // The drop of node 7 waits for a page locked by a read, and that read
    // waits at the server for the renewal.
    let renewal = pauses.started.recv();
    window
        .until_lapsed(&cache, renewal)
        .await
        .expect("the drop of node 7 starts");
    let mut read = Box::pin(cache.pages.fill(8, 0, 4096, Access::PageCache));
    assert!(
        pending(&mut read).await,
        "every read waits during the lapse"
    );

    window.granted(&cache, granted(), window.now()).await;
    read.await;
    pauses.go.send(()).expect("the drop of node 7 ends");
}

#[tokio::test(start_paused = true)]
async fn the_end_of_the_granting_session_drops_the_pages_and_holds_the_reads() {
    let (dropper, mut endings) = plain(0);
    let (cache, _, _guardian) = cache(dropper);
    cache.pages.fill(7, 0, 4096, Access::PageCache).await;
    let mut window = PageWindow::new(|| ());
    window.granted(&cache, granted(), window.now()).await;
    window.serving(Some(1));
    window.settle(&cache).await;
    cache.pages.fill(7, 0, 4096, Access::PageCache).await;

    window.serving(None);
    window.settle(&cache).await;
    let mut read = Box::pin(cache.pages.fill(7, 0, 4096, Access::PageCache));
    assert!(
        pending(&mut read).await,
        "a read waits for a window of a later session"
    );
    let later = Granted {
        generation: 2,
        ..granted()
    };
    window.granted(&cache, later, window.now()).await;
    read.await;

    // The task of the drops holds the last reference to the dropper once the
    // cache is gone, so the drops end with that task.
    drop(cache);
    let mut dropped_nodes = Vec::new();
    while let Some(node_id) = endings.recv().await {
        dropped_nodes.push(node_id);
    }
    assert!(
        dropped_nodes.contains(&7),
        "the pages of node 7 are dropped"
    );
}

#[tokio::test]
async fn a_closed_client_ends_the_window_without_a_lapse() {
    let (cache, _, _guardian) = cache(plain(0).0);
    let (client, _server) = mounted("closed-window").await;
    let mut window = PageWindow::new(|| ());
    let serving = Granted {
        generation: client.connected_generation().expect("a session serves"),
        ..granted()
    };
    window.granted(&cache, serving, window.now()).await;
    let mut changes = client.changes();

    client.close();
    let unended = std::future::ready(());
    let ended = until_ended(&mut window, &cache, &client, &mut changes, unended).await;
    assert_eq!(ended, None, "the close ends the renewal without a lapse");
}
