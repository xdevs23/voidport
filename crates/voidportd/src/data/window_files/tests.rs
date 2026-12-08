use std::fmt;
use std::fs::File;
use std::time::Duration;

use rustix::fs::OFlags;
use voidport_proto::ops::file::OpenRequest;
use voidport_proto::ops::node::{LookupResponse, SetattrRequest, setattr_valid};
use voidport_session::Window;
use zerocopy::FromZeros as _;
use zerocopy::byteorder::little_endian::{U32, U64};

use super::*;
use crate::data::conn::tests::harness::{Client, Plane, parsed};
use crate::data::descriptor_budget::DescriptorBudget;
use crate::data::node::ROOT_NODE_ID;
use crate::data::recall::RecallNotice;
use crate::data::subscribe::{NotificationQueue, Wake};
use crate::data::tests::pending;

/// The leases, served on the runtime of the test.
struct ServedLeases {
    leases: Arc<Leases>,
    serving: tokio::task::JoinHandle<()>,
}

impl ServedLeases {
    fn start() -> Self {
        let (leases, serving) =
            Leases::serve_here(DescriptorBudget::new(1), tokio::runtime::Handle::current())
                .expect("the leases are served");
        Self {
            leases,
            serving: tokio::spawn(serving),
        }
    }
}

impl Drop for ServedLeases {
    fn drop(&mut self) {
        self.serving.abort();
    }
}

/// A session subscribed to its recalls, whose guest renewed its window.
struct Subscribed {
    recalls: Arc<Recalls>,
    queue: Arc<NotificationQueue>,
}

impl Subscribed {
    async fn new() -> Self {
        Self::with_window(window()).await
    }

    async fn with_window(window: Window) -> Self {
        let recalls = Recalls::new();
        let queue = NotificationQueue::new();
        recalls.route(Some(&queue));
        assert!(
            recalls.renew(window).await.is_some(),
            "the window is granted"
        );
        Self { recalls, queue }
    }

    fn node(&self, node_id: u64) -> SessionNode {
        SessionNode {
            recalls: Arc::clone(&self.recalls),
            node_id,
        }
    }

    fn recalls_sent(&self) -> Vec<RecallNotice> {
        std::iter::from_fn(|| self.recalls.take_owed(&self.queue)).collect()
    }
}

fn window() -> Window {
    Window::new(Duration::from_secs(60), Duration::from_secs(1)).expect("a window")
}

fn file_id(path: &str) -> FileId {
    FileId::of(File::open(path).expect("a file to tell apart")).expect("the file is told apart")
}

/// A range of `bytes` of `file` that a window maps for `node`, in a window
/// that is gone, so the server has nothing to take back.
fn mapped(
    files: &Arc<WindowFiles>,
    file: FileId,
    node: SessionNode,
    bytes: Range<u64>,
) -> FileInWindow {
    let in_flight = files.start_map(file, node).expect("no cut of the file");
    let at = WindowRange {
        offset: 0,
        len: bytes.end - bytes.start,
    };
    in_flight.mapped(bytes, Weak::new(), at)
}

fn postponed<T: fmt::Debug>(unserved: Result<T, Unserved>) -> Postponed {
    match unserved {
        Err(Unserved::Postponed(postponed)) => postponed,
        other => panic!("the request was not postponed: {other:?}"),
    }
}

#[tokio::test]
async fn a_file_counts_as_mapped_from_the_start_of_a_map_until_the_window_lets_go_of_the_range() {
    let files = WindowFiles::new();
    let (null, zero) = (file_id("/dev/null"), file_id("/dev/zero"));
    let session = Subscribed::new().await;
    let in_flight = files
        .start_map(null, session.node(1))
        .expect("no cut of the file");
    assert!(files.maps(null), "while the frontend is asked");
    assert!(!files.maps(zero), "another file");
    let range = in_flight.mapped(
        0..4096,
        Weak::new(),
        WindowRange {
            offset: 0,
            len: 4096,
        },
    );
    drop(in_flight);
    assert!(files.maps(null), "while the window holds the range");
    drop(range);
    assert!(!files.maps(null));
    assert!(
        files.state().files.is_empty(),
        "nothing is left of the file"
    );
}

#[tokio::test]
async fn a_cut_waits_for_the_maps_in_flight_and_keeps_the_next_maps_waiting() {
    let served = ServedLeases::start();
    let files = WindowFiles::new();
    let file = file_id("/dev/null");
    let session = Subscribed::new().await;
    let in_flight = files
        .start_map(file, session.node(1))
        .expect("no cut of the file");

    let waiting = postponed(files.cut(file, 0, &served.leases));
    let mut ended = Box::pin(waiting.ended());
    assert!(pending(&mut ended).await, "a map is in flight");
    drop(in_flight);
    assert_eq!(ended.await, Ok(()));

    let cut = files
        .cut(file, 0, &served.leases)
        .expect("no map is in flight");
    drop(waiting);
    let map = postponed(files.start_map(file, session.node(1)));
    let mut map_ended = Box::pin(map.ended());
    assert!(pending(&mut map_ended).await, "the cut is still under way");
    drop(cut);
    assert_eq!(map_ended.await, Ok(()));
    assert!(files.start_map(file, session.node(1)).is_ok());
    assert!(session.recalls_sent().is_empty(), "nothing was mapped");
}

#[tokio::test]
async fn a_cut_below_the_mapped_ranges_recalls_each_session_once_and_goes_ahead_once_they_are_given_up()
 {
    let served = ServedLeases::start();
    let files = WindowFiles::new();
    let file = file_id("/dev/null");
    let (one, other) = (Subscribed::new().await, Subscribed::new().await);
    let first = mapped(&files, file, one.node(7), 0..32768);
    let second = mapped(&files, file, one.node(7), 32768..65536);
    let others = mapped(&files, file, other.node(9), 0..32768);
    let short = mapped(&files, file, other.node(9), 0..4096);

    let waiting = postponed(files.cut(file, 8192, &served.leases));
    let notices = |session: &Subscribed| {
        session
            .recalls_sent()
            .into_iter()
            .map(|notice| (notice.node_id, notice.covers))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        notices(&one),
        [(7, Covers::WindowFrom(8192))],
        "once for both ranges"
    );
    assert_eq!(notices(&other), [(9, Covers::WindowFrom(8192))]);
    let mut ended = Box::pin(waiting.ended());
    assert!(pending(&mut ended).await);

    drop(first);
    drop(second);
    assert_eq!(ended.await, Ok(()));
    let again = postponed(files.cut(file, 8192, &served.leases));
    drop(waiting);
    assert_eq!(notices(&one), [], "the recalls sent are kept for the cut");
    assert_eq!(notices(&other), []);
    let still = postponed(files.cut(file, 8192, &served.leases));
    drop(again);
    drop(others);
    assert_eq!(still.ended().await, Ok(()));
    let cut = files
        .cut(file, 8192, &served.leases)
        .expect("no range reaches past the new size");
    drop(still);
    drop(cut);
    assert!(files.maps(file), "the range below the new size stays");
    drop(short);
}

#[tokio::test]
async fn a_cut_further_down_recalls_a_session_again() {
    let served = ServedLeases::start();
    let files = WindowFiles::new();
    let file = file_id("/dev/null");
    let session = Subscribed::new().await;
    let range = mapped(&files, file, session.node(3), 0..32768);

    let waiting = postponed(files.cut(file, 16384, &served.leases));
    let lower = postponed(files.cut(file, 3, &served.leases));
    let covers: Vec<Covers> = session
        .recalls_sent()
        .into_iter()
        .map(|notice| notice.covers)
        .collect();
    assert_eq!(covers, [Covers::WindowFrom(16384), Covers::WindowFrom(3)]);
    drop(range);
    drop(waiting);
    drop(lower);
}

#[tokio::test]
async fn a_range_kept_past_the_reply_to_its_recall_is_taken_back_by_the_server() {
    let served = ServedLeases::start();
    let files = WindowFiles::new();
    let file = file_id("/dev/null");
    let session = Subscribed::new().await;
    let range = mapped(&files, file, session.node(3), 0..32768);

    let waiting = postponed(files.cut(file, 3, &served.leases));
    let [notice] = session.recalls_sent()[..] else {
        panic!("one recall is sent");
    };
    session.recalls.replied(notice.recall);
    assert_eq!(waiting.ended().await, Ok(()), "the reply ends the wait");

    let taking_back = postponed(files.cut(file, 3, &served.leases));
    assert_eq!(
        taking_back.ended().await,
        Ok(()),
        "the server takes the range back at once"
    );
    assert!(
        session.recalls_sent().is_empty(),
        "the session is not recalled again"
    );
    drop(range);
    assert!(files.cut(file, 3, &served.leases).is_ok());
    drop(waiting);
}

#[tokio::test(start_paused = true)]
async fn a_range_of_a_guest_that_does_not_reply_is_taken_back_once_its_window_surely_passed() {
    let served = ServedLeases::start();
    let files = WindowFiles::new();
    let file = file_id("/dev/null");
    let session = Subscribed::new().await;
    let range = mapped(&files, file, session.node(3), 0..32768);

    let waiting = postponed(files.cut(file, 3, &served.leases));
    assert_eq!(session.recalls_sent().len(), 1);
    assert_eq!(
        waiting.ended().await,
        Ok(()),
        "the deadline of the recall ends the wait"
    );
    let taking_back = postponed(files.cut(file, 3, &served.leases));
    assert_eq!(taking_back.ended().await, Ok(()));
    drop(range);
    drop(waiting);
}

/// A recall that waits for a window of [`window`] outlasts this.
const FAR_BELOW_A_WINDOW: Duration = Duration::from_secs(10);

#[tokio::test]
async fn a_range_of_a_lapsed_session_is_taken_back_without_waiting_for_a_window() {
    let served = ServedLeases::start();
    let files = WindowFiles::new();
    let (unanswered, kept) = (file_id("/dev/null"), file_id("/dev/zero"));
    let brief = Window::new(Duration::from_millis(20), Duration::from_millis(10));
    let session = Subscribed::with_window(brief.expect("a window")).await;
    let first = mapped(&files, unanswered, session.node(3), 0..32768);
    let second = mapped(&files, kept, session.node(4), 0..32768);
    let lapsing = postponed(files.cut(unanswered, 3, &served.leases));
    assert_eq!(lapsing.ended().await, Ok(()), "the recall expires");
    assert!(
        session.recalls.renew(window()).await.is_some(),
        "a lapsed session renews its window"
    );
    drop(session.recalls_sent());

    let waiting = postponed(files.cut(kept, 3, &served.leases));
    assert_eq!(session.recalls_sent().len(), 1, "the guest is still told");
    assert_eq!(
        tokio::time::timeout(FAR_BELOW_A_WINDOW, waiting.ended()).await,
        Ok(Ok(())),
        "the lapse ends the wait without the window renewed meanwhile"
    );
    let taking_back = postponed(files.cut(kept, 3, &served.leases));
    assert_eq!(taking_back.ended().await, Ok(()));
    drop((first, second, lapsing, waiting));
}

#[tokio::test]
async fn a_stop_recalls_every_range_once_for_each_file_of_a_session_and_starts_no_map() {
    let served = ServedLeases::start();
    let files = WindowFiles::new();
    let (null, zero) = (file_id("/dev/null"), file_id("/dev/zero"));
    let (one, other) = (Subscribed::new().await, Subscribed::new().await);
    let ranges = [
        mapped(&files, null, one.node(7), 0..4096),
        mapped(&files, null, one.node(7), 8192..12288),
        mapped(&files, zero, one.node(8), 0..4096),
        mapped(&files, null, other.node(9), 0..4096),
    ];

    let sessions = files.recall_all_for_stop(&served.leases).await;
    assert_eq!(sessions.len(), 3, "a recall for each file of each session");
    let mut sent: Vec<(u64, Covers)> = one
        .recalls_sent()
        .into_iter()
        .map(|notice| (notice.node_id, notice.covers))
        .collect();
    sent.sort_by_key(|&(node_id, _)| node_id);
    assert_eq!(
        sent,
        [(7, Covers::WindowFrom(0)), (8, Covers::WindowFrom(0))]
    );
    let [notice] = other.recalls_sent()[..] else {
        panic!("one recall is sent to the other session");
    };
    assert_eq!((notice.node_id, notice.covers), (9, Covers::WindowFrom(0)));

    let mut answered = Box::pin(other.recalls.answered());
    assert!(pending(&mut answered).await, "the guest has not replied");
    other.recalls.replied(notice.recall);
    answered.await;
    assert!(
        matches!(
            files.start_map(null, one.node(7)),
            Err(Unserved::Failed(Errno::NODEV))
        ),
        "a map fails once the server stops"
    );
    drop(ranges);
}

#[tokio::test]
async fn a_stop_waits_for_the_maps_in_flight_and_recalls_the_ranges_they_mapped() {
    let served = ServedLeases::start();
    let files = WindowFiles::new();
    let file = file_id("/dev/null");
    let session = Subscribed::new().await;
    let in_flight = files
        .start_map(file, session.node(5))
        .expect("no cut of the file");

    let mut stopped = Box::pin(files.recall_all_for_stop(&served.leases));
    assert!(pending(&mut stopped).await, "a map is in flight");
    assert!(
        matches!(
            files.start_map(file, session.node(5)),
            Err(Unserved::Failed(Errno::NODEV))
        ),
        "no map starts while the stop waits"
    );
    let range = in_flight.mapped(
        0..4096,
        Weak::new(),
        WindowRange {
            offset: 0,
            len: 4096,
        },
    );
    drop(in_flight);
    let sessions = stopped.await;
    assert_eq!(sessions.len(), 1, "the range the map left is recalled");
    let [notice] = session.recalls_sent()[..] else {
        panic!("one recall is sent");
    };
    assert_eq!((notice.node_id, notice.covers), (5, Covers::WindowFrom(0)));
    drop(range);
}

/// A file of two pages on a mounted plane, every byte of which a window maps
/// for the session, which is subscribed to the recalls.
struct MappedOnPlane {
    plane: Plane,
    client: Client,
    serving: tokio::task::JoinHandle<()>,
    queue: Arc<NotificationQueue>,
    path: std::path::PathBuf,
    node: u64,
    range: FileInWindow,
}

impl MappedOnPlane {
    const LEN: u64 = 8192;

    async fn start(label: &str) -> Self {
        let plane = Plane::start(label);
        let path = plane.file("mapped", &[7; 8192]);
        let (mut client, serving) = plane.mount().await;
        let session = plane.session();
        let queue = NotificationQueue::new();
        session.recalls().route(Some(&queue));
        let window = Window::new(Duration::from_secs(60), Duration::from_secs(1));
        assert!(
            session
                .recalls()
                .renew(window.expect("a window"))
                .await
                .is_some(),
            "the window is granted"
        );
        let tree = Client::body::<LookupResponse>(&client.lookup(ROOT_NODE_ID, "tree").await)
            .entry
            .node_id
            .get();
        let node = Client::body::<LookupResponse>(&client.lookup(tree, "mapped").await)
            .entry
            .node_id
            .get();
        let in_flight = session
            .leases()
            .window_files()
            .start_map(
                file_id(&path.display().to_string()),
                SessionNode {
                    recalls: Arc::clone(session.recalls()),
                    node_id: node,
                },
            )
            .expect("no cut of the file");
        let range = in_flight.mapped(
            0..Self::LEN,
            Weak::new(),
            WindowRange {
                offset: 0,
                len: Self::LEN,
            },
        );
        drop(in_flight);
        Self {
            plane,
            client,
            serving,
            queue,
            path,
            node,
            range,
        }
    }

    /// Sends `body`, and checks that the request waits until the window
    /// lets go of the range, after the session is recalled from `from` on.
    /// Returns the status of the reply, once the range was let go of, and
    /// the size of the host file then.
    async fn waits_for_the_range<M: voidport_proto::message::RequestBody>(
        self,
        body: &M,
        from: u64,
    ) -> (i32, u64) {
        let Self {
            plane,
            mut client,
            serving,
            queue,
            path,
            node,
            range,
        } = self;
        let host_len = || std::fs::metadata(&path).expect("the host file").len();
        let (_, bytes) = client.request(node, body, &[]);
        client.send(&bytes).await;
        let session = plane.session();
        let recalled = loop {
            let Wake::RecallsOwed = queue.next().await else {
                panic!("a recall is sent");
            };
            match session.recalls().take_owed(&queue) {
                Some(RecallNotice {
                    node_id,
                    covers: Covers::WindowFrom(from),
                    ..
                }) => break (node_id, from),
                // The grants of the file the change recalls first.
                Some(notice) => session.recalls().replied(notice.recall),
                None => {}
            }
        };
        assert_eq!(recalled, (node, from));
        let mut reply = Box::pin(client.reply());
        assert!(pending(&mut reply).await, "the request waits for the range");
        assert_eq!(host_len(), Self::LEN, "the file is not cut yet");
        drop(range);
        let status = parsed(&reply.await.0).status().expect("a reply");
        let len = host_len();
        // The guest gives up what it caches, so the leases of the session
        // end with it, before the window granted to it passed.
        session.relinquish();
        session.end();
        serving.await.expect("the connection ended");
        drop(client);
        (status, len)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_truncating_open_waits_until_the_window_lets_go_of_the_mapped_range() {
    let mapped = MappedOnPlane::start("window-files-open-truncate").await;
    let flags = (OFlags::RDWR | OFlags::TRUNC).bits();
    let open = OpenRequest {
        flags: U32::new(flags),
        reserved: U32::ZERO,
    };
    assert_eq!(mapped.waits_for_the_range(&open, 0).await, (0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_size_change_waits_until_the_window_lets_go_of_the_range_past_the_new_size() {
    let mapped = MappedOnPlane::start("window-files-setattr").await;
    let resize = SetattrRequest {
        valid: U32::new(setattr_valid::SIZE),
        size: U64::new(4096),
        ..SetattrRequest::new_zeroed()
    };
    assert_eq!(mapped.waits_for_the_range(&resize, 4096).await, (0, 4096));
}
