//! A create is delayed between its two steps here through a read lease that
//! the guest takes on the new file in between: the open for writing then
//! recalls it first, as it does when a reader of the session leases the file
//! before the create opens its handle.

use tokio::task::block_in_place;
use voidport_linux_limits::LIMITS;
use voidport_proto::frame::{Frame, FrameWriter};
use voidport_proto::message::{RequestHead, ResponseOutcome};
use voidport_proto::ops::file::open_flags;
use voidport_test_server::grants_leases;
use voidport_test_server::wire::{ROOT, WireClient, read_reply, recall_of};

use super::*;
use crate::data::conn::tests::harness::{Plane, lookups_of, socket_transports};

const REQUEST: u64 = 7;

/// The default overflow uid of Linux. Any id but root gives up the privilege.
const NOBODY: u32 = 65534;

struct Mount {
    plane: Plane,
    guest: WireClient,
    session: Arc<Session>,
    serving: tokio::task::JoinHandle<()>,
}

impl Mount {
    /// A session that a recall can contact, so the server leases it files.
    fn leasing(label: &str) -> Self {
        let plane = Plane::start(label);
        assert!(grants_leases(&plane.scratch.join("tree")));
        let transport = socket_transports().next().expect("a transport");
        let (mut guest, socket_writes, serving) = plane.serve_counted(transport);
        drop(socket_writes);
        block_in_place(|| {
            let _hello = guest.hello("plain", "/tree").expect("the session opens");
            guest.lease_files();
        });
        let session = plane
            .plane
            .sessions()
            .get(1)
            .expect("one session is registered");
        Self {
            plane,
            guest,
            session,
            serving,
        }
    }

    fn context(&self) -> Context<'_> {
        Context {
            session: &self.session,
            window: None,
            request_id: REQUEST,
        }
    }

    /// The host entry and the node of an exclusive read-write create, made
    /// before its handle is opened.
    async fn entry_made(&self, name: &str, mode: u32) -> PendingCreate {
        let frame = create_frame(name, mode);
        let mut room = self.session.node_room().await;
        create_entry(&self.context(), request_of(&frame), &mut room).expect("the entry is made")
    }

    /// The guest looks the file up and reads it under a read lease.
    fn leased_by_the_guest(&mut self, name: &str) -> u64 {
        block_in_place(|| {
            let node = self.guest.lookup(ROOT, name).expect("the file").node_id;
            let flags = read_reply(&mut self.guest, node);
            assert_eq!(flags & open_flags::UNCACHED, 0, "the file is leased");
            node
        })
    }

    /// The open of the handle for writing recalls the read lease first.
    async fn delayed(&self, pending: PendingCreate) -> (PendingCreate, Postponed) {
        let opened = open_handle(
            &self.context(),
            pending,
            self.session.handle_place().await,
            self.session.lock_set_place().await,
        );
        let Ok(Created::Waiting(pending, postponed)) = opened else {
            panic!("the open for writing waits for the recall of the read lease");
        };
        (pending, postponed)
    }

    async fn recall_answered(&mut self, node: u64, postponed: &Postponed) {
        block_in_place(|| {
            let recall = recall_of(&mut self.guest, node);
            self.guest
                .recalled(node, recall)
                .expect("the recall is answered");
        });
        postponed.ended().await.expect("the recall ended");
    }

    async fn places(&self) -> (Promise, Promise) {
        (
            self.session.handle_place().await,
            self.session.lock_set_place().await,
        )
    }

    async fn end(self) {
        let Self {
            plane,
            guest,
            session,
            serving,
        } = self;
        drop((guest, session));
        serving.await.expect("the connection ended");
        drop(plane);
    }
}

fn create_frame(name: &str, mode: u32) -> Vec<u8> {
    let body = CreateRequest {
        flags: U32::new((OFlags::RDWR | OFlags::EXCL).bits()),
        mode: U32::new(mode),
        umask: U32::ZERO,
        name_len: U32::new(u32::try_from(name.len()).expect("a short name")),
    };
    let head = RequestHead::new(
        ROOT,
        rustix::process::geteuid().as_raw(),
        rustix::process::getegid().as_raw(),
        0,
    );
    let mut buffer = vec![0u8; FrameWriter::request_len::<CreateRequest>(name.len())];
    let mut writer =
        FrameWriter::request(&mut buffer, &LIMITS, REQUEST, &head, &body).expect("encodable");
    writer.payload(name.as_bytes()).expect("the name fits");
    writer.finish().expect("a whole frame").to_vec()
}

fn request_of(frame: &[u8]) -> Request<'_, CreateRequest> {
    Frame::parse(frame, &LIMITS)
        .expect("a frame")
        .request()
        .expect("a create request")
}

/// The id of the node the reply carries to the guest.
fn replied_node(created: Result<Created, Errno>) -> u64 {
    let Ok(Created::Answered(reply)) = created else {
        panic!("the create is answered: {created:?}");
    };
    let frame = Frame::parse(reply.bytes(), &LIMITS).expect("a reply");
    match frame.response::<CreateResponse>().expect("a create reply") {
        ResponseOutcome::Success(response) => response.body().entry.node_id.get(),
        ResponseOutcome::Error(status) => panic!("the create failed with {status}"),
    }
}

/// Runs `work` on a thread that file permissions apply to: a root caller
/// gives up its effective uid on that thread alone.
fn bound_by_file_permissions<T: Send>(work: impl FnOnce() -> T + Send) -> T {
    let runtime = tokio::runtime::Handle::current();
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                if rustix::process::geteuid().is_root() {
                    rustix::thread::set_thread_res_uid(
                        None,
                        Some(rustix::process::Uid::from_raw(NOBODY)),
                        None,
                    )
                    .expect("a thread may drop privilege");
                }
                let entered = runtime.enter();
                let done = work();
                drop(entered);
                done
            })
            .join()
            .expect("the thread finishes")
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_exclusive_create_delayed_by_a_recall_finishes_instead_of_making_its_file_again() {
    let mut mount = Mount::leasing("create-delayed-exclusive");
    let mut pending = mount.entry_made("made", 0o600).await;
    // Close the O_RDWR creation descriptor so Linux grants the guest a read
    // lease on this inode before `open_handle` runs.
    drop(pending.created.take());
    let node = mount.leased_by_the_guest("made");
    let (pending, postponed) = mount.delayed(pending).await;
    mount.recall_answered(node, &postponed).await;

    let mut pending = pending;
    let mut waited = Some(postponed);
    let created = loop {
        let (place, lock_set) = mount.places().await;
        let outcome = finish_create(&mount.context(), pending, place, lock_set);
        drop(waited.take());
        match outcome {
            Ok(Created::Waiting(next, next_postponed)) => {
                next_postponed.ended().await.expect("the wait ended");
                pending = next;
                waited = Some(next_postponed);
            }
            done => break done,
        }
    };

    assert_eq!(replied_node(created), node);
    assert_eq!(
        lookups_of(&mount.session, node),
        2,
        "the lookup of the guest and the one the create replied with"
    );
    mount.end().await;
}

/// The descriptor that made the file is the one the create opens it through,
/// even when the file's mode denies access to its owner.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_exclusive_create_opens_a_file_denied_to_its_owner_through_the_descriptor_that_made_it()
{
    let mount = Mount::leasing("create-denied");
    let pending = mount.entry_made("denied", 0o000).await;
    assert!(pending.created.is_some());

    let (place, lock_set) = mount.places().await;
    let session = &mount.session;
    let created = bound_by_file_permissions(|| {
        let context = Context {
            session,
            window: None,
            request_id: REQUEST,
        };
        finish_create(&context, pending, place, lock_set)
    });

    let node = replied_node(created);
    assert_eq!(lookups_of(&mount.session, node), 1);
    mount.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delayed_create_that_ends_unanswered_forgets_the_lookup_it_counted() {
    let mut mount = Mount::leasing("create-delayed-ended");
    let mut pending = mount.entry_made("made", 0o600).await;
    drop(pending.created.take());
    let node = mount.leased_by_the_guest("made");
    let (pending, postponed) = mount.delayed(pending).await;

    drop((pending, postponed));

    assert_eq!(
        lookups_of(&mount.session, node),
        1,
        "only the lookup of the guest"
    );
    mount.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_exclusive_create_of_a_name_that_exists_fails_without_counting_a_node() {
    let mount = Mount::leasing("create-exclusive-exists");
    let existing = mount.plane.file("there", b"there");
    let nodes = mount.session.nodes().len();
    let frame = create_frame("there", 0o600);
    let (place, lock_set) = mount.places().await;

    let created = create(
        &mount.context(),
        request_of(&frame),
        mount.session.node_room().await,
        place,
        lock_set,
    );

    assert!(matches!(created, Err(Unserved::Failed(Errno::EXIST))));
    assert_eq!(mount.session.nodes().len(), nodes);
    assert_eq!(std::fs::read(existing).expect("readable"), b"there");
    mount.end().await;
}
