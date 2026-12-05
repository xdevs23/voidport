//! The stop of the server recalls every lease, gives it up once the guest
//! replied ([`crate::data::leases::Leases::recall_all`]), and takes none again.

use rustix::fs::OFlags;
use voidport_test_host::TempDir;

use super::{ServedLeases, Session, cached, postponed};
use crate::data::descriptor_budget::DescriptorBudget;
use crate::data::tests::pending;

/// No change of the file brings the lease back once the server stops, so the
/// stop watches none, and a request through the handle that caches the pages
/// waits until the plane drains and cancels it. Before the stop, a request
/// through such a handle fails with `EIO` once nothing would bring the lease
/// back.
#[tokio::test(start_paused = true)]
async fn a_request_through_a_cached_handle_waits_for_the_drain_once_the_stop_gave_its_lease_up() {
    let leases = ServedLeases::start(DescriptorBudget::new(1));
    let scratch = TempDir::new("stop-cached");
    let path = scratch.write("file", b"data");
    let session = Session::start(&leases.leases, &path, 1).await;
    let grant = cached(session.open(OFlags::RDONLY));
    assert!(session.cache.leased(), "the read lease is taken");

    let mut stopping = Box::pin(leases.leases.recall_all());
    assert!(
        pending(&mut stopping).await,
        "the stop waits for the guest to reply"
    );
    session.answer_recall().await;
    stopping.await;
    assert!(!session.cache.leased(), "the stop gave the lease up");
    assert!(
        !session.cache.locked().lease.waits_for_change(),
        "the stop watches no change of the file"
    );

    let request = postponed(grant.io());
    assert!(
        pending(&mut Box::pin(request.ended())).await,
        "the request waits until the drain cancels it"
    );
}
