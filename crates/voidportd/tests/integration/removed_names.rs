#![forbid(unsafe_code)]

use voidport_test_server as support;

use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::OFlags;
use support::fixture::Fixture;
use support::wire::{ROOT, ShareNotification, WireClient};
use voidport_proto::PROTOCOL_VERSION;
use voidport_proto::ops::dir::rename_flags::EXCHANGE as RENAME_EXCHANGE;
use voidport_proto::ops::handshake::RemovedNames;

/// The mount of a guest that asked for removed names, and a second connection
/// of its session that has the subscription, so that no notice comes between a
/// request and its reply.
pub struct Asking {
    pub mount: WireClient,
    pub route: WireClient,
}

pub fn asking(fixture: &Fixture) -> Asking {
    let mount = asking_mount(fixture);
    let route = subscribed(fixture, &mount);
    Asking { mount, route }
}

/// A server that would not send removed names fails here, before a test waits
/// for one.
fn asking_mount(fixture: &Fixture) -> WireClient {
    let mut mount = WireClient::unix(fixture.server.data_unix()).expect("unix accepts");
    let reply = mount
        .hello_versioned("plain", "/tree", PROTOCOL_VERSION, &[], RemovedNames::Asked)
        .expect("the mount resolves");
    assert_eq!(reply.removed_names(), RemovedNames::Asked);
    mount
}

fn subscribed(fixture: &Fixture, mount: &WireClient) -> WireClient {
    let mut route = WireClient::unix(fixture.server.data_unix()).expect("unix accepts");
    route
        .join(mount.token())
        .map(drop)
        .expect("joins the session");
    route.subscribe().expect("subscribes");
    drop(route.share_snapshot());
    route
}

fn plain(fixture: &Fixture) -> WireClient {
    let mut mount = WireClient::unix(fixture.server.data_unix()).expect("unix accepts");
    let reply = mount.hello("plain", "/tree").expect("the mount resolves");
    assert_eq!(reply.removed_names(), RemovedNames::Ignored);
    mount
}

/// Fails once the stream ends.
fn removed_name(route: &mut WireClient) -> String {
    match route.share_event() {
        ShareNotification::NameRemoved { parent, name } => {
            assert_eq!(parent, ROOT, "every name here is in the mount root");
            name
        }
        other => panic!("expected a removed name, not {other:?}"),
    }
}

/// The names sent to the route of `asking` before the name of a marker file,
/// which the guest looked up and `remover` removes last. Its notice follows
/// those of every earlier removal, so a name missing, wrong or sent twice
/// shows in the list.
fn sent_before_marker(
    fixture: &Fixture,
    asking: &mut Asking,
    remover: &mut WireClient,
) -> Vec<String> {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let marker = format!("marker-{}", SEQUENCE.fetch_add(1, Ordering::Relaxed));
    fs::write(fixture.tree(&marker), b"marker").expect("writable");
    asking
        .mount
        .lookup(ROOT, &marker)
        .map(drop)
        .expect("the marker resolves");
    remover.unlink(ROOT, &marker).expect("unlinks the marker");
    std::iter::from_fn(|| Some(removed_name(&mut asking.route)).filter(|name| *name != marker))
        .collect()
}

fn hard_linked(fixture: &Fixture, first: &str, second: &str) {
    fs::write(fixture.tree(first), b"contents").expect("writable");
    fs::hard_link(fixture.tree(first), fixture.tree(second)).expect("linkable");
}

fn looked_up(mount: &mut WireClient, names: &[&str]) {
    for name in names {
        mount.lookup(ROOT, name).map(drop).expect("resolves");
    }
}

#[test]
fn removing_one_name_of_a_file_sends_only_that_name() {
    let fixture = Fixture::start("removed-one-name");
    hard_linked(&fixture, "first", "second");
    let mut asking = asking(&fixture);
    looked_up(&mut asking.mount, &["first", "second"]);
    let mut remover = plain(&fixture);

    remover.unlink(ROOT, "first").expect("unlinks");
    assert_eq!(
        sent_before_marker(&fixture, &mut asking, &mut remover),
        ["first"]
    );
}

#[test]
fn a_remover_that_asked_is_sent_the_other_name_of_the_file_and_not_its_own() {
    let fixture = Fixture::start("removed-own-name");
    hard_linked(&fixture, "first", "second");
    let mut asking = asking(&fixture);
    looked_up(&mut asking.mount, &["first", "second"]);
    fs::remove_file(fixture.tree("second")).expect("the host removes the second name");

    asking.mount.unlink(ROOT, "first").expect("unlinks");
    assert_eq!(
        sent_before_marker(&fixture, &mut asking, &mut plain(&fixture)),
        ["second"],
        "the guest removed the first name itself"
    );
}

#[test]
fn a_removal_after_a_rename_sends_the_new_name() {
    let fixture = Fixture::start("removed-renamed");
    fs::write(fixture.tree("old"), b"contents").expect("writable");
    let mut asking = asking(&fixture);
    looked_up(&mut asking.mount, &["old"]);
    asking
        .mount
        .rename(ROOT, "old", ROOT, "new")
        .expect("renames");
    let mut remover = plain(&fixture);

    remover.unlink(ROOT, "new").expect("unlinks");
    assert_eq!(
        sent_before_marker(&fixture, &mut asking, &mut remover),
        ["new"]
    );
}

#[test]
fn a_rename_sends_the_old_name_to_the_other_sessions() {
    let fixture = Fixture::start("removed-moved");
    fs::write(fixture.tree("old"), b"contents").expect("writable");
    let mut asking = asking(&fixture);
    looked_up(&mut asking.mount, &["old"]);
    let mut renamer = plain(&fixture);

    renamer.rename(ROOT, "old", ROOT, "new").expect("renames");
    assert_eq!(
        sent_before_marker(&fixture, &mut asking, &mut renamer),
        ["old"]
    );
}

/// After an exchange each name refers to the other file, so both cached names
/// are stale.
#[test]
fn an_exchange_sends_both_names_to_the_other_sessions() {
    let fixture = Fixture::start("removed-exchanged");
    fs::write(fixture.tree("left"), b"left").expect("writable");
    fs::write(fixture.tree("right"), b"right").expect("writable");
    let mut asking = asking(&fixture);
    looked_up(&mut asking.mount, &["left", "right"]);
    let mut renamer = plain(&fixture);

    renamer
        .rename_with(ROOT, "left", ROOT, "right", RENAME_EXCHANGE)
        .expect("the entries exchange");
    assert_eq!(
        sent_before_marker(&fixture, &mut asking, &mut renamer),
        ["left", "right"]
    );
}

#[test]
fn a_rename_over_a_file_sends_its_name_to_the_other_sessions() {
    let fixture = Fixture::start("removed-replaced");
    fs::write(fixture.tree("target"), b"contents").expect("writable");
    let mut asking = asking(&fixture);
    looked_up(&mut asking.mount, &["target"]);
    let mut remover = plain(&fixture);
    let (_, handle) = remover
        .create(ROOT, "source", OFlags::RDWR, 0o644)
        .expect("creates");
    remover.release(handle).expect("releases");

    remover
        .rename(ROOT, "source", ROOT, "target")
        .expect("renames over the target");
    assert_eq!(
        sent_before_marker(&fixture, &mut asking, &mut remover),
        ["target"]
    );
}

/// The listing finds `second` under the node `first` has already, and `listed`
/// under a node of its own.
#[test]
fn the_names_of_a_listing_are_sent_once_removed() {
    let fixture = Fixture::start("removed-listed");
    hard_linked(&fixture, "first", "second");
    fs::write(fixture.tree("listed"), b"contents").expect("writable");
    let mut asking = asking(&fixture);
    looked_up(&mut asking.mount, &["first"]);
    let listed = asking.mount.list(ROOT).expect("the root lists");
    assert!(listed.iter().any(|entry| entry.name() == "second"));
    let mut remover = plain(&fixture);

    remover.unlink(ROOT, "second").expect("unlinks");
    remover.unlink(ROOT, "listed").expect("unlinks");
    assert_eq!(
        sent_before_marker(&fixture, &mut asking, &mut remover),
        ["second", "listed"]
    );
}

#[test]
fn a_session_that_asked_without_a_route_is_sent_the_name_once_it_subscribes() {
    let fixture = Fixture::start("removed-unrouted");
    fs::write(fixture.tree("removed"), b"contents").expect("writable");
    let mut mount = asking_mount(&fixture);
    looked_up(&mut mount, &["removed"]);
    let mut remover = plain(&fixture);

    remover.unlink(ROOT, "removed").expect("unlinks");
    let route = subscribed(&fixture, &mount);
    let mut asking = Asking { mount, route };
    assert_eq!(
        sent_before_marker(&fixture, &mut asking, &mut remover),
        ["removed"]
    );
}

/// The first route may have been sent the name or not, and either way the
/// guest may not have read it from there.
#[test]
fn a_route_that_replaces_the_route_of_a_removal_is_sent_its_name() {
    let fixture = Fixture::start("removed-rerouted");
    fs::write(fixture.tree("removed"), b"contents").expect("writable");
    let mut first = asking(&fixture);
    looked_up(&mut first.mount, &["removed"]);
    let mut remover = plain(&fixture);

    remover.unlink(ROOT, "removed").expect("unlinks");
    let route = subscribed(&fixture, &first.mount);
    let mut rerouted = Asking {
        mount: first.mount,
        route,
    };
    assert_eq!(
        sent_before_marker(&fixture, &mut rerouted, &mut remover),
        ["removed"]
    );
}
