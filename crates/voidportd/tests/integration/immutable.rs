//! An immutable rule over a writable one: what the immutable rule admits is
//! cached by the guest without a lease or a delegation of the host, and what
//! the writable rule admits keeps the leases of the host. A change that a
//! session of the server makes to an immutable entry through another rule
//! recalls what the guest was granted of it.

#![forbid(unsafe_code)]

use voidport_test_server as support;

use std::fs::OpenOptions;

use rustix::fs::OFlags;
use support::Dial as _;
use support::fixture::Fixture;
use support::wire::{ROOT, ShareNotification, WireClient, status};
use voidport_control::{NamespaceName, Request, Rule, ShareMode};
use voidport_proto::ops::file::open_flags::{KEEP_CACHE, UNCACHED};
use voidport_proto::ops::recall::Grants;

/// `/tree/sub` is immutable over the writable `/tree`, and `/tree/alias` shows
/// the host directory of `/tree/sub` writable.
fn layered(label: &str) -> Fixture {
    let fixture = Fixture::start(label);
    let mut control = fixture.server.connect();
    let namespace = NamespaceName::new("plain").expect("a valid namespace name");
    control.apply(&Request::RuleAdd {
        namespace: namespace.clone(),
        rule: Rule::new("/tree/sub", ShareMode::Immutable),
    });
    let sub = fixture.tree("sub");
    control.apply(&Request::RuleAdd {
        namespace,
        rule: Rule::new("/tree/alias", ShareMode::Rw)
            .with_target(sub.to_str().expect("a utf-8 fixture path").to_owned()),
    });
    fixture
}

/// A session whose recalls are delivered through a second connection, so no
/// recall comes between a request of `mount` and its reply.
struct Leasing {
    mount: WireClient,
    route: WireClient,
}

fn leasing(fixture: &Fixture) -> Leasing {
    let mut mount = fixture.server.mount("plain", "/tree");
    let mut route = WireClient::unix(fixture.server.data_unix()).expect("unix accepts");
    route
        .join(mount.token())
        .map(drop)
        .expect("joins the session");
    route.subscribe().expect("subscribes");
    drop(route.share_snapshot());
    assert_ne!(
        mount.renew().expect("the window renews").0,
        0,
        "the renewal grants the window a lease needs"
    );
    Leasing { mount, route }
}

#[test]
fn an_immutable_file_is_cached_beside_a_host_writer_and_a_writable_one_is_not() {
    let fixture = layered("immutable-layered");
    let mut leasing = leasing(&fixture);
    let guest = &mut leasing.mount;
    let write = |name: &str| {
        OpenOptions::new()
            .write(true)
            .open(fixture.tree(name))
            .expect("the host writer opens")
    };
    let writers = [write("sub/inner"), write("data.bin")];
    let sub = guest.lookup(ROOT, "sub").expect("the directory").node_id;
    let inner = guest.lookup(sub, "inner").expect("the file").node_id;
    let data = guest.lookup(ROOT, "data.bin").expect("the file").node_id;

    let (_, flags) = guest
        .open_replying(inner, OFlags::RDONLY)
        .expect("the file opens");
    assert_eq!(flags, KEEP_CACHE, "the guest keeps the pages it reads");
    let (_, flags) = guest
        .open_replying(data, OFlags::RDONLY)
        .expect("the file opens");
    assert_eq!(flags, UNCACHED, "the host writer blocks the lease");
    assert_eq!(
        guest
            .open(inner, OFlags::RDWR)
            .expect_err("immutable is read-only"),
        status::ROFS
    );
    drop(writers);
}

#[test]
fn an_immutable_entry_grants_its_attributes_and_its_name_without_the_host() {
    let fixture = layered("immutable-grants");
    let mut leasing = leasing(&fixture);
    let guest = &mut leasing.mount;
    let sub = guest.lookup(ROOT, "sub").expect("the directory").node_id;

    let (inner, names) = guest.lookup_granted(sub, "inner").expect("the file");
    assert_eq!(names, Grants::NAMES);
    let (_, attributes) = guest
        .getattr_granted(inner.node_id)
        .expect("the file stats");
    assert_eq!(attributes, Grants::ATTRIBUTES);
}

#[test]
fn a_change_through_a_writable_rule_recalls_the_names_granted_under_an_immutable_one() {
    let fixture = layered("immutable-recalled");
    let Leasing {
        mount: mut guest,
        mut route,
    } = leasing(&fixture);
    let sub = guest.lookup(ROOT, "sub").expect("the directory").node_id;
    let (_, names) = guest.lookup_granted(sub, "inner").expect("the file");
    assert_eq!(names, Grants::NAMES);

    let mut writer = fixture.server.mount("plain", "/tree");
    let alias = writer.lookup(ROOT, "alias").expect("the directory").node_id;
    std::thread::scope(|scope| {
        let creating = scope.spawn(|| {
            let (_, created) = writer
                .create(alias, "fresh", OFlags::WRONLY, 0o644)
                .expect("the writable rule creates the file");
            writer.release(created).expect("the handle releases");
        });
        let ShareNotification::Recall {
            node_id,
            recall,
            covers,
        } = route.share_event()
        else {
            panic!("the change recalls the names granted under the immutable directory");
        };
        assert_eq!(node_id, sub);
        assert!(covers.contains(Grants::NAMES));
        assert!(
            !fixture.tree("sub/fresh").exists(),
            "the change waits for the reply to the recall"
        );
        guest.recalled(node_id, recall).expect("the reply is taken");
        creating.join().expect("the create ends");
    });
    assert!(fixture.tree("sub/fresh").exists());
}

#[test]
fn a_rule_change_recalls_the_pages_of_an_immutable_file_and_its_next_lookup_is_fresh() {
    let fixture = layered("immutable-rules-replaced");
    let Leasing {
        mount: mut guest,
        mut route,
    } = leasing(&fixture);
    let sub = guest.lookup(ROOT, "sub").expect("the directory").node_id;
    let inner = guest.lookup(sub, "inner").expect("the file").node_id;
    let (_, flags) = guest
        .open_replying(inner, OFlags::RDONLY)
        .expect("the file opens");
    assert_eq!(flags, KEEP_CACHE);

    let mut control = fixture.server.connect();
    control.apply(&Request::RuleRemove {
        namespace: NamespaceName::new("plain").expect("a valid namespace name"),
        path: "/tree/sub".to_owned(),
        r#match: None,
        names_file: None,
    });

    let mut pages_recalled = false;
    while !pages_recalled {
        let (node_id, recall, covers) = match route.share_event() {
            ShareNotification::Recall {
                node_id,
                recall,
                covers,
            } => (node_id, recall, covers),
            // The listing of the subscription drops the removed rule, in no
            // set order with the recalls.
            ShareNotification::Removed(path) => {
                assert_eq!(path, "/sub", "the removed rule leaves the listing");
                continue;
            }
            other => panic!("the rule change recalls what the guest was shown: {other:?}"),
        };
        guest.recalled(node_id, recall).expect("the reply is taken");
        pages_recalled = node_id == inner && covers.contains(Grants::PAGES);
    }
    let sub = guest.lookup(ROOT, "sub").expect("the directory").node_id;
    let again = guest.lookup(sub, "inner").expect("the file").node_id;
    assert_ne!(again, inner, "the file is no longer immutable");
    let (_, flags) = guest
        .open_replying(again, OFlags::RDONLY)
        .expect("the file opens");
    assert_ne!(flags, KEEP_CACHE, "the pages from before are not kept");
}

#[test]
fn a_file_looked_up_under_an_immutable_rule_and_first_opened_after_a_rule_change_keeps_no_pages() {
    let fixture = layered("immutable-retired-unopened");
    let mut leasing = leasing(&fixture);
    let guest = &mut leasing.mount;
    let sub = guest.lookup(ROOT, "sub").expect("the directory").node_id;
    let inner = guest.lookup(sub, "inner").expect("the file").node_id;

    fixture.server.connect().apply(&Request::RuleRemove {
        namespace: NamespaceName::new("plain").expect("a valid namespace name"),
        path: "/tree/sub".to_owned(),
        r#match: None,
        names_file: None,
    });

    let (_, flags) = guest
        .open_replying(inner, OFlags::RDONLY)
        .expect("the node from before the change opens");
    assert_ne!(
        flags, KEEP_CACHE,
        "no rule keeps the file immutable any more, so nothing would recall its pages"
    );
}
