//! A session asked for as immutable opens only where every rule at and
//! beneath its path is immutable, tells so in its reply, and ends when the
//! rules of its namespace change, while a session that is not immutable
//! stays.

#![forbid(unsafe_code)]

use voidport_test_server as support;

use support::Dial as _;
use support::fixture::Fixture;
use support::wire::{ROOT, status};
use voidport_control::{NamespaceName, Request, Rule, ShareMode};
use voidport_proto::ops::handshake::Mutability;
use voidport_proto::ops::recall::Grants;

/// `/tree/sub` is immutable beneath the writable `/tree`.
fn immutable_sub(label: &str) -> Fixture {
    let fixture = Fixture::start(label);
    fixture.server.connect().apply(&Request::RuleAdd {
        namespace: NamespaceName::new("plain").expect("a valid namespace name"),
        rule: Rule::new("/tree/sub", ShareMode::Immutable),
    });
    fixture
}

#[test]
fn an_immutable_session_opens_beneath_an_immutable_rule_and_says_so() {
    let fixture = immutable_sub("immutable-session-opens");
    let mut immutable = fixture.server.dial();
    let reply = immutable
        .hello_immutable("plain", "/tree/sub")
        .expect("every rule beneath the path is immutable");
    assert_eq!(reply.mutability(), Mutability::Immutable);
    let inner = immutable.lookup(ROOT, "inner").expect("the file resolves");
    assert_ne!(inner.node_id, ROOT);

    let reply = fixture
        .server
        .dial()
        .hello("plain", "/tree/sub")
        .expect("the same path mounts as it is");
    assert_eq!(
        reply.mutability(),
        Mutability::Mutable,
        "a session not asked for as immutable is not one"
    );
}

#[test]
fn a_connection_that_joins_an_immutable_session_is_told_so() {
    let fixture = immutable_sub("immutable-session-joined");
    let mut opening = fixture.server.dial();
    let opened = opening
        .hello_immutable("plain", "/tree/sub")
        .expect("the immutable session opens");
    assert_eq!(opened.mutability(), Mutability::Immutable);

    let reply = fixture
        .server
        .dial()
        .join(opening.token())
        .expect("the connection joins");
    assert_eq!(reply.mutability(), Mutability::Immutable);
}

#[test]
fn an_immutable_session_answers_a_missing_name_with_its_granted_absence() {
    let fixture = immutable_sub("immutable-session-absent");
    let mut immutable = fixture.server.dial();
    let opened = immutable
        .hello_immutable("plain", "/tree/sub")
        .expect("the immutable session opens");
    assert_eq!(opened.mutability(), Mutability::Immutable);
    // Grants need a route for their recalls and a window.
    let mut route = fixture.server.dial();
    assert_eq!(
        route
            .join(immutable.token())
            .expect("joins the session")
            .mutability(),
        Mutability::Immutable
    );
    route.subscribe().expect("subscribes");
    drop(route.share_snapshot());
    assert_ne!(immutable.renew().expect("the window renews").0, 0);

    assert_eq!(
        immutable.looked_up(ROOT, "missing"),
        Ok((None, Grants::NAMES)),
        "the absence is granted under the delegation of the directory"
    );
    let mut mutable = fixture.server.mount("plain", "/tree/sub");
    assert_eq!(
        mutable.looked_up(ROOT, "missing"),
        Err(status::NOENT),
        "a session that is not immutable is answered as before"
    );
}

#[test]
fn an_immutable_session_of_a_missing_path_is_refused_as_missing() {
    let fixture = immutable_sub("immutable-session-missing");
    assert_eq!(
        fixture
            .server
            .dial()
            .hello_immutable("plain", "/tree/missing")
            .err(),
        Some(status::NOENT)
    );
}

#[test]
fn an_immutable_session_is_refused_where_a_rule_beneath_it_is_not_immutable() {
    let fixture = immutable_sub("immutable-session-refused");
    assert_eq!(
        fixture
            .server
            .dial()
            .hello_immutable("plain", "/tree")
            .err(),
        Some(status::INVAL),
        "the writable rule of /tree reaches beneath it"
    );
    assert_eq!(
        fixture.server.dial().hello_immutable("plain", "/").err(),
        Some(status::INVAL)
    );
}

#[test]
fn a_rule_change_ends_an_immutable_session_and_keeps_a_mutable_one() {
    let fixture = immutable_sub("immutable-session-ended");
    let mut immutable = fixture.server.dial();
    let reply = immutable
        .hello_immutable("plain", "/tree/sub")
        .expect("the immutable session opens");
    assert_eq!(reply.mutability(), Mutability::Immutable);
    let token = immutable.token().to_vec();
    let mut mutable = fixture.server.mount("plain", "/tree/sub");

    fixture.server.connect().apply(&Request::RuleAdd {
        namespace: NamespaceName::new("plain").expect("a valid namespace name"),
        rule: Rule::new("/tree/other", ShareMode::Ro),
    });

    assert!(
        immutable.receive().is_none(),
        "the server closes the connection of the immutable session"
    );
    assert!(
        fixture.server.dial().join(&token).is_err(),
        "the ended session takes no further connection"
    );
    let inner = mutable
        .lookup(ROOT, "inner")
        .expect("the mutable session still serves");
    assert_ne!(inner.node_id, ROOT);
}
