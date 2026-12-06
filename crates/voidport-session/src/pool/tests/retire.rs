use super::*;

fn to_close(pool: &mut TestPool) -> Option<(Place, &'static str)> {
    pool.idle_to_close()
        .expect("a consistent pool")
        .map(|open| (open.place, open.connection.name))
}

#[test]
fn a_connection_idle_for_a_whole_renewal_period_is_closed_while_another_stays_idle() {
    let (mut pool, one, _) = opened(8);
    let (two, _) = idle(&mut pool, 2, "two");
    pool.renewed(Renewal::Window);
    assert_eq!(to_close(&mut pool), None, "idle for part of a period only");
    pool.renewed(Renewal::Window);
    assert_eq!(to_close(&mut pool), Some((one, "one")));
    assert_eq!(to_close(&mut pool), None, "the last idle connection stays");
    assert_eq!(take_idle(&mut pool), (two, "two"));
    assert_eq!(
        fresh(&mut pool),
        Next::Dial,
        "the closed connection is never taken again"
    );
    assert_eq!(pool.connections(), 2, "it rests until its loss is reported");
    assert_eq!(lost(&mut pool, one, 0), retired_now(1));
    assert_eq!(pool.connections(), 1);
}

#[test]
fn a_connection_taken_during_the_period_stays() {
    let (mut pool, one, _) = opened(8);
    let (two, _) = idle(&mut pool, 2, "two");
    pool.renewed(Renewal::Window);
    assert_eq!(take_idle(&mut pool), (two, "two"));
    assert_eq!(take_idle(&mut pool), (one, "one"));
    assert_eq!(given_back(&mut pool, one), None);
    assert_eq!(given_back(&mut pool, two), None);
    pool.renewed(Renewal::Window);
    assert_eq!(
        to_close(&mut pool),
        None,
        "idle since the last renewal only"
    );
    pool.renewed(Renewal::Window);
    assert_eq!(to_close(&mut pool), Some((one, "one")));
}

#[test]
fn the_only_idle_connection_stays_beside_the_subscribed_one() {
    let (mut pool, one, _) = opened(8);
    let (subscribed, _) = subscribed(&mut pool, 2, "subscribed");
    for _ in 0..3 {
        pool.renewed(Renewal::Window);
    }
    assert_eq!(to_close(&mut pool), None);
    assert_eq!(take_idle(&mut pool), (one, "one"));
    assert_eq!(given_back(&mut pool, one), None);
    assert!(
        pool.subscribed()
            .is_some_and(|open| open.place == subscribed)
    );
}

#[test]
fn every_idle_connection_but_the_last_one_given_back_is_closed() {
    let (mut pool, one, _) = opened(8);
    let (two, _) = idle(&mut pool, 2, "two");
    let (three, _) = idle(&mut pool, 3, "three");
    pool.renewed(Renewal::Window);
    pool.renewed(Renewal::Window);
    assert_eq!(to_close(&mut pool), Some((one, "one")));
    assert_eq!(to_close(&mut pool), Some((two, "two")));
    assert_eq!(to_close(&mut pool), None);
    assert_eq!(take_idle(&mut pool), (three, "three"));
}

#[test]
fn a_pool_that_ended_closes_no_idle_connection() {
    let (mut pool, _, _) = opened(8);
    assert_eq!(idle(&mut pool, 2, "two").1.name, "two");
    pool.renewed(Renewal::Window);
    pool.renewed(Renewal::Window);
    assert_eq!(ended(&mut pool), ["one", "two"]);
    assert_eq!(to_close(&mut pool), None);
}

#[test]
fn a_connection_idle_while_others_served_a_request_per_connection_is_closed() {
    let (mut pool, one, _) = opened(8);
    let (two, _) = idle(&mut pool, 2, "two");
    assert_eq!(take_idle(&mut pool), (two, "two"));
    assert_eq!(given_back(&mut pool, two), None);
    assert_eq!(
        to_close(&mut pool),
        None,
        "one request in a pool of two connections"
    );
    assert_eq!(take_idle(&mut pool), (two, "two"));
    assert_eq!(given_back(&mut pool, two), None);
    assert_eq!(
        to_close(&mut pool),
        Some((one, "one")),
        "two requests in a pool of two connections passed it by"
    );
    assert_eq!(to_close(&mut pool), None, "the last idle connection stays");
}

#[test]
fn connections_given_back_at_the_end_of_a_burst_stay_for_the_next_one() {
    let (mut pool, one, _) = opened(8);
    assert_eq!(take_idle(&mut pool), (one, "one"));
    let (two, _) = joined(&mut pool, 2, "two");
    let (three, _) = joined(&mut pool, 3, "three");
    for place in [one, two, three] {
        assert_eq!(given_back(&mut pool, place), None);
    }
    assert_eq!(to_close(&mut pool), None, "give-backs alone close nothing");
    assert_eq!(take_idle(&mut pool), (three, "three"));
    assert_eq!(take_idle(&mut pool), (two, "two"));
    assert_eq!(take_idle(&mut pool), (one, "one"));
}

#[test]
fn a_pool_whose_window_is_renewed_closes_nothing_by_the_requests_others_served() {
    let (mut pool, one, _) = opened(8);
    let (two, _) = idle(&mut pool, 2, "two");
    pool.renewed(Renewal::Window);
    for _ in 0..3 {
        assert_eq!(take_idle(&mut pool), (two, "two"));
        assert_eq!(given_back(&mut pool, two), None);
    }
    assert_eq!(
        to_close(&mut pool),
        None,
        "the renewal period, not the requests, decides"
    );
    pool.renewed(Renewal::NoWindow);
    assert_eq!(
        to_close(&mut pool),
        Some((one, "one")),
        "without a window, the requests the others served decide"
    );
}
