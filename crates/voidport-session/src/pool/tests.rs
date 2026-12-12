use super::*;

mod coalesce;
mod retire;

use std::boxed::Box;
use std::vec::Vec;

use crate::backoff::Pauses;
use crate::handshake::Refusal;

#[derive(Debug, PartialEq, Eq)]
struct Link {
    name: &'static str,
    died: core::cell::Cell<bool>,
    carried: core::cell::Cell<bool>,
    pings: core::cell::Cell<Pings>,
}

impl Pooled for Link {
    fn lives(&self) -> bool {
        !self.died.get()
    }

    fn carried(&self) -> bool {
        self.carried.get()
    }

    fn pings(&self) -> Pings {
        self.pings.get()
    }
}

fn link(name: &'static str) -> &'static Link {
    Box::leak(Box::new(Link {
        name,
        died: core::cell::Cell::new(false),
        carried: core::cell::Cell::new(true),
        pings: core::cell::Cell::new(Pings::Unanswered),
    }))
}

#[derive(Debug)]
struct Limited {
    cells: Vec<Cell<&'static Link>>,
    limit: usize,
}

impl Cells<&'static Link> for Limited {
    fn cells(&self) -> &[Cell<&'static Link>] {
        &self.cells
    }

    fn cells_mut(&mut self) -> &mut [Cell<&'static Link>] {
        &mut self.cells
    }
}

impl GrowCells<&'static Link> for Limited {
    fn grow(&mut self, len: usize) -> Result<(), AllocationRefused> {
        if len > self.limit {
            return Err(AllocationRefused);
        }
        self.cells.resize_with(len, Cell::vacant);
        Ok(())
    }
}

type TestPool = Pool<&'static Link, Limited>;

const NOW: Instant = Instant::from_nanos(1_000_000_000);

const SEED: u64 = 0x5EED;

fn limited(limit: usize) -> Limited {
    Limited {
        cells: Vec::new(),
        limit,
    }
}

fn opened(limit: usize) -> (TestPool, Place, &'static Link) {
    let one = link("one");
    let (pool, place) = Pool::first(limited(limit), 1, one).expect("room for the first connection");
    (pool, place, one)
}

fn only_subscribed_left() -> (TestPool, Place, &'static Link) {
    let (mut pool, _, _) = opened(8);
    let (two, subscription) = subscribed(&mut pool, 2, "subscribed");
    let (one, _) = take_idle(&mut pool);
    assert_eq!(lost(&mut pool, one, 0), left(Remaining::Nothing));
    assert_eq!(pool.connections(), 0);
    (pool, two, subscription)
}

fn failed_dial<'a>(
    pool: &'a mut TestPool,
    taking: &mut Taking,
    failure: Failure,
    now: Instant,
    seed: u64,
) -> DialFailed<'a, &'static Link> {
    pool.dial_failed(taking, failure, now, seed)
        .expect("a consistent pool")
}

fn pinged(pool: &mut TestPool, place: Place) -> Option<Retire> {
    pool.pinged(place).expect("a consistent pool");
    take_retire(pool)
}

fn first_pinged(pool: &mut TestPool, place: Place, subscription: &'static Link) -> Taking {
    let mut taking = Taking::default();
    assert_eq!(
        failed_dial(pool, &mut taking, Failure::Transport, NOW, SEED),
        DialFailed::Ping(open(place, &subscription))
    );
    taking
}

fn first_dial_failed(pool: &mut TestPool, now: Instant) -> Taking {
    let mut taking = Taking::default();
    assert_eq!(next(pool, &mut taking, now), Next::Dial);
    assert_eq!(
        failed_dial(pool, &mut taking, Failure::Transport, now, SEED),
        DialFailed::TakeAgain
    );
    taking
}

fn joined(pool: &mut TestPool, id: u64, name: &'static str) -> (Place, &'static Link) {
    let connection = link(name);
    match pool.join(id, connection) {
        Ok(Joined::Added(place)) => (place, connection),
        other => panic!("{name} joins, not {other:?}"),
    }
}

fn idle(pool: &mut TestPool, id: u64, name: &'static str) -> (Place, &'static Link) {
    let (place, connection) = joined(pool, id, name);
    assert_eq!(given_back(pool, place), None);
    (place, connection)
}

fn subscribed(pool: &mut TestPool, id: u64, name: &'static str) -> (Place, &'static Link) {
    let (place, connection) = joined(pool, id, name);
    assert_eq!(installed(pool, place), Install::Installed);
    (place, connection)
}

fn take_idle(pool: &mut TestPool) -> (Place, &'static str) {
    match pool.take(&mut Taking::default(), NOW) {
        Ok(Take::Idle(open)) => (open.place, open.connection.name),
        other => panic!("an idle connection, not {other:?}"),
    }
}

fn next(pool: &mut TestPool, taking: &mut Taking, now: Instant) -> Next {
    let next = match pool.take(taking, now) {
        Ok(Take::Next(next)) => next,
        other => panic!("no idle connection, not {other:?}"),
    };
    if next == Next::Dial {
        pool.dial_ended().expect("a consistent pool");
    }
    next
}

fn fresh(pool: &mut TestPool) -> Next {
    next(pool, &mut Taking::default(), NOW)
}

fn take_retire(pool: &mut TestPool) -> Option<Retire> {
    pool.take_retire().expect("a consistent pool")
}

fn take_retire_at(pool: &mut TestPool, place: Place) -> Option<Retire> {
    pool.take_retire_at(place).expect("a consistent pool")
}

fn given_back(pool: &mut TestPool, place: Place) -> Option<Retire> {
    pool.give_back(place).expect("a consistent pool");
    take_retire(pool)
}

fn departed(pool: &mut TestPool, place: Place) -> Option<Retire> {
    pool.departed(place).expect("a consistent pool");
    take_retire(pool)
}

fn lost(pool: &mut TestPool, place: Place, forgets: usize) -> Loss {
    pool.lost(place, forgets).expect("a consistent pool")
}

fn lost_and_retired(pool: &mut TestPool, place: Place, connection_id: u64) {
    assert_eq!(lost(pool, place, 0), left(Remaining::Retire));
    assert_eq!(take_retire(pool), Some(Retire { connection_id }));
}

fn forgets_settled(pool: &mut TestPool, place: Place) -> Option<Retire> {
    pool.forgets_settled(place).expect("a consistent pool");
    take_retire(pool)
}

fn installed(pool: &mut TestPool, place: Place) -> Install {
    pool.install(place).expect("a consistent pool")
}

fn unsubscribed(pool: &mut TestPool, place: Place) -> Unsubscribed {
    pool.unsubscribed(place).expect("a consistent pool")
}

fn left(remaining: Remaining) -> Loss {
    Loss::Left { remaining }
}

fn open<'a>(place: Place, connection: &'a &'static Link) -> Open<'a, &'static Link> {
    Open { place, connection }
}

fn ended(pool: &mut TestPool) -> Vec<&'static str> {
    pool.end();
    let mut closed = Vec::new();
    while let Some(connection) = pool.next_to_close() {
        closed.push(connection.name);
    }
    closed.sort_unstable();
    closed
}

#[test]
fn a_pool_whose_storage_refuses_its_first_connection_is_not_opened() {
    assert!(matches!(
        Pool::first(limited(0), 1, link("one")),
        Err(AllocationRefused)
    ));
}

#[test]
fn the_first_connection_is_idle_and_the_one_given_back_last_is_taken_first() {
    let (mut pool, one, _) = opened(8);
    let (two, _) = idle(&mut pool, 2, "two");
    let (three, _) = idle(&mut pool, 3, "three");
    assert_eq!(pool.connections(), 3);
    assert_eq!(take_idle(&mut pool), (three, "three"));
    assert_eq!(take_idle(&mut pool), (two, "two"));
    assert_eq!(take_idle(&mut pool), (one, "one"));
    assert_eq!(pool.connections(), 3, "busy connections are in the pool");
    assert_eq!(fresh(&mut pool), Next::Dial);
}

#[test]
fn a_request_with_no_idle_connection_dials_and_after_a_failed_dial_waits_for_one() {
    let (mut pool, one, first) = opened(8);
    assert_eq!(take_idle(&mut pool), (one, "one"));
    let mut taking = first_dial_failed(&mut pool, NOW);
    assert_eq!(
        next(&mut pool, &mut taking, NOW),
        Next::Wait,
        "it waits for a connection of the pool and dials nothing"
    );
    assert_eq!(given_back(&mut pool, one), None);
    assert_eq!(
        pool.take(&mut taking, NOW),
        Ok(Take::Idle(open(one, &first)))
    );
}

#[test]
fn a_refused_join_ends_the_session_at_once_whatever_the_pool_has() {
    for failure in [
        Failure::Refused(Refusal::Other),
        Failure::Refused(Refusal::Unavailable),
        Failure::InvalidHandshake,
        Failure::Local,
    ] {
        let (mut pool, one, _) = opened(8);
        let (_, subscription) = subscribed(&mut pool, 2, "subscribed");
        subscription.pings.set(Pings::Answered);
        assert_eq!(take_idle(&mut pool), (one, "one"));
        let mut taking = Taking::default();
        assert_eq!(next(&mut pool, &mut taking, NOW), Next::Dial);
        assert_eq!(
            failed_dial(&mut pool, &mut taking, failure, NOW, SEED),
            DialFailed::SessionEnds,
            "{failure:?}"
        );
        assert!(pool.is_ended(), "{failure:?}");
        assert_eq!(fresh(&mut pool), Next::Ended);
        assert_eq!(pool.join(3, link("three")), Ok(Joined::Ended));
        assert_eq!(pool.subscription(), Subscription::Vacant);
        assert_eq!(pool.connections(), 0);
        assert_eq!(
            ended(&mut pool),
            Vec::from(["one", "subscribed"]),
            "closing hands over every open connection"
        );
    }
}

#[test]
fn a_failed_dial_pings_the_subscription_beside_a_busy_pooled_connection() {
    let (mut pool, one, _) = opened(8);
    let (two, subscription) = subscribed(&mut pool, 2, "subscribed");
    subscription.pings.set(Pings::Answered);
    assert_eq!(take_idle(&mut pool), (one, "one"), "the pooled one is busy");
    let mut taking = Taking::default();
    assert_eq!(next(&mut pool, &mut taking, NOW), Next::Dial);
    assert_eq!(
        failed_dial(&mut pool, &mut taking, Failure::Transport, NOW, SEED),
        DialFailed::Ping(open(two, &subscription))
    );
    assert_eq!(pool.connections(), 1);
    assert_eq!(next(&mut pool, &mut taking, NOW), Next::Wait);
    assert_eq!(pinged(&mut pool, two), None);
    assert_eq!(
        failed_dial(&mut pool, &mut taking, Failure::Transport, NOW, SEED),
        DialFailed::Ping(open(two, &subscription)),
        "the subscription is pinged again after the earlier ping ended"
    );
}

#[test]
fn a_failed_dial_with_only_the_subscription_left_pings_it_and_dials_again_after_each_delay() {
    let (mut pool, two, subscription) = only_subscribed_left();
    subscription.pings.set(Pings::Answered);
    let mut schedule = Pauses::seeded(SEED);
    let mut taking = Taking::default();
    let mut now = NOW;
    assert_eq!(next(&mut pool, &mut taking, now), Next::Dial);
    for failed in 1..=3 {
        let seed = SEED + failed - 1;
        let pinged = match failed {
            1 => DialFailed::Ping(open(two, &subscription)),
            _ => DialFailed::TakeAgain,
        };
        assert_eq!(
            failed_dial(&mut pool, &mut taking, Failure::Transport, now, seed),
            pinged,
            "the session is open while the subscribed connection is pinged once"
        );
        let at = now.saturating_add(schedule.draw().pause.duration());
        assert_eq!(
            next(&mut pool, &mut taking, now),
            Next::WaitUntil(at),
            "dial {failed}"
        );
        let before = Instant::from_nanos(at.as_nanos() - 1);
        assert_eq!(next(&mut pool, &mut taking, before), Next::WaitUntil(at));
        assert_eq!(
            next(&mut pool, &mut taking, at),
            Next::Dial,
            "dial {failed}"
        );
        now = at;
    }
}

#[test]
fn a_dial_the_kernel_refused_takes_a_connection_given_back_during_its_pause() {
    let (mut pool, one, first) = opened(8);
    assert_eq!(take_idle(&mut pool), (one, "one"));
    let mut taking = Taking::default();
    assert_eq!(next(&mut pool, &mut taking, NOW), Next::Dial);
    taking.dial_refused(NOW, SEED);
    assert!(matches!(
        next(&mut pool, &mut taking, NOW),
        Next::WaitForThePoolUntil(_)
    ));
    assert_eq!(given_back(&mut pool, one), None);
    assert_eq!(
        pool.take(&mut taking, NOW),
        Ok(Take::Idle(open(one, &first)))
    );
}

#[test]
fn a_dial_the_kernel_refused_dials_again_after_each_pause_whatever_the_pool_has() {
    type Case = (TestPool, usize, fn(Instant) -> Next);
    let busy_pool = || {
        let (mut pool, _, _) = opened(8);
        assert_eq!(take_idle(&mut pool).1, "one");
        pool
    };
    let subscription_only = || only_subscribed_left().0;
    let cases: [Case; 2] = [
        (busy_pool(), 1, Next::WaitForThePoolUntil),
        (subscription_only(), 0, Next::WaitUntil),
    ];
    for (mut pool, pooled, wait) in cases {
        assert_eq!(pool.connections(), pooled);
        let mut schedule = Pauses::seeded(SEED);
        let mut taking = Taking::default();
        let mut now = NOW;
        for refused in 1..=3 {
            assert_eq!(
                next(&mut pool, &mut taking, now),
                Next::Dial,
                "dial {refused}"
            );
            taking.dial_refused(now, SEED);
            let at = now.saturating_add(schedule.draw().pause.duration());
            let before = Instant::from_nanos(at.as_nanos() - 1);
            assert_eq!(
                next(&mut pool, &mut taking, before),
                wait(at),
                "dial {refused} with {pooled} pooled"
            );
            now = at;
        }
        assert_eq!(next(&mut pool, &mut taking, now), Next::Dial);
        assert!(!pool.is_ended(), "refused dials leave the session open");
    }
}

#[test]
fn a_dial_the_kernel_refused_waits_for_the_pool_only_while_the_pool_has_a_connection() {
    let (mut pool, _, _) = opened(8);
    assert_eq!(subscribed(&mut pool, 2, "subscribed").1.name, "subscribed");
    let (one, _) = take_idle(&mut pool);
    let mut taking = Taking::default();
    assert_eq!(next(&mut pool, &mut taking, NOW), Next::Dial);
    taking.dial_refused(NOW, SEED);
    let at = NOW.saturating_add(Pauses::seeded(SEED).draw().pause.duration());
    assert_eq!(
        next(&mut pool, &mut taking, NOW),
        Next::WaitForThePoolUntil(at),
        "the busy connection may be held by a stream that reads ahead"
    );
    assert_eq!(lost(&mut pool, one, 0), left(Remaining::Nothing));
    assert_eq!(
        next(&mut pool, &mut taking, NOW),
        Next::WaitUntil(at),
        "only the subscribed connection is left"
    );
    assert_eq!(next(&mut pool, &mut taking, at), Next::Dial);
}

#[test]
fn a_ping_that_ended_lets_the_next_failed_dial_ping_again() {
    let (mut pool, two, subscription) = only_subscribed_left();
    subscription.pings.set(Pings::Answered);
    let mut taking = first_pinged(&mut pool, two, subscription);
    assert_eq!(
        pinged(
            &mut pool,
            Place {
                index: 9,
                stamp: cells::Stamp(0),
            }
        ),
        None
    );
    assert_eq!(
        failed_dial(&mut pool, &mut taking, Failure::Transport, NOW, SEED),
        DialFailed::TakeAgain,
        "the ping on it is still unanswered"
    );
    assert_eq!(pinged(&mut pool, two), None);
    assert_eq!(
        failed_dial(&mut pool, &mut taking, Failure::Transport, NOW, SEED),
        DialFailed::Ping(open(two, &subscription))
    );
}

#[test]
fn a_new_subscription_is_pinged_whatever_the_one_before_it_was() {
    let (mut pool, two, subscription) = only_subscribed_left();
    subscription.pings.set(Pings::Answered);
    assert_eq!(
        failed_dial(
            &mut pool,
            &mut Taking::default(),
            Failure::Transport,
            NOW,
            SEED
        ),
        DialFailed::Ping(open(two, &subscription))
    );
    let (three, again) = joined(&mut pool, 3, "three");
    again.pings.set(Pings::Answered);
    assert_eq!(
        lost(&mut pool, two, 0),
        Loss::SubscriptionEnded {
            remaining: Remaining::Retire,
        }
    );
    assert_eq!(take_retire(&mut pool), Some(Retire { connection_id: 2 }));
    assert_eq!(installed(&mut pool, three), Install::Installed);
    assert_eq!(
        failed_dial(
            &mut pool,
            &mut Taking::default(),
            Failure::Transport,
            NOW,
            SEED
        ),
        DialFailed::Ping(open(three, &again))
    );
}

#[test]
fn a_subscription_whose_server_answers_no_ping_is_never_pinged() {
    let (mut pool, _, _) = only_subscribed_left();
    let mut taking = Taking::default();
    for _ in 1..=2 {
        assert_eq!(
            failed_dial(&mut pool, &mut taking, Failure::Transport, NOW, SEED),
            DialFailed::TakeAgain
        );
    }
}

#[test]
fn a_waiting_request_whose_pool_loses_its_last_connection_dials_at_once() {
    let (mut pool, _, _) = opened(8);
    assert_eq!(subscribed(&mut pool, 2, "subscribed").1.name, "subscribed");
    let (one, _) = take_idle(&mut pool);
    let mut taking = first_dial_failed(&mut pool, NOW);
    assert_eq!(next(&mut pool, &mut taking, NOW), Next::Wait);
    assert_eq!(lost(&mut pool, one, 0), left(Remaining::Nothing));
    assert_eq!(next(&mut pool, &mut taking, NOW), Next::Dial);
}

#[test]
fn a_connection_that_joins_and_is_lost_during_a_delay_leaves_the_delay_unchanged() {
    let (mut pool, _, _) = only_subscribed_left();
    let mut taking = first_dial_failed(&mut pool, NOW);
    let Next::WaitUntil(at) = next(&mut pool, &mut taking, NOW) else {
        panic!("a delay before the next dial");
    };
    assert_eq!(fresh(&mut pool), Next::Dial);
    let (three, _) = joined(&mut pool, 3, "three");
    assert_eq!(
        next(&mut pool, &mut taking, NOW),
        Next::Wait,
        "it waits for the connection of the pool"
    );
    assert_eq!(lost(&mut pool, three, 0), left(Remaining::Nothing));
    let before = Instant::from_nanos(at.as_nanos() - 1);
    assert_eq!(
        next(&mut pool, &mut taking, before),
        Next::WaitUntil(at),
        "the delay it had is unchanged"
    );
    assert_eq!(next(&mut pool, &mut taking, at), Next::Dial);
}

#[test]
fn a_dial_that_fails_while_a_connection_joined_meanwhile_ends_the_schedule() {
    let (mut pool, _, _) = only_subscribed_left();
    let mut taking = first_dial_failed(&mut pool, NOW);
    let Next::WaitUntil(at) = next(&mut pool, &mut taking, NOW) else {
        panic!("a delay before the next dial");
    };
    assert_eq!(
        next(&mut pool, &mut taking, at),
        Next::Dial,
        "the spaced dial"
    );
    assert_eq!(next(&mut pool, &mut Taking::default(), at), Next::Dial);
    let (three, _) = joined(&mut pool, 3, "three");
    assert_eq!(
        failed_dial(&mut pool, &mut taking, Failure::Transport, at, SEED),
        DialFailed::TakeAgain
    );
    assert_eq!(next(&mut pool, &mut taking, at), Next::Wait);
    assert_eq!(lost(&mut pool, three, 0), left(Remaining::Nothing));
    assert_eq!(
        next(&mut pool, &mut taking, at),
        Next::Dial,
        "the schedule ended while the pool had a connection"
    );
}

#[test]
fn a_failed_dial_with_no_connection_left_ends_the_session() {
    let (mut pool, two, subscription) = only_subscribed_left();
    let mut taking = Taking::default();
    assert_eq!(next(&mut pool, &mut taking, NOW), Next::Dial);
    subscription.died.set(true);
    assert_eq!(unsubscribed(&mut pool, two), Unsubscribed::Leaving);
    assert_eq!(
        failed_dial(&mut pool, &mut taking, Failure::Transport, NOW, SEED),
        DialFailed::SessionEnds
    );
    assert!(pool.is_ended());
    assert_eq!(next(&mut pool, &mut taking, NOW), Next::Ended);
    assert_eq!(ended(&mut pool), Vec::from(["subscribed"]));
}

#[test]
fn a_dial_that_fails_after_the_session_ended_leaves_the_session_ended() {
    let (mut pool, _, _) = opened(8);
    let (one, _) = take_idle(&mut pool);
    let mut taking = Taking::default();
    assert_eq!(next(&mut pool, &mut taking, NOW), Next::Dial);
    assert_eq!(lost(&mut pool, one, 0), Loss::SessionEnds);
    for failure in [Failure::Transport, Failure::InvalidHandshake] {
        assert_eq!(
            failed_dial(&mut pool, &mut taking, failure, NOW, SEED),
            DialFailed::TakeAgain,
            "the loss ended it already: {failure:?}"
        );
    }
    assert_eq!(next(&mut pool, &mut taking, NOW), Next::Ended);
}

#[test]
fn a_joined_connection_is_busy_and_one_that_joins_an_ended_session_is_not_added() {
    let (mut pool, _, _) = opened(8);
    assert_eq!(take_idle(&mut pool).1, "one");
    assert_eq!(joined(&mut pool, 2, "two").1.name, "two");
    assert_eq!(pool.connections(), 2);
    assert_eq!(fresh(&mut pool), Next::Dial, "nothing idle");
    pool.end();
    assert_eq!(pool.join(3, link("three")), Ok(Joined::Ended));
    assert_eq!(fresh(&mut pool), Next::Ended);
}

#[test]
fn a_join_the_storage_has_no_room_for_is_refused_and_a_vacated_cell_is_used_again() {
    let (mut pool, _, _) = opened(2);
    let (two, second) = joined(&mut pool, 2, "two");
    assert_eq!(
        pool.join(3, link("three")),
        Ok(Joined::NoRoom { wanted: 4 })
    );
    assert_eq!(pool.connections(), 2, "a refused join changes nothing");
    second.carried.set(false);
    assert_eq!(lost(&mut pool, two, 0), left(Remaining::Nothing));
    let (three, _) = joined(&mut pool, 3, "three");
    assert_eq!(three.index, two.index, "the vacated cell");
    assert_eq!(pool.connections(), 2);
}

#[test]
fn every_vacated_cell_is_used_again_before_the_storage_grows() {
    let (mut pool, _, _) = opened(4);
    let (two, _) = idle(&mut pool, 2, "two");
    let (three, _) = idle(&mut pool, 3, "three");
    let (four, _) = idle(&mut pool, 4, "four");
    lost_and_retired(&mut pool, three, 3);
    lost_and_retired(&mut pool, two, 2);
    let (five, _) = joined(&mut pool, 5, "five");
    let (six, _) = joined(&mut pool, 6, "six");
    assert_eq!((five.index, six.index), (two.index, three.index));
    assert_eq!(
        pool.join(7, link("seven")),
        Ok(Joined::NoRoom { wanted: 8 })
    );
    lost_and_retired(&mut pool, four, 4);
    let (seven, _) = joined(&mut pool, 7, "seven");
    assert_eq!(seven.index, four.index);
}

#[test]
fn a_place_whose_connection_left_refers_to_no_connection_after_another_took_it() {
    let (mut pool, _, _) = opened(8);
    assert_eq!(take_idle(&mut pool).1, "one");
    let (two, _) = joined(&mut pool, 2, "two");
    assert_eq!(lost(&mut pool, two, 0), left(Remaining::Nothing));
    assert_eq!(
        given_back(&mut pool, two),
        Some(Retire { connection_id: 2 })
    );
    let (three, _) = joined(&mut pool, 3, "three");
    assert_eq!(three.index, two.index, "the same cell");
    assert_ne!(three, two);

    assert_eq!(given_back(&mut pool, two), None);
    assert_eq!(departed(&mut pool, two), None);
    assert_eq!(forgets_settled(&mut pool, two), None);
    assert_eq!(installed(&mut pool, two), Install::Again);
    assert_eq!(unsubscribed(&mut pool, two), Unsubscribed::Unchanged);
    assert_eq!(lost(&mut pool, two, 1), Loss::Handled);
    assert_eq!(
        fresh(&mut pool),
        Next::Dial,
        "the connection there now is still busy"
    );
    assert_eq!(pool.connections(), 2);
    assert_eq!(given_back(&mut pool, three), None);
    assert_eq!(take_idle(&mut pool), (three, "three"));
}

#[test]
fn a_connection_after_many_that_left_is_given_back_at_its_place() {
    let (mut pool, one, _) = opened(64);
    let left: Vec<(u64, Place)> = (2..=40)
        .map(|id| (id, idle(&mut pool, id, "left").0))
        .collect();
    let (survivor, _) = idle(&mut pool, 41, "survivor");
    for (id, place) in left {
        lost_and_retired(&mut pool, place, id);
    }
    lost_and_retired(&mut pool, one, 1);
    assert_eq!(pool.connections(), 1);
    assert_eq!(take_idle(&mut pool), (survivor, "survivor"));
    assert_eq!(given_back(&mut pool, survivor), None);
    assert_eq!(take_idle(&mut pool), (survivor, "survivor"));
}

#[test]
fn connections_announced_with_the_same_id_are_told_apart() {
    let (mut pool, one, _) = opened(8);
    assert_eq!(take_idle(&mut pool), (one, "one"));
    let (twin, _) = joined(&mut pool, 1, "twin");
    assert_ne!(twin, one);

    assert_eq!(given_back(&mut pool, twin), None);
    assert_eq!(take_idle(&mut pool), (twin, "twin"));
    assert_eq!(fresh(&mut pool), Next::Dial, "one is busy");

    assert_eq!(given_back(&mut pool, twin), None);
    lost_and_retired(&mut pool, twin, 1);
    assert_eq!(pool.connections(), 1);
    assert_eq!(given_back(&mut pool, one), None);
    assert_eq!(take_idle(&mut pool), (one, "one"));

    let (other, other_link) = idle(&mut pool, 1, "other");
    assert_eq!(take_idle(&mut pool), (other, "other"));
    assert_eq!(installed(&mut pool, other), Install::Installed);
    assert_eq!(pool.subscribed(), Some(open(other, &other_link)));
    assert_eq!(pool.connections(), 1);
    assert_eq!(given_back(&mut pool, one), None);
    assert_eq!(take_idle(&mut pool), (one, "one"));
}

#[test]
fn a_connection_being_settled_is_told_apart_from_one_with_the_same_id() {
    let (mut pool, one, _) = opened(8);
    assert_eq!(take_idle(&mut pool), (one, "one"));
    let (twin, twin_link) = joined(&mut pool, 1, "twin");
    assert_eq!(lost(&mut pool, one, 1), left(Remaining::Forgets));
    assert_eq!(
        given_back(&mut pool, twin),
        None,
        "no retire of the lost one"
    );
    assert_eq!(take_idle(&mut pool), (twin, "twin"));
    assert_eq!(installed(&mut pool, twin), Install::Installed);
    assert_eq!(
        given_back(&mut pool, one),
        None,
        "its forgets are not settled"
    );
    assert_eq!(
        forgets_settled(&mut pool, one),
        Some(Retire { connection_id: 1 })
    );
    assert_eq!(pool.subscribed(), Some(open(twin, &twin_link)));
}

#[test]
fn a_connection_given_back_dead_is_never_handed_out_again() {
    let (mut pool, one, _) = opened(8);
    let (two, second) = idle(&mut pool, 2, "two");
    assert_eq!(take_idle(&mut pool), (two, "two"));
    second.died.set(true);
    assert_eq!(given_back(&mut pool, two), None);
    assert_eq!(pool.connections(), 2, "it is in the pool until its loss");
    assert_eq!(take_idle(&mut pool), (one, "one"));
    assert_eq!(fresh(&mut pool), Next::Dial);
    assert_eq!(given_back(&mut pool, two), None, "it is not busy any more");
    assert_eq!(fresh(&mut pool), Next::Dial);
    lost_and_retired(&mut pool, two, 2);
    assert_eq!(pool.connections(), 1);
}

#[test]
fn a_living_connection_a_request_departed_from_is_never_handed_out_again() {
    let (mut pool, one, _) = opened(8);
    let (two, _) = idle(&mut pool, 2, "two");
    assert_eq!(take_idle(&mut pool), (two, "two"));
    assert_eq!(departed(&mut pool, two), None);
    assert_eq!(pool.connections(), 2, "it is in the pool until its loss");
    assert_eq!(take_idle(&mut pool), (one, "one"));
    assert_eq!(fresh(&mut pool), Next::Dial);
    assert_eq!(given_back(&mut pool, two), None, "it is not busy any more");
    assert_eq!(fresh(&mut pool), Next::Dial);
    lost_and_retired(&mut pool, two, 2);
    assert_eq!(departed(&mut pool, two), None);
    assert_eq!(pool.connections(), 1);
}

#[test]
fn a_lost_connection_whose_request_departs_is_retired_once_everything_of_it_is_settled() {
    let (mut pool, _, _) = opened(8);
    let (two, _) = idle(&mut pool, 2, "two");
    assert_eq!(take_idle(&mut pool), (two, "two"));
    assert_eq!(lost(&mut pool, two, 1), left(Remaining::Forgets));
    assert_eq!(departed(&mut pool, two), None);
    assert_eq!(
        forgets_settled(&mut pool, two),
        Some(Retire { connection_id: 2 })
    );
    assert_eq!(departed(&mut pool, two), None, "retired once");

    let (mut pool, _, _) = opened(8);
    let (two, _) = idle(&mut pool, 2, "two");
    assert_eq!(take_idle(&mut pool), (two, "two"));
    assert_eq!(lost(&mut pool, two, 1), left(Remaining::Forgets));
    assert_eq!(forgets_settled(&mut pool, two), None);
    assert_eq!(departed(&mut pool, two), Some(Retire { connection_id: 2 }));
    assert_eq!(forgets_settled(&mut pool, two), None, "retired once");

    let (mut pool, _, _) = opened(8);
    let (two, _) = idle(&mut pool, 2, "two");
    assert_eq!(take_idle(&mut pool), (two, "two"));
    assert_eq!(lost(&mut pool, two, 0), left(Remaining::Nothing));
    assert_eq!(departed(&mut pool, two), Some(Retire { connection_id: 2 }));
    assert_eq!(given_back(&mut pool, two), None, "retired once");
}

#[test]
fn a_connection_given_back_after_the_session_ended_goes_nowhere() {
    let (mut pool, one, _) = opened(8);
    assert_eq!(take_idle(&mut pool), (one, "one"));
    pool.end();
    assert_eq!(given_back(&mut pool, one), None);
    assert_eq!(departed(&mut pool, one), None);
    assert_eq!(pool.connections(), 0);
    assert_eq!(fresh(&mut pool), Next::Ended);
}

#[test]
fn a_loss_is_handled_once() {
    let (mut pool, one, _) = opened(8);
    let (two, _) = idle(&mut pool, 2, "two");
    lost_and_retired(&mut pool, two, 2);
    assert_eq!(lost(&mut pool, two, 1), Loss::Handled);
    let unknown = Place {
        index: 9,
        stamp: cells::Stamp(0),
    };
    assert_eq!(
        lost(&mut pool, unknown, 1),
        Loss::Handled,
        "an unknown place"
    );
    pool.end();
    assert_eq!(lost(&mut pool, one, 1), Loss::Handled, "an ended session");
}

#[test]
fn losing_the_last_connection_ends_the_session_at_once() {
    let (mut pool, one, _) = opened(8);
    let (two, subscription) = subscribed(&mut pool, 2, "subscribed");
    subscription.died.set(true);
    assert_eq!(unsubscribed(&mut pool, two), Unsubscribed::Leaving);
    assert_eq!(take_idle(&mut pool), (one, "one"));
    assert_eq!(lost(&mut pool, one, 1), Loss::SessionEnds);
    assert!(pool.is_ended());
    assert_eq!(fresh(&mut pool), Next::Ended);
    assert_eq!(pool.join(3, link("three")), Ok(Joined::Ended));
    assert_eq!(pool.connections(), 0);
    assert_eq!(lost(&mut pool, one, 1), Loss::Handled);
    assert_eq!(
        ended(&mut pool),
        Vec::from(["subscribed"]),
        "the loss ended it, and closing hands over the open connection left"
    );
}

#[test]
fn losing_the_subscribed_connection_ends_its_subscription_and_the_session_lives() {
    let (mut pool, _, _) = opened(8);
    let (two, subscription) = subscribed(&mut pool, 2, "subscribed");
    assert_eq!(pool.subscribed(), Some(open(two, &subscription)));
    assert_eq!(
        lost(&mut pool, two, 0),
        Loss::SubscriptionEnded {
            remaining: Remaining::Retire,
        }
    );
    assert_eq!(take_retire(&mut pool), Some(Retire { connection_id: 2 }));
    assert_eq!(pool.subscribed(), None);
    assert_eq!(pool.connections(), 1);
}

#[test]
fn losing_the_subscribed_connection_when_nothing_else_is_left_ends_the_session() {
    let (mut pool, two, _) = only_subscribed_left();
    assert_eq!(lost(&mut pool, two, 0), Loss::SessionEnds);
    assert!(pool.is_ended());
}

#[test]
fn a_lost_connection_no_request_was_written_to_is_never_retired() {
    let (mut pool, _, _) = opened(8);
    let (two, second) = idle(&mut pool, 2, "two");
    assert_eq!(take_idle(&mut pool), (two, "two"));
    second.carried.set(false);
    assert_eq!(
        lost(&mut pool, two, 1),
        left(Remaining::Forgets),
        "its forgets are still settled"
    );
    assert_eq!(given_back(&mut pool, two), None);
    assert_eq!(forgets_settled(&mut pool, two), None);
}

#[test]
fn a_lost_busy_connection_is_retired_once_its_request_is_given_back() {
    let (mut pool, _, _) = opened(8);
    let (two, _) = idle(&mut pool, 2, "two");
    assert_eq!(take_idle(&mut pool), (two, "two"));
    assert_eq!(lost(&mut pool, two, 0), left(Remaining::Nothing));
    assert_eq!(pool.connections(), 1, "it left the pool");
    assert_eq!(
        given_back(&mut pool, two),
        Some(Retire { connection_id: 2 })
    );
    assert_eq!(given_back(&mut pool, two), None, "retired once");
}

#[test]
fn a_lost_connection_is_settling_until_everything_of_it_is_settled() {
    let (mut pool, one, _) = opened(8);
    let (two, _) = idle(&mut pool, 2, "two");
    assert!(!pool.settling(one), "an open connection is not settling");
    assert_eq!(take_idle(&mut pool), (two, "two"));
    assert_eq!(lost(&mut pool, two, 1), left(Remaining::Forgets));
    assert!(pool.settling(two));
    assert_eq!(forgets_settled(&mut pool, two), None);
    assert!(pool.settling(two), "its request is still outstanding");
    assert_eq!(
        given_back(&mut pool, two),
        Some(Retire { connection_id: 2 })
    );
    assert!(!pool.settling(two), "retired");

    let (three, connection) = idle(&mut pool, 3, "three");
    connection.carried.set(false);
    assert_eq!(lost(&mut pool, three, 0), left(Remaining::Nothing));
    assert!(!pool.settling(three));

    let (four, _) = idle(&mut pool, 4, "four");
    assert_eq!(take_idle(&mut pool), (four, "four"));
    assert_eq!(lost(&mut pool, four, 0), left(Remaining::Nothing));
    pool.end();
    assert!(!pool.settling(four));
}

#[test]
fn a_lost_connection_is_retired_once_its_request_and_its_forgets_are_settled() {
    let (mut pool, _, _) = opened(8);
    let (two, _) = idle(&mut pool, 2, "two");
    assert_eq!(take_idle(&mut pool), (two, "two"));
    assert_eq!(lost(&mut pool, two, 2), left(Remaining::Forgets));
    assert_eq!(given_back(&mut pool, two), None);
    assert_eq!(
        forgets_settled(&mut pool, two),
        Some(Retire { connection_id: 2 })
    );
    assert_eq!(given_back(&mut pool, two), None, "retired once");

    let (mut pool, _, _) = opened(8);
    let (two, _) = idle(&mut pool, 2, "two");
    assert_eq!(take_idle(&mut pool), (two, "two"));
    assert_eq!(lost(&mut pool, two, 2), left(Remaining::Forgets));
    assert_eq!(forgets_settled(&mut pool, two), None);
    assert_eq!(
        given_back(&mut pool, two),
        Some(Retire { connection_id: 2 })
    );
    assert_eq!(forgets_settled(&mut pool, two), None, "retired once");
}

#[test]
fn a_lost_idle_connection_is_retired_at_once_or_once_its_forgets_are_settled() {
    let (mut pool, _, _) = opened(8);
    let (two, _) = idle(&mut pool, 2, "two");
    let (three, _) = idle(&mut pool, 3, "three");
    lost_and_retired(&mut pool, two, 2);
    assert_eq!(lost(&mut pool, three, 1), left(Remaining::Forgets));
    assert_eq!(
        forgets_settled(&mut pool, three),
        Some(Retire { connection_id: 3 })
    );
}

#[test]
fn nothing_is_retired_after_the_session_ended() {
    let (mut pool, _, _) = opened(8);
    let (two, _) = idle(&mut pool, 2, "two");
    assert_eq!(take_idle(&mut pool), (two, "two"));
    assert_eq!(lost(&mut pool, two, 1), left(Remaining::Forgets));
    assert_eq!(
        ended(&mut pool),
        Vec::from(["one"]),
        "a lost connection is not closed again"
    );
    assert_eq!(given_back(&mut pool, two), None);
    assert_eq!(departed(&mut pool, two), None);
    assert_eq!(forgets_settled(&mut pool, two), None);
}

#[test]
fn nothing_is_retired_once_a_loss_ended_the_session() {
    let (mut pool, one, _) = opened(8);
    let (two, _) = subscribed(&mut pool, 2, "subscribed");
    assert_eq!(take_idle(&mut pool), (one, "one"));
    assert_eq!(lost(&mut pool, one, 1), left(Remaining::Forgets));
    assert_eq!(lost(&mut pool, two, 0), Loss::SessionEnds);
    assert_eq!(
        given_back(&mut pool, one),
        None,
        "before the adapter closes"
    );
    assert_eq!(departed(&mut pool, one), None);
    assert_eq!(forgets_settled(&mut pool, one), None);
}

#[test]
fn a_lost_idle_connection_leaves_the_idle_ones_in_their_order() {
    let (mut pool, one, first) = opened(8);
    let (two, _) = idle(&mut pool, 2, "two");
    let (three, third) = idle(&mut pool, 3, "three");
    let (four, _) = idle(&mut pool, 4, "four");
    let (five, fifth) = idle(&mut pool, 5, "five");
    third.carried.set(false);
    first.carried.set(false);
    fifth.carried.set(false);
    assert_eq!(lost(&mut pool, three, 0), left(Remaining::Nothing));
    assert_eq!(lost(&mut pool, one, 0), left(Remaining::Nothing));
    assert_eq!(lost(&mut pool, five, 0), left(Remaining::Nothing));
    assert_eq!(take_idle(&mut pool), (four, "four"));
    assert_eq!(take_idle(&mut pool), (two, "two"));
    assert_eq!(fresh(&mut pool), Next::Dial);
    assert_eq!(pool.connections(), 2);
    assert_eq!(given_back(&mut pool, four), None);
    assert_eq!(given_back(&mut pool, two), None);
    assert_eq!(take_idle(&mut pool), (two, "two"));
    assert_eq!(take_idle(&mut pool), (four, "four"));
}

#[test]
fn a_broken_record_of_the_pool_is_reported() {
    let (mut pool, _, _) = opened(8);
    let State::Live(live) = &mut pool.state else {
        panic!("a live session");
    };
    live.idle = Idle::only(5);
    assert_eq!(pool.take(&mut Taking::default(), NOW), Err(InvariantError));

    let (mut pool, one, _) = opened(8);
    assert_eq!(take_idle(&mut pool), (one, "one"));
    let State::Live(live) = &mut pool.state else {
        panic!("a live session");
    };
    live.pooled = 0;
    assert_eq!(pool.lost(one, 0), Err(InvariantError));

    let (mut pool, _, _) = only_subscribed_left();
    let State::Live(live) = &mut pool.state else {
        panic!("a live session");
    };
    live.subscribed = Some(Subscribed { index: 9 });
    assert_eq!(
        pool.dial_failed(&mut Taking::default(), Failure::Transport, NOW, SEED),
        Err(InvariantError),
        "a subscribed record whose cell is not open"
    );
}

#[test]
fn a_subscription_is_used_only_while_its_connection_lives() {
    let (mut pool, _, _) = opened(8);
    assert_eq!(pool.subscription(), Subscription::Vacant);
    let (two, subscription) = subscribed(&mut pool, 2, "subscribed");
    assert_eq!(
        pool.subscription(),
        Subscription::Held(open(two, &subscription))
    );
    subscription.died.set(true);
    assert_eq!(
        pool.subscription(),
        Subscription::Dead(open(two, &subscription)),
        "its death is recorded"
    );
    assert_eq!(
        lost(&mut pool, two, 0),
        Loss::SubscriptionEnded {
            remaining: Remaining::Retire,
        },
        "reporting the loss ends the subscription"
    );
    assert_eq!(take_retire(&mut pool), Some(Retire { connection_id: 2 }));
    assert_eq!(pool.subscription(), Subscription::Vacant);

    assert_eq!(subscribed(&mut pool, 3, "again").1.name, "again");
    pool.end();
    assert_eq!(
        pool.subscription(),
        Subscription::Vacant,
        "an ended session has no subscription"
    );
}

#[test]
fn a_connection_taken_for_the_subscription_is_installed_only_while_it_lives() {
    let (mut pool, one, _) = opened(8);
    let (two, second) = idle(&mut pool, 2, "two");

    assert_eq!(take_idle(&mut pool), (two, "two"));
    second.died.set(true);
    assert_eq!(
        installed(&mut pool, two),
        Install::Again,
        "its death is recorded"
    );
    assert_eq!(given_back(&mut pool, two), None);

    assert_eq!(take_idle(&mut pool), (one, "one"));
    assert_eq!(lost(&mut pool, one, 0), left(Remaining::Nothing));
    assert_eq!(
        installed(&mut pool, one),
        Install::Again,
        "its loss was handled"
    );
    assert_eq!(
        given_back(&mut pool, one),
        Some(Retire { connection_id: 1 })
    );

    let (three, third) = joined(&mut pool, 3, "three");
    assert_eq!(installed(&mut pool, three), Install::Installed);
    assert_eq!(pool.subscribed(), Some(open(three, &third)));
    assert_eq!(pool.connections(), 1, "it left the pool");

    let (four, _) = joined(&mut pool, 4, "four");
    assert_eq!(
        installed(&mut pool, four),
        Install::Again,
        "another connection has the subscription"
    );
    assert_eq!(given_back(&mut pool, four), None);
    assert_eq!(
        take_idle(&mut pool),
        (four, "four"),
        "it went back to the pool"
    );

    pool.end();
    assert_eq!(installed(&mut pool, four), Install::Ended);
}

#[test]
fn a_connection_that_is_not_busy_is_never_installed() {
    let (mut pool, one, _) = opened(8);
    assert_eq!(installed(&mut pool, one), Install::Again, "an idle one");
    let unknown = Place {
        index: 9,
        stamp: cells::Stamp(0),
    };
    assert_eq!(
        installed(&mut pool, unknown),
        Install::Again,
        "an unknown one"
    );
    assert_eq!(take_idle(&mut pool), (one, "one"));
}

#[test]
fn an_unsubscribed_connection_is_not_lent_until_its_ping_ended() {
    let (mut pool, two, subscription) = only_subscribed_left();
    subscription.pings.set(Pings::Answered);
    assert_eq!(
        failed_dial(
            &mut pool,
            &mut Taking::default(),
            Failure::Transport,
            NOW,
            SEED
        ),
        DialFailed::Ping(open(two, &subscription))
    );
    assert_eq!(unsubscribed(&mut pool, two), Unsubscribed::Returned);
    assert_eq!(pool.connections(), 1);
    assert!(
        matches!(pool.take(&mut Taking::default(), NOW), Ok(Take::Next(_))),
        "the unanswered ping keeps the connection out of the idle list"
    );
    assert_eq!(pinged(&mut pool, two), None);
    assert_eq!(take_idle(&mut pool), (two, "subscribed"));
}

#[test]
fn an_ended_subscription_gives_a_living_connection_back_to_the_pool() {
    let (mut pool, one, _) = opened(8);
    assert_eq!(
        unsubscribed(&mut pool, one),
        Unsubscribed::Unchanged,
        "nothing was subscribed"
    );
    let (two, _) = subscribed(&mut pool, 2, "subscribed");
    assert_eq!(take_idle(&mut pool), (one, "one"));
    assert_eq!(unsubscribed(&mut pool, two), Unsubscribed::Returned);
    assert_eq!(pool.subscribed(), None);
    assert_eq!(pool.connections(), 2);
    assert_eq!(take_idle(&mut pool), (two, "subscribed"));
}

#[test]
fn an_ended_subscription_leaves_a_subscription_installed_since_in_place() {
    let (mut pool, _, _) = opened(8);
    let (two, _) = subscribed(&mut pool, 2, "subscribed");
    assert_eq!(
        lost(&mut pool, two, 0),
        Loss::SubscriptionEnded {
            remaining: Remaining::Retire,
        }
    );
    assert_eq!(take_retire(&mut pool), Some(Retire { connection_id: 2 }));
    let (three, again) = subscribed(&mut pool, 3, "again");
    assert_eq!(unsubscribed(&mut pool, two), Unsubscribed::Unchanged);
    assert_eq!(pool.subscribed(), Some(open(three, &again)));
}

#[test]
fn an_ended_subscription_whose_connection_died_leaves_it_out_of_the_pool() {
    let (mut pool, _, _) = opened(8);
    let (two, subscription) = subscribed(&mut pool, 2, "subscribed");
    subscription.died.set(true);
    assert_eq!(unsubscribed(&mut pool, two), Unsubscribed::Leaving);
    assert_eq!(pool.subscribed(), None);
    assert_eq!(pool.connections(), 1);
    assert_eq!(take_idle(&mut pool).1, "one");
    assert_eq!(fresh(&mut pool), Next::Dial);
    lost_and_retired(&mut pool, two, 2);

    let (mut pool, two, subscription) = only_subscribed_left();
    subscription.died.set(true);
    assert_eq!(unsubscribed(&mut pool, two), Unsubscribed::Leaving);
    assert_eq!(lost(&mut pool, two, 0), Loss::SessionEnds);
}

#[test]
fn ending_the_session_hands_every_open_connection_over_once() {
    let (mut pool, _, _) = opened(8);
    assert_eq!(idle(&mut pool, 2, "idle").1.name, "idle");
    let (subscribed_at, _) = subscribed(&mut pool, 3, "subscribed");
    assert_eq!(joined(&mut pool, 4, "busy").1.name, "busy");
    let (resting, rested) = joined(&mut pool, 5, "resting");
    rested.died.set(true);
    assert_eq!(given_back(&mut pool, resting), None);
    let (settling, _) = joined(&mut pool, 6, "settling");
    assert_eq!(lost(&mut pool, settling, 0), left(Remaining::Nothing));
    assert_eq!(
        pool.next_to_close(),
        None,
        "nothing while the session lives"
    );
    assert_eq!(
        ended(&mut pool),
        Vec::from(["busy", "idle", "one", "resting", "subscribed"])
    );
    assert!(pool.is_ended());
    assert_eq!(pool.connections(), 0);
    assert_eq!(pool.subscribed(), None);
    pool.end();
    assert_eq!(pool.next_to_close(), None, "each is handed over once");
    assert_eq!(
        unsubscribed(&mut pool, subscribed_at),
        Unsubscribed::Unchanged
    );
}

#[test]
fn a_request_of_a_lost_connection_is_asked_about_or_settled_by_the_session() {
    let (mut pool, _, _) = opened(8);
    for opcode in Opcode::ALL {
        let expected = match replay::settle(opcode) {
            Settle::Resend => AfterLoss::Settled(Unasked::Again),
            Settle::Ask => AfterLoss::Ask,
        };
        assert_eq!(pool.after_loss(opcode), expected, "{opcode}");
    }
    pool.end();
    for opcode in Opcode::ALL {
        assert_eq!(
            pool.after_loss(opcode),
            AfterLoss::Settled(Unasked::Ended),
            "{opcode}"
        );
    }
}

#[test]
fn a_pool_with_max_connections_never_dials_past_the_limit_and_hands_out_returned_connections() {
    let (mut pool, one, first) = opened(8);
    pool.set_max_connections(Some(2));
    assert_eq!(take_idle(&mut pool), (one, "one"));
    let [mut dialer, mut waiter, mut third] = [(); 3].map(|()| Taking::default());
    assert_eq!(pool.take(&mut dialer, NOW), Ok(Take::Next(Next::Dial)));
    assert_eq!(pool.take(&mut waiter, NOW), Ok(Take::Next(Next::Wait)));
    assert_eq!(pool.take(&mut third, NOW), Ok(Take::Next(Next::Wait)));
    let (two, _) = joined(&mut pool, 2, "two");
    assert_eq!(pool.dial_ended(), Ok(()));
    assert_eq!(pool.take(&mut waiter, NOW), Ok(Take::Next(Next::Wait)));
    assert_eq!(pool.take(&mut third, NOW), Ok(Take::Next(Next::Wait)));
    assert_eq!(given_back(&mut pool, one), None);
    assert_eq!(
        pool.take(&mut waiter, NOW),
        Ok(Take::Idle(open(one, &first)))
    );
    assert_eq!(pool.take(&mut third, NOW), Ok(Take::Next(Next::Wait)));
    assert_eq!(lost(&mut pool, two, 0), left(Remaining::Nothing));
    assert_eq!(pool.take(&mut third, NOW), Ok(Take::Next(Next::Dial)));
}

#[test]
fn a_pool_with_no_pooled_connections_still_dials_regardless_of_limit() {
    let (mut pool, _, _) = only_subscribed_left();
    pool.set_max_connections(Some(0));
    let [mut first, mut second] = [(); 2].map(|()| Taking::default());
    assert_eq!(pool.take(&mut first, NOW), Ok(Take::Next(Next::Dial)));
    assert_eq!(pool.take(&mut second, NOW), Ok(Take::Next(Next::Wait)));
    assert_eq!(pool.dial_ended(), Ok(()));
    assert_eq!(pool.take(&mut second, NOW), Ok(Take::Next(Next::Dial)));
}

#[test]
fn open_connections_lists_only_live_open_cells_and_none_after_end() {
    let (mut pool, _, _) = opened(8);
    assert_eq!(idle(&mut pool, 2, "idle").1.name, "idle");
    assert_eq!(subscribed(&mut pool, 3, "subscribed").1.name, "subscribed");
    assert_eq!(joined(&mut pool, 4, "busy").1.name, "busy");
    let (resting, rested) = joined(&mut pool, 5, "resting");
    rested.died.set(true);
    assert_eq!(given_back(&mut pool, resting), None);
    let (settling, _) = joined(&mut pool, 6, "settling");
    assert_eq!(lost(&mut pool, settling, 0), left(Remaining::Nothing));
    let (retiring, _) = idle(&mut pool, 7, "retiring");
    assert_eq!(lost(&mut pool, retiring, 0), left(Remaining::Retire));

    let mut names: Vec<&'static str> = pool
        .open_connections()
        .map(|open| open.connection.name)
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["busy", "idle", "one", "resting", "subscribed"]);

    pool.end();
    assert_eq!(pool.open_connections().count(), 0);
}

#[test]
fn retires_queue_in_cells_fifo_and_vacate_cells_when_taken() {
    let (mut pool, _, _) = opened(4);
    let (two, _) = idle(&mut pool, 2, "two");
    let (three, _) = idle(&mut pool, 3, "three");
    let (four, _) = joined(&mut pool, 4, "four");

    assert_eq!(lost(&mut pool, two, 0), left(Remaining::Retire));
    assert_eq!(lost(&mut pool, three, 0), left(Remaining::Retire));
    assert_eq!(lost(&mut pool, four, 0), left(Remaining::Nothing));
    assert_eq!(pool.give_back(four), Ok(()));

    assert_eq!(
        pool.join(5, link("five")),
        Ok(Joined::NoRoom { wanted: 8 }),
        "retiring cells remain occupied until taken"
    );

    assert_eq!(take_retire(&mut pool), Some(Retire { connection_id: 2 }));
    assert_eq!(take_retire(&mut pool), Some(Retire { connection_id: 3 }));
    assert_eq!(take_retire(&mut pool), Some(Retire { connection_id: 4 }));
    assert_eq!(take_retire(&mut pool), None);

    let (five, _) = joined(&mut pool, 5, "five");
    let (six, _) = joined(&mut pool, 6, "six");
    let (seven, _) = joined(&mut pool, 7, "seven");
    assert_eq!(
        (five.index, six.index, seven.index),
        (four.index, three.index, two.index)
    );
}

#[test]
fn take_retire_at_unlinks_any_position_and_ignores_stale_places() {
    let (mut pool, one, _) = opened(8);
    let (two, _) = idle(&mut pool, 2, "two");
    let (three, _) = idle(&mut pool, 3, "three");
    let (four, _) = idle(&mut pool, 4, "four");

    assert_eq!(take_retire_at(&mut pool, one), None);
    assert_eq!(lost(&mut pool, two, 0), left(Remaining::Retire));
    assert_eq!(lost(&mut pool, three, 0), left(Remaining::Retire));
    assert_eq!(lost(&mut pool, four, 0), left(Remaining::Retire));

    assert_eq!(
        take_retire_at(&mut pool, three),
        Some(Retire { connection_id: 3 })
    );
    assert_eq!(take_retire_at(&mut pool, three), None);
    assert_eq!(
        take_retire_at(&mut pool, four),
        Some(Retire { connection_id: 4 })
    );
    assert_eq!(
        take_retire_at(&mut pool, two),
        Some(Retire { connection_id: 2 })
    );
    assert_eq!(take_retire(&mut pool), None);

    let (reused, _) = joined(&mut pool, 5, "reused");
    assert_eq!(reused.index, two.index);
    assert_eq!(take_retire_at(&mut pool, two), None);
}

#[test]
fn ending_the_pool_drops_queued_retires() {
    let (mut pool, _, _) = opened(8);
    let (two, _) = idle(&mut pool, 2, "two");
    assert_eq!(lost(&mut pool, two, 0), left(Remaining::Retire));
    pool.end();
    assert_eq!(take_retire(&mut pool), None);
    assert_eq!(take_retire_at(&mut pool, two), None);
}

#[test]
fn a_dial_locally_refused_waits_for_pooled_connections_and_spaces_when_empty() {
    let (mut pool, one, first) = opened(8);
    assert_eq!(take_idle(&mut pool), (one, "one"));
    let mut taking = Taking::default();
    assert_eq!(next(&mut pool, &mut taking, NOW), Next::Dial);
    taking.dial_locally_refused(NOW, SEED);
    let at = NOW.saturating_add(Pauses::seeded(SEED).draw().pause.duration());
    assert_eq!(next(&mut pool, &mut taking, NOW), Next::Wait);
    assert_eq!(next(&mut pool, &mut taking, at), Next::Wait);
    assert_eq!(given_back(&mut pool, one), None);
    assert_eq!(
        pool.take(&mut taking, at),
        Ok(Take::Idle(open(one, &first)))
    );
    assert!(!pool.is_ended());

    let (mut empty_pool, _, _) = only_subscribed_left();
    let mut schedule = Pauses::seeded(SEED);
    let mut taking = Taking::default();
    let mut now = NOW;
    for refused in 1..=3 {
        assert_eq!(
            next(&mut empty_pool, &mut taking, now),
            Next::Dial,
            "dial {refused}"
        );
        taking.dial_locally_refused(now, SEED);
        let at = now.saturating_add(schedule.draw().pause.duration());
        let before = Instant::from_nanos(at.as_nanos() - 1);
        assert_eq!(
            next(&mut empty_pool, &mut taking, before),
            Next::WaitUntil(at),
            "dial {refused}"
        );
        now = at;
    }
    assert_eq!(next(&mut empty_pool, &mut taking, now), Next::Dial);
    assert!(!empty_pool.is_ended());
}
