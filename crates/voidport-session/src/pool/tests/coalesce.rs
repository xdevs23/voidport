use super::*;

/// What `taking` does without an idle connection, leaving a dial it starts
/// in progress.
fn decided(pool: &mut TestPool, taking: &mut Taking) -> Next {
    match pool.take(taking, NOW) {
        Ok(Take::Next(next)) => next,
        other => panic!("no idle connection, not {other:?}"),
    }
}

fn busy_pool() -> (TestPool, Place, &'static Link) {
    let (mut pool, _, first) = opened(8);
    let (one, _) = take_idle(&mut pool);
    (pool, one, first)
}

#[test]
fn a_burst_dials_only_while_the_waiting_requests_outnumber_the_dials() {
    let (mut pool, _, _) = busy_pool();
    let [mut first, mut second, mut third, mut fourth] = [(); 4].map(|()| Taking::default());
    assert_eq!(decided(&mut pool, &mut first), Next::Dial);
    assert_eq!(
        decided(&mut pool, &mut second),
        Next::Wait,
        "one request waits for one dial in progress"
    );
    assert_eq!(
        decided(&mut pool, &mut third),
        Next::Dial,
        "two requests wait for one dial"
    );
    assert_eq!(decided(&mut pool, &mut fourth), Next::Wait);
}

#[test]
fn the_end_of_a_dial_lets_a_waiting_request_dial() {
    let (mut pool, _, _) = busy_pool();
    let [mut dialer, mut waiter] = [(); 2].map(|()| Taking::default());
    assert_eq!(decided(&mut pool, &mut dialer), Next::Dial);
    assert_eq!(decided(&mut pool, &mut waiter), Next::Wait);
    assert_eq!(decided(&mut pool, &mut waiter), Next::Wait, "counted once");
    assert_eq!(pool.dial_ended(), Ok(()));
    assert_eq!(decided(&mut pool, &mut waiter), Next::Dial);
}

#[test]
fn a_request_that_leaves_or_takes_a_connection_is_no_longer_counted() {
    let (mut pool, one, first) = busy_pool();
    let [mut dialer, mut left, mut served, mut late] = [(); 4].map(|()| Taking::default());
    assert_eq!(decided(&mut pool, &mut dialer), Next::Dial);
    assert_eq!(decided(&mut pool, &mut left), Next::Wait);
    assert_eq!(pool.stop_taking(&mut left), Ok(()));
    assert_eq!(pool.stop_taking(&mut left), Ok(()), "a request leaves once");
    assert_eq!(decided(&mut pool, &mut served), Next::Wait);
    assert_eq!(given_back(&mut pool, one), None);
    assert_eq!(
        pool.take(&mut served, NOW),
        Ok(Take::Idle(open(one, &first)))
    );
    assert_eq!(
        decided(&mut pool, &mut late),
        Next::Wait,
        "only this request waits, for the dial in progress"
    );
}

#[test]
fn the_dials_of_a_pool_that_ended_are_not_counted() {
    let (mut pool, _, _) = busy_pool();
    let mut taking = Taking::default();
    assert_eq!(decided(&mut pool, &mut taking), Next::Dial);
    assert_eq!(ended(&mut pool), ["one"]);
    assert_eq!(pool.dial_ended(), Ok(()));
    assert_eq!(pool.stop_taking(&mut taking), Ok(()));
    assert_eq!(decided(&mut pool, &mut taking), Next::Ended);
}

#[test]
fn a_dial_that_ends_twice_is_a_damaged_record() {
    let (mut pool, _, _) = busy_pool();
    assert_eq!(decided(&mut pool, &mut Taking::default()), Next::Dial);
    assert_eq!(pool.dial_ended(), Ok(()));
    assert_eq!(pool.dial_ended(), Err(InvariantError));
}
