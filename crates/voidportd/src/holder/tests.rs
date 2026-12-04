use std::future::{pending, ready};
use std::io::IoSlice;
use std::path::PathBuf;
use std::time::Duration;

use tokio::sync::oneshot;
use voidport_control::Listener;
use voidport_spawn::channel::ChannelError;
use voidport_test_host::TempDir;

use super::*;
use crate::control::ControlSocket;
use crate::data::Endpoint;
use crate::data::listener::{BoundSocket, HeldId, ListenerSockets as _, SocketsError, reconcile};
use crate::state::InstanceLock;

/// A holder of `listeners` on a state file in `directory`, with the paths of
/// that state file and of its control socket.
fn holding(directory: &TempDir, listeners: &[Listener]) -> (Held, PathBuf, PathBuf) {
    let state_file = directory.write("state.toml", "");
    let control_socket = directory.join("control.sock");
    let held = Held::bind(
        InstanceLock::acquire(&state_file).expect("the lock is free"),
        ControlSocket::bind(&control_socket).expect("the control socket binds"),
        listeners,
    )
    .expect("the listeners bind");
    (held, state_file, control_socket)
}

/// Holds `listeners` and runs `run` as the serving side, both in this process
/// over a socket pair. The holder side asks the serving side to stop once
/// `stop` resolves.
pub(crate) async fn served_in_process<T>(
    directory: &TempDir,
    listeners: &[Listener],
    stop: impl Future<Output = ()>,
    run: impl AsyncFnOnce(Serving) -> T,
) -> T {
    let (mut held, state_file, control_socket) = holding(directory, listeners);
    let (holder_end, serving_end) = channel::pair().expect("a socket pair");
    let (ended, serving_ended) = oneshot::channel::<()>();
    let serving = async {
        let mut ran = None;
        serve::<HolderError>(serving_end, &state_file, &control_socket, async |serving| {
            ran = Some(run(serving).await);
            Ok(())
        })
        .await
        .expect("the hand-over is received");
        drop(ended);
        ran.expect("the serving side ran")
    };
    let holding = hold_in_process(
        &mut held,
        holder_end,
        async {
            drop(serving_ended.await);
        },
        stop,
    );
    let (ran, held) = tokio::join!(serving, holding);
    held.expect("the holder side watches its end of the pair");
    ran
}

/// Sends every message of the hand-over of `held` on `pair`.
pub(super) async fn hand_over(held: &Held, pair: &PairEnd) {
    let mut at = HandOverStep::default();
    while let Some(message) = held.hand_over(&mut at).expect("the hand-over is encoded") {
        pair.send(&message).await.expect("the message is sent");
    }
}

/// Runs `work` on the blocking pool, where the requests of [`Holder`] belong.
pub(crate) async fn on_the_blocking_pool<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> T {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|failed| std::panic::resume_unwind(failed.into_panic()))
}

fn any_port() -> Listener {
    Listener::Tcp {
        addr: "127.0.0.1:0".parse().expect("an address"),
    }
}

#[tokio::test]
async fn the_holder_binds_and_closes_what_the_serving_process_requests() {
    let directory = TempDir::new("holder-requests");
    let path = directory.join("data.sock");
    let config = Listener::Unix { path: path.clone() };
    served_in_process(&directory, &[], pending(), async |serving| {
        let holder = serving.holder;
        on_the_blocking_pool(move || {
            let bound = holder.bind(&config).expect("the holder binds");
            assert_eq!(bound.bound.endpoint(), Endpoint::Unix(path.clone()));

            let in_use = holder
                .bind(&config)
                .expect_err("the holder has the path open");
            let own = BoundSocket::bind(&config).expect_err("the holder has the path open");
            assert!(matches!(in_use, SocketsError::Bind(_)), "{in_use}");
            assert_eq!(render(&in_use), render(&own));

            let id = bound.id;
            drop(bound);
            holder.close(id).expect("the holder closes");
            assert!(!path.exists(), "the holder unlinked the path");
        })
        .await;
    })
    .await;
}

#[tokio::test]
async fn a_serving_process_stops_when_the_holder_asks() {
    let directory = TempDir::new("holder-stop");
    let (stop, stopping) = oneshot::channel::<()>();
    let stop_asked = async {
        drop(stopping.await);
    };
    served_in_process(&directory, &[], stop_asked, async move |serving| {
        drop(stop);
        serving.stopped.asked().await.expect("a stop");
    })
    .await;
}

#[tokio::test]
async fn a_serving_process_stops_when_the_holder_is_gone() {
    let directory = TempDir::new("holder-gone");
    let (held, state_file, control_socket) = holding(&directory, &[]);
    let (holder_end, serving_end) = channel::pair().expect("a socket pair");
    let holder_end = PairEnd::new(holder_end).expect("the holder end is watched");
    let handing_over = async {
        hand_over(&held, &holder_end).await;
        drop(holder_end);
    };
    let serving = serve::<HolderError>(
        serving_end,
        &state_file,
        &control_socket,
        async |Serving {
                   holder, stopped, ..
               }| {
            stopped.asked().await.expect("the end of the pair");
            let bound = on_the_blocking_pool(move || holder.bind(&any_port())).await;
            assert!(
                matches!(bound, Err(SocketsError::Unanswered(HolderError::Gone))),
                "{bound:?}"
            );
            Ok(())
        },
    );
    let ((), served) = tokio::join!(handing_over, serving);
    served.expect("the hand-over is received");
}

#[tokio::test]
async fn reconcile_closes_unlisted_sockets_keeps_listed_ones_and_binds_new_entries() {
    let directory = TempDir::new("holder-reconcile");
    let unlisted = directory.join("unlisted.sock");
    let added = directory.join("added.sock");
    let held = [
        any_port(),
        Listener::Unix {
            path: unlisted.clone(),
        },
    ];
    served_in_process(&directory, &held, pending(), async |serving| {
        let Serving { handed, holder, .. } = serving;
        let kept = handed.listeners[0].bound.endpoint();
        let entries = [
            Listener::Unix {
                path: added.clone(),
            },
            any_port(),
        ];
        let listeners =
            on_the_blocking_pool(move || reconcile(&holder, handed.listeners, &entries))
                .await
                .expect("every entry binds");

        let endpoints: Vec<_> = listeners
            .iter()
            .map(|listener| listener.bound.endpoint())
            .collect();
        assert_eq!(endpoints, [Endpoint::Unix(added.clone()), kept]);
        assert!(
            !unlisted.exists(),
            "the holder closed the unlisted socket and unlinked its path"
        );
    })
    .await;
}

#[tokio::test]
async fn reconcile_returns_the_error_of_an_entry_that_does_not_bind() {
    let directory = TempDir::new("holder-reconcile-failure");
    let unbindable = Listener::Unix {
        path: directory.join("missing").join("data.sock"),
    };
    served_in_process(&directory, &[], pending(), async |serving| {
        let Serving { handed, holder, .. } = serving;
        let reconciled =
            on_the_blocking_pool(move || reconcile(&holder, handed.listeners, &[unbindable])).await;
        assert!(
            matches!(reconciled, Err(SocketsError::Bind(_))),
            "{reconciled:?}"
        );
    })
    .await;
}

#[tokio::test]
async fn a_ready_sent_just_before_the_exit_still_counts() {
    let directory = TempDir::new("holder-ready-then-exit");
    let (mut held, _state_file, _control_socket) = holding(&directory, &[]);
    let (holder_end, serving_end) = channel::pair().expect("a socket pair");
    let holder_end = PairEnd::new(holder_end).expect("the holder end is watched");
    let serving_end = PairEnd::new(serving_end).expect("the serving end is watched");
    let message = Outgoing::new(&ToHolder::Ready, []).expect("the message is encoded");
    serving_end
        .send(&message)
        .await
        .expect("the message is sent");

    let mut reported = false;
    let history = exchange(
        &mut held,
        &holder_end,
        ready(Ok(())),
        pin!(pending()),
        &mut Some(|| reported = true),
        |error| panic!("{}", render(&error)),
    )
    .await;

    assert_eq!(history.after_exit(), AfterExit::Restart);
    assert!(reported, "readiness is reported once");
}

/// The next answer of the holder on `serving_end`, with its descriptors.
async fn next_answer(serving_end: &PairEnd) -> (Answer, Vec<OwnedFd>) {
    serving_end
        .receive::<Answer>(message::HOLDER_MESSAGE_DESCRIPTORS)
        .await
        .expect("an answer is received")
        .expect("the holder has not ended the pair")
}

/// A stop that is due before the first message of the hand-over is sent
/// still lets the hand-over give every held listener, and the listeners close
/// only then. A `Bind` after the stop is refused and opens nothing.
#[tokio::test]
async fn a_stop_during_the_hand_over_reopens_no_listener_while_the_serving_side_drains() {
    let directory = TempDir::new("holder-stop-mid-hand-over");
    let held_path = directory.join("held.sock");
    let asked_path = directory.join("asked.sock");
    let (mut held, state_file, control_socket) = holding(
        &directory,
        &[Listener::Unix {
            path: held_path.clone(),
        }],
    );
    let (holder_end, serving_end) = channel::pair().expect("a socket pair");
    let holder_end = PairEnd::new(holder_end).expect("the holder end is watched");
    let serving_end = PairEnd::new(serving_end).expect("the serving end is watched");
    let (serving_done, serving_exited) = oneshot::channel::<()>();

    let stop = pin!(ready(()));
    let mut binding = None::<fn()>;
    let holding = exchange(
        &mut held,
        &holder_end,
        async {
            drop(serving_exited.await);
            Ok(())
        },
        stop,
        &mut binding,
        |error| panic!("{}", render(&error)),
    );
    let serving = async {
        let handed = serving::receive_hand_over(&serving_end, &state_file, &control_socket)
            .await
            .expect("the hand-over is received");
        let endpoints: Vec<_> = handed
            .listeners
            .iter()
            .map(|listener| listener.bound.endpoint())
            .collect();
        assert_eq!(endpoints, [Endpoint::Unix(held_path.clone())]);

        let (stop, descriptors) = next_answer(&serving_end).await;
        assert!(matches!(stop, Answer::Stop), "{stop:?}");
        assert!(descriptors.is_empty(), "{descriptors:?}");
        assert!(
            !held_path.exists(),
            "the holder closed its listener once the hand-over was done"
        );

        let bind = ToHolder::Bind {
            config: Listener::Unix {
                path: asked_path.clone(),
            },
        };
        serving_end
            .send(&Outgoing::new(&bind, []).expect("the message is encoded"))
            .await
            .expect("the message is sent");
        let (answer, descriptors) = next_answer(&serving_end).await;
        assert!(matches!(answer, Answer::Stopping), "{answer:?}");
        assert!(descriptors.is_empty(), "{descriptors:?}");
        assert!(!asked_path.exists(), "nothing was bound during the drain");
        drop((handed, serving_done));
    };
    let (history, ()) = tokio::join!(holding, serving);

    assert_eq!(history.after_exit(), AfterExit::Stop);
    assert!(!held_path.exists() && !asked_path.exists());
}

/// A bind that was asked for before the stop and finishes after it is closed
/// instead of held, and its answer refuses the listener.
#[tokio::test]
async fn a_bind_that_finishes_after_the_stop_is_closed_and_refused() {
    let directory = TempDir::new("holder-bind-after-stop");
    let path = directory.join("late.sock");
    let config = Listener::Unix { path: path.clone() };
    let (mut held, ..) = holding(&directory, &[]);
    let (holder_end, serving_end) = channel::pair().expect("a socket pair");
    let holder_end = PairEnd::new(holder_end).expect("the holder end is watched");
    let serving_end = PairEnd::new(serving_end).expect("the serving end is watched");
    let bound = BoundSocket::bind(&config);
    assert!(path.exists(), "the bind made the socket");

    let stopping = ServingHistory {
        stop_asked: true,
        ready: true,
    };
    let answer = stopping
        .answer_bound(&mut held, config, bound)
        .expect("the answer is encoded");

    assert!(!path.exists(), "the late socket was closed and unlinked");
    holder_end.send(&answer).await.expect("the answer is sent");
    let (answer, descriptors) = next_answer(&serving_end).await;
    assert!(matches!(answer, Answer::Stopping), "{answer:?}");
    assert!(descriptors.is_empty(), "{descriptors:?}");
}

/// The JSON of `message`, as the holder and the serving side encode it.
fn encoded(message: &impl serde::Serialize) -> Vec<u8> {
    serde_json::to_vec(message).expect("the message is encoded")
}

/// Sends `message` on `end` unless the queue of `end` is full.
fn send_unless_full(end: &OwnedFd, message: &[u8]) -> bool {
    match channel::send(end, &[IoSlice::new(message)], &[]) {
        Ok(()) => true,
        Err(ChannelError::Socket(Errno::AGAIN)) => false,
        Err(error) => panic!("{error}"),
    }
}

/// How many copies of `message` one end of a fresh pair queues unread. The
/// kernel sizes the buffers of a pair, so this is measured.
fn queued_until_full(message: &[u8]) -> usize {
    let (sender, receiver) = channel::pair().expect("a socket pair");
    rustix::io::ioctl_fionbio(&sender, true).expect("the end does not block");
    let mut queued = 0;
    while send_unless_full(&sender, message) {
        queued += 1;
    }
    drop(receiver);
    queued
}

/// The bytes queued unread to `end`.
fn unread_bytes(end: &OwnedFd) -> u64 {
    rustix::io::ioctl_fionread(end).expect("the queue is measured")
}

/// Resolves once no side of the pair `ends` can go on while the caller waits.
/// The paused clock moves only while every future waits, but it also moves
/// when the event that wakes a side arrives during that wait, so the sides
/// count as stopped once the queues of both ends stay unchanged over two
/// moves.
async fn settle(ends: &[OwnedFd; 2]) {
    let mut unread = ends.each_ref().map(unread_bytes);
    let mut quiet_moves = 0;
    while quiet_moves < 2 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let now = ends.each_ref().map(unread_bytes);
        quiet_moves = if now == unread { quiet_moves + 1 } else { 0 };
        unread = now;
    }
}

/// The holder reads no request while an answer is unsent, so a serving side
/// that sends requests without reading the answers is held back once the
/// answers fill the pair towards it, the holder has one more answer made and
/// the requests fill the pair towards the holder. Every request is answered
/// once the serving side reads.
#[tokio::test(start_paused = true)]
async fn a_serving_side_that_does_not_read_its_answers_is_held_back_by_the_pair() {
    let directory = TempDir::new("holder-backpressure");
    let (mut held, state_file, control_socket) = holding(&directory, &[]);
    let (holder_end, serving_end) = channel::pair().expect("a socket pair");
    let ends = [&holder_end, &serving_end].map(|end| end.try_clone().expect("a copy of the end"));
    let holder_end = PairEnd::new(holder_end).expect("the holder end is watched");
    let serving_end = PairEnd::new(serving_end).expect("the serving end is watched");
    let [_, serving_copy] = &ends;
    let id = HeldId::FIRST;
    let request = encoded(&ToHolder::Close { id });
    let answers_queued = queued_until_full(&encoded(&Answer::Closed { id }));
    let answer_unsent = 1;
    let requests_queued = queued_until_full(&request);
    let most_sent = answers_queued + answer_unsent + requests_queued;

    let stop = pin!(pending());
    let mut binding = None::<fn()>;
    let holding = exchange(
        &mut held,
        &holder_end,
        pending(),
        stop,
        &mut binding,
        |error| panic!("{}", render(&error)),
    );
    let serving = async {
        let handed = serving::receive_hand_over(&serving_end, &state_file, &control_socket)
            .await
            .expect("the hand-over is received");
        drop(handed);
        let mut sent = 0;
        loop {
            settle(&ends).await;
            let sent_before = sent;
            while send_unless_full(serving_copy, &request) {
                sent += 1;
                assert!(sent <= most_sent, "{sent} requests taken, no answer read");
            }
            if sent == sent_before {
                break;
            }
        }
        for _ in 0..sent {
            let (answer, descriptors) = serving_end
                .receive::<Answer>(0)
                .await
                .expect("an answer is received")
                .expect("the holder has not ended the pair");
            assert!(
                matches!(answer, Answer::Closed { id: closed } if closed == id),
                "{answer:?}"
            );
            assert!(descriptors.is_empty(), "{descriptors:?}");
        }
        settle(&ends).await;
        let extra = serving_end
            .receive_queued::<Answer>(0)
            .expect("the queue is read");
        assert!(extra.is_none(), "an answer without a request: {extra:?}");
        sent
    };
    let sent = tokio::select! {
        _ = holding => panic!("the exchange ends only once the serving side exits"),
        sent = serving => sent,
    };
    assert_eq!(
        sent, most_sent,
        "only full queues held the serving side back"
    );
}

#[test]
fn a_serving_process_is_restarted_only_after_it_was_ready_and_not_asked_to_stop() {
    let cases = [
        (false, true, AfterExit::Restart),
        (false, false, AfterExit::Fail),
        (true, true, AfterExit::Stop),
        (true, false, AfterExit::Stop),
    ];
    for (stop_asked, ready, after_exit) in cases {
        assert_eq!(
            ServingHistory { stop_asked, ready }.after_exit(),
            after_exit,
            "stop asked: {stop_asked}, ready: {ready}"
        );
    }
}
