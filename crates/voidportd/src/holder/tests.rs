use std::future::{pending, ready};
use std::path::PathBuf;

use tokio::sync::oneshot;
use voidport_control::Listener;
use voidport_test_host::TempDir;

use super::*;
use crate::control::ControlSocket;
use crate::data::Endpoint;
use crate::data::listener::{BoundSocket, ListenerSockets as _, SocketsError, reconcile};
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
        for message in held.hand_over().expect("the hand-over is encoded") {
            holder_end
                .send(&message)
                .await
                .expect("the message is sent");
        }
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
