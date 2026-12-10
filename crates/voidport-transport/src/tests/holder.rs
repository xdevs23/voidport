// SPDX-License-Identifier: AGPL-3.0-only

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsFd as _, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::{Notify, oneshot, watch};
use voidport_control::Listener;
use voidport_socket::UnixSocket;
use voidport_spawn::channel;

use super::TestResult;
use crate::endpoint::ListenerSockets as _;
use crate::holder::message::{Outgoing, PairEnd};
use crate::holder::{Held, HolderError, LockDescriptors, ToHolder, hold_in_process, serve};
use crate::scale::{AcceptGate, EvictionCallback, EvictionFuture};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn holder_in_process_handoff_bind_close_and_stop() -> TestResult {
    let dir = tempfile::tempdir()?;
    let state_file = dir.path().join("state.json");
    let lock_path = dir.path().join("voidport.lock");
    let control_path = dir.path().join("control.sock");
    let extra_unix_path = dir.path().join("extra.sock");

    let lock_file = std::fs::File::create(&lock_path)?;
    let control = UnixSocket::bind(&control_path)?;
    let initial_tcp = Listener::Tcp {
        addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    };
    let mut held = Held::bind(
        LockDescriptors::new(state_file.clone(), OwnedFd::from(lock_file), None),
        control,
        &[initial_tcp],
    )?;
    let initial_tcp_endpoint = held.endpoints()[0].render();

    let (holder_end, worker_end) = channel::pair()?;
    let (ended_tx, ended_rx) = oneshot::channel();
    let (stop_tx, stop_rx) = oneshot::channel();

    let holder_task = tokio::spawn(async move {
        hold_in_process(
            &mut held,
            holder_end,
            async move { drop(ended_rx.await) },
            async move { drop(stop_rx.await) },
        )
        .await
    });

    let extra_cfg = Listener::Unix {
        path: extra_unix_path.clone(),
    };
    let state_for_serve = state_file.clone();
    let control_clone = control_path.clone();
    let worker_task = tokio::spawn(async move {
        serve::<HolderError>(
            worker_end,
            &state_for_serve,
            &control_clone,
            async move |s| {
                assert_eq!(s.handed.listeners.len(), 1);
                assert_eq!(
                    s.handed.listeners[0].bound.endpoint().render(),
                    initial_tcp_endpoint
                );

                let holder = s.holder.clone();
                let cfg_for_bind = extra_cfg.clone();
                let added = tokio::task::spawn_blocking(move || holder.bind(&cfg_for_bind))
                    .await
                    .map_err(|_| HolderError::Gone)?
                    .map_err(|_| HolderError::Gone)?;
                assert_eq!(added.config, extra_cfg);
                assert!(extra_unix_path.exists());

                let holder_close = s.holder.clone();
                let added_id = added.id;
                tokio::task::spawn_blocking(move || holder_close.close(added_id))
                    .await
                    .map_err(|_| HolderError::Gone)?
                    .map_err(|_| HolderError::Gone)?;

                s.ready.report().await?;
                assert!(stop_tx.send(()).is_ok());
                s.stopped.asked().await?;
                Ok(())
            },
        )
        .await
    });

    worker_task.await??;
    assert!(ended_tx.send(()).is_ok());
    holder_task.await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn holder_rejects_unexpected_fds_on_ready() -> TestResult {
    let dir = tempfile::tempdir()?;
    let state_file = dir.path().join("state.json");
    let lock_file = std::fs::File::create(dir.path().join("voidport.lock"))?;
    let control = UnixSocket::bind(&dir.path().join("control.sock"))?;
    let mut held = Held::bind(
        LockDescriptors::new(state_file, OwnedFd::from(lock_file), None),
        control,
        &[],
    )?;

    let (holder_end, worker_end) = channel::pair()?;
    let (ended_tx, ended_rx) = oneshot::channel();
    let (_stop_tx, stop_rx) = oneshot::channel::<()>();

    let holder_task = tokio::spawn(async move {
        hold_in_process(
            &mut held,
            holder_end,
            async move { drop(ended_rx.await) },
            async move { drop(stop_rx.await) },
        )
        .await
    });

    let pair = PairEnd::new(worker_end)?;
    for _ in 0..3 {
        let _msg = pair.receive::<crate::holder::HandOver>(2).await?;
    }

    let stray_fd = OwnedFd::from(tempfile::tempfile()?);
    let bad_ready = Outgoing::new(&ToHolder::Ready, [stray_fd.as_fd()])?;
    pair.send(&bad_ready).await?;

    let after = pair.receive::<crate::holder::Answer>(2).await?;
    assert!(after.is_none(), "holder must disconnect on unexpected FDs");

    assert!(ended_tx.send(()).is_ok());
    holder_task.await??;
    Ok(())
}

struct CountingEviction {
    calls: AtomicUsize,
    evicted_per_call: usize,
    called_notify: Option<Arc<Notify>>,
}

impl EvictionCallback for CountingEviction {
    fn evict_descriptors(&self) -> EvictionFuture {
        let _prev = self.calls.fetch_add(1, Ordering::SeqCst);
        let amount = self.evicted_per_call;
        if let Some(notify) = &self.called_notify {
            notify.notify_one();
        }
        Box::pin(async move { amount })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn accept_gate_event_driven_emfile_eviction_and_release() -> TestResult {
    let (_stop_tx, stopped) = watch::channel(false);

    let evict_a = Arc::new(CountingEviction {
        calls: AtomicUsize::new(0),
        evicted_per_call: 3,
        called_notify: None,
    });
    let gate_a = AcceptGate::new(Arc::clone(&evict_a) as Arc<dyn EvictionCallback>);
    let attempts_a = AtomicUsize::new(0);
    let got_a = gate_a
        .accept_with_recovery(stopped.clone(), || {
            let n = attempts_a.fetch_add(1, Ordering::SeqCst);
            async move {
                if n == 0 {
                    Err(io::Error::from_raw_os_error(libc::EMFILE))
                } else {
                    Ok(111usize)
                }
            }
        })
        .await?;
    assert_eq!(got_a, Some(111));
    assert_eq!(evict_a.calls.load(Ordering::SeqCst), 1);

    let evicted_notify = Arc::new(Notify::new());
    let evict_b = Arc::new(CountingEviction {
        calls: AtomicUsize::new(0),
        evicted_per_call: 0,
        called_notify: Some(Arc::clone(&evicted_notify)),
    });
    let gate_b = AcceptGate::new(Arc::clone(&evict_b) as Arc<dyn EvictionCallback>);
    let gate_for_task = gate_b.clone();
    let attempts_b = Arc::new(AtomicUsize::new(0));
    let attempts_clone = Arc::clone(&attempts_b);
    let waiter = tokio::spawn(async move {
        gate_for_task
            .accept_with_recovery(stopped, || {
                let n = attempts_clone.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n == 0 {
                        Err(io::Error::from_raw_os_error(libc::ENFILE))
                    } else {
                        Ok(222usize)
                    }
                }
            })
            .await
    });

    evicted_notify.notified().await;
    gate_b.notify_released();
    assert_eq!(waiter.await??, Some(222));

    let (stop_c_tx, stop_c_rx) = watch::channel(false);
    let c_notify = Arc::new(Notify::new());
    let evict_c = Arc::new(CountingEviction {
        calls: AtomicUsize::new(0),
        evicted_per_call: 0,
        called_notify: Some(Arc::clone(&c_notify)),
    });
    let gate_c = AcceptGate::new(evict_c);
    let waiter_c = tokio::spawn(async move {
        gate_c
            .accept_with_recovery(stop_c_rx, || async {
                Err::<usize, io::Error>(io::Error::from_raw_os_error(libc::EMFILE))
            })
            .await
    });
    c_notify.notified().await;
    stop_c_tx.send_modify(|flag| *flag = true);
    assert_eq!(waiter_c.await??, None);
    Ok(())
}
