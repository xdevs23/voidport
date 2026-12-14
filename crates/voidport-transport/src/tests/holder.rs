// SPDX-License-Identifier: AGPL-3.0-only

use std::io::{self, IoSlice, Read as _, Seek as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsFd as _, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rustix::net::sockopt::set_socket_send_buffer_size;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, oneshot, watch};
use voidport_control::Listener;
use voidport_socket::UnixSocket;
use voidport_spawn::channel;

use super::TestResult;
use crate::endpoint::ListenerSockets as _;
use crate::holder::message::{Outgoing, PairEnd, PairError};
use crate::holder::{
    Answer, HandOver, Held, HolderError, LockDescriptors, ToHolder, hold_in_process, serve,
};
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct HugeEntry {
    id: u64,
    path: String,
    digest: [u8; 16],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct HugeJsonMessage {
    entries: Vec<HugeEntry>,
    blob: Vec<u8>,
}

fn build_huge_json_message() -> HugeJsonMessage {
    let entries: Vec<HugeEntry> = (0..2_000u64)
        .map(|i| HugeEntry {
            id: i,
            path: format!("/export/workspace/subdir_{}/entry_{i:06}.dat", i % 64),
            digest: [u8::try_from(i % 251).unwrap_or(0); 16],
        })
        .collect();
    let blob: Vec<u8> = (0..200_000usize)
        .map(|i| u8::try_from((i * 13 + 5) % 251).unwrap_or(0))
        .collect();
    HugeJsonMessage { entries, blob }
}

fn make_user_file(contents: &[u8]) -> io::Result<OwnedFd> {
    let mut file = tempfile::tempfile()?;
    file.write_all(contents)?;
    file.rewind()?;
    Ok(OwnedFd::from(file))
}

fn read_all_from_fd(fd: OwnedFd) -> io::Result<Vec<u8>> {
    let mut file = std::fs::File::from(fd);
    file.rewind()?;
    let mut out = Vec::new();
    let _read = file.read_to_end(&mut out)?;
    Ok(out)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pairend_spills_huge_json_with_and_without_user_fd() -> TestResult {
    let payload = build_huge_json_message();
    let encoded_len = serde_json::to_vec(&payload)?.len();
    assert!(
        encoded_len > 900_000,
        "expected ~1 MiB JSON payload, got {encoded_len} bytes"
    );

    let (tx_fd, rx_fd) = channel::pair()?;
    let sender = PairEnd::new(tx_fd)?;
    let receiver = PairEnd::new(rx_fd)?;
    assert!(encoded_len > sender.max_inline_bytes());

    let outgoing_no_fd = Outgoing::new(&payload, [])?;
    let send_task = tokio::spawn(async move {
        sender.send(&outgoing_no_fd).await?;

        let user_fd = make_user_file(b"user-fd-payload-alongside-1mib-json")?;
        let outgoing_with_fd = Outgoing::from_owned(&payload, vec![user_fd])?;
        sender.send(&outgoing_with_fd).await?;

        let queued_fd = make_user_file(b"queued-fd-payload")?;
        let outgoing_queued = Outgoing::from_owned(&payload, vec![queued_fd])?;
        sender.send(&outgoing_queued).await?;
        Ok::<PairEnd, Box<dyn std::error::Error + Send + Sync>>(sender)
    });

    let (got_no_fd, fds_no_fd) = receiver
        .receive::<HugeJsonMessage>(0)
        .await?
        .ok_or("missing huge message without fd")?;
    assert!(fds_no_fd.is_empty());
    assert_eq!(got_no_fd, build_huge_json_message());

    let (got_with_fd, mut fds_with_fd) = receiver
        .receive::<HugeJsonMessage>(1)
        .await?
        .ok_or("missing huge message with fd")?;
    assert_eq!(fds_with_fd.len(), 1);
    assert_eq!(got_with_fd, build_huge_json_message());
    let received_fd = fds_with_fd.pop().ok_or("missing user fd")?;
    assert_eq!(
        read_all_from_fd(received_fd)?,
        b"user-fd-payload-alongside-1mib-json"
    );

    let sender = send_task.await??;
    drop(sender);

    let (got_queued, mut fds_queued) = receiver
        .receive_queued::<HugeJsonMessage>(1)?
        .ok_or("missing queued huge message")?;
    assert_eq!(fds_queued.len(), 1);
    assert_eq!(got_queued, build_huge_json_message());
    let received_queued_fd = fds_queued.pop().ok_or("missing queued user fd")?;
    assert_eq!(read_all_from_fd(received_queued_fd)?, b"queued-fd-payload");

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pairend_small_messages_use_inline_fast_path_without_extra_fds() -> TestResult {
    let (tx_fd, rx_fd) = channel::pair()?;
    let sender = PairEnd::new(tx_fd)?;

    let small_no_fd = Outgoing::new(&ToHolder::Ready, [])?;
    sender.send(&small_no_fd).await?;

    let len = channel::next_length(&rx_fd)?;
    let datagram = channel::receive(&rx_fd, len, 4)?;
    assert!(
        datagram.descriptors.is_empty(),
        "small inline message must attach 0 FDs"
    );
    assert!(!datagram.bytes.starts_with(b"\0VPMEMFD"));
    let decoded: ToHolder = serde_json::from_slice(&datagram.bytes)?;
    assert!(matches!(decoded, ToHolder::Ready));

    let user_fd = make_user_file(b"small-inline-user-fd")?;
    let small_with_fd = Outgoing::from_owned(&ToHolder::Ready, vec![user_fd])?;
    sender.send(&small_with_fd).await?;

    let len = channel::next_length(&rx_fd)?;
    let mut datagram = channel::receive(&rx_fd, len, 4)?;
    assert_eq!(
        datagram.descriptors.len(),
        1,
        "small inline message with 1 user FD must attach 0 extra FDs"
    );
    assert!(!datagram.bytes.starts_with(b"\0VPMEMFD"));
    let received_fd = datagram.descriptors.pop().ok_or("missing user fd")?;
    assert_eq!(read_all_from_fd(received_fd)?, b"small-inline-user-fd");

    let huge = build_huge_json_message();
    let huge_outgoing = Outgoing::new(&huge, [])?;
    sender.send(&huge_outgoing).await?;

    let len = channel::next_length(&rx_fd)?;
    let datagram = channel::receive(&rx_fd, len, 4)?;
    assert_eq!(datagram.bytes.len(), 16);
    assert!(datagram.bytes.starts_with(b"\0VPMEMFD"));
    assert_eq!(
        datagram.descriptors.len(),
        1,
        "spilled message must attach 1 envelope memfd"
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pairend_retries_via_memfd_on_emsgsize_and_rejects_bad_envelopes() -> TestResult {
    let (tx_fd, rx_fd) = channel::pair()?;
    let tx_dup = tx_fd.try_clone()?;
    let sender = PairEnd::new(tx_fd)?;
    let receiver = PairEnd::new(rx_fd)?;

    set_socket_send_buffer_size(&tx_dup, 4096)?;

    let body = "x".repeat(24 * 1024);
    let encoded_len = serde_json::to_vec(&body)?.len();
    assert!(
        encoded_len <= sender.max_inline_bytes(),
        "test payload must exercise direct send EMSGSIZE retry path"
    );
    let user_fd = make_user_file(b"after-emsgsize-retry")?;
    let outgoing = Outgoing::from_owned(&body, vec![user_fd])?;
    sender.send(&outgoing).await?;

    let (got, mut got_fds) = receiver
        .receive::<String>(1)
        .await?
        .ok_or("missing retried message")?;
    assert_eq!(got, body);
    assert_eq!(got_fds.len(), 1);
    let received_fd = got_fds.pop().ok_or("missing retried user fd")?;
    assert_eq!(read_all_from_fd(received_fd)?, b"after-emsgsize-retry");

    let stray_a = make_user_file(b"a")?;
    let stray_b = make_user_file(b"b")?;
    let too_many_inline = Outgoing::from_owned(&ToHolder::Ready, vec![stray_a, stray_b])?;
    sender.send(&too_many_inline).await?;
    let err = receiver
        .receive::<ToHolder>(1)
        .await
        .err()
        .ok_or("inline message exceeding descriptor_capacity must fail")?;
    assert!(matches!(err, PairError::UnexpectedDescriptors));

    let mut bad_envelope = [0u8; 16];
    bad_envelope[..8].copy_from_slice(b"\0VPMEMFD");
    bad_envelope[8..].copy_from_slice(&32u64.to_le_bytes());
    channel::send(&tx_dup, &[IoSlice::new(&bad_envelope)], &[])?;
    let err = receiver
        .receive::<ToHolder>(0)
        .await
        .err()
        .ok_or("envelope without memfd must fail")?;
    assert!(matches!(
        err,
        PairError::Envelope(ref io_err) if io_err.kind() == io::ErrorKind::InvalidData
    ));

    let wrong_size_fd = make_user_file(b"short")?;
    channel::send(
        &tx_dup,
        &[IoSlice::new(&bad_envelope)],
        &[wrong_size_fd.as_fd()],
    )?;
    let err = receiver
        .receive::<ToHolder>(0)
        .await
        .err()
        .ok_or("envelope with mismatched memfd length must fail")?;
    assert!(matches!(
        err,
        PairError::Envelope(ref io_err) if io_err.kind() == io::ErrorKind::InvalidData
    ));

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn serve_aborts_immediately_when_holder_closes_pair_even_after_stop() -> TestResult {
    let dir = tempfile::tempdir()?;
    let state_file = dir.path().join("state.toml");
    let control_path = dir.path().join("control.sock");
    let lock_file = std::fs::File::create(dir.path().join("state.toml.lock"))?;
    let control = UnixSocket::bind(&control_path)?;

    let (holder_end, serving_end) = channel::pair()?;
    let holder_pair = PairEnd::new(holder_end)?;
    let lock_fd = OwnedFd::from(lock_file);

    let entered = Arc::new(Notify::new());
    let entered_for_serve = Arc::clone(&entered);
    let stop_seen = Arc::new(Notify::new());
    let stop_seen_for_serve = Arc::clone(&stop_seen);
    let state_for_serve = state_file.clone();
    let control_for_serve = control_path.clone();

    let serving_task = tokio::spawn(async move {
        serve::<HolderError>(
            serving_end,
            &state_for_serve,
            &control_for_serve,
            async move |s| {
                s.ready.report().await?;
                entered_for_serve.notify_one();
                s.stopped.asked().await?;
                stop_seen_for_serve.notify_one();
                std::future::pending::<Result<(), HolderError>>().await
            },
        )
        .await
    });

    holder_pair
        .send(&Outgoing::new(&HandOver::Lock, [lock_fd.as_fd()])?)
        .await?;
    holder_pair
        .send(&Outgoing::new(&HandOver::Control, [control.as_fd()])?)
        .await?;
    holder_pair
        .send(&Outgoing::new(&HandOver::Handed, [])?)
        .await?;

    let ready = holder_pair.receive::<ToHolder>(0).await?;
    assert!(matches!(ready, Some((ToHolder::Ready, _))));
    entered.notified().await;

    holder_pair.send(&Outgoing::new(&Answer::Stop, [])?).await?;
    stop_seen.notified().await;

    drop(holder_pair);

    let outcome = serving_task.await?;
    assert!(matches!(outcome, Err(HolderError::Gone)));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn holder_closes_control_socket_before_delivering_stop() -> TestResult {
    let dir = tempfile::tempdir()?;
    let state_file = dir.path().join("state.toml");
    let lock_file = std::fs::File::create(dir.path().join("state.toml.lock"))?;
    let control_path = dir.path().join("control.sock");
    let alias_path = dir.path().join("control.alias.sock");
    let control = UnixSocket::bind(&control_path)?;
    std::fs::hard_link(&control_path, &alias_path)?;

    let mut held = Held::bind(
        LockDescriptors::new(state_file.clone(), OwnedFd::from(lock_file), None),
        control,
        &[],
    )?;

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
        .await?;
        Ok::<Held, PairError>(held)
    });

    let state_for_serve = state_file.clone();
    let control_for_serve = control_path.clone();
    let control_to_check = control_path.clone();
    let alias_for_serve = alias_path.clone();
    let worker_task = tokio::spawn(async move {
        serve::<HolderError>(
            worker_end,
            &state_for_serve,
            &control_for_serve,
            async move |s| {
                drop(s.handed);
                s.ready.report().await?;

                let before = std::os::unix::net::UnixStream::connect(&alias_for_serve);
                assert!(before.is_ok(), "holder should still listen before stop");
                drop(before);

                assert!(stop_tx.send(()).is_ok());
                s.stopped.asked().await?;

                assert!(
                    !control_to_check.exists(),
                    "holder must unlink control socket before delivering stop"
                );
                let after = std::os::unix::net::UnixStream::connect(&alias_for_serve);
                assert_eq!(
                    after.err().map(|error| error.kind()),
                    Some(io::ErrorKind::ConnectionRefused),
                    "holder must close control listener fd before delivering stop"
                );
                Ok(())
            },
        )
        .await
    });

    worker_task.await??;
    assert!(ended_tx.send(()).is_ok());
    let held = holder_task.await??;
    assert_eq!(held.control_socket(), control_path.as_path());
    Ok(())
}
