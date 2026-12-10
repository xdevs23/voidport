// SPDX-License-Identifier: AGPL-3.0-only

use std::os::unix::net::UnixListener as StdUnixListener;
use std::sync::Arc;

use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::oneshot;
use voidport_actor::{IoPool, ManualPressure, MemoryCoordinator, PressureLevel};
use voidport_control::{
    ErrorCode, Listener, ListenerInfo, NamespaceSpec, Reply, Request, Response,
};

use super::mock_bridge::{MockBridge, spawn_service};
use super::{TestResult, ns_name};
use crate::{
    Environment, HandedUnixSocket, LoadedState, NoopBridge, StateConfig, StateService,
    load_document, serve,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listener_add_remove_duplicate_close_error_and_session_list() -> TestResult {
    let dir = TempDir::new()?;
    let (bridge, bridge_runner) = MockBridge::spawn();
    let (service, runner, io, state_file) = spawn_service(&dir, bridge.clone())?;

    let sessions = service.request(Request::SessionList {}).await;
    assert!(matches!(
        sessions,
        Response::Ok {
            result: Reply::SessionList { ref sessions }
        } if sessions.len() == 1
    ));

    let tcp = Listener::Tcp {
        addr: "127.0.0.1:9111".parse()?,
    };
    assert_eq!(
        service
            .request(Request::ListenerAdd {
                listener: tcp.clone()
            })
            .await,
        Response::ok(Reply::Listener {
            listener: ListenerInfo::new("tcp", "127.0.0.1:9111"),
        })
    );
    assert_eq!(
        service
            .request(Request::ListenerAdd { listener: tcp })
            .await
            .as_error()
            .map(|e| e.code),
        Some(ErrorCode::AlreadyExists)
    );
    assert_eq!(
        service
            .request(Request::ListenerAdd {
                listener: Listener::vsock(voidport_control::ANY_PORT),
            })
            .await
            .as_error()
            .map(|e| e.code),
        Some(ErrorCode::InvalidConfiguration)
    );

    bridge.set_fail_next_bind(true)?;
    let bind_resp = service
        .request(Request::ListenerAdd {
            listener: Listener::Tcp {
                addr: "127.0.0.1:9112".parse()?,
            },
        })
        .await;
    let Some(bind_err) = bind_resp.as_error() else {
        return Err(format!("expected BindFailed, got {bind_resp:?}").into());
    };
    assert_eq!(bind_err.code, ErrorCode::BindFailed);
    assert!(bind_err.message.starts_with("cannot bind listener: "));

    bridge.set_fail_next_activate(true)?;
    assert_eq!(
        service
            .request(Request::ListenerAdd {
                listener: Listener::Tcp {
                    addr: "127.0.0.1:9113".parse()?,
                },
            })
            .await
            .as_error()
            .map(|e| e.code),
        Some(ErrorCode::ShuttingDown)
    );
    assert_eq!(bridge.rolled_back_count().await?, 1);
    assert_eq!(load_document(&state_file)?.server.listeners.len(), 1);

    bridge.set_fail_next_close(true)?;
    assert_listener_remove_errors(&service).await?;

    runner.stop().await?;
    bridge_runner.stop().await?;
    io.close().await;
    Ok(())
}

async fn assert_listener_remove_errors(service: &StateService) -> TestResult {
    let close_resp = service
        .request(Request::ListenerRemove {
            endpoint: "127.0.0.1:9111".to_owned(),
        })
        .await;
    let Some(close_err) = close_resp.as_error() else {
        return Err(format!("expected close failure, got {close_resp:?}").into());
    };
    assert_eq!(close_err.code, ErrorCode::Internal);
    assert!(
        close_err.message.contains("cannot close listener")
            && close_err.message.contains("close refused by holder"),
        "close error must preserve cause without reporting bind failure: {}",
        close_err.message
    );

    let tcp_second = Listener::Tcp {
        addr: "127.0.0.1:9114".parse()?,
    };
    assert_eq!(
        service
            .request(Request::ListenerAdd {
                listener: tcp_second,
            })
            .await,
        Response::ok(Reply::Listener {
            listener: ListenerInfo::new("tcp", "127.0.0.1:9114"),
        })
    );
    assert_eq!(
        service
            .request(Request::ListenerRemove {
                endpoint: "127.0.0.1:9114".to_owned(),
            })
            .await,
        Response::ok(Reply::Done {})
    );
    assert_eq!(
        service
            .request(Request::ListenerRemove {
                endpoint: "127.0.0.1:9114".to_owned(),
            })
            .await
            .as_error()
            .map(|e| e.code),
        Some(ErrorCode::NotFound)
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reads_stay_non_blocking_and_on_stop_completes_in_flight_mutation() -> TestResult {
    let dir = TempDir::new()?;
    let (bridge, bridge_runner) = MockBridge::spawn();
    let (entered_tx, entered_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    bridge.set_bind_gate(entered_tx, release_rx)?;

    let (service, runner, io, state_file) = spawn_service(&dir, bridge.clone())?;
    let svc_mut = service.clone();
    let addr = "127.0.0.1:9333".parse()?;
    let mut_task = tokio::spawn(async move {
        svc_mut
            .request(Request::ListenerAdd {
                listener: Listener::Tcp { addr },
            })
            .await
    });

    entered_rx.await?;

    let list = service.request(Request::NamespaceList {}).await;
    assert_eq!(
        list,
        Response::ok(Reply::NamespaceList {
            namespaces: Vec::new()
        })
    );

    let svc_queued = service.clone();
    let queued_name = ns_name("queued")?;
    let queued_task = tokio::spawn(async move {
        svc_queued
            .request(Request::NamespaceCreate {
                namespace: NamespaceSpec::new(queued_name),
            })
            .await
    });

    let stop_task = tokio::spawn(async move { runner.stop().await });
    release_tx
        .send(())
        .map_err(|()| "bind gate release dropped")?;
    let first_resp = mut_task.await?;
    assert_eq!(
        first_resp,
        Response::ok(Reply::Listener {
            listener: ListenerInfo::new("tcp", "127.0.0.1:9333"),
        })
    );
    let queued_resp = queued_task.await?;
    assert!(
        matches!(queued_resp, Response::Ok { .. })
            || queued_resp.as_error().map(|e| e.code) == Some(ErrorCode::ShuttingDown),
        "queued mutation either completed or observed ShuttingDown: {queued_resp:?}"
    );
    stop_task.await??;

    assert_eq!(load_document(&state_file)?.server.listeners.len(), 1);
    bridge_runner.stop().await?;
    io.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn on_stop_replies_ok_to_in_flight_mutation_without_losing_commit() -> TestResult {
    let dir = TempDir::new()?;
    let (bridge, bridge_runner) = MockBridge::spawn();
    let (entered_tx, entered_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    bridge.set_bind_gate(entered_tx, release_rx)?;

    let (service, runner, io, state_file) = spawn_service(&dir, bridge.clone())?;
    let svc = service.clone();
    let addr = "127.0.0.1:9444".parse()?;
    let in_flight = tokio::spawn(async move {
        svc.request(Request::ListenerAdd {
            listener: Listener::Tcp { addr },
        })
        .await
    });

    entered_rx.await?;
    let stop_task = tokio::spawn(async move { runner.stop().await });
    release_tx
        .send(())
        .map_err(|()| "bind gate release dropped")?;

    let response = in_flight.await?;
    assert_eq!(
        response,
        Response::ok(Reply::Listener {
            listener: ListenerInfo::new("tcp", "127.0.0.1:9444"),
        })
    );
    stop_task.await??;
    assert_eq!(load_document(&state_file)?.server.listeners.len(), 1);

    bridge_runner.stop().await?;
    io.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persist_failure_rolls_back_atomically_before_serving_listener() -> TestResult {
    let dir = TempDir::new()?;
    let missing_parent = dir.path().join("no-such-dir").join("state.toml");
    let config = StateConfig::new(
        &missing_parent,
        dir.path().join("control.sock"),
        Environment::new(1000, 100, dir.path()),
        None,
        "2.0.0-test",
    );
    let io = IoPool::new()?;
    let (bridge, bridge_runner) = MockBridge::spawn();
    let (service, runner) =
        StateService::spawn(config, LoadedState::default(), io.clone(), bridge.clone())?;

    let res = service
        .request(Request::NamespaceCreate {
            namespace: NamespaceSpec::new(ns_name("uncommitted")?),
        })
        .await;
    assert_eq!(
        res.as_error().map(|e| e.code),
        Some(ErrorCode::PersistFailed)
    );
    assert!(service.namespace(ns_name("uncommitted")?).await?.is_none());

    let add = service
        .request(Request::ListenerAdd {
            listener: Listener::Tcp {
                addr: "127.0.0.1:9222".parse()?,
            },
        })
        .await;
    assert_eq!(
        add.as_error().map(|e| e.code),
        Some(ErrorCode::PersistFailed)
    );
    assert_eq!(bridge.rolled_back_count().await?, 1);

    let info = service.request(Request::ServerInfo {}).await;
    assert!(matches!(
        info,
        Response::Ok {
            result: Reply::ServerInfo { ref listeners, .. }
        } if listeners.is_empty()
    ));

    runner.stop().await?;
    bridge_runner.stop().await?;
    io.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ndjson_listener_cancels_wait_on_client_eof_and_shuts_down_gracefully() -> TestResult {
    let dir = TempDir::new()?;
    let (bridge, bridge_runner) = MockBridge::spawn();
    let (entered_tx, entered_rx) = oneshot::channel();
    let (tx_wait_1, rx_wait_1) = oneshot::channel();
    bridge.set_disconnect_waiter(Some(entered_tx), rx_wait_1)?;

    let (service, runner, io, _state_file) = spawn_service(&dir, bridge.clone())?;
    let sock_path = dir.path().join("control.sock");
    let handed = HandedUnixSocket::new(sock_path.clone(), StdUnixListener::bind(&sock_path)?);

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(serve(handed, service.clone(), async move {
        drop(shutdown_rx.await);
    }));

    let mut c1 = UnixStream::connect(&sock_path).await?;
    c1.write_all(b"{\"op\":\"session-list-once-disconnected\"}\n")
        .await?;
    entered_rx.await?;
    drop(c1);

    let (entered2_tx, entered2_rx) = oneshot::channel();
    let (tx_wait_2, rx_wait_2) = oneshot::channel();
    bridge.set_disconnect_waiter(Some(entered2_tx), rx_wait_2)?;

    let stream = UnixStream::connect(&sock_path).await?;
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    write_half
        .write_all(b"{\"op\":\"namespace-list\"}\n")
        .await?;
    let mut line = String::new();
    assert!(reader.read_line(&mut line).await? > 0);
    assert_eq!(
        serde_json::from_str::<Response>(&line)?,
        Response::ok(Reply::NamespaceList {
            namespaces: Vec::new()
        })
    );

    write_half.write_all(b"not json\n").await?;
    line.clear();
    assert!(reader.read_line(&mut line).await? > 0);
    assert_eq!(
        serde_json::from_str::<Response>(&line)?
            .as_error()
            .map(|e| e.code),
        Some(ErrorCode::MalformedRequest)
    );

    write_half
        .write_all(b"{\"op\":\"session-list-once-disconnected\"}\n")
        .await?;
    entered2_rx.await?;

    let wait_client = tokio::spawn(async move {
        let mut resp_line = String::new();
        let n = reader.read_line(&mut resp_line).await?;
        assert!(n > 0);
        Ok::<Response, Box<dyn std::error::Error + Send + Sync>>(serde_json::from_str(&resp_line)?)
    });

    shutdown_tx
        .send(())
        .map_err(|()| "shutdown receiver dropped")?;
    let shutdown_resp = wait_client.await?.map_err(|e| e.to_string())?;
    assert_eq!(
        shutdown_resp.as_error().map(|e| e.code),
        Some(ErrorCode::ShuttingDown)
    );
    drop((tx_wait_1, tx_wait_2));
    server_task.await??;

    runner.stop().await?;
    bridge_runner.stop().await?;
    io.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ndjson_listener_refuses_buffer_growth_under_critical_memory_pressure() -> TestResult {
    let dir = TempDir::new()?;
    let (pressure_tx, pressure_src) = ManualPressure::new();
    let (memory, coordinator) = MemoryCoordinator::start(pressure_src);
    let mut reclaim_sub = memory.subscribe_reclaim();

    let state_file = dir.path().join("state.toml");
    let sock_path = dir.path().join("control.sock");
    let config = StateConfig::new(
        &state_file,
        &sock_path,
        Environment::new(1000, 100, dir.path()),
        None,
        "2.0.0-test",
    );
    let io = IoPool::new()?;
    let (service, runner) = StateService::spawn_with_memory(
        config,
        LoadedState::default(),
        io.clone(),
        Arc::new(NoopBridge),
        &memory,
    )?;

    let handed = HandedUnixSocket::new(sock_path.clone(), StdUnixListener::bind(&sock_path)?);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(serve(handed, service, async move {
        drop(shutdown_rx.await);
    }));

    pressure_tx.set(PressureLevel::Critical)?;
    assert_eq!(
        reclaim_sub.next_reclaim().await,
        Some(PressureLevel::Critical)
    );
    assert_eq!(memory.pressure(), PressureLevel::Critical);

    let stream = UnixStream::connect(&sock_path).await?;
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    write_half
        .write_all(b"{\"op\":\"namespace-list\"}\n")
        .await?;
    let mut line = String::new();
    assert_eq!(reader.read_line(&mut line).await?, 0);

    pressure_tx.set(PressureLevel::Normal)?;
    while memory.pressure() != PressureLevel::Normal {
        tokio::task::yield_now().await;
    }

    let recovered = UnixStream::connect(&sock_path).await?;
    let (read_half, mut write_half) = recovered.into_split();
    let mut reader = BufReader::new(read_half);
    write_half
        .write_all(b"{\"op\":\"namespace-list\"}\n")
        .await?;
    line.clear();
    assert!(reader.read_line(&mut line).await? > 0);
    assert_eq!(
        serde_json::from_str::<Response>(&line)?,
        Response::ok(Reply::NamespaceList {
            namespaces: Vec::new()
        })
    );

    shutdown_tx
        .send(())
        .map_err(|()| "shutdown receiver dropped")?;
    server_task.await??;
    runner.stop().await?;
    coordinator.stop().await;
    io.close().await;
    Ok(())
}
