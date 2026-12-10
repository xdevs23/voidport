// SPDX-License-Identifier: AGPL-3.0-only

use std::future::Future;
use std::io;
use std::time::Duration;

use rustix::io::Errno;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::watch;
use tokio::task::JoinSet;
use voidport_actor::{MemoryHandle, PressureLevel, try_reserve_vec};
use voidport_control::{ControlError, ErrorCode, Request, Response};
use voidport_host::out_of_descriptors;

use crate::service::StateService;
use crate::socket::HandedUnixSocket;

const FD_EXHAUSTION_BACKOFF: Duration = Duration::from_millis(25);

/// # Errors
/// Returns an `io::Error` if converting `socket` into a non-blocking Tokio listener fails.
pub async fn serve(
    socket: HandedUnixSocket,
    service: StateService,
    shutdown: impl Future<Output = ()> + Send,
) -> io::Result<()> {
    let std_listener = socket.into_listener();
    std_listener.set_nonblocking(true)?;
    let listener = tokio::net::UnixListener::from_std(std_listener)?;
    let mut connections = JoinSet::new();
    let mut shutdown = std::pin::pin!(shutdown);
    let (stop, stop_signal) = watch::channel(false);

    loop {
        reap_finished(&mut connections);
        tokio::select! {
            () = &mut shutdown => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    drop(connections.spawn(serve_connection(
                        stream,
                        service.clone(),
                        stop_signal.clone(),
                    )));
                }
                Err(error) => {
                    tracing::warn!(%error, "control connection could not be accepted");
                    if Errno::from_io_error(&error).is_some_and(out_of_descriptors)
                        && wait_for_fd_room(&mut connections, &mut shutdown).await
                    {
                        break;
                    }
                }
            },
        }
    }

    stop.send_modify(|stopped| *stopped = true);
    while let Some(res) = connections.join_next().await {
        if let Err(error) = res {
            tracing::error!(%error, "control connection task failed during shutdown");
        }
    }
    Ok(())
}

fn reap_finished(connections: &mut JoinSet<()>) {
    while let Some(res) = connections.try_join_next() {
        if let Err(error) = res {
            tracing::error!(%error, "control connection task failed");
        }
    }
}

async fn wait_for_fd_room(
    connections: &mut JoinSet<()>,
    shutdown: &mut std::pin::Pin<&mut (impl Future<Output = ()> + Send)>,
) -> bool {
    if connections.is_empty() {
        tokio::select! {
            biased;
            () = shutdown.as_mut() => true,
            () = tokio::time::sleep(FD_EXHAUSTION_BACKOFF) => false,
        }
    } else {
        tokio::select! {
            biased;
            () = shutdown.as_mut() => true,
            res = connections.join_next() => {
                if let Some(Err(error)) = res {
                    tracing::error!(%error, "control connection task failed");
                }
                false
            }
        }
    }
}

async fn wait_stopped(stop: &mut watch::Receiver<bool>) {
    if *stop.borrow_and_update() {
        return;
    }
    while stop.changed().await.is_ok() {
        if *stop.borrow_and_update() {
            return;
        }
    }
}

async fn serve_connection(stream: UnixStream, service: StateService, stop: watch::Receiver<bool>) {
    if let Err(error) = converse(stream, service, stop).await {
        tracing::debug!(%error, "control connection ended");
    }
}

async fn converse(
    stream: UnixStream,
    service: StateService,
    mut stop: watch::Receiver<bool>,
) -> io::Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    loop {
        let mut line = Vec::new();
        let read = tokio::select! {
            biased;
            () = wait_stopped(&mut stop) => return Ok(()),
            read = read_line(&mut reader, &mut line, service.memory()) => read?,
        };
        if read == 0 {
            return Ok(());
        }

        let response = match voidport_control::parse_request(trim_line_ending(&line)) {
            Err(error) => Response::error(error),
            Ok(Request::SessionListOnceDisconnected {}) => {
                drop(line);
                let Some(resp) =
                    session_list_once_disconnected(&service, &mut reader, &mut stop).await
                else {
                    return Ok(());
                };
                resp
            }
            Ok(request) => {
                drop(line);
                service.request(request).await
            }
        };

        if respond(&mut writer, &response, &mut stop, service.memory()).await?
            == Delivery::Abandoned
        {
            return Ok(());
        }
    }
}

async fn session_list_once_disconnected(
    service: &StateService,
    reader: &mut BufReader<OwnedReadHalf>,
    stop: &mut watch::Receiver<bool>,
) -> Option<Response> {
    tokio::select! {
        biased;
        () = wait_stopped(stop) => Some(Response::error(ControlError::new(
            ErrorCode::ShuttingDown,
            "the server shut down before every data connection ended",
        ))),
        () = wait_client_closed(reader) => None,
        response = service.request(Request::SessionListOnceDisconnected {}) => Some(response),
    }
}

async fn wait_client_closed(reader: &mut BufReader<OwnedReadHalf>) {
    loop {
        match reader.fill_buf().await {
            Ok([]) | Err(_) => return,
            Ok(buf) => {
                let len = buf.len();
                reader.consume(len);
            }
        }
    }
}

async fn read_line(
    reader: &mut BufReader<OwnedReadHalf>,
    line: &mut Vec<u8>,
    memory: Option<&MemoryHandle>,
) -> io::Result<usize> {
    let mut read = 0;
    loop {
        let available = reader.fill_buf().await?;
        let (len, ended) = match available.iter().position(|&byte| byte == b'\n') {
            Some(newline) => (newline + 1, true),
            None => (available.len(), available.is_empty()),
        };
        if len > 0 && memory.is_some_and(|mem| mem.pressure() == PressureLevel::Critical) {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "memory exhausted while reading control request",
            ));
        }
        if try_reserve_vec(line, len).is_err() {
            if let Some(mem) = memory {
                mem.report_oom();
            }
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "memory exhausted while reading control request",
            ));
        }
        line.extend_from_slice(&available[..len]);
        reader.consume(len);
        read += len;
        if ended {
            return Ok(read);
        }
    }
}

fn trim_line_ending(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Delivery {
    Sent,
    Abandoned,
}

async fn respond(
    writer: &mut OwnedWriteHalf,
    response: &Response,
    stop: &mut watch::Receiver<bool>,
    memory: Option<&MemoryHandle>,
) -> io::Result<Delivery> {
    enum Step {
        Wrote(usize),
        Stopped,
    }

    let mut line = serde_json::to_vec(response).map_err(io::Error::other)?;
    if try_reserve_vec(&mut line, 1).is_err() {
        if let Some(mem) = memory {
            mem.report_oom();
        }
        return Err(io::Error::new(
            io::ErrorKind::OutOfMemory,
            "memory exhausted while sending control response",
        ));
    }
    line.push(b'\n');

    let mut rest = line.as_slice();
    while !rest.is_empty() {
        let progress = tokio::select! {
            biased;
            wrote = writer.write(rest) => Step::Wrote(wrote?),
            () = wait_stopped(stop) => Step::Stopped,
        };
        match progress {
            Step::Wrote(0) => return Err(io::ErrorKind::WriteZero.into()),
            Step::Wrote(wrote) => rest = &rest[wrote..],
            Step::Stopped => return write_without_waiting(writer, rest),
        }
    }
    Ok(Delivery::Sent)
}

fn write_without_waiting(writer: &OwnedWriteHalf, mut rest: &[u8]) -> io::Result<Delivery> {
    use rustix::net::{SendFlags, send};

    let socket: &UnixStream = writer.as_ref();
    while !rest.is_empty() {
        match send(socket, rest, SendFlags::DONTWAIT | SendFlags::NOSIGNAL) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(sent) => rest = &rest[sent..],
            Err(Errno::INTR) => {}
            Err(Errno::AGAIN) => return Ok(Delivery::Abandoned),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(Delivery::Sent)
}
