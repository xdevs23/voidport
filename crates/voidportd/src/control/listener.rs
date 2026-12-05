use std::io;
use std::os::fd::AsFd as _;
use std::sync::Arc;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::watch;
use voidport_control::{ControlError, ErrorCode, Response};
use voidport_memory::{Attempt, Failure, Memory, Refused};
use voidport_tasks::Tasks;

use super::service::{Handled, Service};
use crate::data::descriptor_budget::ConnectionRoom;
use crate::socket::HandedUnixSocket;

/// Connections are asked to stop, not aborted: a handler on the blocking pool
/// still runs when its join handle is dropped, and could persist after the
/// socket is unlinked and the state file lock is released.
///
/// An accept that finds no descriptor left makes room in the node cache, so
/// the control socket stays reachable while the cache fills the descriptor
/// table.
pub async fn serve(
    socket: HandedUnixSocket,
    service: Arc<Service>,
    shutdown: impl Future<Output = ()> + Send,
) -> io::Result<()> {
    let listener = tokio::net::UnixListener::from_std(socket.into_listener())?;
    let mut room = ConnectionRoom::new(&service.descriptor_budget());
    let connections = Tasks::new("the control listener");
    let mut shutdown = std::pin::pin!(shutdown);
    let (stop, stop_signal) = watch::channel(false);

    loop {
        tokio::select! {
            () = &mut shutdown => break,
            accepted = room.accept(listener.as_fd(), || listener.accept()) => match accepted {
                Ok(((stream, _), connection)) => {
                    connections.spawn(connection.held_while(serve_connection(
                        stream,
                        Arc::clone(&service),
                        stop_signal.clone(),
                    )));
                }
                Err(error) => {
                    tracing::warn!(%error, "control connection could not be accepted");
                }
            },
        }
    }

    stop.send_modify(|stopped| *stopped = true);
    connections.join().await;
    Ok(())
}

async fn serve_connection(stream: UnixStream, service: Arc<Service>, stop: watch::Receiver<bool>) {
    if let Err(error) = converse(stream, service, stop).await {
        tracing::debug!(%error, "control connection ended");
    }
}

async fn converse(
    stream: UnixStream,
    service: Arc<Service>,
    mut stop: watch::Receiver<bool>,
) -> io::Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    loop {
        // A line of its own for each request, so a connection that waits for
        // its next request holds nothing of its largest one.
        let mut line = Vec::new();
        let read = tokio::select! {
            // Shutdown outranks a ready line, so a client that sends without
            // pause cannot hold the server open.
            biased;
            // A handler on the blocking pool cannot be cancelled, so shutdown is
            // observed between requests and when writing an answer would wait.
            _ = stop.wait_for(|stop| *stop) => return Ok(()),
            read = read_line(&mut reader, &mut line, service.memory()) => read?,
        };
        if read == 0 {
            return Ok(());
        }

        // An empty line is malformed JSON and is answered like any other line.
        // The line moves to the handler, so it is never copied, and is freed
        // as soon as it is handled.
        let handler = Arc::clone(&service);
        let answer = tokio::task::spawn_blocking(move || {
            let answer = handler.handle_line(trim_line_ending(&line));
            drop(line);
            answer
        })
        .await
        .map_err(io::Error::other)?;
        // The freed line can be the room a parked allocation waits for.
        service.memory().wake();
        let response = match answer {
            Handled::Answered(response) => response,
            Handled::SessionList => Response::ok(service.session_list().await),
            Handled::OnceDisconnected => session_list_once_disconnected(&service, &mut stop).await,
        };
        if respond(&mut writer, &response, &mut stop, service.memory()).await?
            == Delivery::Abandoned
        {
            return Ok(());
        }
    }
}

async fn session_list_once_disconnected(
    service: &Service,
    stop: &mut watch::Receiver<bool>,
) -> Response {
    tokio::select! {
        biased;
        _ = stop.wait_for(|stop| *stop) => Response::error(ControlError::new(
            ErrorCode::ShuttingDown,
            "the server shut down before every data connection ended",
        )),
        reply = service.session_list_once_disconnected() => Response::ok(reply),
    }
}

/// Reads up to the next newline into `line`, which grows through `memory` as
/// the bytes arrive and parks while the host refuses its room. Returns the
/// number of bytes read, 0 at the end of the stream.
async fn read_line(
    reader: &mut BufReader<OwnedReadHalf>,
    line: &mut Vec<u8>,
    memory: &Arc<Memory>,
) -> io::Result<usize> {
    let mut read = 0;
    loop {
        let available = reader.fill_buf().await?;
        let (len, ended) = match available.iter().position(|&byte| byte == b'\n') {
            Some(newline) => (newline + 1, true),
            None => (available.len(), available.is_empty()),
        };
        memory.obtain(|attempt| attempt.reserve(line, len)).await;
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
    /// Shutdown had started and the next write would have had to wait. The
    /// client may hold a line without its newline.
    Abandoned,
}

/// Every request gets an answer, so the write comes before shutdown.
/// After shutdown is signalled the line goes on only while the socket takes
/// bytes without making the server wait. Otherwise a client that stopped
/// reading would hold shutdown open past SIGTERM. An abandoned line lacks its
/// newline and is no answer.
async fn respond(
    writer: &mut OwnedWriteHalf,
    response: &Response,
    stop: &mut watch::Receiver<bool>,
    memory: &Arc<Memory>,
) -> io::Result<Delivery> {
    enum Step {
        Wrote(usize),
        Stopped,
    }

    let line = answer_line(response, memory).await?;
    let mut rest = line.as_slice();
    while !rest.is_empty() {
        let progress = tokio::select! {
            // The write is polled first, so a pending answer goes out.
            biased;
            wrote = writer.write(rest) => Step::Wrote(wrote?),
            _ = stop.wait_for(|stop| *stop) => Step::Stopped,
        };
        match progress {
            Step::Wrote(0) => return Err(io::ErrorKind::WriteZero.into()),
            Step::Wrote(wrote) => rest = &rest[wrote..],
            Step::Stopped => return write_without_waiting(writer, rest),
        }
    }
    // A unix stream buffers nothing, so there is nothing to flush.
    Ok(Delivery::Sent)
}

/// `response` as one line, which grows through `memory` as the serializer
/// writes it. A refusal parks, and the answer is serialized again from its
/// start once memory is released. The line is complete before the write,
/// since the write interleaves with the stop signal and a serializer cannot
/// wait.
async fn answer_line(response: &Response, memory: &Arc<Memory>) -> io::Result<Vec<u8>> {
    memory
        .try_obtain(|attempt| {
            let mut line = Line {
                bytes: Vec::new(),
                attempt,
                refused: false,
            };
            let written = serde_json::to_writer(&mut line, response).and_then(|()| {
                io::Write::write_all(&mut line, b"\n").map_err(serde_json::Error::io)
            });
            match written {
                Ok(()) => Ok(line.bytes),
                Err(_) if line.refused => Err(Unwritten::Refused),
                Err(error) => Err(Unwritten::Serializer(error)),
            }
        })
        .await
        .map_err(io::Error::other)
}

/// An answer line that grows through an attempt of the memory.
struct Line<'a, 'm> {
    bytes: Vec<u8>,
    attempt: &'a Attempt<'m>,
    /// Whether the host failed a growth, which the serializer reports as an
    /// error of the writer.
    refused: bool,
}

impl io::Write for Line<'_, '_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Err(refused) = self.attempt.reserve(&mut self.bytes, bytes.len()) {
            self.refused = true;
            return Err(io::Error::other(refused));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Why an answer line was not written.
enum Unwritten {
    Refused,
    Serializer(serde_json::Error),
}

impl Failure for Unwritten {
    type Cause = serde_json::Error;

    fn cause(self) -> Result<serde_json::Error, Refused> {
        match self {
            Self::Refused => Err(Refused),
            Self::Serializer(error) => Ok(error),
        }
    }
}

/// Asks the socket itself with a send that never waits: the reactor reports a
/// fresh socket as not ready until its first event, which would lose the answer
/// to a client that is reading.
fn write_without_waiting(writer: &OwnedWriteHalf, mut rest: &[u8]) -> io::Result<Delivery> {
    use rustix::net::{SendFlags, send};

    let socket: &UnixStream = writer.as_ref();
    while !rest.is_empty() {
        match send(socket, rest, SendFlags::DONTWAIT | SendFlags::NOSIGNAL) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(sent) => rest = &rest[sent..],
            Err(rustix::io::Errno::INTR) => {}
            Err(rustix::io::Errno::AGAIN) => return Ok(Delivery::Abandoned),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(Delivery::Sent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::ALLOC;
    use tokio::io::AsyncReadExt as _;
    use voidport_test_alloc::Allocations;
    use voidport_test_host::alone_on_a_runtime;
    use voidport_test_support::until_parked;

    #[test]
    fn line_endings_are_trimmed_but_content_is_not() {
        assert_eq!(trim_line_ending(b"{}\n"), b"{}");
        assert_eq!(trim_line_ending(b"{}\r\n"), b"{}");
        assert_eq!(trim_line_ending(b"{}"), b"{}");
        assert_eq!(trim_line_ending(b"\n"), b"");
        assert_eq!(trim_line_ending(b" {} "), b" {} ");
    }

    fn response_of(size: usize) -> Response {
        Response::error(ControlError::new(ErrorCode::Internal, "x".repeat(size)))
    }

    #[test]
    fn an_answer_whose_line_allocation_fails_is_written_whole_after_a_wake() {
        alone_on_a_runtime(async || {
            let memory = Memory::host();
            let response = response_of(64);
            let refusal = ALLOC.refusal();
            refusal.refuse(&[Allocations::arrays_of::<u8>()]);
            let mut answering = std::pin::pin!(answer_line(&response, &memory));
            let parked = tokio::select! {
                biased;
                _ = answering.as_mut() => None,
                parked = until_parked(&memory) => Some(parked),
            };

            refusal.lift();
            assert_eq!(parked, Some(1), "the refused line parks");
            memory.wake();
            let mut expected = serde_json::to_vec(&response).expect("encodes");
            expected.push(b'\n');
            assert_eq!(answering.await.expect("the answer encodes"), expected);
        });
    }

    async fn deliver(
        writer: &mut tokio::net::unix::OwnedWriteHalf,
        response: &Response,
        stop: &mut watch::Receiver<bool>,
    ) -> Delivery {
        respond(writer, response, stop, &voidport_memory::Memory::host())
            .await
            .expect("the socket is open")
    }

    #[tokio::test]
    async fn an_owed_answer_is_written_whole_after_shutdown_is_signalled() {
        let (server, client) = UnixStream::pair().expect("a socket pair");
        let (_reader, mut writer) = server.into_split();
        let (stop, mut stopped) = watch::channel(false);
        stop.send(true).expect("a receiver exists");

        let response = response_of(64);
        assert_eq!(
            deliver(&mut writer, &response, &mut stopped).await,
            Delivery::Sent
        );
        drop(writer);
        let mut received = Vec::new();
        let _read = BufReader::new(client)
            .read_to_end(&mut received)
            .await
            .expect("readable");
        let mut expected = serde_json::to_vec(&response).expect("encodes");
        expected.push(b'\n');
        assert_eq!(received, expected);
    }

    #[tokio::test]
    async fn a_peer_that_does_not_read_gets_an_abandoned_answer_without_its_newline() {
        let (server, client) = UnixStream::pair().expect("a socket pair");
        let (_reader, mut writer) = server.into_split();
        let (stop, mut stopped) = watch::channel(false);
        stop.send(true).expect("a receiver exists");

        let response = response_of(16 * 1024 * 1024);
        assert_eq!(
            deliver(&mut writer, &response, &mut stopped).await,
            Delivery::Abandoned
        );
        drop(writer);
        let mut received = Vec::new();
        let _read = BufReader::new(client)
            .read_to_end(&mut received)
            .await
            .expect("readable");
        let line = serde_json::to_vec(&response).expect("encodes");
        assert!(
            line.starts_with(&received),
            "what arrived is part of the answer"
        );
        assert!(received.len() < line.len());
        assert!(!received.contains(&b'\n'), "and it never ends as an answer");
    }

    #[tokio::test]
    async fn a_write_waiting_for_a_peer_that_does_not_read_ends_at_shutdown() {
        let (server, _client) = UnixStream::pair().expect("a socket pair");
        let (_reader, mut writer) = server.into_split();
        let (stop, mut stopped) = watch::channel(false);

        let response = response_of(16 * 1024 * 1024);
        let mut delivery = std::pin::pin!(deliver(&mut writer, &response, &mut stopped));
        let waiting = std::future::poll_fn(|cx| {
            std::task::Poll::Ready(delivery.as_mut().poll(cx).is_pending())
        })
        .await;
        assert!(waiting, "the write waits for the peer");
        stop.send(true).expect("a receiver exists");
        assert_eq!(delivery.await, Delivery::Abandoned);
    }

    #[tokio::test]
    async fn a_shutdown_answers_the_wait_for_the_data_connections_with_an_error() {
        let service = super::super::service::tests::service();
        let open = service.open_connections().open();
        let (stop, mut stopped) = watch::channel(false);
        let mut answer = std::pin::pin!(session_list_once_disconnected(&service, &mut stopped));
        assert!(
            crate::data::tests::pending(&mut answer).await,
            "the answer waits for the open data connection"
        );
        stop.send(true).expect("a receiver exists");
        let Response::Error { error } = answer.await else {
            panic!("a server that shut down listed sessions");
        };
        assert_eq!(error.code, ErrorCode::ShuttingDown);
        drop(open);
    }

    /// A connection that stays open after a large request keeps nothing of
    /// its line, and an allocation parked meanwhile is told of the room.
    #[test]
    fn an_answered_request_gives_its_line_back_while_the_connection_stays_open() {
        alone_on_a_runtime(answered_request_gives_its_line_back);
    }

    async fn answered_request_gives_its_line_back() {
        let memory = Memory::host();
        let mut room: Vec<u16> = Vec::new();
        let refusal = ALLOC.refusal();
        refusal.refuse(&[Allocations::arrays_of::<u16>()]);
        let mut parked = std::pin::pin!(memory.obtain(|attempt| attempt.reserve(&mut room, 1)));
        let parks = crate::data::tests::pending(&mut parked).await;
        let parked_count = memory.parked();
        // The host has the room now, but only a release in this process wakes
        // the parked allocation.
        drop(refusal);
        assert!(parks, "the allocation parks");
        assert_eq!(parked_count, 1);

        let service = Arc::new(super::super::service::tests::service_on(Arc::clone(
            &memory,
        )));
        let (server, client) = UnixStream::pair().expect("a socket pair");
        let (stop, stopped) = watch::channel(false);
        let conversing = tokio::spawn(converse(server, service, stopped));
        let (reader, mut writer) = client.into_split();
        let mut request = vec![b'x'; 2 * 1024 * 1024];
        request.push(b'\n');
        writer.write_all(&request).await.expect("sent");
        let mut reader = BufReader::new(reader);
        let mut answer = Vec::new();
        let read = reader.read_until(b'\n', &mut answer).await.expect("read");
        assert!(read > 0, "the request is answered");

        assert!(
            !crate::data::tests::pending(&mut parked).await,
            "the line of the answered request was given back"
        );
        drop((reader, writer));
        conversing
            .await
            .expect("joined")
            .expect("the connection ends at the end of its stream");
        drop(stop);
    }

    #[tokio::test]
    async fn a_line_is_read_whole_up_to_its_newline_at_any_length() {
        let (server, mut client) = UnixStream::pair().expect("a socket pair");
        let (reader, _writer) = server.into_split();
        let mut reader = BufReader::new(reader);
        let memory = voidport_memory::Memory::host();
        let long = 2 * 1024 * 1024;
        let sending = tokio::spawn(async move {
            client.write_all(b"{}\n").await.expect("sent");
            client.write_all(&vec![b'x'; long]).await.expect("sent");
            client.write_all(b"\n{\"a\":1}").await.expect("sent");
        });
        let mut line = Vec::new();
        let mut next = async |line: &mut Vec<u8>| {
            line.clear();
            read_line(&mut reader, line, &memory).await.expect("read")
        };
        assert_eq!(next(&mut line).await, 3);
        assert_eq!(line, b"{}\n");
        assert_eq!(next(&mut line).await, long + 1, "the long line is whole");
        assert!(line[..long].iter().all(|&byte| byte == b'x'));
        assert_eq!(line[long], b'\n');
        sending.await.expect("joined");
        assert_eq!(next(&mut line).await, 7, "a last line without a newline");
        assert_eq!(line, b"{\"a\":1}");
        assert_eq!(next(&mut line).await, 0, "the end of the stream");
    }
}
