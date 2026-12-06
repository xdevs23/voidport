use std::collections::BTreeMap;
use std::io::{self, Read, Write as _};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::num::TryFromIntError;
use std::ops::Add;
use std::os::fd::AsFd;
use std::panic;
use std::sync::{Mutex, PoisonError};
use std::thread::{self, ScopedJoinHandle};

use rustix::event::{PollFd, PollFlags, poll};
use serde::Serialize;
use voidport_linux_limits::LIMITS;
use voidport_proto::error::FramingError;
use voidport_proto::frame::{Frame, FrameKind, Parsed};
use voidport_proto::message::Follows;

const CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum CensusError {
    #[error("cannot listen for connections")]
    Listen(#[source] io::Error),
    #[error("cannot wait for a connection or for the end of standard input")]
    Wait(#[source] io::Error),
    #[error("cannot accept a connection")]
    Accept(#[source] io::Error),
    #[error("cannot connect to the server")]
    Connect(#[source] io::Error),
    #[error("cannot forward a connection")]
    Forward(#[source] io::Error),
    #[error("cannot count the bytes of one read")]
    Count(#[source] TryFromIntError),
    #[error("cannot read a frame sent toward the server")]
    Frame(#[source] FramingError),
    #[error("a request toward the server announces write data longer than memory")]
    DataLength(#[source] TryFromIntError),
    #[error("a request toward the server is followed by streamed pieces")]
    Pieces,
    #[error("cannot print the result")]
    Print(#[source] io::Error),
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct Totals {
    pub requests: u64,
    pub bytes_received: u64,
    pub bytes_sent: u64,
    /// The requests of each opcode, by its name. A request of an opcode the
    /// census does not know counts only in `requests`.
    pub requests_by_opcode: BTreeMap<&'static str, u64>,
}

impl Add for Totals {
    type Output = Self;

    fn add(mut self, other: Self) -> Self {
        for (opcode, requests) in other.requests_by_opcode {
            *self.requests_by_opcode.entry(opcode).or_default() += requests;
        }
        Self {
            requests: self.requests + other.requests,
            bytes_received: self.bytes_received + other.bytes_received,
            bytes_sent: self.bytes_sent + other.bytes_sent,
            requests_by_opcode: self.requests_by_opcode,
        }
    }
}

#[derive(Debug, Default)]
struct Running(Mutex<Totals>);

impl Running {
    fn add(&self, more: Totals) {
        let mut totals = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        *totals = std::mem::take(&mut *totals) + more;
    }

    fn totals(&self) -> Totals {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// Once the mount is gone and `stop` ends, the connections accepted so far,
/// including every connection waiting in the queue of the listener, are all
/// the connections there are.
///
/// Each line of `stop` is answered with the totals so far through `report`. A
/// request is counted before it passes to the server, so the totals after its
/// reply arrived contain it.
pub fn count(
    listener: &TcpListener,
    server: SocketAddr,
    stop: impl Read + AsFd,
    mut report: impl FnMut(Totals) -> Result<(), CensusError>,
) -> Result<Totals, CensusError> {
    let running = &Running::default();
    thread::scope(|scope| {
        let mut forwards = Vec::new();
        let accepted = accept_until(
            listener,
            stop,
            |client| forwards.push(scope.spawn(move || forward(&client, server, running))),
            || report(running.totals()),
        );
        let forwarded = forwards.into_iter().try_for_each(joined);
        accepted.and(forwarded).map(|()| running.totals())
    })
}

/// A connection that waits in the queue of the listener is accepted before
/// the end of `stop` is read.
fn accept_until(
    listener: &TcpListener,
    mut stop: impl Read + AsFd,
    mut accepted: impl FnMut(TcpStream),
    mut asked: impl FnMut() -> Result<(), CensusError>,
) -> Result<(), CensusError> {
    listener
        .set_nonblocking(true)
        .map_err(CensusError::Listen)?;
    let mut lines = [0; 512];
    loop {
        let mut waiting = [
            PollFd::new(listener, PollFlags::IN),
            PollFd::new(&stop, PollFlags::IN),
        ];
        match poll(&mut waiting, None) {
            Ok(_) => {}
            Err(rustix::io::Errno::INTR) => continue,
            Err(errno) => return Err(CensusError::Wait(errno.into())),
        }
        let [connection, end] = waiting.map(|waited| !waited.revents().is_empty());
        if connection {
            match listener.accept() {
                Ok((client, _)) => accepted(client),
                // The connection was reset while it waited in the queue.
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(CensusError::Accept(error)),
            }
        } else if end {
            match stop.read(&mut lines) {
                Ok(0) => return Ok(()),
                Ok(read) => {
                    for _line in lines[..read].iter().filter(|&&byte| byte == b'\n') {
                        asked()?;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(CensusError::Wait(error)),
            }
        }
    }
}

fn joined<T>(handle: ScopedJoinHandle<'_, T>) -> T {
    handle
        .join()
        .unwrap_or_else(|payload| panic::resume_unwind(payload))
}

fn forward(client: &TcpStream, server: SocketAddr, running: &Running) -> Result<(), CensusError> {
    let server = TcpStream::connect(server).map_err(CensusError::Connect)?;
    // Frames are sent at once, so small writes must not wait. The accepted
    // connection does not inherit the non-blocking mode of the listener on
    // Linux, but the census does not rely on that.
    client
        .set_nonblocking(false)
        .and_then(|()| client.set_nodelay(true))
        .and_then(|()| server.set_nodelay(true))
        .map_err(CensusError::Forward)?;
    thread::scope(|scope| {
        let toward_server = scope.spawn(|| {
            let mut frames = Frames::default();
            relay(
                client,
                &server,
                |bytes| {
                    running.add(frames.count(bytes)?);
                    Ok(())
                },
                |bytes_received| {
                    running.add(Totals {
                        bytes_received,
                        ..Totals::default()
                    });
                },
            )
        });
        let sent = relay(
            &server,
            client,
            |_| Ok(()),
            |bytes_sent| {
                running.add(Totals {
                    bytes_sent,
                    ..Totals::default()
                });
            },
        );
        joined(toward_server).and(sent)
    })
}

enum End {
    Finished,
    Broken,
}

fn relay(
    source: &TcpStream,
    destination: &TcpStream,
    mut observe: impl FnMut(&[u8]) -> Result<(), CensusError>,
    mut passed: impl FnMut(u64),
) -> Result<(), CensusError> {
    let ended = copy(source, destination, &mut observe, &mut passed);
    let closed = match ended {
        Ok(End::Finished) => shut(destination, Shutdown::Write),
        Ok(End::Broken) | Err(_) => {
            shut(source, Shutdown::Both).and(shut(destination, Shutdown::Both))
        }
    };
    ended.and(closed)
}

fn copy(
    mut source: &TcpStream,
    mut destination: &TcpStream,
    observe: &mut impl FnMut(&[u8]) -> Result<(), CensusError>,
    passed: &mut impl FnMut(u64),
) -> Result<End, CensusError> {
    let mut buffer = vec![0; CHUNK_BYTES];
    loop {
        let read = match source.read(&mut buffer) {
            Ok(0) => return Ok(End::Finished),
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if broken(&error) => return Ok(End::Broken),
            Err(error) => return Err(CensusError::Forward(error)),
        };
        let chunk = &buffer[..read];
        observe(chunk)?;
        match destination.write_all(chunk) {
            Ok(()) => passed(u64::try_from(read).map_err(CensusError::Count)?),
            Err(error) if broken(&error) => return Ok(End::Broken),
            Err(error) => return Err(CensusError::Forward(error)),
        }
    }
}

fn broken(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotConnected
    )
}

fn shut(stream: &TcpStream, how: Shutdown) -> Result<(), CensusError> {
    match stream.shutdown(how) {
        // The peer closed the connection first, which ends it as well.
        Err(error) if error.kind() == io::ErrorKind::NotConnected => Ok(()),
        result => result.map_err(CensusError::Forward),
    }
}

#[derive(Default)]
struct Frames {
    frame: Vec<u8>,
    /// The bytes of write data after the last frame that have not passed yet.
    data: usize,
}

impl Frames {
    /// The requests that end in `bytes`, counted in total and by opcode.
    fn count(&mut self, mut bytes: &[u8]) -> Result<Totals, CensusError> {
        let mut requests = Totals::default();
        loop {
            if self.data > 0 {
                if bytes.is_empty() {
                    return Ok(requests);
                }
                let passed = self.data.min(bytes.len());
                self.data -= passed;
                bytes = &bytes[passed..];
                continue;
            }
            match Frame::parse_prefix(&self.frame, &LIMITS).map_err(CensusError::Frame)? {
                Parsed::Frame(frame) => {
                    if frame.kind() == FrameKind::Request {
                        requests.requests += 1;
                        if let Ok(opcode) = frame.opcode() {
                            *requests
                                .requests_by_opcode
                                .entry(opcode.name())
                                .or_default() += 1;
                        }
                    }
                    self.data = match frame.follows() {
                        Follows::Nothing => 0,
                        Follows::Data(length) => {
                            usize::try_from(length).map_err(CensusError::DataLength)?
                        }
                        Follows::Pieces(_) => return Err(CensusError::Pieces),
                    };
                    self.frame.clear();
                }
                Parsed::Need(needed) => {
                    if bytes.is_empty() {
                        return Ok(requests);
                    }
                    let taken = (needed - self.frame.len()).min(bytes.len());
                    self.frame.extend_from_slice(&bytes[..taken]);
                    bytes = &bytes[taken..];
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{PipeReader, pipe};
    use std::sync::mpsc;

    use voidport_proto::frame::FrameWriter;
    use voidport_proto::message::RequestHead;
    use voidport_proto::ops::file::WriteRequest;
    use voidport_proto::ops::node::LookupRequest;
    use zerocopy::FromZeros;
    use zerocopy::byteorder::little_endian::U32;

    use super::*;

    fn three_requests() -> Vec<u8> {
        let head = RequestHead::new(1, 0, 0, 0);
        let mut buffer = [0; 128];
        let name_len = U32::new(4);
        let mut lookup =
            FrameWriter::request(&mut buffer, &LIMITS, 1, &head, &LookupRequest { name_len })
                .expect("a lookup frame");
        lookup.payload(b"tree").expect("the name of the lookup");
        let lookup = lookup.finish().expect("a lookup frame").to_vec();
        let mut write = WriteRequest::new_zeroed();
        write.data_len = U32::new(100);
        let mut buffer = [0; 128];
        let write = FrameWriter::request(&mut buffer, &LIMITS, 2, &head, &write)
            .and_then(FrameWriter::finish)
            .expect("a write frame");
        let data = lookup.repeat(4);
        [lookup.as_slice(), write, &data[..100], &lookup].concat()
    }

    fn three_requests_by_opcode() -> BTreeMap<&'static str, u64> {
        BTreeMap::from([("lookup", 2), ("write", 1)])
    }

    #[test]
    fn requests_are_counted_at_every_split_and_never_inside_write_data() {
        let stream = three_requests();
        for split in 0..=stream.len() {
            let mut frames = Frames::default();
            let requests = frames.count(&stream[..split]).expect("the first part")
                + frames.count(&stream[split..]).expect("the second part");
            assert_eq!(requests.requests, 3, "split at {split}");
            assert_eq!(
                requests.requests_by_opcode,
                three_requests_by_opcode(),
                "split at {split}"
            );
        }
    }

    fn loopback() -> TcpListener {
        TcpListener::bind("127.0.0.1:0").expect("a loopback listener")
    }

    /// A connection that the other side broke ends the step as one that
    /// finished does.
    fn ended<T>(result: io::Result<T>) {
        if let Err(error) = result {
            assert!(broken(&error), "the connection: {error:?}");
        }
    }

    fn length(bytes: &[u8]) -> u64 {
        u64::try_from(bytes.len()).expect("a length that fits in 64 bits")
    }

    fn forwarded(request: &[u8], reply: &[u8]) -> (Result<Totals, CensusError>, Vec<u8>, Vec<u8>) {
        let server = loopback();
        let census = loopback();
        let (stop, stopped): (PipeReader, _) = pipe().expect("a pipe");
        let server_address = server.local_addr().expect("the server address");
        let census_address = census.local_addr().expect("the census address");
        thread::scope(|scope| {
            let counted = scope.spawn(|| count(&census, server_address, stop, |_| Ok(())));
            let answering = scope.spawn(|| {
                let (mut connection, _) = server.accept().expect("the forwarded connection");
                let mut received = Vec::new();
                ended(connection.read_to_end(&mut received));
                ended(connection.write_all(reply));
                received
            });
            let mut client = TcpStream::connect(census_address).expect("a connection");
            ended(client.write_all(request));
            ended(client.shutdown(Shutdown::Write));
            let mut answered = Vec::new();
            ended(client.read_to_end(&mut answered));
            drop(stopped);
            (joined(counted), joined(answering), answered)
        })
    }

    #[test]
    fn a_forwarded_connection_is_counted_once_both_directions_end() {
        let request = three_requests();
        let reply = b"three replies";
        let (totals, received, answered) = forwarded(&request, reply);
        assert_eq!(received, request);
        assert_eq!(answered, reply);
        assert_eq!(
            totals.expect("the census counts"),
            Totals {
                requests: 3,
                bytes_received: length(&request),
                bytes_sent: length(reply),
                requests_by_opcode: three_requests_by_opcode(),
            }
        );
    }

    #[test]
    fn each_line_of_the_stop_reports_the_requests_that_passed_so_far() {
        let server = loopback();
        let census = loopback();
        let (stop, mut asking): (PipeReader, _) = pipe().expect("a pipe");
        let server_address = server.local_addr().expect("the server address");
        let census_address = census.local_addr().expect("the census address");
        let (reported, reports) = mpsc::channel();
        let request = three_requests();
        thread::scope(|scope| {
            let counted = scope.spawn(|| {
                count(&census, server_address, stop, |totals| {
                    reported.send(totals).expect("the test receives the report");
                    Ok(())
                })
            });
            let mut client = TcpStream::connect(census_address).expect("a connection");
            client.write_all(&request).expect("the requests are sent");
            let (mut connection, _) = server.accept().expect("the forwarded connection");
            connection
                .read_exact(&mut vec![0; request.len()])
                .expect("the requests passed");
            asking.write_all(b"\n\n").expect("two lines are asked");
            for _line in 0..2 {
                let totals = reports.recv().expect("a report for each line");
                assert_eq!(totals.requests, 3);
            }
            drop((client, connection, asking));
            assert_eq!(joined(counted).expect("the census counts").requests, 3);
        });
    }

    #[test]
    fn a_frame_the_census_cannot_read_ends_the_connection_and_fails_the_count() {
        let (totals, received, answered) = forwarded(&[0xff; 64], b"");
        assert_eq!(received, [] as [u8; 0]);
        assert_eq!(answered, [] as [u8; 0]);
        assert!(
            matches!(totals, Err(CensusError::Frame(_))),
            "the census returned {totals:?}"
        );
    }
}
