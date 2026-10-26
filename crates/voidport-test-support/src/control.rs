use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

use voidport_control::{ControlError, Reply, Request, Response};

#[derive(Debug)]
pub struct ControlClient {
    stream: BufReader<UnixStream>,
}

impl ControlClient {
    /// # Errors
    ///
    /// Returns why the socket does not accept the connection.
    pub fn connect(socket: &Path) -> io::Result<Self> {
        Ok(Self {
            stream: BufReader::new(UnixStream::connect(socket)?),
        })
    }

    pub fn send_line(&mut self, line: &[u8]) -> Option<String> {
        self.write_line(line);
        self.read_line()
    }

    fn write_line(&mut self, line: &[u8]) {
        let stream = self.stream.get_mut();
        stream.write_all(line).expect("the socket accepts");
        stream
            .write_all(b"\n")
            .expect("the socket accepts the line ending");
        stream.flush().expect("the socket flushes");
    }

    /// The server may close while the bytes are written.
    pub fn send_raw(&mut self, bytes: &[u8]) -> Option<String> {
        drop(self.stream.get_mut().write_all(bytes));
        self.read_line()
    }

    /// # Panics
    ///
    /// Panics where the request cannot be written to the socket.
    pub fn send_unread(&mut self, request: &Request) {
        self.write_line(&serde_json::to_vec(request).expect("the request encodes"));
    }

    /// A last line without its newline does not count as a reply, as in the real
    /// client.
    ///
    /// # Panics
    ///
    /// Panics where the socket cannot be read.
    pub fn read_line(&mut self) -> Option<String> {
        let mut line = String::new();
        let read = self
            .stream
            .read_line(&mut line)
            .expect("the socket is readable");
        (read > 0 && line.ends_with('\n')).then_some(line)
    }

    /// # Panics
    ///
    /// Panics where the request cannot be written, is not answered or is
    /// answered with something other than a control response.
    #[must_use]
    pub fn call(&mut self, request: &Request) -> Response {
        self.send_unread(request);
        let line = self
            .read_line()
            .unwrap_or_else(|| panic!("{request:?} was not answered"));
        serde_json::from_str(&line).expect("a valid control response")
    }

    /// # Panics
    ///
    /// Panics where the server rejects the request, and where `call` panics.
    pub fn expect_ok(&mut self, request: &Request) -> Reply {
        match self.call(request) {
            Response::Ok { result } => result,
            Response::Error { error } => panic!("{request:?} was rejected: {error}"),
        }
    }

    /// # Panics
    ///
    /// Panics where the server does not apply the change, and where `call`
    /// panics.
    pub fn apply(&mut self, change: &Request) {
        assert_eq!(self.expect_ok(change), Reply::Done {}, "{change:?}");
    }

    /// # Panics
    ///
    /// Panics where the request succeeds, and where `call` panics.
    pub fn expect_error(&mut self, request: &Request) -> ControlError {
        match self.call(request) {
            Response::Ok { result } => panic!("{request:?} unexpectedly succeeded: {result:?}"),
            Response::Error { error } => error,
        }
    }
}
