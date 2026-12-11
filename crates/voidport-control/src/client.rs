use std::io::{self, BufReader, Write as _};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::request::Request;
use crate::response::{ControlError, Response};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    Send,
    Receive,
}

impl std::fmt::Display for Wait {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Send => "sending a request",
            Self::Receive => "waiting for a response",
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub line: String,
    pub response: Response,
}

impl Answer {
    #[must_use]
    pub fn as_error(&self) -> Option<&ControlError> {
        self.response.as_error()
    }
}

#[derive(Debug)]
pub struct Client {
    socket: PathBuf,
    stream: Arc<UnixStream>,
    reader: BufReader<UnixStream>,
}

impl Client {
    pub fn connect(socket: &Path) -> Result<Self, ClientError> {
        let failed = |source: io::Error| ClientError::Connect {
            socket: socket.to_path_buf(),
            source,
        };
        let stream = UnixStream::connect(socket).map_err(failed)?;
        let read_half = stream.try_clone().map_err(failed)?;
        Ok(Self {
            socket: socket.to_path_buf(),
            stream: Arc::new(stream),
            reader: BufReader::new(read_half),
        })
    }

    #[must_use]
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    #[must_use]
    pub fn closer(&self) -> Closer {
        Closer(Arc::clone(&self.stream))
    }

    pub fn call(&mut self, request: &Request) -> Result<Answer, ClientError> {
        let line = serde_json::to_vec(request).map_err(ClientError::Encode)?;
        self.send_line(&line)?;
        let line = self.read_line()?.ok_or(ClientError::Closed)?;
        let response = serde_json::from_str(&line).map_err(|source| ClientError::Malformed {
            line: line.clone(),
            source,
        })?;
        Ok(Answer { line, response })
    }

    pub fn send_line(&mut self, line: &[u8]) -> Result<(), ClientError> {
        let mut framed = Vec::with_capacity(line.len() + 1);
        framed.extend_from_slice(line);
        framed.push(b'\n');
        self.send_bytes(&framed)
    }

    pub(crate) fn send_bytes(&mut self, bytes: &[u8]) -> Result<(), ClientError> {
        (&*self.stream)
            .write_all(bytes)
            .map_err(|source| ClientError::Io {
                wait: Wait::Send,
                source,
            })
    }

    pub fn read_line(&mut self) -> Result<Option<String>, ClientError> {
        read_line(&mut self.reader).map_err(|source| ClientError::Io {
            wait: Wait::Receive,
            source,
        })
    }
}

#[derive(Debug)]
pub struct Closer(Arc<UnixStream>);

impl Closer {
    pub fn close(&self) -> io::Result<()> {
        self.0.shutdown(Shutdown::Both)
    }
}

fn read_line<R: io::BufRead>(reader: &mut R) -> io::Result<Option<String>> {
    let mut line = Vec::new();
    let _read = reader.read_until(b'\n', &mut line)?;
    if line.last() != Some(&b'\n') {
        return Ok(None);
    }
    decode(&line).map(Some)
}

fn decode(line: &[u8]) -> io::Result<String> {
    let text = std::str::from_utf8(line).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "the server sent a line that is not UTF-8",
        )
    })?;
    Ok(text.trim_end_matches(['\n', '\r']).to_owned())
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ClientError {
    #[error("cannot connect to the voidportd control socket {socket}")]
    Connect {
        socket: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("the control socket failed while {wait}")]
    Io {
        wait: Wait,
        #[source]
        source: io::Error,
    },
    #[error("the server closed the connection without answering")]
    Closed,
    #[error("cannot encode the request")]
    Encode(#[source] serde_json::Error),
    #[error("the server sent a response this client cannot read: {line}")]
    Malformed {
        line: String,
        #[source]
        source: serde_json::Error,
    },
}

impl ClientError {
    #[must_use]
    pub fn is_disconnect(&self) -> bool {
        matches!(self, Self::Connect { .. } | Self::Io { .. } | Self::Closed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead as _;
    use std::os::unix::net::UnixListener;
    use voidport_test_host::TempDir;

    #[derive(Debug)]
    struct Socket(TempDir);

    impl Socket {
        fn new(label: &str) -> Self {
            Self(TempDir::new(label))
        }

        fn path(&self) -> PathBuf {
            self.0.join("control.sock")
        }

        fn listen(&self) -> UnixListener {
            UnixListener::bind(self.path()).expect("a bindable socket path")
        }
    }

    fn read_request(stream: &UnixStream) -> String {
        let mut request = String::new();
        let read = BufReader::new(stream)
            .read_line(&mut request)
            .expect("a request line");
        assert_ne!(read, 0, "the client sends a request");
        request.trim_end().to_owned()
    }

    #[test]
    fn a_missing_socket_is_a_connect_failure() {
        let socket = Socket::new("missing");
        let error = Client::connect(&socket.path()).expect_err("nothing listens");
        assert!(matches!(error, ClientError::Connect { .. }), "{error}");
        assert!(error.is_disconnect());
    }

    #[test]
    fn a_request_is_answered_verbatim_and_parsed() {
        let socket = Socket::new("answer");
        let listener = socket.listen();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("a connection");
            assert_eq!(read_request(&stream), r#"{"op":"namespace-list"}"#);
            stream
                .write_all(
                    b"{\"status\":\"ok\",\"result\":{\"reply\":\"namespace-list\",\"namespaces\":[]}}\n",
                )
                .expect("an answer");
        });

        let mut client = Client::connect(&socket.path()).expect("the socket accepts");
        let answer = client
            .call(&Request::NamespaceList {})
            .expect("an answered request");
        assert_eq!(
            answer.line,
            r#"{"status":"ok","result":{"reply":"namespace-list","namespaces":[]}}"#
        );
        assert!(answer.as_error().is_none());
        server.join().expect("the fake server finishes");
    }

    #[test]
    fn a_last_line_without_its_newline_is_no_answer() {
        let read = |bytes: &'static [u8]| {
            let mut reader = BufReader::new(bytes);
            let mut lines = Vec::new();
            while let Some(line) = read_line(&mut reader).expect("the bytes read") {
                lines.push(line);
            }
            lines
        };
        assert_eq!(
            read(b"{\"ok\":1}\n{\"ok\":2}\n"),
            ["{\"ok\":1}", "{\"ok\":2}"]
        );
        assert_eq!(read(b"{\"ok\":1}\n{\"ok\":2}"), ["{\"ok\":1}"]);
        assert_eq!(read(b"{\"ok\":1}\n{\"o"), ["{\"ok\":1}"]);
        assert_eq!(read(b"{\"ok\":1}"), Vec::<String>::new());
        assert_eq!(read(b""), Vec::<String>::new());
    }

    #[test]
    fn a_line_that_is_not_utf8_is_a_failure() {
        let error = read_line(&mut BufReader::new(&b"\xff\n"[..])).expect_err("not UTF-8");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn closing_ends_a_call_that_gets_no_response() {
        let socket = Socket::new("closer");
        let listener = socket.listen();
        let (arrived, request_arrived) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("a connection");
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            let read = reader.read_line(&mut line).expect("a request line");
            assert_ne!(read, 0, "the client sends a request");
            arrived.send(()).expect("the test waits");
            line.clear();
            reader.read_line(&mut line).expect("the end of the stream")
        });

        let mut client = Client::connect(&socket.path()).expect("the socket accepts");
        let closer = client.closer();
        let caller = std::thread::spawn(move || client.call(&Request::ServerInfo {}));
        request_arrived.recv().expect("the request arrives");
        closer.close().expect("the connection closes");

        let error = caller
            .join()
            .expect("the call returns")
            .expect_err("the connection was closed");
        assert!(matches!(error, ClientError::Closed), "{error}");
        assert_eq!(
            server.join().expect("the fake server finishes"),
            0,
            "the server sees the end of the stream"
        );
    }

    #[test]
    fn a_server_that_closes_without_answering_says_so() {
        let socket = Socket::new("closed");
        let listener = socket.listen();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("a connection");
            assert_eq!(read_request(&stream), r#"{"op":"server-info"}"#);
            drop(stream);
        });

        let mut client = Client::connect(&socket.path()).expect("the socket accepts");
        let error = client
            .call(&Request::ServerInfo {})
            .expect_err("the server hangs up");
        assert!(matches!(error, ClientError::Closed), "{error}");
        server.join().expect("the fake server finishes");
    }

    #[test]
    fn a_line_that_is_not_an_envelope_is_a_malformed_answer() {
        let socket = Socket::new("garbage");
        let listener = socket.listen();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("a connection");
            assert_eq!(read_request(&stream), r#"{"op":"server-info"}"#);
            stream.write_all(b"not an envelope\n").expect("an answer");
        });

        let mut client = Client::connect(&socket.path()).expect("the socket accepts");
        let error = client
            .call(&Request::ServerInfo {})
            .expect_err("the answer is not an envelope");
        assert!(matches!(error, ClientError::Malformed { .. }), "{error}");
        assert!(
            !error.is_disconnect(),
            "a malformed line is about one message, not about the socket"
        );
        server.join().expect("the fake server finishes");
    }
}
