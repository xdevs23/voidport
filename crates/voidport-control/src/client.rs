// SPDX-License-Identifier: GPL-3.0-only

use std::io::{self, BufReader, Write as _};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::de::DeserializeOwned;

use crate::request::Request;
use crate::response::{ControlError, Notice, Response};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    Send,
    Receive,
    Confirmation,
    Notice,
    Close,
}

impl std::fmt::Display for Wait {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Send => "sending a request",
            Self::Receive => "waiting for a response",
            Self::Confirmation => "waiting for subscription confirmation",
            Self::Notice => "waiting for a change notice",
            Self::Close => "waiting for the server to close the connection",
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
        let stream = UnixStream::connect(socket).map_err(|source| ClientError::Connect {
            socket: socket.to_path_buf(),
            source,
        })?;
        Self::from_stream(socket, stream)
    }

    pub fn from_stream(socket: &Path, stream: UnixStream) -> Result<Self, ClientError> {
        let read_half = stream.try_clone().map_err(|source| ClientError::Connect {
            socket: socket.to_path_buf(),
            source,
        })?;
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
        self.send_request(request)?;
        let line = self.read_answer(Wait::Receive)?;
        let response = parse(&line)?;
        Ok(Answer { line, response })
    }

    pub fn subscribe(mut self) -> Result<Subscription, ClientError> {
        self.send_request(&Request::Subscribe {})?;
        match parse::<Response<Notice>>(&self.read_answer(Wait::Confirmation)?)? {
            Response::Ok {
                result: Notice::Subscribed {},
            } => Ok(Subscription { client: self }),
            Response::Ok { result } => Err(ClientError::UnexpectedNotice(result)),
            Response::Error { error } => Err(ClientError::SubscribeRefused(error)),
        }
    }

    pub fn closed(mut self) -> Result<(), ClientError> {
        match self.read(Wait::Close)? {
            None => Ok(()),
            Some(line) => Err(ClientError::Unrequested { line }),
        }
    }

    fn send_request(&mut self, request: &Request) -> Result<(), ClientError> {
        let line = serde_json::to_vec(request).map_err(ClientError::Encode)?;
        self.send_line(&line)
    }

    fn read_answer(&mut self, wait: Wait) -> Result<String, ClientError> {
        self.read(wait)?.ok_or(ClientError::Closed)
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
        self.read(Wait::Receive)
    }

    fn read(&mut self, wait: Wait) -> Result<Option<String>, ClientError> {
        read_line(&mut self.reader).map_err(|source| ClientError::Io { wait, source })
    }
}

#[derive(Debug)]
pub struct Subscription {
    client: Client,
}

impl Subscription {
    #[must_use]
    pub fn closer(&self) -> Closer {
        self.client.closer()
    }

    pub fn changed(&mut self) -> Result<(), ClientError> {
        let line = self.client.read_answer(Wait::Notice)?;
        match parse::<Response<Notice>>(&line)? {
            Response::Ok {
                result: Notice::Changed {},
            } => Ok(()),
            Response::Ok { result } => Err(ClientError::UnexpectedNotice(result)),
            Response::Error { error } => Err(ClientError::NoticeFailed(error)),
        }
    }
}

fn parse<T: DeserializeOwned>(line: &str) -> Result<T, ClientError> {
    serde_json::from_str(line).map_err(|source| ClientError::Malformed {
        line: line.to_owned(),
        source,
    })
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
    if reader.read_until(b'\n', &mut line)? == 0 || line.last() != Some(&b'\n') {
        return Ok(None);
    }
    decode(&line).map(Some)
}

fn decode(line: &[u8]) -> io::Result<String> {
    let text = std::str::from_utf8(line).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "server sent a line that is not valid UTF-8",
        )
    })?;
    Ok(text.trim_end_matches(['\n', '\r']).to_owned())
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ClientError {
    #[error("cannot connect to control socket {}", socket.display())]
    Connect {
        socket: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("control connection failed while {wait}")]
    Io {
        wait: Wait,
        #[source]
        source: io::Error,
    },
    #[error(transparent)]
    SubscribeRefused(ControlError),
    #[error(transparent)]
    NoticeFailed(ControlError),
    #[error("{}", format_unexpected_notice(*.0))]
    UnexpectedNotice(Notice),
    #[error("server sent unexpected data on idle connection: {line}")]
    Unrequested { line: String },
    #[error("server closed the control connection before a complete message arrived")]
    Closed,
    #[error("cannot encode control request as JSON")]
    Encode(#[source] serde_json::Error),
    #[error("server sent unreadable response or notice: {line}")]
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

fn format_unexpected_notice(notice: Notice) -> &'static str {
    match notice {
        Notice::Changed {} => "server sent a change notice before confirming the subscription",
        Notice::Subscribed {} => "server confirmed the subscription more than once",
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
        assert_eq!(server.join().expect("the fake server finishes"), 0);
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
        assert!(!error.is_disconnect());
        server.join().expect("the fake server finishes");
    }

    fn stream_server(
        label: &str,
        lines: &'static [&'static str],
    ) -> (Socket, std::thread::JoinHandle<()>) {
        let socket = Socket::new(label);
        let listener = socket.listen();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("a connection");
            assert_eq!(read_request(&stream), r#"{"op":"subscribe"}"#);
            for line in lines {
                stream.write_all(line.as_bytes()).expect("a line");
                stream.write_all(b"\n").expect("a newline");
            }
        });
        (socket, server)
    }

    const SUBSCRIBED: &str = r#"{"status":"ok","result":{"notice":"subscribed"}}"#;
    const CHANGED: &str = r#"{"status":"ok","result":{"notice":"changed"}}"#;

    fn subscribe(socket: &Socket) -> Result<Subscription, ClientError> {
        Client::connect(&socket.path())
            .expect("the socket accepts")
            .subscribe()
    }

    #[test]
    fn accepted_subscription_streams_notices_until_close() {
        let (socket, server) = stream_server("subscribed", &[SUBSCRIBED, CHANGED, CHANGED]);
        let mut subscription = subscribe(&socket).expect("accepted");
        subscription.changed().expect("first change");
        subscription.changed().expect("second change");
        let ended = subscription.changed().expect_err("server closed");
        assert!(matches!(ended, ClientError::Closed), "{ended}");
        assert!(ended.is_disconnect());
        server.join().expect("fake server finishes");
    }

    #[test]
    fn refused_subscription_returns_server_error() {
        let (socket, server) = stream_server(
            "refused",
            &[r#"{"status":"error","error":{"code":"unknown-operation","message":"subscribe"}}"#],
        );
        let error = subscribe(&socket).expect_err("refused");
        let ClientError::SubscribeRefused(refusal) = &error else {
            panic!("not a refusal: {error}");
        };
        assert_eq!(refusal.code, crate::ErrorCode::UnknownOperation);
        assert!(!error.is_disconnect());
        server.join().expect("fake server finishes");
    }

    #[test]
    fn reply_sent_for_subscription_is_malformed() {
        let (socket, server) =
            stream_server("reply", &[r#"{"status":"ok","result":{"reply":"done"}}"#]);
        let error = subscribe(&socket).expect_err("malformed");
        assert!(matches!(error, ClientError::Malformed { .. }), "{error}");
        server.join().expect("fake server finishes");
    }

    #[test]
    fn out_of_order_notice_names_protocol_violation() {
        let (socket, server) = stream_server("order", &[CHANGED]);
        let error = subscribe(&socket).expect_err("changed first");
        assert!(
            matches!(error, ClientError::UnexpectedNotice(Notice::Changed {})),
            "{error}"
        );
        server.join().expect("fake server finishes");

        let (socket, server) = stream_server("order-again", &[SUBSCRIBED, SUBSCRIBED]);
        let mut subscription = subscribe(&socket).expect("accepted");
        let error = subscription.changed().expect_err("duplicate confirmation");
        assert!(
            matches!(error, ClientError::UnexpectedNotice(Notice::Subscribed {})),
            "{error}"
        );
        server.join().expect("fake server finishes");
    }

    #[test]
    fn error_on_notice_stream_returns_notice_failed() {
        let (socket, server) = stream_server(
            "notice-error",
            &[
                SUBSCRIBED,
                r#"{"status":"error","error":{"code":"invalid-request","message":"x"}}"#,
            ],
        );
        let mut subscription = subscribe(&socket).expect("accepted");
        let error = subscription.changed().expect_err("error on stream");
        assert!(matches!(error, ClientError::NoticeFailed(_)), "{error}");
        server.join().expect("fake server finishes");
    }

    #[test]
    fn closed_succeeds_on_eof_and_rejects_unrequested_data() {
        let socket = Socket::new("closed-wait");
        let listener = socket.listen();
        let server = std::thread::spawn(move || {
            let (first, _) = listener.accept().expect("a connection");
            drop(first);
            let (mut second, _) = listener.accept().expect("a connection");
            second.write_all(b"{}\n").expect("a line");
        });
        Client::connect(&socket.path())
            .expect("the socket accepts")
            .closed()
            .expect("server closed");
        let error = Client::connect(&socket.path())
            .expect("the socket accepts")
            .closed()
            .expect_err("unrequested line");
        assert!(matches!(error, ClientError::Unrequested { .. }), "{error}");
        server.join().expect("fake server finishes");
    }

    #[test]
    fn read_failure_reports_exact_wait_step() {
        let socket = Socket::new("failed-read");
        let listener = socket.listen();
        let server = std::thread::spawn(move || {
            let confirmed = format!("{SUBSCRIBED}\n");
            for (subscribes, before) in [(true, ""), (true, confirmed.as_str()), (false, "")] {
                let (mut stream, _) = listener.accept().expect("a connection");
                if subscribes {
                    assert_eq!(read_request(&stream), r#"{"op":"subscribe"}"#);
                }
                stream.write_all(before.as_bytes()).expect("prefix");
                stream.write_all(b"\xff\n").expect("invalid utf8");
            }
        });
        let wait_of = |error: ClientError| match error {
            ClientError::Io { wait, .. } => wait,
            other => panic!("not an I/O failure: {other}"),
        };
        assert_eq!(
            wait_of(subscribe(&socket).expect_err("confirmation read failed")),
            Wait::Confirmation
        );
        let mut subscription = subscribe(&socket).expect("accepted");
        assert_eq!(
            wait_of(subscription.changed().expect_err("notice read failed")),
            Wait::Notice
        );
        assert_eq!(
            wait_of(
                Client::connect(&socket.path())
                    .expect("connects")
                    .closed()
                    .expect_err("close read failed")
            ),
            Wait::Close
        );
        server.join().expect("fake server finishes");
    }
}
