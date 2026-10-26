use std::mem;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};

use crate::cleanup_failed;

/// A TCP listener on a free port of the loopback interface that serves each
/// connection on a thread of its own. Its drop ends the listener and every
/// connection it accepted, and joins their threads.
#[derive(Debug)]
pub struct LoopbackListener {
    address: SocketAddr,
    /// A second handle of the listener, whose shutdown ends the accept loop.
    listener: TcpListener,
    accepting: Option<JoinHandle<()>>,
    connections: Arc<Mutex<Vec<Connection>>>,
}

#[derive(Debug)]
struct Connection {
    stream: TcpStream,
    thread: JoinHandle<()>,
}

impl LoopbackListener {
    /// `accept` runs on the accepting thread, in the order the connections
    /// arrive, and returns the work that serves a connection, or `None` for a
    /// connection it ends at once.
    ///
    /// # Panics
    ///
    /// Panics where no port can be bound.
    #[must_use]
    pub fn start<Serve>(mut accept: impl FnMut(TcpStream) -> Option<Serve> + Send + 'static) -> Self
    where
        Serve: FnOnce() + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a free port");
        let address = listener.local_addr().expect("a bound address");
        let stopping = listener
            .try_clone()
            .expect("a second handle of the listener");
        let connections = Arc::new(Mutex::new(Vec::new()));
        let accepted = Arc::clone(&connections);
        let accepting = thread::spawn(move || {
            while let Ok((client, _)) = listener.accept() {
                let stream = client
                    .try_clone()
                    .expect("a second handle of the connection");
                if let Some(serve) = accept(client) {
                    let thread = thread::spawn(serve);
                    lock(&accepted).push(Connection { stream, thread });
                }
            }
        });
        Self {
            address,
            listener: stopping,
            accepting: Some(accepting),
            connections,
        }
    }

    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

impl Drop for LoopbackListener {
    fn drop(&mut self) {
        // A shutdown of a listening socket wakes the accept that waits on it.
        if let Err(error) = rustix::net::shutdown(&self.listener, rustix::net::Shutdown::Read) {
            cleanup_failed(format_args!("the loopback listener does not stop: {error}"));
            return;
        }
        if let Some(accepting) = self.accepting.take()
            && accepting.join().is_err()
        {
            cleanup_failed("the accepting thread of a loopback listener panicked");
        }
        for Connection { stream, thread } in mem::take(&mut *lock(&self.connections)) {
            let _may_be_shut_already = stream.shutdown(Shutdown::Both);
            if thread.join().is_err() {
                cleanup_failed("a connection thread of a loopback listener panicked");
            }
        }
    }
}

fn lock(connections: &Mutex<Vec<Connection>>) -> MutexGuard<'_, Vec<Connection>> {
    connections.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};

    use super::*;

    #[test]
    fn a_dropped_listener_ends_its_connections_and_joins_their_threads() {
        let listener = LoopbackListener::start(|mut client: TcpStream| {
            Some(move || {
                let mut echoed = [0; 1];
                while client.read_exact(&mut echoed).is_ok() {
                    client.write_all(&echoed).expect("the client reads");
                }
            })
        });
        let mut client = TcpStream::connect(listener.address()).expect("the listener accepts");
        client.write_all(b"x").expect("the connection is open");
        let mut echoed = [0; 1];
        client
            .read_exact(&mut echoed)
            .expect("the connection is served");
        drop(listener);
        assert_eq!(
            client
                .read(&mut echoed)
                .expect("an ended connection reads its end"),
            0
        );
    }
}
