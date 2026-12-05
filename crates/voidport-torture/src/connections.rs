//! A thread inside a request without a reply returns only once its connection
//! ends, and the run cannot reach into the thread, so every connection the run
//! waits on is listed here and [`Connections::end_all`] ends them.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use voidport::mount::AbortHandle;
use voidport_control::{Client, Closer};

use crate::wire;

#[derive(Debug)]
pub enum Connection {
    Kernel {
        mountpoint: PathBuf,
        abort: AbortHandle,
    },
    Control(Closer),
    /// A session that speaks the data plane directly; see `wire`.
    Wire(wire::Closer),
}

impl Connection {
    fn end(&self) {
        match self {
            Self::Kernel { mountpoint, abort } => {
                if let Err(error) = abort.abort() {
                    eprintln!(
                        "!!! voidport-torture: the kernel connection of {} could not be \
                         ended, so a worker waiting on it cannot return: {error}",
                        mountpoint.display()
                    );
                }
            }
            Self::Control(closer) => {
                if let Err(error) = closer.close() {
                    eprintln!(
                        "!!! voidport-torture: a control connection could not be ended, \
                         so a worker waiting on it cannot return: {error}"
                    );
                }
            }
            Self::Wire(closer) => {
                if let Err(error) = closer.close() {
                    eprintln!(
                        "!!! voidport-torture: a data-plane session could not be ended, \
                         so a worker waiting on it cannot return: {error}"
                    );
                }
            }
        }
    }
}

#[derive(Debug, Default)]
pub struct Connections {
    listed: Mutex<Listed>,
}

#[derive(Debug, Default)]
struct Listed {
    next: u64,
    ended: bool,
    open: HashMap<u64, Connection>,
}

impl Connections {
    /// A connection listed after [`Self::end_all`] is ended at once, so a worker
    /// that opens one after the run ended the others cannot wait on it.
    #[must_use]
    pub fn register(self: &Arc<Self>, connection: Connection) -> Registration {
        let mut listed = self.lock();
        if listed.ended {
            connection.end();
        }
        let id = listed.next;
        listed.next += 1;
        match listed.open.entry(id) {
            Entry::Vacant(vacant) => {
                let _listed = vacant.insert(connection);
            }
            Entry::Occupied(_) => {
                eprintln!("!!! voidport-torture: connection id {id} was handed out twice");
                connection.end();
            }
        }
        Registration {
            connections: Arc::clone(self),
            id,
        }
    }

    /// The connect itself waits for room in the backlog of the listener before
    /// the connection is listed, so only the listener or a signal ends that wait.
    /// # Errors
    ///
    /// Returns why the control socket does not accept the connection.
    pub fn connect_control(self: &Arc<Self>, socket: &Path) -> io::Result<Control> {
        let client = Client::connect(socket).map_err(io::Error::other)?;
        let listed = self.register(Connection::Control(client.closer()));
        Ok(Control {
            client,
            _listed: listed,
        })
    }

    pub fn end_all(&self) {
        let mut listed = self.lock();
        listed.ended = true;
        for connection in listed.open.values() {
            connection.end();
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Listed> {
        self.listed.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub struct Control {
    pub client: Client,
    _listed: Registration,
}

#[derive(Debug)]
pub struct Registration {
    connections: Arc<Connections>,
    id: u64,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let removed = self.connections.lock().open.remove(&self.id);
        if removed.is_none() {
            eprintln!(
                "!!! voidport-torture: connection {} was gone before its registration ended",
                self.id
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader};
    use std::os::unix::net::UnixListener;

    use voidport_control::{ClientError, Request};
    use voidport_test_support::TempDir;

    use super::*;

    #[test]
    fn ending_the_connections_frees_a_call_and_every_later_one() {
        let scratch = TempDir::new("connections");
        let socket = scratch.join("control.sock");
        let listener = UnixListener::bind(&socket).expect("a bindable socket path");
        let connections = Arc::new(Connections::default());
        let control = connections
            .connect_control(&socket)
            .expect("the socket accepts");
        let caller = std::thread::spawn(move || {
            // The whole value moves in, so its registration ends with the call.
            let mut control = control;
            control
                .client
                .call(&Request::ServerInfo {})
                .map(|answer| answer.line)
        });

        let (stream, _) = listener.accept().expect("a connection");
        let mut held = BufReader::new(stream);
        let read = held.read_line(&mut String::new()).expect("a request line");
        assert_ne!(read, 0, "the request arrives before the end of the stream");
        connections.end_all();
        let ended = caller.join().expect("the call returns");
        assert!(matches!(ended, Err(ClientError::Closed)), "{ended:?}");
        assert!(connections.lock().open.is_empty(), "a dropped one is gone");

        let mut late = connections
            .connect_control(&socket)
            .expect("the socket accepts");
        let ended = late.client.call(&Request::ServerInfo {});
        assert!(
            ended.as_ref().is_err_and(ClientError::is_disconnect),
            "{ended:?}"
        );
        drop(held);
    }
}
