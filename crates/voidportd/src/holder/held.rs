//! What the holder process has open for its whole life.

use std::os::fd::AsFd as _;
use std::path::Path;

use voidport_control::Listener;

use super::message::{Answer, HandOver, Handing, Outgoing, PairError};
use crate::control::ControlSocket;
use crate::data::listener::{BoundSocket, HeldId, ListenerError};
use crate::launch::LaunchSummary;
use crate::seed::Seed;
use crate::state::InstanceLock;

/// The lock of the state file and every listening socket, which the holder
/// process has open for its whole life and hands to each serving process.
#[derive(Debug)]
pub struct Held {
    control: ControlSocket,
    /// In the order of their ids.
    listeners: Vec<HeldSocket>,
    next_id: HeldId,
    /// Released after the sockets, so a voidportd started next on the same
    /// state file finds their paths free.
    lock: InstanceLock,
}

/// Where a hand-over stands: the message [`Held::hand_over`] makes next.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum HandOverStep {
    #[default]
    Lock,
    Control,
    /// The held listener at this index, or `Handed` past the last one.
    Listener(usize),
    Done,
}

#[derive(Debug)]
struct HeldSocket {
    id: HeldId,
    config: Listener,
    socket: BoundSocket,
}

impl HeldSocket {
    fn message<M: serde::Serialize>(
        &self,
        message: impl FnOnce(Handing) -> M,
    ) -> Result<Outgoing, PairError> {
        let handing = Handing {
            id: self.id,
            config: self.config.clone(),
        };
        Outgoing::new(&message(handing), [self.socket.as_fd()])
    }
}

impl Held {
    /// Binds every listener, or none.
    ///
    /// # Errors
    ///
    /// The [`ListenerError`] of the first listener that does not bind.
    pub fn bind(
        lock: InstanceLock,
        control: ControlSocket,
        listeners: &[Listener],
    ) -> Result<Self, ListenerError> {
        let sockets = BoundSocket::bind_all(listeners)?;
        let mut held = Self {
            control,
            listeners: Vec::with_capacity(sockets.len()),
            next_id: HeldId::FIRST,
            lock,
        };
        for (config, socket) in listeners.iter().cloned().zip(sockets) {
            let listener = held.with_next_id(config, socket);
            held.listeners.push(listener);
        }
        Ok(held)
    }

    #[must_use]
    pub fn control_socket(&self) -> &Path {
        self.control.path()
    }

    #[must_use]
    pub fn launch_summary(&self, seed: &Seed) -> LaunchSummary {
        let endpoints: Vec<_> = self
            .listeners
            .iter()
            .map(|listener| listener.socket.endpoint())
            .collect();
        LaunchSummary::new(seed.namespace(), &endpoints, self.control.path())
    }

    /// The message of the hand-over `at` its step, which then moves to the
    /// next one, or `None` once everything held is handed over. A message is
    /// made only when it is to be sent, so the copies of the descriptors of one
    /// message at a time are open, and a listener closed meanwhile is not
    /// handed over.
    pub(super) fn hand_over(&self, at: &mut HandOverStep) -> Result<Option<Outgoing>, PairError> {
        let (message, next) = match *at {
            HandOverStep::Lock => (
                Outgoing::new(&HandOver::Lock, self.lock.descriptors())?,
                HandOverStep::Control,
            ),
            HandOverStep::Control => (
                Outgoing::new(&HandOver::Control, [self.control.as_fd()])?,
                HandOverStep::Listener(0),
            ),
            HandOverStep::Listener(index) => match self.listeners.get(index) {
                Some(listener) => (
                    listener.message(HandOver::Listener)?,
                    HandOverStep::Listener(index + 1),
                ),
                None => (Outgoing::new(&HandOver::Handed, [])?, HandOverStep::Done),
            },
            HandOverStep::Done => return Ok(None),
        };
        *at = next;
        Ok(Some(message))
    }

    /// Keeps a socket bound for `Bind` and returns the answer.
    pub(super) fn add(
        &mut self,
        config: Listener,
        bound: Result<BoundSocket, ListenerError>,
    ) -> Result<Outgoing, PairError> {
        match bound {
            Ok(socket) => {
                let listener = self.with_next_id(config, socket);
                let answer = listener.message(Answer::Listener);
                self.listeners.push(listener);
                answer
            }
            Err(error) => Outgoing::new(
                &Answer::BindFailed {
                    failure: error.into(),
                },
                [],
            ),
        }
    }

    /// The answer to `Close`. Dropping the socket closes the copy of the
    /// holder and unlinks a unix path, so the answer is made once the socket is
    /// gone.
    pub(super) fn close(&mut self, id: HeldId) -> Result<Outgoing, PairError> {
        if let Ok(index) = self
            .listeners
            .binary_search_by_key(&id, |listener| listener.id)
        {
            drop(self.listeners.remove(index));
        }
        Outgoing::new(&Answer::Closed { id }, [])
    }

    /// Drops every held listener, which closes it and unlinks its unix path.
    /// A message made before has its own copy of each socket.
    pub(super) fn close_listeners(&mut self) {
        self.listeners.clear();
    }

    fn with_next_id(&mut self, config: Listener, socket: BoundSocket) -> HeldSocket {
        let id = self.next_id;
        self.next_id = id.next();
        HeldSocket { id, config, socket }
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::BorrowedFd;

    use rustix::fs::fstat;
    use voidport_spawn::channel;
    use voidport_test_host::TempDir;

    use super::super::message::PairEnd;
    use super::super::serving::{Handed, receive_hand_over};
    use super::super::tests::hand_over;
    use super::*;
    use crate::data::listener::HeldListener;

    fn inode(descriptor: BorrowedFd<'_>) -> (u64, u64) {
        let stat = fstat(descriptor).expect("a stat");
        (stat.st_dev, stat.st_ino)
    }

    #[tokio::test]
    async fn the_serving_process_gets_every_held_socket_and_leaves_the_paths_to_the_holder() {
        let directory = TempDir::new("holder-hand-over");
        let state_file = directory.write("state.toml", "");
        let control_socket = directory.join("control.sock");
        let data = directory.join("data.sock");
        let held = Held::bind(
            InstanceLock::acquire(&state_file).expect("the lock is free"),
            ControlSocket::bind(&control_socket).expect("the control socket binds"),
            &[
                Listener::Tcp {
                    addr: "127.0.0.1:0".parse().expect("an address"),
                },
                Listener::Unix { path: data.clone() },
            ],
        )
        .expect("the listeners bind");
        let (holder_end, serving_end) = channel::pair().expect("a socket pair");
        let holder_end = PairEnd::new(holder_end).expect("the holder end is watched");
        let serving_end = PairEnd::new(serving_end).expect("the serving end is watched");
        let ((), received) = tokio::join!(
            hand_over(&held, &holder_end),
            receive_hand_over(&serving_end, &state_file, &control_socket)
        );
        let Handed {
            lock,
            control,
            listeners,
        } = received.expect("the hand-over is received");

        assert_eq!(lock.path(), held.lock.path());
        assert_eq!(
            lock.descriptors().map(inode).collect::<Vec<_>>(),
            held.lock.descriptors().map(inode).collect::<Vec<_>>()
        );
        assert_eq!(control.path(), control_socket);
        assert_eq!(inode(control.as_fd()), inode(held.control.as_fd()));
        let received: Vec<_> = listeners
            .iter()
            .map(|HeldListener { id, config, bound }| {
                (*id, config.clone(), bound.endpoint(), inode(bound.as_fd()))
            })
            .collect();
        let sent: Vec<_> = held
            .listeners
            .iter()
            .map(|HeldSocket { id, config, socket }| {
                (
                    *id,
                    config.clone(),
                    socket.endpoint(),
                    inode(socket.as_fd()),
                )
            })
            .collect();
        assert_eq!(received, sent);

        drop((lock, control, listeners));
        assert!(
            data.exists() && control_socket.exists(),
            "only the holder unlinks the paths"
        );
        drop(held);
        assert!(!data.exists() && !control_socket.exists());
    }
}
