//! The listeners of the serving process are bound and closed by the holder
//! process, which has a copy of each open.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::os::fd::OwnedFd;

use serde::{Deserialize, Serialize};
use voidport_control::Listener;

use super::{BoundListener, ListenerError};
use crate::holder::HolderError;

/// Names one bound socket in the messages between the holder process and a
/// serving process, where two `:0` entries of equal configuration are
/// distinct only after their bind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct HeldId(u64);

impl HeldId {
    pub(crate) const FIRST: Self = Self(0);

    #[must_use]
    pub(crate) fn next(self) -> Self {
        Self(self.0 + 1)
    }
}

/// A configured listener and the socket the holder process bound for it.
#[derive(Debug)]
pub struct HeldListener {
    pub(crate) id: HeldId,
    pub(crate) config: Listener,
    pub(crate) bound: BoundListener,
}

impl HeldListener {
    /// The socket the holder process bound for `config` under `id`.
    pub(crate) fn adopt(
        id: HeldId,
        config: Listener,
        socket: OwnedFd,
    ) -> Result<Self, ListenerError> {
        let bound = BoundListener::adopt(&config, socket)?;
        Ok(Self { id, config, bound })
    }
}

/// Binds and closes the listeners of this process. Both block the calling
/// thread, so they belong on the blocking pool.
pub trait ListenerSockets: fmt::Debug + Send + Sync {
    /// # Errors
    ///
    /// [`SocketsError::Bind`] where the listener cannot be bound,
    /// [`SocketsError::Stopping`] where the holder process is stopping, and
    /// [`SocketsError::Unanswered`] where the request got no answer.
    fn bind(&self, config: &Listener) -> Result<HeldListener, SocketsError>;

    /// Closes the copy that the holder has of a socket whose copy in this
    /// process is already closed.
    ///
    /// # Errors
    ///
    /// [`SocketsError::Unanswered`] where the request got no answer.
    fn close(&self, id: HeldId) -> Result<(), SocketsError>;
}

#[derive(Debug, thiserror::Error)]
pub enum SocketsError {
    #[error(transparent)]
    Bind(ListenerError),
    #[error("holder process is shutting down and cannot bind new listeners")]
    Stopping,
    #[error(
        "the holder process of voidportd did not send a reply to a request to bind or close a listener"
    )]
    Unanswered(#[source] HolderError),
}

/// The state file lists which listeners exist. A handed socket without an
/// entry, which a `listener-add` that did not persist or a `listener-remove`
/// that did not close left behind, is closed, and an entry without a socket
/// is bound. It blocks the calling thread, so it belongs on the blocking pool.
///
/// # Errors
///
/// The first [`SocketsError`] of a close or a bind.
pub fn reconcile(
    sockets: &dyn ListenerSockets,
    handed: Vec<HeldListener>,
    entries: &[Listener],
) -> Result<Vec<HeldListener>, SocketsError> {
    let Paired {
        listeners,
        unlisted,
    } = pair_with_entries(handed, entries);
    // Closed first, so that an entry can bind an address an unlisted socket
    // had.
    for listener in unlisted {
        let id = listener.id;
        drop(listener);
        sockets.close(id)?;
    }
    listeners
        .into_iter()
        .map(|slot| match slot {
            Slot::Handed(listener) => Ok(listener),
            Slot::Unbound(config) => sockets.bind(&config),
        })
        .collect()
}

#[derive(Debug)]
struct Paired {
    /// In the order of the entries.
    listeners: Vec<Slot>,
    /// In the order of their ids.
    unlisted: Vec<HeldListener>,
}

#[derive(Debug)]
enum Slot {
    Handed(HeldListener),
    Unbound(Listener),
}

/// Each entry is paired with the first handed socket of equal configuration
/// that is still unpaired.
fn pair_with_entries(handed: Vec<HeldListener>, entries: &[Listener]) -> Paired {
    let mut unpaired: HashMap<Listener, VecDeque<HeldListener>> = HashMap::new();
    for listener in handed {
        unpaired
            .entry(listener.config.clone())
            .or_default()
            .push_back(listener);
    }
    let listeners = entries
        .iter()
        .map(
            |entry| match unpaired.get_mut(entry).and_then(VecDeque::pop_front) {
                Some(listener) => Slot::Handed(listener),
                None => Slot::Unbound(entry.clone()),
            },
        )
        .collect();
    let mut unlisted: Vec<_> = unpaired.into_values().flatten().collect();
    unlisted.sort_by_key(|listener| listener.id);
    Paired {
        listeners,
        unlisted,
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd as _;

    use voidport_test_host::TempDir;

    use super::*;
    use crate::data::listener::BoundSocket;

    fn unix(directory: &TempDir, name: &str) -> Listener {
        Listener::Unix {
            path: directory.join(name),
        }
    }

    /// Each listener as the holder hands it over, with ids in bind order.
    fn handed(configs: &[Listener]) -> (Vec<BoundSocket>, Vec<HeldListener>) {
        let bound = BoundSocket::bind_all(configs).expect("the listeners bind");
        let mut id = HeldId::FIRST;
        let handed = configs
            .iter()
            .zip(&bound)
            .map(|(config, socket)| {
                let listener = HeldListener::adopt(
                    id,
                    config.clone(),
                    socket.as_fd().try_clone_to_owned().expect("a copy"),
                )
                .expect("the copy is adopted");
                id = id.next();
                listener
            })
            .collect();
        (bound, handed)
    }

    #[test]
    fn handed_sockets_pair_with_entries_of_equal_configuration_in_order() {
        let directory = TempDir::new("holder-pairing");
        let any_port = Listener::Tcp {
            addr: "127.0.0.1:0".parse().expect("an address"),
        };
        let (_held, handed) = handed(&[
            any_port.clone(),
            unix(&directory, "listed.sock"),
            any_port.clone(),
            unix(&directory, "unlisted.sock"),
        ]);
        let ids: Vec<_> = handed.iter().map(|listener| listener.id).collect();

        let Paired {
            listeners,
            unlisted,
        } = pair_with_entries(
            handed,
            &[
                unix(&directory, "listed.sock"),
                any_port.clone(),
                unix(&directory, "unbound.sock"),
                any_port,
            ],
        );

        let slots: Vec<_> = listeners
            .iter()
            .map(|slot| match slot {
                Slot::Handed(listener) => Ok(listener.id),
                Slot::Unbound(config) => Err(config.clone()),
            })
            .collect();
        assert_eq!(
            slots,
            [
                Ok(ids[1]),
                Ok(ids[0]),
                Err(unix(&directory, "unbound.sock")),
                Ok(ids[2])
            ]
        );
        assert_eq!(
            unlisted
                .iter()
                .map(|listener| listener.id)
                .collect::<Vec<_>>(),
            [ids[3]]
        );
    }
}
