// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use voidport_control::Listener;
use voidport_socket::UnixSocket;

use super::message::{Answer, HandOver, Handing, Outgoing, PairError};
use crate::endpoint::{BoundSocket, Endpoint, HeldId, ListenerError};

#[derive(Debug)]
pub struct LockDescriptors {
    path: PathBuf,
    sidecar: OwnedFd,
    state_inode: Option<OwnedFd>,
}

impl LockDescriptors {
    #[must_use]
    pub fn new(path: PathBuf, sidecar: OwnedFd, state_inode: Option<OwnedFd>) -> Self {
        Self {
            path,
            sidecar,
            state_inode,
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn sidecar(&self) -> BorrowedFd<'_> {
        self.sidecar.as_fd()
    }

    #[must_use]
    pub fn state_inode(&self) -> Option<BorrowedFd<'_>> {
        self.state_inode.as_ref().map(std::os::fd::AsFd::as_fd)
    }

    pub fn descriptors(&self) -> impl Iterator<Item = BorrowedFd<'_>> {
        std::iter::once(self.sidecar.as_fd())
            .chain(self.state_inode.as_ref().map(std::os::fd::AsFd::as_fd))
    }

    #[must_use]
    pub fn into_parts(self) -> (PathBuf, OwnedFd, Option<OwnedFd>) {
        (self.path, self.sidecar, self.state_inode)
    }
}

#[derive(Debug)]
pub struct Held {
    control_path: PathBuf,
    control: Option<UnixSocket>,
    listeners: Vec<HeldSocket>,
    next_id: HeldId,
    lock: LockDescriptors,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum HandOverStep {
    #[default]
    Lock,
    Control,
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
        build: impl FnOnce(Handing) -> M,
    ) -> Result<Outgoing, PairError> {
        let handing = Handing {
            id: self.id,
            config: self.config.clone(),
        };
        Outgoing::new(&build(handing), [self.socket.as_fd()])
    }
}

impl Held {
    pub fn bind(
        lock: LockDescriptors,
        control: UnixSocket,
        listeners: &[Listener],
    ) -> Result<Self, ListenerError> {
        let sockets = BoundSocket::bind_all(listeners)?;
        let control_path = control.path().to_path_buf();
        let mut held = Self {
            control_path,
            control: Some(control),
            listeners: Vec::with_capacity(sockets.len()),
            next_id: HeldId::FIRST,
            lock,
        };
        for (config, socket) in listeners.iter().cloned().zip(sockets) {
            let item = held.with_next_id(config, socket);
            held.listeners.push(item);
        }
        Ok(held)
    }

    #[must_use]
    pub fn control_socket(&self) -> &Path {
        &self.control_path
    }

    #[must_use]
    pub fn lock(&self) -> &LockDescriptors {
        &self.lock
    }

    #[must_use]
    pub fn endpoints(&self) -> Vec<Endpoint> {
        self.listeners
            .iter()
            .map(|listener| listener.socket.endpoint())
            .collect()
    }

    pub(super) fn hand_over(&self, at: &mut HandOverStep) -> Result<Option<Outgoing>, PairError> {
        let (message, next) = match *at {
            HandOverStep::Lock => (
                Outgoing::new(&HandOver::Lock, self.lock.descriptors())?,
                HandOverStep::Control,
            ),
            HandOverStep::Control => {
                let control = self.control.as_ref().ok_or(PairError::ControlClosed)?;
                (
                    Outgoing::new(&HandOver::Control, [control.as_fd()])?,
                    HandOverStep::Listener(0),
                )
            }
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

    pub(super) fn close(&mut self, id: HeldId) -> Result<Outgoing, PairError> {
        if let Ok(index) = self
            .listeners
            .binary_search_by_key(&id, |listener| listener.id)
        {
            drop(self.listeners.remove(index));
        }
        Outgoing::new(&Answer::Closed { id }, [])
    }

    pub(super) fn close_listeners(&mut self) {
        self.control = None;
        self.listeners.clear();
    }

    fn with_next_id(&mut self, config: Listener, socket: BoundSocket) -> HeldSocket {
        let id = self.next_id;
        self.next_id = id.next();
        HeldSocket { id, config, socket }
    }
}
