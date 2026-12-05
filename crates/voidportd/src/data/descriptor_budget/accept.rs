//! An accept that finds no descriptor left fails at once for as long as the
//! connection waits, since the listener stays readable, so an accept loop
//! that only tried again would spin. It makes room instead: the least recently
//! used node slot goes first, then the least recently used idle lease. Where
//! the cache has neither, the waiting connection is accepted into the room of a
//! descriptor kept spare for it and shut down at once, so its peer is told and
//! the loop waits for the next connection. Where the spare is gone too, the
//! loop waits until a descriptor closes, or the cache files a slot or an idle
//! lease it can give up. A spare that was lost is opened again at the next
//! accept that succeeds.

use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::sync::Arc;

use rustix::event::{EventfdFlags, eventfd};
use rustix::io::Errno;
use rustix::net::{Shutdown, SocketFlags, accept_with, shutdown};

use super::DescriptorBudget;
use crate::host::open::out_of_descriptors;

/// What one listener keeps to accept connections while the host has no
/// descriptor left.
#[derive(Debug)]
pub struct ConnectionRoom {
    budget: Arc<DescriptorBudget>,
    spare: Spare,
}

/// The descriptor of a connection accepted through a [`ConnectionRoom`], kept
/// with the connection while it is served. Dropped as the connection closes,
/// it tells an accept waiting for a descriptor that one is free.
#[derive(Debug)]
pub struct ConnectionDescriptor(Arc<DescriptorBudget>);

impl ConnectionDescriptor {
    /// Runs `serving`, the work of the connection, and frees the descriptor
    /// once it has ended or is dropped.
    pub async fn held_while(self, serving: impl Future<Output = ()>) {
        serving.await;
        drop(self);
    }
}

impl Drop for ConnectionDescriptor {
    fn drop(&mut self) {
        self.0.announce_room();
    }
}

/// A descriptor closed to accept a connection to refuse, and replaced by the
/// descriptor of that connection once it is shut down, so no other thread
/// takes the room in between. `None` where the host had no descriptor for it.
#[derive(Debug)]
struct Spare(Option<OwnedFd>);

impl ConnectionRoom {
    #[must_use]
    pub fn new(budget: &Arc<DescriptorBudget>) -> Self {
        Self {
            budget: Arc::clone(budget),
            spare: Spare::open(),
        }
    }

    /// The next connection `accept` returns from `listener`, which runs again
    /// each time this room has made room for one or a descriptor was freed.
    /// The wait for room starts before each try, so a descriptor freed while
    /// the try fails wakes it.
    ///
    /// # Errors
    ///
    /// Every error of `accept` but a shortage of descriptors.
    pub async fn accept<T, F>(
        &mut self,
        listener: BorrowedFd<'_>,
        mut accept: impl FnMut() -> F,
    ) -> io::Result<(T, ConnectionDescriptor)>
    where
        F: Future<Output = io::Result<T>>,
    {
        let Self { budget, spare } = self;
        loop {
            let mut room = std::pin::pin!(budget.wait_for_room());
            let announced_before_the_try = room.as_mut().enable();
            let shortage = match accept().await {
                Err(error) if is_out_of_descriptors(&error) => error,
                accepted => {
                    spare.refill();
                    return accepted
                        .map(|connection| (connection, ConnectionDescriptor(Arc::clone(budget))));
                }
            };
            if announced_before_the_try
                || room.as_mut().enable()
                || budget.make_room_for_a_descriptor()
                || spare.refuse_waiting(listener)
            {
                continue;
            }
            tracing::warn!(
                %shortage,
                "no file descriptors available and node cache is empty; waiting for a descriptor to close"
            );
            room.await;
        }
    }
}

impl Spare {
    /// Any descriptor serves. An eventfd needs no path and no peer.
    fn open() -> Self {
        Self(
            eventfd(0, EventfdFlags::CLOEXEC)
                .inspect_err(|errno| {
                    tracing::warn!(
                        %errno,
                        "cannot allocate spare descriptor for EMFILE recovery; accept loops will wait on cache eviction"
                    );
                })
                .ok(),
        )
    }

    /// Opens the spare again where it was lost, after an accept found a
    /// descriptor, so the connection waiting for it is served first.
    fn refill(&mut self) {
        if self.0.is_none() {
            *self = Self::open();
        }
    }

    /// Whether the connection waiting at `listener` no longer waits for a
    /// descriptor: it was accepted into the room of the spare and shut down,
    /// or it is gone.
    fn refuse_waiting(&mut self, listener: BorrowedFd<'_>) -> bool {
        let Some(spare) = self.0.take() else {
            return false;
        };
        drop(spare);
        match accept_with(listener, SocketFlags::CLOEXEC) {
            Ok(refused) => {
                if let Err(errno) = shutdown(&refused, Shutdown::Both) {
                    tracing::warn!(
                        %errno,
                        "failed to shut down connection rejected due to descriptor exhaustion"
                    );
                }
                self.0 = Some(refused);
                true
            }
            Err(errno) => {
                *self = Self::open();
                !out_of_descriptors(errno)
            }
        }
    }
}

fn is_out_of_descriptors(error: &io::Error) -> bool {
    error
        .raw_os_error()
        .is_some_and(|raw| out_of_descriptors(Errno::from_raw_os_error(raw)))
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::os::fd::AsFd as _;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use voidport_proto::ops::handshake::RemovedNames;
    use voidport_test_host::TempDir;

    use super::*;
    use crate::data::descriptor_budget::tests::{entry, numbered_pin};

    fn listening(scratch: &TempDir) -> UnixListener {
        let listener = UnixListener::bind(scratch.join("listener.sock")).expect("binds");
        listener.set_nonblocking(true).expect("non-blocking");
        listener
    }

    fn shortage() -> io::Error {
        io::Error::from_raw_os_error(Errno::MFILE.raw_os_error())
    }

    /// The first `short` tries find no descriptor left, and every later one
    /// accepts.
    fn short_for(
        short: usize,
        tries: &AtomicUsize,
    ) -> impl FnMut() -> std::future::Ready<io::Result<()>> {
        move || {
            let outcome = if tries.fetch_add(1, Ordering::SeqCst) < short {
                Err(shortage())
            } else {
                Ok(())
            };
            std::future::ready(outcome)
        }
    }

    /// A room that lost its spare.
    fn without_spare(budget: &Arc<DescriptorBudget>) -> ConnectionRoom {
        ConnectionRoom {
            budget: Arc::clone(budget),
            spare: Spare(None),
        }
    }

    #[tokio::test]
    async fn an_accept_out_of_descriptors_evicts_a_node_slot_and_accepts_again() {
        let scratch = TempDir::new("accept-evicts");
        let budget = DescriptorBudget::new(8);
        drop(scratch.write("cached", b"x"));
        let pin = numbered_pin(&budget, entry(&scratch, "cached"), RemovedNames::Ignored);
        let listener = listening(&scratch);
        let tries = AtomicUsize::new(0);

        let mut room = ConnectionRoom::new(&budget);
        let accepted = room.accept(listener.as_fd(), short_for(1, &tries)).await;
        assert!(accepted.is_ok());
        assert_eq!(tries.load(Ordering::SeqCst), 2, "one more try, not a spin");
        assert!(pin.resident().is_none(), "the slot made the room");
    }

    #[tokio::test]
    async fn with_no_slot_left_the_waiting_connection_is_refused_and_the_next_one_awaited() {
        let scratch = TempDir::new("accept-refuses");
        let budget = DescriptorBudget::new(8);
        let listener = listening(&scratch);
        let mut waiting = UnixStream::connect(scratch.join("listener.sock")).expect("connects");
        let tries = AtomicUsize::new(0);

        let mut room = ConnectionRoom::new(&budget);
        let accepted = room.accept(listener.as_fd(), short_for(1, &tries)).await;
        assert!(accepted.is_ok());
        assert_eq!(tries.load(Ordering::SeqCst), 2);
        let mut read = [0u8; 1];
        assert_eq!(
            waiting.read(&mut read).expect("shut down, not reset"),
            0,
            "the peer is told at once"
        );
        assert!(
            room.spare.0.is_some(),
            "the refused connection keeps the room"
        );
    }

    #[tokio::test]
    async fn with_neither_a_slot_nor_a_spare_the_accept_waits_for_a_filed_slot() {
        let scratch = TempDir::new("accept-waits");
        let budget = DescriptorBudget::new(8);
        let listener = listening(&scratch);
        let tries = AtomicUsize::new(0);
        let mut room = without_spare(&budget);

        let mut accepting = std::pin::pin!(room.accept(listener.as_fd(), short_for(2, &tries)));
        assert!(
            crate::data::tests::pending(&mut accepting).await,
            "nothing makes room"
        );
        assert_eq!(
            tries.load(Ordering::SeqCst),
            1,
            "it waits instead of trying again"
        );

        drop(scratch.write("filed", b"x"));
        let pin = numbered_pin(&budget, entry(&scratch, "filed"), RemovedNames::Ignored);
        assert!(accepting.await.is_ok());
        assert_eq!(
            tries.load(Ordering::SeqCst),
            3,
            "woken by the slot, which the next shortage evicted"
        );
        assert!(pin.resident().is_none());
    }

    #[tokio::test]
    async fn a_room_announced_while_the_try_fails_wakes_the_accept_before_it_waits() {
        let scratch = TempDir::new("accept-announced");
        let budget = DescriptorBudget::new(8);
        let listener = listening(&scratch);
        let tries = AtomicUsize::new(0);
        let mut room = without_spare(&budget);
        let freed_while_failing = || {
            let outcome = if tries.fetch_add(1, Ordering::SeqCst) == 0 {
                budget.announce_room();
                Err(shortage())
            } else {
                Ok(())
            };
            std::future::ready(outcome)
        };

        let mut accepting = std::pin::pin!(room.accept(listener.as_fd(), freed_while_failing));
        assert!(
            !crate::data::tests::pending(&mut accepting).await,
            "the room freed while the try failed is not missed"
        );
        assert_eq!(
            tries.load(Ordering::SeqCst),
            2,
            "tried again at once instead of waiting"
        );
    }

    #[tokio::test]
    async fn with_neither_a_slot_nor_a_spare_a_closed_connection_wakes_the_accept() {
        let scratch = TempDir::new("accept-closed");
        let budget = DescriptorBudget::new(8);
        let listener = listening(&scratch);
        let tries = AtomicUsize::new(0);
        let served = ConnectionDescriptor(Arc::clone(&budget));
        let mut room = without_spare(&budget);
        {
            let mut accepting = std::pin::pin!(room.accept(listener.as_fd(), short_for(1, &tries)));
            assert!(
                crate::data::tests::pending(&mut accepting).await,
                "nothing makes room"
            );
            assert!(
                crate::data::tests::pending(&mut accepting).await,
                "it stays waiting without an event"
            );
            assert_eq!(tries.load(Ordering::SeqCst), 1, "no spin while it waits");

            drop(served);
            let ((), accepted) = accepting
                .await
                .expect("accepted once the other connection closed");
            drop(accepted);
        }
        assert_eq!(
            tries.load(Ordering::SeqCst),
            2,
            "woken by the closed connection"
        );
        assert!(room.spare.0.is_some(), "the accept opened the spare again");
    }
}
