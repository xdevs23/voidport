//! Every readdirplus entry the server sends counts a lookup on the server, which
//! the client balances with a `forget`. The kernel balances only the entries it
//! receives through `readdirplus`, so three cases owe a `forget`: an entry that
//! the reply of the kernel refuses because it is full, every entry of a plain
//! `readdir`, and every entry of a listing that ends in an errno. A lookup is
//! owed back only to the session that counted it, so each is given back stamped
//! with the generation of that session, and the entries of a session that has
//! ended went with it.
//!
//! A short batch is not the end of the directory. Only the exhausted bit of the
//! closing piece of a reply is.

use std::any::Any;

use rustix::io::Errno;
use voidport_fuse::{Attributes, FileType};
use voidport_memory::Reserved;

use crate::client::{Caller, Client, DirEntry, EntrySink, Origin};
use crate::fuse::attr::{dirent_kind, present_attributes};
use crate::mount::Privileged;

#[derive(Clone, Copy, Debug)]
pub struct DirectoryEntry<'a> {
    pub node_id: u64,
    pub name: &'a [u8],
    pub offset: u64,
    pub kind: FileType,
    pub attributes: &'a Attributes,
    pub generation: u64,
}

pub trait DirectorySink: Send + 'static {
    /// Returns `true` when the buffer refused the entry because it is full.
    fn offer(&mut self, entry: &DirectoryEntry<'_>) -> bool;

    /// False for plain `readdir`, whose entries the kernel does not account for.
    fn counts_lookups(&self) -> bool;
}

#[derive(Clone, Copy, Debug)]
pub struct DirectoryRead {
    pub node_id: u64,
    pub handle: u64,
    pub cookie: u64,
}

struct Offer<S> {
    sink: S,
    privileged: Privileged,
    /// The cookie after the last entry the sink took.
    cookie: u64,
    full: bool,
}

impl<S: DirectorySink> EntrySink for Offer<S> {
    fn offer(&mut self, entry: &DirEntry) -> bool {
        let attributes = present_attributes(&entry.entry.attr, self.privileged);
        let refused = self.sink.offer(&DirectoryEntry {
            node_id: entry.entry.node_id,
            name: &entry.name,
            offset: entry.next_cookie,
            kind: dirent_kind(entry.entry_type, entry.entry.attr.mode.get()),
            attributes: &attributes,
            generation: entry.entry.generation,
        });
        if refused {
            self.full = true;
        } else {
            self.cookie = entry.next_cookie;
        }
        refused
    }
}

/// The sink comes back with the outcome. An errno means the kernel must be
/// answered that errno, and the entries the sink took were given back.
///
/// # Panics
///
/// Panics where the page size of the machine does not fit a `u32`.
pub async fn read_directory<S: DirectorySink>(
    client: &Client,
    origin: Origin<'_>,
    read: DirectoryRead,
    privileged: Privileged,
    sink: S,
) -> (Option<S>, Result<(), Errno>) {
    let counts_lookups = sink.counts_lookups();
    let mut offer = Box::new(Offer {
        sink,
        privileged,
        cookie: read.cookie,
        full: false,
    });
    // A later request that ends in an errno answers the kernel that errno, so
    // what the sink took over the earlier requests is owed back too, each batch
    // to the session that answered it.
    let mut taken: Vec<Taken> = Vec::new();
    let page = u32::try_from(rustix::param::page_size()).expect("a page size fits a u32");
    let outcome = loop {
        let listing = client
            .readdirplus(origin, read.node_id, read.handle, offer.cookie, page, offer)
            .await;
        let any: Box<dyn Any> = listing.sink;
        offer = match any.downcast::<Offer<S>>() {
            Ok(offer) => offer,
            Err(_) => return (None, Err(Errno::IO)),
        };
        match listing.outcome {
            Ok(exhausted) => {
                // A batch that brought nothing and is not the end would be
                // asked again from the same cookie for ever; the server never
                // sends one, since a first entry too large is refused.
                let progressed = !listing.accepted.is_empty();
                if let Some(generation) = listing.generation {
                    client
                        .memory()
                        .obtain(|attempt| attempt.reserve(&mut taken, 1))
                        .await;
                    taken.push(Taken {
                        generation,
                        node_ids: listing.accepted,
                    });
                }
                if exhausted || offer.full || !progressed {
                    break Ok(());
                }
            }
            Err(error) => {
                forget_all(client, origin.caller, std::mem::take(&mut taken)).await;
                break Err(error);
            }
        }
    };
    // One lookup was counted per entry reply, including when two entries name
    // the same node, as hardlinks in one directory do.
    if outcome.is_ok() && !counts_lookups {
        forget_all(client, origin.caller, taken).await;
    }
    (Some(offer.sink), outcome)
}

struct Taken {
    generation: u64,
    node_ids: Reserved<u64>,
}

/// A batch answered by a session that has since ended owes nothing: its lookups
/// went with it.
async fn forget_all(client: &Client, caller: Caller, taken: Vec<Taken>) {
    for batch in taken {
        client
            .forget_each_on(caller, batch.generation, &batch.node_ids)
            .await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::io::AsyncWriteExt as _;
    use voidport_memory::Ask;
    use voidport_proto::ops::dir::ReaddirplusResponse;

    use super::*;
    use crate::client::{RefusingMemory, closing, entry, head, piece};
    use crate::fuse::tests::{mounted_with, next_request};

    /// Takes every entry and counts them.
    struct Counting(usize);

    impl DirectorySink for Counting {
        fn offer(&mut self, _entry: &DirectoryEntry<'_>) -> bool {
            self.0 += 1;
            false
        }

        fn counts_lookups(&self) -> bool {
            true
        }
    }

    #[tokio::test]
    async fn a_refused_record_of_a_taken_batch_parks_until_a_wake() {
        let mut refusals = RefusingMemory::of(Ask::of::<Taken>(1).expect("one batch"));
        let (client, mut server) =
            mounted_with("parked-listing", Arc::clone(&refusals.memory)).await;
        let listing = tokio::spawn({
            let client = Arc::clone(&client);
            async move {
                let read = DirectoryRead {
                    node_id: 1,
                    handle: 2,
                    cookie: 0,
                };
                let (sink, outcome) = read_directory(
                    &client,
                    Origin::default(),
                    read,
                    Privileged::Present,
                    Counting(0),
                )
                .await;
                (sink.map(|sink| sink.0), outcome)
            }
        });
        let request_id = next_request(&mut server).await;
        let mut answer = head(request_id, &ReaddirplusResponse);
        answer.extend(piece(&entry(5, b"name")));
        answer.extend(closing(0, true));
        server.write_all(&answer).await.expect("the answer");

        refusals.parked().await;
        refusals.lift();
        assert_eq!(listing.await.expect("joined"), (Some(1), Ok(())));
    }
}
