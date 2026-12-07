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
//!
//! The server resumes a listing from a 128-bit cursor and the kernel from the
//! 64-bit offset of an entry, so each open directory keeps the cursors its
//! listings handed out under the offsets the kernel was given for them
//! ([`DirCursors`]). A `seekdir` may go back to any offset a `telldir` gave
//! until `closedir` or a rewind, so the table lives as long as the open
//! directory and starts over when a listing starts from offset 0.

use std::any::Any;
use std::collections::HashMap;
use std::collections::hash_map::Entry as Slot;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rustix::io::Errno;
use voidport_fuse::{Attributes, FileType};
use voidport_memory::{Attempt, Memory, Refused, Reserved};
use voidport_proto::ops::dir::{DirCursor, DirEntryHeader};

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

    /// The bytes the kernel asked for that the entries offered so far left.
    fn remaining(&self) -> u32;
}

/// The cursors the listings of one open directory handed out since the last
/// listing from the start, under the offsets the kernel was given for them.
/// Offset 0 is the start of the listing and offset `k` the `k`-th distinct
/// cursor, so a cursor handed out again, as after a `seekdir`, keeps its
/// offset, and the table grows with the entries of the directory, not with
/// the times it is listed.
#[derive(Debug, Default)]
pub struct DirCursors {
    by_offset: Vec<DirCursor>,
    offsets: HashMap<DirCursor, u64>,
}

impl DirCursors {
    /// `None` for an offset no listing of this directory handed out.
    ///
    /// A listing from offset 0, as after `rewinddir`, frees the cursors of
    /// the listings before it: POSIX leaves an offset `telldir` gave before a
    /// rewind unspecified, and a long-lived descriptor that rewinds over a
    /// changing directory would otherwise keep every cursor it ever met.
    fn cursor_at(&mut self, offset: u64) -> Option<DirCursor> {
        match offset.checked_sub(1) {
            None => {
                *self = Self::default();
                Some(DirCursor::START)
            }
            Some(index) => self.by_offset.get(usize::try_from(index).ok()?).copied(),
        }
    }

    /// Room for `entries` cursors not handed out yet.
    fn reserve(&mut self, attempt: &Attempt<'_>, entries: usize) -> Result<(), Refused> {
        attempt.reserve(&mut self.by_offset, entries)?;
        attempt.reserve(&mut self.offsets, entries)
    }

    /// The offset of `cursor`, a new one where no listing handed it out
    /// before. `None` where a new offset needs more room than
    /// [`Self::reserve`] made, since nothing here allocates.
    fn offset_of(&mut self, cursor: DirCursor) -> Option<u64> {
        let full = self.by_offset.len() == self.by_offset.capacity()
            || self.offsets.len() == self.offsets.capacity();
        if full {
            return self.offsets.get(&cursor).copied();
        }
        let next = u64::try_from(self.by_offset.len() + 1).ok()?;
        match self.offsets.entry(cursor) {
            Slot::Occupied(given) => Some(*given.get()),
            Slot::Vacant(unmet) => {
                self.by_offset.push(cursor);
                Some(*unmet.insert(next))
            }
        }
    }
}

fn lock(cursors: &Mutex<DirCursors>) -> MutexGuard<'_, DirCursors> {
    cursors.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The cursor tables of the open directories of the mount, under their
/// handles: made at `opendir` and dropped at `releasedir`.
#[derive(Debug, Default)]
pub(crate) struct OpenDirectories {
    open: Mutex<HashMap<u64, Arc<Mutex<DirCursors>>>>,
}

impl OpenDirectories {
    /// A refusal of the room parks the call until the host has it.
    ///
    /// # Errors
    ///
    /// `EIO` where a directory the mount has open already has `handle`: the
    /// server handed it out twice. That directory keeps its table, and no
    /// release goes to the server, since the handle there is the one of that
    /// directory, which its own `releasedir` releases.
    pub(crate) async fn open(&self, memory: &Arc<Memory>, handle: u64) -> Result<(), Errno> {
        let cursors = Arc::new(Mutex::new(DirCursors::default()));
        let made = memory
            .obtain(|attempt| {
                let mut open = self.lock();
                attempt.reserve(&mut *open, 1)?;
                let at_handle = open.entry(handle).or_insert_with(|| Arc::clone(&cursors));
                Ok(Arc::ptr_eq(at_handle, &cursors))
            })
            .await;
        if made {
            Ok(())
        } else {
            tracing::error!(
                handle,
                "the server handed out the handle of an open directory again"
            );
            Err(Errno::IO)
        }
    }

    #[must_use]
    pub(crate) fn cursors(&self, handle: u64) -> Option<Arc<Mutex<DirCursors>>> {
        self.lock().get(&handle).map(Arc::clone)
    }

    pub(crate) fn close(&self, handle: u64) {
        let closed = self.lock().remove(&handle);
        drop(closed);
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<u64, Arc<Mutex<DirCursors>>>> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Clone, Debug)]
pub struct DirectoryRead {
    pub node_id: u64,
    pub handle: u64,
    /// The offset of the kernel the listing resumes at.
    pub offset: u64,
    pub cursors: Arc<Mutex<DirCursors>>,
}

struct Offer<S> {
    sink: S,
    privileged: Privileged,
    cursors: Arc<Mutex<DirCursors>>,
    /// The cursor after the last entry the sink took.
    cursor: DirCursor,
    full: bool,
    /// An entry handed back the cursor it was listed from, or the start: the
    /// server made no progress, and the listing ends with `EIO`.
    stalled: bool,
}

impl<S: DirectorySink> EntrySink for Offer<S> {
    fn offer(&mut self, entry: &DirEntry) -> bool {
        if entry.next_cookie == self.cursor || entry.next_cookie.is_start() {
            self.stalled = true;
            return true;
        }
        let Some(offset) = lock(&self.cursors).offset_of(entry.next_cookie) else {
            self.full = true;
            return true;
        };
        let attributes = present_attributes(&entry.entry.attr, self.privileged);
        let refused = self.sink.offer(&DirectoryEntry {
            node_id: entry.entry.node_id,
            name: &entry.name,
            offset,
            kind: dirent_kind(entry.entry_type, entry.entry.attr.mode.get()),
            attributes: &attributes,
            generation: entry.entry.generation,
        });
        if refused {
            self.full = true;
        } else {
            self.cursor = entry.next_cookie;
        }
        refused
    }
}

/// The sink comes back with the outcome. An errno means the kernel must be
/// answered that errno, and the entries the sink took were given back. An
/// offset no listing of the directory handed out lists nothing, as a seek
/// past the end does.
///
/// Each request asks the server for the bytes the kernel has left, and makes
/// room in the table first for as many entries as the server can send for
/// them: each is at least a [`DirEntryHeader`] long.
pub async fn read_directory<S: DirectorySink>(
    client: &Client,
    origin: Origin<'_>,
    read: DirectoryRead,
    privileged: Privileged,
    sink: S,
) -> (Option<S>, Result<(), Errno>) {
    let counts_lookups = sink.counts_lookups();
    let Some(cursor) = lock(&read.cursors).cursor_at(read.offset) else {
        return (Some(sink), Ok(()));
    };
    let mut offer = Box::new(Offer {
        sink,
        privileged,
        cursors: Arc::clone(&read.cursors),
        cursor,
        full: false,
        stalled: false,
    });
    // A later request that ends in an errno answers the kernel that errno, so
    // what the sink took over the earlier requests is owed back too, each batch
    // to the session that answered it.
    let mut taken: Vec<Taken> = Vec::new();
    let mut took_any = false;
    let outcome = loop {
        let size = offer.sink.remaining();
        if size == 0 {
            break Ok(());
        }
        let entries = size as usize / size_of::<DirEntryHeader>();
        client
            .memory()
            .obtain(|attempt| lock(&read.cursors).reserve(attempt, entries))
            .await;
        let listing = client
            .readdirplus(origin, read.node_id, read.handle, offer.cursor, size, offer)
            .await;
        let any: Box<dyn Any> = listing.sink;
        offer = match any.downcast::<Offer<S>>() {
            Ok(offer) => offer,
            Err(_) => return (None, Err(Errno::IO)),
        };
        match listing.outcome {
            Ok(exhausted) => {
                // A batch that brought nothing and is not the end would be
                // asked again from the same cursor for ever; the server never
                // sends one, since a first entry too large is refused.
                let progressed = !listing.accepted.is_empty();
                took_any |= progressed;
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
                if offer.stalled {
                    forget_all(client, origin.caller, std::mem::take(&mut taken)).await;
                    break Err(Errno::IO);
                }
                if exhausted || offer.full || !progressed {
                    break Ok(());
                }
            }
            // The next entry needs more than the kernel has left, which ends
            // this reply after the entries it has.
            Err(Errno::OVERFLOW) if took_any => break Ok(()),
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

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use voidport_linux_limits::LIMITS;
    use voidport_proto::attr::EntryOut;
    use voidport_proto::frame::{FRAME_HEADER_LEN, Frame, Parsed};
    use voidport_proto::length::wire_len;
    use voidport_proto::opcode::Opcode;
    use voidport_proto::ops::dir::{
        DirEntryWriter, EntryType, ReaddirplusRequest, ReaddirplusResponse,
    };
    use zerocopy::FromZeros as _;
    use zerocopy::byteorder::little_endian::U64;

    use super::*;
    use crate::client::tests::{RefusingMemory, closing, entry, head, piece};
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

        fn remaining(&self) -> u32 {
            4096
        }
    }

    /// Takes entries while `room` lasts, each costing `cost` of it, and
    /// records the name and the offset of each.
    struct Recording {
        room: u32,
        cost: u32,
        taken: Vec<(Vec<u8>, u64)>,
    }

    impl Recording {
        fn with_room(room: u32, cost: u32) -> Self {
            Self {
                room,
                cost,
                taken: Vec::new(),
            }
        }
    }

    impl DirectorySink for Recording {
        fn offer(&mut self, entry: &DirectoryEntry<'_>) -> bool {
            let Some(left) = self.room.checked_sub(self.cost) else {
                return true;
            };
            self.room = left;
            self.taken.push((entry.name.to_vec(), entry.offset));
            false
        }

        fn counts_lookups(&self) -> bool {
            true
        }

        fn remaining(&self) -> u32 {
            self.room
        }
    }

    fn cursor(first: u64, second: u64) -> DirCursor {
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&first.to_le_bytes());
        bytes[8..].copy_from_slice(&second.to_le_bytes());
        DirCursor::from_bytes(bytes)
    }

    fn listed(node_id: u64, name: &[u8], next: DirCursor) -> Vec<u8> {
        let mut out = EntryOut::new_zeroed();
        out.node_id = U64::new(node_id);
        let header = DirEntryHeader::new(
            out,
            next,
            EntryType::Regular,
            wire_len(name.len()).expect("a short name"),
        );
        let mut buffer = [0u8; 512];
        let mut writer = DirEntryWriter::new(&mut buffer);
        writer.push(&header, name).expect("fits");
        let len = writer.written();
        buffer[..len].to_vec()
    }

    async fn next_frame(server: &mut tokio::net::UnixStream) -> Vec<u8> {
        let mut bytes = vec![0u8; FRAME_HEADER_LEN];
        let filled = server.read_exact(&mut bytes).await.expect("a request");
        assert_eq!(filled, FRAME_HEADER_LEN);
        loop {
            let needed = match Frame::parse_prefix(&bytes, &LIMITS).expect("a frame") {
                Parsed::Frame(_) => return bytes,
                Parsed::Need(needed) => needed,
            };
            let have = bytes.len();
            bytes.resize(needed, 0);
            let filled = server
                .read_exact(&mut bytes[have..])
                .await
                .expect("the rest of the request");
            assert_eq!(filled, needed - have);
        }
    }

    /// The next listing request of the mount: its id, the cursor it resumes
    /// from and the bytes it asks for. The forgets a failed listing sends
    /// before it are passed over.
    async fn next_listing(server: &mut tokio::net::UnixStream) -> (u64, DirCursor, u32) {
        loop {
            let bytes = next_frame(server).await;
            let frame = Frame::parse(&bytes, &LIMITS).expect("a whole frame");
            if !matches!(frame.opcode(), Ok(Opcode::Readdirplus)) {
                continue;
            }
            let request = frame
                .request::<ReaddirplusRequest>()
                .expect("a listing request");
            let body = request.body();
            return (frame.request_id(), body.cookie, body.size.get());
        }
    }

    fn named(taken: &[(&str, u64)]) -> Vec<(Vec<u8>, u64)> {
        taken
            .iter()
            .map(|(name, offset)| (name.as_bytes().to_vec(), *offset))
            .collect()
    }

    async fn answer(
        server: &mut tokio::net::UnixStream,
        request_id: u64,
        entries: &[Vec<u8>],
        exhausted: bool,
    ) {
        let mut answer = head(request_id, &ReaddirplusResponse);
        for listed in entries {
            answer.extend(piece(listed));
        }
        answer.extend(closing(0, exhausted));
        server.write_all(&answer).await.expect("the answer");
    }

    fn read_at(offset: u64, cursors: &Arc<Mutex<DirCursors>>) -> DirectoryRead {
        DirectoryRead {
            node_id: 1,
            handle: 2,
            offset,
            cursors: Arc::clone(cursors),
        }
    }

    /// The record of a batch is made once its answer is read, which the
    /// client does only once the test yields after writing it.
    #[test]
    fn a_refused_record_of_a_taken_batch_parks_until_a_wake() {
        voidport_test_host::alone_on_a_runtime(async || {
            let refusals = RefusingMemory::first_growth_of_vec::<Taken>();
            let (client, mut server) =
                mounted_with("parked-listing", Arc::clone(&refusals.memory)).await;
            let cursors = Arc::new(Mutex::new(DirCursors::default()));
            let listing = tokio::spawn({
                let client = Arc::clone(&client);
                async move {
                    let (sink, outcome) = read_directory(
                        &client,
                        Origin::default(),
                        read_at(0, &cursors),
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

            refusals.refuse();
            let parked = refusals.until_parked().await;
            refusals.lift();
            assert_eq!(parked, 1, "the record parks");
            assert_eq!(listing.await.expect("joined"), (Some(1), Ok(())));
        });
    }

    /// The cursors fall from one entry to the next and use the high bits, as
    /// the hashed positions of a host directory do; the kernel still sees one
    /// offset per entry, counting up, and a seek back to one of them resumes
    /// from the cursor it stands for.
    #[tokio::test]
    async fn opaque_cursors_list_in_order_and_resume_from_an_earlier_offset() {
        let (client, mut server) = mounted_with("opaque-cursors", Memory::host()).await;
        let cursors = Arc::new(Mutex::new(DirCursors::default()));
        let (high, low, last) = (
            cursor(u64::MAX - 7, 1 << 63),
            cursor(3, 0x8000_0000_0000_0001),
            cursor(1, 1),
        );
        let fetch_from = |offset: u64| {
            let client = Arc::clone(&client);
            let read = read_at(offset, &cursors);
            tokio::spawn(async move {
                let (sink, outcome) = read_directory(
                    &client,
                    Origin::default(),
                    read,
                    Privileged::Present,
                    Recording::with_room(4096, 1),
                )
                .await;
                (sink.map(|sink| sink.taken), outcome)
            })
        };

        let whole = fetch_from(0);
        let (request_id, from, _) = next_listing(&mut server).await;
        assert_eq!(from, DirCursor::START);
        answer(
            &mut server,
            request_id,
            &[listed(5, b"a", high), listed(6, b"b", low)],
            false,
        )
        .await;
        let (request_id, from, _) = next_listing(&mut server).await;
        assert_eq!(from, low, "the next request resumes after the last entry");
        answer(&mut server, request_id, &[listed(7, b"c", last)], true).await;
        assert_eq!(
            whole.await.expect("joined"),
            (Some(named(&[("a", 1), ("b", 2), ("c", 3)])), Ok(()))
        );

        let resumed = fetch_from(1);
        let (request_id, from, _) = next_listing(&mut server).await;
        assert_eq!(from, high, "offset 1 stands for the cursor after `a`");
        answer(
            &mut server,
            request_id,
            &[listed(6, b"b", low), listed(7, b"c", last)],
            true,
        )
        .await;
        assert_eq!(
            resumed.await.expect("joined"),
            (Some(named(&[("b", 2), ("c", 3)])), Ok(())),
            "a cursor handed out again keeps its offset"
        );

        assert_eq!(
            fetch_from(9).await.expect("joined"),
            (Some(Vec::new()), Ok(())),
            "an offset never handed out lists nothing and asks the server nothing"
        );
    }

    #[tokio::test]
    async fn each_request_asks_for_the_bytes_the_kernel_has_left() {
        let (client, mut server) = mounted_with("listing-size", Memory::host()).await;
        let cursors = Arc::new(Mutex::new(DirCursors::default()));
        let listing = tokio::spawn({
            let client = Arc::clone(&client);
            let read = read_at(0, &cursors);
            async move {
                let (sink, outcome) = read_directory(
                    &client,
                    Origin::default(),
                    read,
                    Privileged::Present,
                    Recording::with_room(777, 100),
                )
                .await;
                (sink.map(|sink| sink.taken.len()), outcome)
            }
        });
        let (request_id, _, size) = next_listing(&mut server).await;
        assert_eq!(size, 777, "the first request asks for all the kernel asked");
        answer(
            &mut server,
            request_id,
            &[listed(5, b"a", cursor(1, 0)), listed(6, b"b", cursor(2, 0))],
            false,
        )
        .await;
        let (request_id, _, size) = next_listing(&mut server).await;
        assert_eq!(size, 577, "the next one asks for what two entries left");
        answer(
            &mut server,
            request_id,
            &[listed(7, b"c", cursor(3, 0))],
            true,
        )
        .await;
        assert_eq!(listing.await.expect("joined"), (Some(3), Ok(())));
    }

    #[tokio::test]
    async fn an_entry_that_hands_back_the_cursor_it_was_listed_from_fails_the_listing() {
        let (client, mut server) = mounted_with("stalled-cursors", Memory::host()).await;
        let cursors = Arc::new(Mutex::new(DirCursors::default()));
        for stalled in [cursor(1, 0), DirCursor::START] {
            let listing = tokio::spawn({
                let client = Arc::clone(&client);
                let read = read_at(0, &cursors);
                async move {
                    read_directory(
                        &client,
                        Origin::default(),
                        read,
                        Privileged::Present,
                        Recording::with_room(4096, 1),
                    )
                    .await
                    .1
                }
            });
            let (request_id, _, _) = next_listing(&mut server).await;
            answer(
                &mut server,
                request_id,
                &[listed(5, b"a", cursor(1, 0)), listed(6, b"b", stalled)],
                false,
            )
            .await;
            assert_eq!(
                listing.await.expect("joined"),
                Err(Errno::IO),
                "{stalled:?}"
            );
        }
    }

    #[test]
    fn a_table_hands_out_each_cursor_one_offset_within_the_room_made() {
        let memory = Memory::host();
        let mut table = DirCursors::default();
        assert_eq!(table.cursor_at(0), Some(DirCursor::START));
        assert_eq!(table.cursor_at(1), None);
        assert_eq!(table.offset_of(cursor(1, 0)), None, "no room was made");
        memory
            .optional(|attempt| table.reserve(attempt, 2))
            .expect("the room");
        assert_eq!(table.offset_of(cursor(9, 9)), Some(1));
        assert_eq!(table.offset_of(cursor(1, 0)), Some(2));
        assert_eq!(table.offset_of(cursor(9, 9)), Some(1), "handed out again");
        assert_eq!(table.cursor_at(2), Some(cursor(1, 0)));
        assert_eq!(table.cursor_at(u64::MAX), None);
    }

    #[test]
    fn a_listing_from_offset_zero_frees_the_cursors_of_the_listings_before() {
        let memory = Memory::host();
        let mut table = DirCursors::default();
        memory
            .optional(|attempt| table.reserve(attempt, 2))
            .expect("the room");
        assert_eq!(table.offset_of(cursor(9, 9)), Some(1));
        assert_eq!(table.offset_of(cursor(1, 0)), Some(2));

        assert_eq!(table.cursor_at(0), Some(DirCursor::START));
        assert_eq!(
            table.cursor_at(2),
            None,
            "an offset from before the rewind names no cursor"
        );
        assert_eq!(
            (table.by_offset.capacity(), table.offsets.capacity()),
            (0, 0),
            "the memory of the cursors is freed"
        );
        memory
            .optional(|attempt| table.reserve(attempt, 1))
            .expect("the room");
        assert_eq!(
            table.offset_of(cursor(1, 0)),
            Some(1),
            "the offsets count from the first again"
        );
    }

    #[tokio::test]
    async fn a_handle_handed_out_twice_is_refused_and_the_open_directory_keeps_its_table() {
        let memory = Memory::host();
        let directories = OpenDirectories::default();
        assert_eq!(directories.open(&memory, 7).await, Ok(()));
        let first = directories
            .cursors(7)
            .expect("the table of the open directory");
        assert_eq!(directories.open(&memory, 7).await, Err(Errno::IO));
        assert!(
            Arc::ptr_eq(
                &first,
                &directories.cursors(7).expect("the directory is still open")
            ),
            "the open directory keeps its table"
        );
    }
}
