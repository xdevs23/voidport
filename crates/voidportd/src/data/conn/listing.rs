use std::mem::{MaybeUninit, offset_of};
use std::os::fd::BorrowedFd;
use std::sync::Arc;

use linux_raw_sys::general::{NAME_MAX, linux_dirent64};
use rustix::fs::{RawDir, SeekFrom};
use rustix::io::Errno;
use voidport_linux_limits::LIMITS;
use voidport_memory::{Buffer, Memory, Reserved};
use voidport_proto::frame::Frame;
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::dir::{DirEntryHeader, ReaddirplusRequest, ReaddirplusResponse};
use voidport_rules::Name;

use super::super::node::NodeRoom;
use super::super::ops;
use super::super::ops::dir::{Admit, Listing, ListingPosition, entry_len};
use super::super::session::Session;
use super::super::wire::{Ended, ReplyBuffer, Unbuilt};
use super::{Connection, Counted, Replies};

/// The room `getdents` reads host entries into: one entry with the longest
/// name the host gives, which it needs to make progress. A reply reads the
/// host directory a call after the other, as far as its entries go.
const DIRENTS_LEN: usize = (offset_of!(linux_dirent64, d_name) + NAME_MAX as usize + 1)
    .next_multiple_of(align_of::<linux_dirent64>())
    + align_of::<linux_dirent64>()
    - 1;

/// The size the request asks for is the sum of entry bytes the reply will not
/// exceed. An entry that is still there is admitted only when it fits in what
/// the reply has left, so an entry that does not fit is never counted: a first
/// one fails the listing with `EOVERFLOW`, and a later one ends the reply. An
/// entry that is part of the reply counts as a lookup and is still counted when
/// a later one fails.
///
/// A listing counts lookups on the server, so once it has started it runs to
/// its end whether or not the connection stops, and the session stores its whole
/// reply: a client that loses the connection takes that reply instead of
/// listing again and counting every entry twice. The reply is made before the
/// first entry is admitted, with room for its head, its closing and the
/// longest first entry, and grows by what each later entry takes before that
/// entry is admitted, so a request asking for more than the directory has
/// costs what the directory has. An admission that unwinds once an entry may
/// have been counted ends the session, so the session never shows the listing
/// as not started after it counted entries. The sink is taken only once the
/// reply is whole, so the connection sends its other replies while the listing
/// runs on its thread.
///
/// Until its first admission a listing has counted nothing, so the wait for its
/// buffers and for the place of its first node ends when the connection closes.
/// The listing then never started. Once an entry is in the reply, a place for
/// the next one or room for it that the host refuses ends the reply, as an
/// entry that does not fit does.
pub(super) async fn list<P: Replies>(
    connection: Arc<Connection<P>>,
    bytes: Buffer,
    named: Result<Listing, Errno>,
    waiting: Counted,
) {
    let (request_id, size) = {
        let Ok(frame) = Frame::parse(&bytes, &LIMITS) else {
            return connection.stop();
        };
        match frame.request::<ReaddirplusRequest>() {
            Ok(request) => (frame.request_id(), request.body().size.get()),
            Err(error) => return connection.poison(&error),
        }
    };
    let listing = match named {
        Ok(listing) => listing,
        Err(errno) => {
            drop(waiting);
            return refuse_listing(&connection, request_id, errno).await;
        }
    };
    let memory = Arc::clone(connection.plane.memory());
    let first = connection.unless_stopped(memory.reserved(first_reply_len(size)));
    let Ok(reply_bytes) = first.await else {
        return;
    };
    let reply = match ReplyBuffer::start::<ReaddirplusResponse>(reply_bytes, request_id) {
        Ok(reply) => reply,
        Err(error) => return unbuilt(&connection, &error),
    };
    let mut dirents = if listing.reads_host() && listing.resumes_at().host_offset().is_some() {
        let Ok(dirents) = connection
            .unless_stopped(memory.reserved(DIRENTS_LEN))
            .await
        else {
            return;
        };
        dirents
    } else {
        Reserved::default()
    };
    let Ok(nodes) = connection.node_room().await else {
        return;
    };
    // Once the request is read, a listing runs to its end. The pool thread it
    // needs is waited for whether or not the connection stops meanwhile.
    let thread = connection.plane.pool().acquire().await;
    drop(waiting);
    let Ok(mut thread) = thread else {
        return;
    };
    let session = Arc::clone(&connection.session);
    let room = size as usize;
    let Ok(built) = thread
        .run(move || {
            let filling = Filling {
                reply,
                listing: &listing,
                session: &session,
                memory: &memory,
                room,
                nodes,
            };
            filling.fill(dirents.spare_capacity_mut())
        })
        .await
    else {
        tracing::error!("a directory listing failed");
        return connection.unkept();
    };
    drop(thread);
    match built {
        Ok(reply) => {
            let reply = connection.keep_built(request_id, reply);
            connection.answer(request_id, &reply).await;
        }
        Err(error) => unbuilt(&connection, &error),
    }
}

async fn refuse_listing<P: Replies>(connection: &Connection<P>, request_id: u64, errno: Errno) {
    match ops::error_reply(request_id, Opcode::Readdirplus, errno) {
        Ok(reply) => {
            connection.keep_reply(request_id, &reply).await;
            connection.answer(request_id, &reply).await;
        }
        Err(error) => connection.poison(&error),
    }
}

fn unbuilt<P: Replies>(connection: &Connection<P>, error: &Unbuilt) {
    tracing::error!(%error, "a directory listing reply could not be built");
    connection.unkept();
}

/// The room a reply is made with: its head, its closing, and the longest
/// entry the request has room for. The first entry then never waits for
/// memory on the pool thread, where a refusal before any entry would fail the
/// listing.
fn first_reply_len(size: u32) -> usize {
    let longest = size_of::<DirEntryHeader>() + LIMITS.name_max as usize;
    ReplyBuffer::len_without_pieces::<ReaddirplusResponse>()
        + ReplyBuffer::piece_len(longest.min(size as usize))
}

/// A reply being filled, with what it has room for.
struct Filling<'a> {
    reply: ReplyBuffer,
    listing: &'a Listing,
    session: &'a Session,
    /// The reply grows through it as entries are offered.
    memory: &'a Arc<Memory>,
    /// The bytes of entries the request asked for that the reply has left.
    room: usize,
    /// It has a place whenever an entry is admitted: the first is reserved
    /// before the thread, and each later one before the next entry is
    /// offered.
    nodes: NodeRoom,
}

/// What a reply did with an entry offered to it.
enum Offered {
    /// The entry is in the reply, or skipped, and the next one may follow.
    Next,
    Ended(Ended),
}

impl Filling<'_> {
    /// The host entries from the position the cursor names, then the rule
    /// children. The host directory is open only while its entries are read.
    fn fill(mut self, dirents: &mut [MaybeUninit<u8>]) -> Result<Buffer, Unbuilt> {
        let ended = self.list(dirents)?;
        self.reply.close(ended)
    }

    fn list(&mut self, dirents: &mut [MaybeUninit<u8>]) -> Result<Ended, Unbuilt> {
        if let Some(offset) = self.listing.resumes_at().host_offset()
            && let Some(ended) = self.list_host_directory(offset, dirents)?
        {
            return Ok(ended);
        }
        self.list_rule_children()
    }

    /// The host entries from `offset` on ([`Self::list_host_entries`]), read
    /// through a descriptor opened for this reply and closed before it
    /// returns. `None` where the directory has no host entries left to list.
    fn list_host_directory(
        &mut self,
        offset: u64,
        dirents: &mut [MaybeUninit<u8>],
    ) -> Result<Option<Ended>, Unbuilt> {
        let directory = match self.listing.open_host_directory(self.session) {
            Ok(Some(directory)) => directory,
            Ok(None) => return Ok(None),
            Err(errno) => return Ok(Some(Ended::Failed(errno))),
        };
        self.list_host_entries(directory.readable(), offset, dirents)
    }

    /// The host entries from `offset` on that the rules leave to the host, in
    /// the order of the host directory, each resuming the listing at its own
    /// `d_off`. `None` once the host directory is read to its end. `.` and
    /// `..` are skipped: the client kernel synthesizes them. A directory
    /// removed from the host has no entries, and `getdents` fails it with
    /// `ENOENT`. A directory the server could not finish reading otherwise
    /// fails the reply, because ending it there would report a short listing
    /// as the whole truth.
    fn list_host_entries(
        &mut self,
        directory: BorrowedFd<'_>,
        offset: u64,
        dirents: &mut [MaybeUninit<u8>],
    ) -> Result<Option<Ended>, Unbuilt> {
        if let Err(errno) = rustix::fs::seek(directory, SeekFrom::Start(offset)) {
            return Ok(Some(Ended::Failed(errno)));
        }
        let mut entries = RawDir::new(directory, dirents);
        while let Some(read) = entries.next() {
            let entry = match read {
                Ok(entry) => entry,
                Err(Errno::NOENT) => break,
                Err(errno) => return Ok(Some(Ended::Failed(errno))),
            };
            let raw = entry.file_name().to_bytes();
            if raw == b"." || raw == b".." {
                continue;
            }
            let Ok(name) = Name::new(raw) else {
                continue;
            };
            if self.listing.lists_from_rules(&name) {
                continue;
            }
            let next = ListingPosition::Host(entry.next_entry_cookie());
            if let Offered::Ended(ended) = self.offer(&name, next)? {
                return Ok(Some(ended));
            }
        }
        Ok(None)
    }

    /// The rule children the cursor is not past yet, each resuming the
    /// listing after its own id.
    fn list_rule_children(&mut self) -> Result<Ended, Unbuilt> {
        let listing = self.listing;
        for child in listing.rule_children_left() {
            let next = ListingPosition::RuleChildren(child.id());
            if let Offered::Ended(ended) = self.offer(child.name(), next)? {
                return Ok(ended);
            }
        }
        Ok(Ended::Exhausted)
    }

    /// The reply ends where it can take no further entry: after the entries
    /// it has, or with `errno` where it has none.
    fn ended_short(&self, errno: Errno) -> Ended {
        if self.reply.has_pieces() {
            Ended::Cut
        } else {
            Ended::Failed(errno)
        }
    }

    /// The reply grows by what the entry of `name` takes of the room left
    /// before the entry is admitted, so a counted entry always has its place.
    /// An entry longer than the room left writes nothing: it is admitted only
    /// to learn whether it is still there.
    fn offer(&mut self, name: &Name, next: ListingPosition) -> Result<Offered, Unbuilt> {
        if self.nodes.is_spent() && !self.session.widen_node_room(&mut self.nodes) {
            return Ok(Offered::Ended(Ended::Cut));
        }
        let written = entry_len(name).min(self.room);
        if self
            .memory
            .optional(|attempt| self.reply.make_room(attempt, written))
            .is_none()
        {
            return Ok(Offered::Ended(self.ended_short(Errno::NOMEM)));
        }
        let mut piece = self.reply.next_piece()?;
        let admitted = self.listing.admit(
            self.session,
            name,
            next.encode(),
            piece.room(),
            self.room,
            &mut self.nodes,
        );
        let ended = match admitted {
            Ok(Admit::Entry(entry)) => {
                piece.commit(entry.len)?;
                self.room -= entry.len;
                return Ok(Offered::Next);
            }
            Ok(Admit::Gone) => return Ok(Offered::Next),
            Ok(Admit::Unfit) => self.ended_short(Errno::OVERFLOW),
            Err(errno) => Ended::Failed(errno),
        };
        Ok(Offered::Ended(ended))
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::harness::{Plane, alone_refusing, socket_transports};
    use super::*;
    use crate::data::node::NodeKey;
    use crate::tests::ALLOC;
    use std::sync::atomic::Ordering;

    use rustix::fs::OFlags;
    use voidport_proto::frame::FrameWriter;
    use voidport_proto::piece::{self, Closing, PIECE_LEN_LEN};
    use voidport_test_alloc::{Allocations, LARGE, TableGrowth};
    use voidport_test_server::wire::{DirCursor, DirEntry, ROOT};

    /// The host refuses every buffer of more than this many bytes.
    const GROWTH_LIMIT: usize = LARGE;

    #[test]
    fn a_reply_grows_by_each_piece_and_always_keeps_the_room_to_close() {
        let memory = Memory::host();
        let head = FrameWriter::response_len::<ReaddirplusResponse>(0);
        let without_pieces = ReplyBuffer::len_without_pieces::<ReaddirplusResponse>();
        let entry = [7u8; 24];
        let closing = Closing::done(true).encode().len();
        let start = |len, request_id| {
            let bytes = memory
                .optional(|attempt| attempt.reserved::<u8>(len))
                .expect("the host gives the room");
            ReplyBuffer::start::<ReaddirplusResponse>(bytes, request_id)
        };

        assert!(
            start(without_pieces - 1, 1).is_err(),
            "no room to close the reply"
        );
        let mut reply = start(without_pieces, 2).expect("room to close the reply");
        assert!(
            reply.next_piece().is_err(),
            "no room for a piece before it is made"
        );
        memory
            .optional(|attempt| reply.make_room(attempt, entry.len()))
            .expect("the host gives the room for the entry");
        let mut next = reply.next_piece().expect("room for the entry");
        let room = next.room().len();
        assert!(room >= entry.len(), "{room}");
        assert!(
            next.commit(room + 1).is_err(),
            "a piece never takes the room of the closing piece"
        );
        let mut next = reply.next_piece().expect("room for the entry");
        next.room()[..entry.len()].copy_from_slice(&entry);
        next.commit(entry.len()).expect("the entry fits");
        let refusal = ALLOC.refusal();
        refusal.refuse(&[Allocations::BytesOver(GROWTH_LIMIT)]);
        let grown = memory
            .optional(|attempt| reply.make_room(attempt, 2 * GROWTH_LIMIT))
            .is_some();
        refusal.lift();
        assert!(!grown, "the host refuses the growth");
        assert_eq!(refusal.refused(), 1, "the growth is asked of the host once");

        let built = reply
            .close(Ended::Exhausted)
            .expect("the closing piece has its room");
        let whole = head + PIECE_LEN_LEN + entry.len() + closing;
        assert_eq!(built.len(), whole);
        assert_eq!(
            built[head..head + PIECE_LEN_LEN],
            piece::length(entry.len()).expect("a length")
        );
        assert_eq!(built[head + PIECE_LEN_LEN..whole - closing], entry);
        assert_eq!(
            built[whole - closing..],
            Closing::done(true).encode(),
            "the refused growth left the reply as it was"
        );

        let refused = start(without_pieces, 4)
            .expect("room to close the reply")
            .close(Ended::Failed(Errno::OVERFLOW))
            .expect("the error reply has its room");
        assert_eq!(
            refused[..],
            ops::error_reply(4, Opcode::Readdirplus, Errno::OVERFLOW).expect("an error reply")[..],
            "a listing that fails before its first entry is the error reply alone"
        );
    }

    /// A client may ask for the largest size whatever the directory holds,
    /// so the reply takes memory by the entries it lists, never by the size.
    #[test]
    fn a_listing_asking_for_the_largest_size_takes_the_memory_of_its_entries_alone() {
        alone_refusing(async |refusal| {
            let plane = Plane::start("conn-listing-largest-size");
            let names: Vec<String> = (0..4).map(|at| format!("file-{at}")).collect();
            for name in &names {
                drop(plane.file(name, b""));
            }
            let transport = socket_transports().next().expect("a transport");
            let (mut guest, socket_writes, serving) = plane.serve_counted(transport);
            drop(socket_writes);
            refusal.refuse(&[Allocations::BytesOver(GROWTH_LIMIT)]);
            let ran = tokio::task::spawn_blocking(move || {
                guest
                    .hello("plain", "/tree")
                    .and_then(|_| guest.open(ROOT, OFlags::RDONLY))
                    .and_then(|handle| {
                        guest.readdirplus_page(ROOT, handle, DirCursor::START, u32::MAX)
                    })
            })
            .await;
            let served = serving.await;
            refusal.lift();

            let (listed, exhausted) = ran
                .expect("the client ran")
                .expect("the session opens and the directory lists");
            served.expect("the connection ended");
            let mut listed: Vec<String> = listed.iter().map(DirEntry::name).collect();
            listed.sort();
            assert_eq!(listed, names);
            assert!(exhausted, "one reply holds the whole directory");
            assert_eq!(refusal.refused(), 0, "no buffer passed the limit");
        });
    }

    /// The listing takes a place for each node one after the other, so the
    /// index of the nodes grows through every size of table, the first one of
    /// [`LARGE`] bytes included, which the host refuses. The directory has
    /// half as many files again as the index holds before that table, and
    /// each page has room for all of them.
    #[test]
    fn a_listing_whose_next_place_is_refused_ends_after_the_entries_it_has() {
        alone_refusing(async |refusal| {
            let index_growth =
                TableGrowth::first_reaching::<(NodeKey, u64)>(LARGE).expect("a table that size");
            let plane = Plane::start("conn-listing-refused");
            let files = index_growth.entries_before * 3 / 2;
            let names: Vec<String> = (0..files).map(|at| format!("file-{at:04}")).collect();
            for name in &names {
                drop(plane.file(name, b""));
            }
            let transport = socket_transports().next().expect("a transport");
            let (mut guest, socket_writes, serving) = plane.serve_counted(transport);
            drop(socket_writes);
            let (mut guest, handle) = tokio::task::spawn_blocking(move || {
                assert!(guest.hello("plain", "/tree").is_ok(), "the session opens");
                let handle = guest
                    .open(ROOT, OFlags::RDONLY)
                    .expect("the directory opens");
                (guest, handle)
            })
            .await
            .expect("the client ran");
            refusal.refuse(&[index_growth.table]);
            let cutting = tokio::task::spawn_blocking(move || {
                let cut = guest.readdirplus_page(ROOT, handle, DirCursor::START, u32::MAX);
                (guest, cut)
            })
            .await;
            refusal.lift();
            let (mut guest, cut) = cutting.expect("the client ran");
            let cut = cut.expect("the directory lists");
            let cookie = cut.0.last().expect("an entry is sent").next_cookie;
            let rest = tokio::task::spawn_blocking(move || {
                guest
                    .readdirplus_page(ROOT, handle, cookie, u32::MAX)
                    .expect("the directory lists")
            })
            .await
            .expect("the client ran");
            serving.await.expect("the connection ended");

            let ((listed, exhausted), (more, finished)) = (cut, rest);
            assert!(!listed.is_empty(), "the entries admitted before are sent");
            assert!(!exhausted, "the reply ends before the directory does");
            assert!(finished, "the next page lists the rest");
            assert_eq!(listed.len() + more.len(), names.len());
            assert!(refusal.refused() > 0, "a place for a next node was refused");
        });
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_listing_reply_is_written_to_the_socket_with_one_write() {
        let plane = Plane::start("conn-listing-writes");
        let names: Vec<String> = (0..32).map(|at| format!("file-{at:02}")).collect();
        for name in &names {
            drop(plane.file(name, b""));
        }
        for transport in socket_transports() {
            let (mut guest, writes, serving) = plane.serve_counted(transport);
            let (listed, exhausted, written) = tokio::task::spawn_blocking(move || {
                let _hello = guest.hello("plain", "/tree").expect("the session opens");
                let handle = guest
                    .open(ROOT, OFlags::RDONLY)
                    .expect("the directory opens");
                let before = writes.load(Ordering::SeqCst);
                let (listed, exhausted) = guest
                    .readdirplus_page(ROOT, handle, DirCursor::START, 64 * 1024)
                    .expect("the directory lists");
                (listed, exhausted, writes.load(Ordering::SeqCst) - before)
            })
            .await
            .expect("the client ran");
            serving.await.expect("the connection ended");

            let mut listed: Vec<String> = listed.iter().map(DirEntry::name).collect();
            listed.sort();
            assert_eq!(listed, names, "{transport}");
            assert!(
                exhausted,
                "{transport}: one reply contains the whole directory"
            );
            assert_eq!(
                written, 1,
                "{transport}: the reply went to the socket in one system call"
            );
        }
    }
}
