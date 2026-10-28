use std::sync::Arc;

use rustix::io::Errno;
use voidport_memory::Buffer;
use voidport_proto::frame::Frame;
use voidport_proto::limits::LIMITS;
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::dir::{ReaddirplusRequest, ReaddirplusResponse};

use super::super::node::NodeRoom;
use super::super::ops;
use super::super::ops::dir::{Admit, Listing};
use super::super::session::Session;
use super::super::wire::{Ended, ReplyBuffer, Unbuilt};
use super::{Connection, Counted, Replies};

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
/// listing again and counting every entry twice. The reply is built in a buffer
/// made before the first entry is admitted. The buffer has room for the longest
/// reply the remaining entries can make, so building the reply cannot fail. An
/// admission that unwinds once an entry may have been counted ends the session,
/// so the session never shows the listing as not started after it counted
/// entries. The sink is taken only once the reply is whole, so the connection
/// sends its other replies while the listing runs on its thread.
///
/// Until its first admission a listing has counted nothing, so the wait for its
/// buffer and for the place of its first node ends when the connection closes.
/// The listing then never started. Once an entry is in the reply, a place for
/// the next one that the host refuses ends the reply, as an entry that does
/// not fit does.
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
    let Ok(buffer) = connection.buffer(listing.reply_bound(size), 1).await else {
        return;
    };
    let reply = match ReplyBuffer::start::<ReaddirplusResponse>(buffer, request_id) {
        Ok(reply) => reply,
        Err(error) => return unbuilt(&connection, &error),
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
        .run(move || fill(reply, &listing, &session, room, nodes))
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

/// `nodes` has a place whenever an entry is admitted: the first is reserved
/// before the thread, and each later one right after an entry is in the reply.
fn fill(
    mut reply: ReplyBuffer,
    listing: &Listing,
    session: &Session,
    mut room: usize,
    mut nodes: NodeRoom,
) -> Result<Buffer, Unbuilt> {
    let mut index = 0;
    let ended = loop {
        if index >= listing.remaining() {
            break Ended::Exhausted;
        }
        let mut next = reply.next_piece()?;
        match listing.admit(session, index, next.room(), room, &mut nodes) {
            Ok(Admit::Entry(entry)) => {
                next.commit(entry.len)?;
                room -= entry.len;
                index += 1;
                if index < listing.remaining()
                    && nodes.is_spent()
                    && !session.widen_node_room(&mut nodes)
                {
                    break Ended::Cut;
                }
            }
            Ok(Admit::Gone) => index += 1,
            Ok(Admit::Unfit) if !reply.has_pieces() => break Ended::Failed(Errno::OVERFLOW),
            Ok(Admit::Unfit) => break Ended::Cut,
            Err(errno) => break Ended::Failed(errno),
        }
    };
    reply.close(ended)
}

#[cfg(test)]
mod tests {
    use super::super::tests::harness::{Plane, socket_transports};
    use super::*;
    use std::sync::atomic::Ordering;

    use rustix::fs::OFlags;
    use voidport_proto::frame::FrameWriter;
    use voidport_proto::piece::{self, Closing, PIECE_LEN_LEN};
    use voidport_test_server::wire::{DirEntry, ROOT};

    #[tokio::test]
    async fn a_listing_reply_that_does_not_fit_its_buffer_is_never_built() {
        let memory = &voidport_memory::Memory::host();
        let head = FrameWriter::response_len::<ReaddirplusResponse>(0);
        let entry = [7u8; 24];
        let closing = Closing::done(true).encode().len();
        let whole = head + PIECE_LEN_LEN + entry.len() + closing;
        let start = |len, request_id| async move {
            ReplyBuffer::start::<ReaddirplusResponse>(memory.buffer(len, 1).await, request_id)
        };
        let placed = |reply: &mut ReplyBuffer| {
            let mut next = reply.next_piece()?;
            if let Some(room) = next.room().get_mut(..entry.len()) {
                room.copy_from_slice(&entry);
            }
            next.commit(entry.len())
        };

        assert!(start(head - 1, 1).await.is_err(), "no room for the message");
        let mut reply = start(head + PIECE_LEN_LEN, 1)
            .await
            .expect("the message fits");
        assert!(placed(&mut reply).is_err(), "no room for the entry");

        let mut reply = start(whole - 1, 2).await.expect("the message fits");
        placed(&mut reply).expect("the entry fits");
        assert!(
            reply.close(Ended::Exhausted).is_err(),
            "no room for the closing piece"
        );

        let mut reply = start(whole, 3).await.expect("the message fits");
        placed(&mut reply).expect("the entry fits");
        let built = reply
            .close(Ended::Exhausted)
            .expect("the closing piece fits");
        assert_eq!(built.len(), whole);
        assert_eq!(
            built[head..head + PIECE_LEN_LEN],
            piece::length(entry.len()).expect("a length")
        );
        assert_eq!(built[head + PIECE_LEN_LEN..whole - closing], entry);

        let refused = start(whole, 4)
            .await
            .expect("the message fits")
            .close(Ended::Failed(Errno::OVERFLOW))
            .expect("the error reply fits");
        assert_eq!(
            refused[..],
            ops::error_reply(4, Opcode::Readdirplus, Errno::OVERFLOW).expect("an error reply")[..],
            "a listing that fails before its first entry is the error reply alone"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_listing_whose_next_place_is_refused_ends_after_the_entries_it_has() {
        use crate::data::node::NodeKey;
        use std::sync::atomic::AtomicBool;

        let refusing = Arc::new(AtomicBool::new(false));
        let memory = voidport_memory::Memory::refusing({
            let refusing = Arc::clone(&refusing);
            move |ask| ask.is::<(NodeKey, u64)>() && refusing.load(Ordering::SeqCst)
        });
        let plane = Plane::start_with("conn-listing-refused", memory);
        let names: Vec<String> = (0..32).map(|at| format!("file-{at:02}")).collect();
        for name in &names {
            drop(plane.file(name, b""));
        }
        let transport = socket_transports().next().expect("a transport");
        let (mut guest, _writes, serving) = plane.serve_counted(transport);
        let (cut, rest) = tokio::task::spawn_blocking(move || {
            let _hello = guest.hello("plain", "/tree").expect("the session opens");
            let handle = guest
                .open(ROOT, OFlags::RDONLY)
                .expect("the directory opens");
            refusing.store(true, Ordering::SeqCst);
            let cut = guest
                .readdirplus_page(ROOT, handle, 0, 64 * 1024)
                .expect("the directory lists");
            refusing.store(false, Ordering::SeqCst);
            let cookie = cut.0.len() as u64;
            let rest = guest
                .readdirplus_page(ROOT, handle, cookie, 64 * 1024)
                .expect("the directory lists");
            (cut, rest)
        })
        .await
        .expect("the client ran");
        serving.await.expect("the connection ended");

        let ((listed, exhausted), (more, finished)) = (cut, rest);
        assert!(!listed.is_empty(), "the entries admitted before are sent");
        assert!(!exhausted, "the reply ends before the directory does");
        assert!(finished, "the next page lists the rest");
        assert_eq!(listed.len() + more.len(), names.len());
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
                    .readdirplus_page(ROOT, handle, 0, 64 * 1024)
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
