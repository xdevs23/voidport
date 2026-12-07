// SPDX-License-Identifier: GPL-2.0

use crate::{LIMITS, Result, hello_reply, load_module, read_frame, unload_module};
use guest::{create, errno, fs_context, logged, mount_peer, require_zero, set_string};
use server::{Behaviour, Flow, Rendezvous, Session, State, Stream, error_reply, send};
use std::ffi::{CStr, CString};
use std::fs::{self, File};
use std::io::Write;
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use voidport_proto::frame::Frame;
use voidport_proto::opcode::Opcode;

#[path = "vfs_allocation.rs"]
mod allocation;
#[path = "vfs_answered.rs"]
mod answered;
#[path = "vfs_cleanup_order.rs"]
mod cleanup_order;
#[path = "vfs_closed_locks.rs"]
mod closed_locks;
#[path = "vfs_concurrency.rs"]
mod concurrency;
#[path = "vfs_cuts.rs"]
mod cuts;
#[path = "vfs_folio_runs.rs"]
mod folio_runs;
#[path = "vfs_grants.rs"]
mod grants;
#[path = "vfs_guest.rs"]
mod guest;
#[path = "vfs_hostile.rs"]
mod hostile;
#[path = "vfs_joins.rs"]
mod joins;
#[path = "vfs_links.rs"]
mod links;
#[path = "vfs_mapped_writes.rs"]
mod mapped_writes;
#[path = "vfs_metadata.rs"]
mod metadata;
#[path = "vfs_network_reference.rs"]
mod network_reference;
#[path = "vfs_occupation.rs"]
mod occupation;
#[path = "vfs_options.rs"]
mod options;
#[path = "vfs_permission.rs"]
mod permission;
#[path = "vfs_pool.rs"]
mod pool;
#[path = "vfs_readahead.rs"]
mod readahead;
#[path = "vfs_record_locks.rs"]
mod record_locks;
#[path = "vfs_server.rs"]
mod server;
#[path = "vfs_settle.rs"]
mod settle;
#[path = "vfs_signals.rs"]
mod signals;
#[path = "vfs_sockets.rs"]
mod sockets;
#[path = "vfs_split_replies.rs"]
mod split_replies;
#[path = "vfs_stopped_peer.rs"]
mod stopped_peer;
#[path = "vfs_tasks.rs"]
mod tasks;
#[path = "vfs_trace.rs"]
mod trace;
#[path = "vfs_trace_record.rs"]
mod trace_record;
#[path = "vfs_transitions.rs"]
mod transitions;
#[path = "vfs_writable.rs"]
mod writable;
#[path = "vfs_writes.rs"]
mod writes;

pub(super) use allocation::run as allocation_faults;
pub(super) use answered::run as signal_answered;
pub(super) use cleanup_order::run as cleanup_order;
pub(super) use closed_locks::run as closed_locks;
pub(super) use concurrency::run as concurrency;
pub(super) use cuts::{Cleanup, cleanup_send_failure, connection_threads, flaps, shared_node};
pub(super) use folio_runs::run as folio_runs;
pub(super) use grants::run as page_grants;
pub(super) use joins::{Case as JoinCase, run as joins};
pub(super) use mapped_writes::run as mapped_writes;
pub(super) use metadata::{orphaned_create, setattr};
pub(super) use network_reference::run as netns_reference;
pub(super) use options::run;
pub(super) use permission::run as permission;
pub(super) use pool::parallel as connections_parallel;
pub(super) use readahead::run as readahead;
pub(super) use record_locks::run as record_locks;
pub(super) use settle::{Case as SettleCase, run as settle};
pub(super) use signals::{Case as SignalCase, Operation as SignalOperation, run as signals};
pub(super) use sockets::{netns, peer_failure, unix, unix_chroot, unmount_wait};
pub(super) use split_replies::run as split_replies;
pub(super) use stopped_peer::{Case as StoppedPeerCase, run as stopped_peer};
pub(super) use tasks::exiting_task_unlisted;
pub(super) use transitions::{
    interrupted_wait, network_change, reconnect_wait, run as transitions,
};
pub(super) use writable::Transport;
pub(super) use writes::{direct, direct_mount, run as writes};

#[derive(Clone, Copy, Debug)]
enum Answer {
    Close,
    Refuse,
    NextVersion,
}

impl Answer {
    pub(super) fn serve(self, listener: TcpListener) -> Result {
        let (mut stream, _) = listener.accept()?;
        let bytes = read_frame(&mut stream)?;
        let id = Frame::parse(&bytes, &LIMITS)?.request_id();
        match self {
            Self::Close => {}
            Self::Refuse => {
                let mut bytes = [0; 128];
                stream.write_all(voidport_proto::frame::FrameWriter::error_response(
                    &mut bytes,
                    id,
                    Opcode::Hello,
                    -libc::ENOENT,
                )?)?;
            }
            Self::NextVersion => {
                stream.write_all(&hello_reply(id, voidport_proto::PROTOCOL_VERSION + 1)?)?;
            }
        }
        Ok(())
    }
}

fn failed_mount(addr: &CStr, port: &CStr) -> Result<(i32, String)> {
    let context = fs_context();
    for (key, value) in [
        (c"source", c"vfs-options"),
        (c"addr", addr),
        (c"port", port),
    ] {
        assert_eq!(set_string(&context, key, value), 0);
    }
    assert_eq!(create(&context), -1);
    Ok((errno(), logged(&context)?))
}

pub(super) fn diagnostics() -> Result {
    load_module()?;
    for (answer, expected, diagnostic) in [
        (None, libc::ECONNREFUSED, "cannot connect to the endpoint"),
        (
            Some(Answer::Close),
            libc::ECONNRESET,
            "transport I/O failed during the handshake",
        ),
        (
            Some(Answer::Refuse),
            libc::ENOENT,
            "the server refused the mount",
        ),
        (
            Some(Answer::NextVersion),
            libc::EPROTO,
            "the server sent an invalid handshake",
        ),
    ] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = CString::new(listener.local_addr()?.port().to_string())?;
        let peer = match answer {
            Some(answer) => Some(std::thread::spawn(move || answer.serve(listener))),
            None => {
                drop(listener);
                None
            }
        };
        let (error, message) = failed_mount(c"127.0.0.1", port.as_c_str())?;
        assert_eq!(error, expected, "{answer:?}");
        assert!(
            message.contains(diagnostic),
            "{message:?} lacks {diagnostic:?}"
        );
        if let Some(peer) = peer {
            peer.join().map_err(|_| "the diagnostics peer failed")??;
        }
        println!("vfs acceptance: mount with {answer:?} errno={expected} context={message:?}");
    }
    unload_module()
}

pub(super) fn address_family() -> Result {
    load_module()?;
    let (error, message) = failed_mount(c"::1", c"1234")?;
    assert_eq!(error, libc::ENODEV);
    let diagnostic = "the endpoint's address family is unavailable";
    assert!(
        message.contains(diagnostic),
        "{message:?} lacks {diagnostic:?}"
    );
    println!("vfs acceptance: mount to an IPv6 address errno={error} context={message:?}");
    unload_module()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Boundary {
    /// Before the reply, which it then sends, and the session goes on.
    Before,
    Inside,
    After,
    Instead,
}

impl Boundary {
    /// Every boundary but [`Self::Before`] ends the first session, and the
    /// mount reconnects in a second one.
    fn sessions(self) -> u64 {
        match self {
            Self::Before => 1,
            Self::Inside | Self::After | Self::Instead => 2,
        }
    }
}

#[derive(Default)]
struct ReadProgress {
    entered: Option<(u64, u64)>,
    pub(super) released: bool,
    reader_finished: bool,
}

struct ReadStop {
    pub(super) boundary: Boundary,
    pub(super) progress: Rendezvous<ReadProgress>,
}

impl ReadStop {
    pub(super) fn new(boundary: Boundary) -> Self {
        Self {
            boundary,
            progress: Rendezvous::default(),
        }
    }

    fn wait_entered(&self) -> Result<(u64, u64)> {
        self.progress
            .wait(|progress| progress.entered.is_some() || progress.reader_finished)?;
        self.progress
            .read(|progress| progress.entered)
            .ok_or_else(|| "reader completed before the peer observed its READ".into())
    }

    fn go_on(&self) {
        self.progress.update(|progress| progress.released = true);
    }
}

impl Behaviour for ReadStop {
    /// The read sent again in the next session carries the handle of the
    /// first one, which the server answers as a handle it does not have.
    fn reply(
        &self,
        session: &Session,
        frame: &Frame<'_>,
        _stream: &mut dyn Stream,
    ) -> Result<Option<Vec<u8>>> {
        if session.serial() > 1 && frame.opcode()? == Opcode::Read {
            return Ok(Some(error_reply(
                frame.request_id(),
                Opcode::Read,
                libc::EBADF,
            )?));
        }
        session.own_reply(frame)
    }

    fn deliver(
        &self,
        _state: &State,
        serial: u64,
        frame: &Frame<'_>,
        reply: Vec<u8>,
        stream: &mut dyn Stream,
    ) -> Result<Flow> {
        if serial > 1 || frame.opcode()? != Opcode::Read {
            return send(stream, &reply);
        }
        let mut written = Ok(());
        // Publish the completed write before a reader woken by that reply can
        // publish its own completion event.
        self.progress.update(|progress| {
            written = match self.boundary {
                Boundary::Inside => {
                    stream.write_all(&reply[..voidport_proto::frame::FRAME_HEADER_LEN + 1])
                }
                Boundary::After => stream.write_all(&reply),
                Boundary::Before | Boundary::Instead => Ok(()),
            };
            progress.entered = Some((serial, frame.request_id()));
        });
        written?;
        self.progress.wait(|progress| progress.released)?;
        match self.boundary {
            Boundary::Before => send(stream, &reply),
            Boundary::Inside | Boundary::After | Boundary::Instead => Ok(Flow::End),
        }
    }

    fn ended(&self) {
        self.progress.end();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Finished {
    Reader,
    Peer,
}

/// Reports, as it drops, that the thread that holds it finished, also when
/// that thread panics.
struct Finishing(std::sync::mpsc::Sender<Finished>, Finished);

impl Drop for Finishing {
    fn drop(&mut self) {
        let _case_already_ended = self.0.send(self.1);
    }
}

struct Reading<'a>(&'a ReadStop);

impl Drop for Reading<'_> {
    fn drop(&mut self) {
        self.0
            .progress
            .update(|progress| progress.reader_finished = true);
    }
}

pub(super) fn lifecycle() -> Result {
    const OLD: &[u8] = b"old";
    fs::create_dir_all("/vfs-options")?;
    use Boundary::{After, Before, Inside, Instead};
    for boundary in [Before, Inside, After, Instead] {
        load_module()?;
        let stop = Arc::new(ReadStop::new(boundary));
        let state = Arc::new(State::with(stop.clone()));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        let (opened, sessions) = std::sync::mpsc::channel();
        let (finishing, finished) = std::sync::mpsc::channel();
        let serving = state.clone();
        let peer_finishing = finishing.clone();
        let peer = std::thread::spawn(move || {
            let _finishing = Finishing(peer_finishing, Finished::Peer);
            let open = |session: server::Opened<_>| {
                opened
                    .send(session.serial())
                    .map_err(|_| "the case stopped taking sessions".into())
            };
            server::serve_sessions(&listener, boundary.sessions(), &serving, open, &|_| {})
        });
        guest::require_mount(&format!("addr=127.0.0.1,port={port}"));
        let file = File::open("/vfs-options/n40")?;
        // Keep the final file reference on this task. Closing it after the
        // reader joins starts the lazy-detach teardown from an observed
        // syscall.
        let mut reading = file.try_clone()?;
        let completion = stop.clone();
        let reader = std::thread::spawn(move || {
            let _completion = Reading(&completion);
            let _finishing = Finishing(finishing, Finished::Reader);
            // A single read, since a later one would ask the next session
            // about the file of the first.
            let mut bytes = vec![0; OLD.len() + 1];
            std::io::Read::read(&mut reading, &mut bytes).map(|read| bytes[..read].to_vec())
        });
        let identity = stop.wait_entered()?;
        assert_eq!(identity.0, 1);
        assert_ne!(identity.1, 0);
        println!(
            "vfs acceptance: READ session={} request={} boundary={boundary:?}",
            identity.0, identity.1
        );
        if boundary == Before {
            assert_eq!(unsafe { libc::umount(c"/vfs-options".as_ptr()) }, -1);
            assert_eq!(errno(), libc::EBUSY);
            assert_eq!(
                unsafe { libc::umount2(c"/vfs-options".as_ptr(), libc::MNT_DETACH) },
                0
            );
            assert_eq!(
                unsafe {
                    libc::syscall(
                        libc::SYS_delete_module,
                        c"voidport".as_ptr(),
                        libc::O_NONBLOCK,
                    )
                },
                -1
            );
            assert_eq!(errno(), libc::EWOULDBLOCK);
            assert!(!reader.is_finished(), "read was not live during unmount");
        }
        stop.go_on();
        if finished.recv()? == Finished::Peer {
            // Nothing serves the mount any more, so only a forced unmount ends
            // the wait of the read, which holds the mount until then.
            let unmounted = unsafe {
                libc::umount2(c"/vfs-options".as_ptr(), libc::MNT_FORCE | libc::MNT_DETACH)
            };
            assert_eq!(unmounted, 0, "{}", std::io::Error::last_os_error());
            let read = reader.join().map_err(|_| "I/O reader panicked")?;
            peer.join().map_err(|_| "lifecycle peer failed")??;
            return Err(format!("the peer ended while the read waited for it: {read:?}").into());
        }
        let result = reader.join().map_err(|_| "I/O reader panicked")?;
        match boundary {
            Before | After => assert_eq!(result?, OLD),
            Inside | Instead => {
                assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::EBADF));
            }
        }
        // The peer ends once its last session ends, so the unmount waits until
        // the mount reconnected in it.
        for _ in 0..boundary.sessions() {
            sessions.recv()?;
        }
        drop(file);
        if boundary != Before {
            assert_eq!(unsafe { libc::umount(c"/vfs-options".as_ptr()) }, 0);
        }
        peer.join().map_err(|_| "lifecycle peer failed")??;
        require_zero(&[
            "requests_in_flight",
            "replies_live",
            "reads_in_flight",
            "connections_live",
        ])?;
        unload_module()?;
        println!(
            "vfs acceptance: I/O boundary={boundary:?} result verified, workers joined, module unloaded"
        );
    }
    Ok(())
}

pub(super) fn retry() -> Result {
    fs::create_dir_all("/vfs-options")?;
    for name in ["retry-absent", "retry-replaced", "retry-generation"] {
        retry_case(name)?;
    }
    Ok(())
}

/// A name the peer changes after its first lookup: from absent to present,
/// to another node, or to the same node in another generation. The next walk
/// asks the peer again, finds the entry stale, and looks the name up once
/// more.
fn retry_case(name: &str) -> Result {
    load_module()?;
    let state = Arc::new(State::default());
    let peer = mount_peer(&state)?;
    let path = format!("/vfs-options/{name}");
    let old = if name == "retry-absent" {
        let initial = fs::metadata(&path);
        assert_eq!(initial.unwrap_err().raw_os_error(), Some(libc::ENOENT));
        None
    } else {
        let old = File::open(&path)?;
        let metadata = old.metadata()?;
        assert!(metadata.is_file());
        Some((old, metadata.ino()))
    };
    assert_eq!(state.lookups(1, name), 1);
    state.version.store(1, Ordering::SeqCst);
    let resolved = fs::metadata(&path)?;
    if name == "retry-absent" {
        assert!(resolved.is_file());
    } else {
        assert!(
            resolved.is_dir(),
            "retry did not resolve the replacement directory"
        );
    }
    match (name, old) {
        ("retry-generation", Some((old, ino))) => {
            assert_eq!(resolved.ino(), ino);
            // The node of the held file describes the directory now, so the
            // file referred to by the node is gone.
            assert_eq!(
                old.metadata().unwrap_err().raw_os_error(),
                Some(libc::ESTALE),
                "the held file showed the attributes of the directory"
            );
        }
        (_, Some((old, _))) => {
            assert!(old.metadata()?.is_file(), "held inode changed identity");
        }
        (_, None) => {}
    }
    assert_eq!(
        state.lookups(1, name),
        3,
        "the path walk must issue a distinct lookup after rejecting the stale entry"
    );
    assert_eq!(unsafe { libc::umount(c"/vfs-options".as_ptr()) }, 0);
    peer.join().map_err(|_| "the retry peer failed")??;
    unload_module()?;
    println!("vfs acceptance: name={name} exact retry observed");
    Ok(())
}
