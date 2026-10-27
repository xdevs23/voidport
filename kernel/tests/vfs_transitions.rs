// SPDX-License-Identifier: GPL-2.0

use super::guest::{
    Endpoint, ProbeHits, SIGUSR1_HANDLED, count_sigusr1, errno, mount_with, require_mount,
    require_zero, tcp_endpoint,
};
use super::server::{
    Behaviour, Flow, Rendezvous, State, Stream, error_reply, next_request, send, serve, serve_one,
};
use crate::supervision::{Connection, Listener, Supervision, fork_child};
use crate::{LIMITS, Result, eof, load_module, unload_module};
use std::ffi::{CStr, CString};
use std::fs::{self};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use voidport_proto::opcode::Opcode;

fn mount_once(options: &CStr) -> libc::c_int {
    if !count_sigusr1() {
        return 1;
    }
    if mount_with(options) == 0 {
        return 0;
    }
    let error = errno();
    let handled = SIGUSR1_HANDLED.load(Ordering::Relaxed) == usize::from(error == libc::EINTR);
    if handled { error } else { error + 100 }
}

#[derive(Clone, Copy, Debug)]
enum Hello {
    Reply,
    Await,
    Close,
}

#[derive(Default)]
struct HeldReply {
    sent: bool,
    decided: Option<Hello>,
}

struct HeldHello {
    prefix: usize,
    reply: Rendezvous<HeldReply>,
}

impl HeldHello {
    fn new(prefix: usize) -> Self {
        Self {
            prefix,
            reply: Rendezvous::default(),
        }
    }

    fn wait_sent(&self) -> Result {
        self.reply.wait(|reply| reply.sent)
    }

    fn decide(&self, decided: Hello) {
        self.reply.update(|reply| reply.decided = Some(decided));
    }
}

impl Behaviour for HeldHello {
    fn hello(
        &self,
        _state: &State,
        serial: u64,
        reply: &[u8],
        stream: &mut dyn Stream,
    ) -> Result<Flow> {
        let prefix = self.prefix;
        stream.write_all(&reply[..prefix])?;
        self.reply.update(|reply| reply.sent = true);
        self.reply.wait(|reply| reply.decided.is_some())?;
        let decided = self
            .reply
            .read(|reply| reply.decided)
            .ok_or("the case decided nothing")?;
        println!(
            "vfs peer: session={serial} hello reply withheld after {prefix} bytes, then {decided:?}"
        );
        match decided {
            Hello::Reply => send(stream, &reply[prefix..]),
            Hello::Await => {
                eof(stream)?;
                Ok(Flow::Close)
            }
            Hello::Close => Ok(Flow::Close),
        }
    }

    fn ended(&self) {
        self.reply.end();
    }
}

fn held_handshake(prefix: usize, finish: Hello) -> Result {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let endpoint = tcp_endpoint(listener.local_addr()?);
    let held = Arc::new(HeldHello::new(prefix));
    let state = Arc::new(State::with(held.clone()));
    let peer = serve_one(listener, &state);
    let options = CString::new(endpoint)?;
    let child = fork_child(|| mount_once(&options));
    held.wait_sent()?;
    held.decide(finish);
    let expected = match finish {
        Hello::Reply => 0,
        Hello::Await => {
            assert_eq!(unsafe { libc::kill(child, libc::SIGUSR1) }, 0);
            libc::EINTR
        }
        Hello::Close => libc::ECONNRESET,
    };
    let status = Supervision::new().reap(child)?;
    assert!(libc::WIFEXITED(status), "{status:#x}");
    assert_eq!(libc::WEXITSTATUS(status), expected, "{finish:?}");
    if expected == 0 {
        assert_eq!(fs::read("/vfs-options/a")?, b"old");
        assert_eq!(unsafe { libc::umount(c"/vfs-options".as_ptr()) }, 0);
    }
    peer.join().map_err(|_| "handshake peer failed")??;
    println!(
        "vfs acceptance: a handshake withheld after {prefix} reply bytes ended by {finish:?} with status {expected}, its socket closed"
    );
    Ok(())
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Attempt {
    Dropped,
    Silent,
    Refused,
    /// Served as the second session of the mount.
    Served,
}

struct Attempts {
    record: Rendezvous<Record>,
    state: Arc<State>,
}

struct Record {
    answer: Attempt,
    dropped: usize,
    unanswered: usize,
    closed: usize,
    refused: usize,
    failed: Option<String>,
}

impl Attempts {
    fn new(answer: Attempt, state: Arc<State>) -> Self {
        Self {
            record: Rendezvous::new(Record {
                answer,
                dropped: 0,
                unanswered: 0,
                closed: 0,
                refused: 0,
                failed: None,
            }),
            state,
        }
    }

    /// Answers every attempt from here on with `answer`.
    fn answer(&self, answer: Attempt) {
        self.record.update(|record| record.answer = answer);
    }

    fn wait(&self, reached: impl Fn(&Record) -> bool) -> Result {
        self.record
            .wait(|record| record.failed.is_some() || reached(record))?;
        self.record
            .read(|record| record.failed.clone())
            .map_or(Ok(()), |failed| Err(failed.into()))
    }

    fn handle<S: Connection>(&self, mut stream: S) {
        let outcome = match self.record.read(|record| record.answer) {
            Attempt::Dropped => {
                drop(stream);
                self.record.update(|record| record.dropped += 1);
                Ok(())
            }
            Attempt::Silent => next_request(&mut stream).and_then(|hello| match hello {
                Some(_) => {
                    self.record.update(|record| record.unanswered += 1);
                    eof(&mut stream).map(|()| self.record.update(|record| record.closed += 1))
                }
                None => Ok(()),
            }),
            Attempt::Refused => self.refuse(&mut stream),
            Attempt::Served => serve(stream, 2, self.state.clone()),
        };
        if let Err(error) = outcome {
            self.record
                .update(|record| record.failed = Some(error.to_string()));
        }
    }

    /// Refuses the session as a server refuses a namespace it does not serve.
    fn refuse(&self, stream: &mut (impl Read + Write)) -> Result {
        let Some(hello) = next_request(stream)? else {
            return Ok(());
        };
        let id = voidport_proto::frame::Frame::parse(&hello, &LIMITS)?.request_id();
        stream.write_all(&error_reply(id, Opcode::Hello, libc::ENOENT)?)?;
        eof(stream)?;
        self.record.update(|record| record.refused += 1);
        Ok(())
    }
}

pub(super) struct Reconnecting<L> {
    listener: Arc<L>,
    attempts: Arc<Attempts>,
    peer: std::thread::JoinHandle<Result>,
}

impl Reconnecting<TcpListener> {
    fn on_loopback(attempt: Attempt) -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        Self::start(listener, attempt, |options| {
            require_mount(options);
            Ok(())
        })
    }
}

impl<L: Listener + Endpoint> Reconnecting<L> {
    /// The peer has the only reference to `listener` until it accepts the
    /// first connection. A peer that fails before then closes the listener,
    /// which ends the connection the mount waits on, so the mount fails.
    pub(super) fn start(
        listener: L,
        attempt: Attempt,
        mount: impl FnOnce(&str) -> Result,
    ) -> Result<Self> {
        let options = listener.endpoint_options()?;
        let state = Arc::new(State::default().refusing_subscription());
        let attempts = Arc::new(Attempts::new(attempt, state.clone()));
        let (first, accepted) = std::sync::mpsc::channel();
        let peer = {
            let attempts = attempts.clone();
            std::thread::spawn(move || -> Result {
                let stream = listener.next()?;
                let listener = Arc::new(listener);
                first
                    .send((stream.duplicate()?, listener.clone()))
                    .map_err(|_| "the case stopped waiting for the first connection")?;
                let session = std::thread::spawn(move || serve(stream, 1, state));
                while let Some(stream) = listener.next_unless_stopped()? {
                    attempts.handle(stream);
                }
                session.join().map_err(|_| "the first session panicked")?
            })
        };
        mount(&options)?;
        assert_eq!(fs::read("/vfs-options/a")?, b"old");
        let (connection, listener) = accepted.recv()?;
        // The peer cuts the connection by ending what it sends. The RELEASE
        // that closing the file sends can arrive after the cut, and a socket
        // that no longer reads answers it with a reset, which would fail the
        // session of the peer.
        connection.end_sending()?;
        Ok(Self {
            listener,
            attempts,
            peer,
        })
    }

    /// Waits until the module closed an unanswered attempt at its bound.
    pub(super) fn wait_expired(&self) -> Result {
        self.attempts.wait(|record| record.closed > 0)
    }

    pub(super) fn unmount(self) -> Result {
        assert_eq!(unsafe { libc::umount(c"/vfs-options".as_ptr()) }, 0);
        self.attempts
            .wait(|record| record.closed == record.unanswered)?;
        require_zero(&["connections_live", "requests_in_flight"])?;
        self.listener.stop()?;
        self.peer.join().map_err(|_| "reconnect peer failed")?
    }
}

fn unmount_while_reconnecting(attempt: Attempt) -> Result {
    load_module()?;
    let reconnecting = Reconnecting::on_loopback(attempt)?;
    let attempts = &reconnecting.attempts;
    match attempt {
        Attempt::Dropped => attempts.wait(|record| record.dropped > 0)?,
        Attempt::Silent => {
            reconnecting.wait_expired()?;
            require_zero(&["connections_live"])?;
            attempts.wait(|record| record.unanswered > record.closed)?;
        }
        Attempt::Refused | Attempt::Served => {
            return Err(format!("an unmount at a reconnect with {attempt:?} attempts").into());
        }
    }
    reconnecting.unmount()?;
    unload_module()?;
    println!(
        "vfs acceptance: an unmount at a reconnect with {attempt:?} attempts returned and freed the session"
    );
    Ok(())
}

const WAITING_TASK: &str = "waiting-lookup";

const LOOKUP_WAIT: &str = "vfs_options/lookup_wait";

/// The attempts that fail while a lookup waits for the server.
const ATTEMPTS: usize = 3;

/// Exits with 0 for a lookup of `path` that succeeds and with its errno for one
/// that fails, and with 100 more for an `EINTR` without the handled signal or
/// a handled signal without it.
fn named_look_up(task: &CStr, path: &CStr) -> libc::c_int {
    if unsafe { libc::prctl(libc::PR_SET_NAME, task.as_ptr()) } != 0 || !count_sigusr1() {
        return 1;
    }
    let mut stat = unsafe { std::mem::zeroed::<libc::stat>() };
    let error = if unsafe { libc::stat(path.as_ptr(), &mut stat) } == 0 {
        0
    } else {
        errno()
    };
    let handled = SIGUSR1_HANDLED.load(Ordering::Relaxed) == usize::from(error == libc::EINTR);
    if handled { error } else { error + 100 }
}

/// Starts a lookup of `path` in a child, and returns the child once the lookup
/// waits for a session. Nothing on the way to that wait sleeps in an exclusive
/// wait.
fn waiting_look_up(path: &str) -> Result<libc::pid_t> {
    let task = CString::new(WAITING_TASK)?;
    let path = CString::new(path)?;
    let mut waits = ProbeHits::record(LOOKUP_WAIT, "prepare_to_wait_exclusive task=$comm")?;
    let child = fork_child(|| named_look_up(&task, &path));
    waits.next(WAITING_TASK)?;
    Ok(child)
}

fn exit_status(child: libc::pid_t) -> Result<libc::c_int> {
    let status = Supervision::new().reap(child)?;
    assert!(libc::WIFEXITED(status), "{status:#x}");
    Ok(libc::WEXITSTATUS(status))
}

fn interrupt_waiting_look_up(path: &str) -> Result {
    let interrupted = waiting_look_up(path)?;
    assert_eq!(unsafe { libc::kill(interrupted, libc::SIGUSR1) }, 0);
    assert_eq!(
        exit_status(interrupted)?,
        libc::EINTR,
        "the interrupted lookup"
    );
    Ok(())
}

/// The mount at `/mnt` has lost its server for good.
pub(crate) fn interrupted_wait() -> Result {
    interrupt_waiting_look_up("/mnt/tree/note.txt")?;
    println!("vfs acceptance: a signal ended a lookup that waited for a server that is gone");
    Ok(())
}

/// A lookup made while no server answers waits for one. A signal ends the
/// wait with `EINTR`, a refusal of the server ends it with `EIO`, and a server
/// that comes back after any number of attempts answers it.
pub(crate) fn reconnect_wait() -> Result {
    fs::create_dir_all("/vfs-options")?;
    load_module()?;
    let reconnecting = Reconnecting::on_loopback(Attempt::Dropped)?;
    let attempts = &reconnecting.attempts;
    // A request made before the module has read the end of the first
    // connection goes out on that connection, and the peer's reply to it
    // fails with EPIPE on the direction the peer ended. The first attempt
    // shows that the module has read that end.
    attempts.wait(|record| record.dropped > 0)?;

    interrupt_waiting_look_up("/vfs-options/b")?;

    let refused = waiting_look_up("/vfs-options/b")?;
    attempts.answer(Attempt::Refused);
    assert_eq!(exit_status(refused)?, libc::EIO, "the refused lookup");
    assert!(attempts.record.read(|record| record.refused) > 0);

    attempts.answer(Attempt::Dropped);
    // The probe makes one attempt at a time, so once an attempt is dropped, no
    // refusal is left to answer the lookup below.
    let dropped_before = attempts.record.read(|record| record.dropped);
    attempts.wait(|record| record.dropped > dropped_before)?;
    let waiting = waiting_look_up("/vfs-options/b")?;
    let dropped = attempts.record.read(|record| record.dropped);
    attempts.wait(|record| record.dropped >= dropped + ATTEMPTS)?;
    attempts.answer(Attempt::Served);
    assert_eq!(exit_status(waiting)?, 0, "the lookup that waited");
    fs::metadata("/vfs-options/n5")?;
    reconnecting.unmount()?;
    unload_module()?;
    println!(
        "vfs acceptance: a waiting lookup ended with EINTR at a signal and with EIO at a refusal, and a lookup that waited through {ATTEMPTS} attempts was answered"
    );
    Ok(())
}

pub(crate) fn run() -> Result {
    fs::create_dir_all("/vfs-options")?;
    load_module()?;
    for prefix in [0, 1] {
        for finish in [Hello::Reply, Hello::Await, Hello::Close] {
            held_handshake(prefix, finish)?;
        }
    }
    unload_module()?;
    for attempt in [Attempt::Dropped, Attempt::Silent] {
        unmount_while_reconnecting(attempt)?;
    }
    Ok(())
}
