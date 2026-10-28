// SPDX-License-Identifier: GPL-2.0

use super::guest::{
    Endpoint, SIGUSR1_HANDLED, count_sigusr1, counter, errno, mount_with, require_mount,
    require_zero, tcp_endpoint,
};
use super::server::{
    Behaviour, Flow, Rendezvous, State, Stream, error_reply, next_request, send, serve, serve_one,
};
use super::sockets::{in_new_network, ip_in, listen_on_loopback, require_mount_in_network};
use super::trace::ProbeHits;
use crate::supervision::{Connection, Listener, Supervision, fork_child};
use crate::{LIMITS, Result, eof, load_module, unload_module};
use std::ffi::{CStr, CString};
use std::fs::{self};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use voidport_proto::frame::Frame;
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

/// How the peer answers the attempts of a mount that cannot reach a server.
#[derive(Clone, Copy, Debug)]
pub(super) enum Unreachable {
    Dropped,
    Silent,
}

#[derive(Clone, Copy, Debug)]
enum Attempt {
    Dropped,
    Silent,
    Refused,
    /// Served as a session of the mount, after which the attempts are dropped.
    Served,
}

impl From<Unreachable> for Attempt {
    fn from(unreachable: Unreachable) -> Self {
        match unreachable {
            Unreachable::Dropped => Self::Dropped,
            Unreachable::Silent => Self::Silent,
        }
    }
}

struct Attempts {
    record: Arc<Rendezvous<Record>>,
    state: Arc<State>,
}

struct Record {
    answer: Attempt,
    dropped: usize,
    unanswered: usize,
    closed: usize,
    refused: usize,
    /// The sessions served after the first one.
    served: u64,
    /// Whether the next lookup to arrive ends its session unanswered.
    cut_armed: bool,
    /// The sessions that a lookup ended.
    cut: usize,
    failed: Option<String>,
}

/// Ends the session that a lookup arrives in when the case armed the cut, and
/// leaves the lookup to a later session.
struct CutAtLookup(Arc<Rendezvous<Record>>);

impl Behaviour for CutAtLookup {
    fn arrived(&self, _state: &State, _serial: u64, frame: &Frame<'_>) -> Result<Flow> {
        if frame.opcode()? != Opcode::Lookup {
            return Ok(Flow::Next);
        }
        let mut flow = Flow::Next;
        self.0.update(|record| {
            if std::mem::take(&mut record.cut_armed) {
                record.cut += 1;
                flow = Flow::Close;
            }
        });
        Ok(flow)
    }
}

impl Attempts {
    fn new(answer: Attempt) -> Self {
        let record = Arc::new(Rendezvous::new(Record {
            answer,
            dropped: 0,
            unanswered: 0,
            closed: 0,
            refused: 0,
            served: 0,
            cut_armed: false,
            cut: 0,
            failed: None,
        }));
        let behaviour = Arc::new(CutAtLookup(record.clone()));
        Self {
            record,
            state: Arc::new(State::with(behaviour).refusing_subscription()),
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
            Attempt::Served => {
                let mut serial = 0;
                self.record.update(|record| {
                    record.served += 1;
                    serial = record.served + 1;
                });
                let served = serve(stream, serial, self.state.clone());
                self.record
                    .update(|record| record.answer = Attempt::Dropped);
                served
            }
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

    /// Starts a lookup of `path` in a child, which arrives in a session that it
    /// ends, and returns the child once the peer dropped an attempt after that
    /// session: the module lost the session, so the lookup waits for another.
    fn look_up_until_cut(&self, path: &str) -> Result<libc::pid_t> {
        let task = CString::new(WAITING_TASK)?;
        let path = CString::new(path)?;
        let mut cut = 0;
        self.record.update(|record| {
            record.cut_armed = true;
            record.answer = Attempt::Served;
            cut = record.cut;
        });
        let child = fork_child(|| named_look_up(&task, &path));
        self.wait(|record| record.cut > cut)?;
        // An attempt is dropped only once the served session has ended.
        let dropped = self.record.read(|record| record.dropped);
        self.wait(|record| record.dropped > dropped)?;
        Ok(child)
    }
}

pub(super) struct Reconnecting<L> {
    listener: Arc<L>,
    attempts: Arc<Attempts>,
    peer: std::thread::JoinHandle<Result>,
}

impl Reconnecting<TcpListener> {
    fn on_loopback(unreachable: Unreachable) -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        Self::start(listener, unreachable, |options| {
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
        unreachable: Unreachable,
        mount: impl FnOnce(&str) -> Result,
    ) -> Result<Self> {
        let options = listener.endpoint_options()?;
        let attempts = Arc::new(Attempts::new(unreachable.into()));
        let state = attempts.state.clone();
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

    /// Waits until an attempt of the module is waiting for the reply to its
    /// hello.
    pub(super) fn wait_unanswered(&self) -> Result {
        self.attempts.wait(|record| record.unanswered > 0)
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

fn unmount_while_reconnecting(unreachable: Unreachable) -> Result {
    load_module()?;
    let reconnecting = Reconnecting::on_loopback(unreachable)?;
    let attempts = &reconnecting.attempts;
    match unreachable {
        Unreachable::Dropped => attempts.wait(|record| record.dropped > 0)?,
        Unreachable::Silent => reconnecting.wait_unanswered()?,
    }
    reconnecting.unmount()?;
    unload_module()?;
    println!(
        "vfs acceptance: an unmount at a reconnect with {unreachable:?} attempts returned and freed the session"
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

fn interrupt_look_up(interrupted: libc::pid_t) -> Result {
    assert_eq!(unsafe { libc::kill(interrupted, libc::SIGUSR1) }, 0);
    assert_eq!(
        exit_status(interrupted)?,
        libc::EINTR,
        "the interrupted lookup"
    );
    Ok(())
}

/// The mount at `/mnt` has lost its server for good. No peer of the case sees
/// the lookup, so a probe on the wait shows that the lookup waits.
pub(crate) fn interrupted_wait() -> Result {
    interrupt_look_up(waiting_look_up("/mnt/tree/note.txt")?)?;
    println!("vfs acceptance: a signal ended a lookup that waited for a server that is gone");
    Ok(())
}

/// A lookup made while no server answers waits for one. A signal ends the
/// wait with `EINTR`, a refusal of the server ends it with `EIO`, and a server
/// that comes back after any number of attempts answers it.
pub(crate) fn reconnect_wait() -> Result {
    fs::create_dir_all("/vfs-options")?;
    load_module()?;
    let reconnecting = Reconnecting::on_loopback(Unreachable::Dropped)?;
    let attempts = &reconnecting.attempts;
    // A request made before the module has read the end of the first
    // connection goes out on that connection, and the peer's reply to it
    // fails with EPIPE on the direction the peer ended. The first attempt
    // shows that the module has read that end.
    attempts.wait(|record| record.dropped > 0)?;

    interrupt_look_up(attempts.look_up_until_cut("/vfs-options/b")?)?;

    let refused = attempts.look_up_until_cut("/vfs-options/b")?;
    attempts.answer(Attempt::Refused);
    assert_eq!(exit_status(refused)?, libc::EIO, "the refused lookup");
    assert!(attempts.record.read(|record| record.refused) > 0);

    attempts.answer(Attempt::Dropped);
    // The probe makes one attempt at a time, so once an attempt is dropped, no
    // refusal is left to fail the lookup below.
    let dropped_before = attempts.record.read(|record| record.dropped);
    attempts.wait(|record| record.dropped > dropped_before)?;
    let waiting = attempts.look_up_until_cut("/vfs-options/b")?;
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

const PAUSES_ENDED_BY_NETWORK: &str = "pauses_ended_by_network";

/// A mount made from a network namespace of its own reaches its server on the
/// loopback of that namespace. While the server drops every attempt, the
/// address of the loopback is removed and added again: each change ends the
/// pause it falls into, and the attempt after the address is back connects.
pub(crate) fn network_change() -> Result {
    fs::create_dir_all("/vfs-options")?;
    load_module()?;
    let (listener, network) = in_new_network(|| listen_on_loopback(0))?;
    let supervision = Supervision::new();
    let reconnecting = Reconnecting::start(listener, Unreachable::Dropped, |options| {
        require_mount_in_network(&network, &CString::new(options)?, &supervision)
    })?;
    let attempts = &reconnecting.attempts;
    // Once every bit of the pause width is in use, the next pause is at least
    // 32 seconds. The address changes below cannot land in a dial that an
    // early millisecond pause has already started.
    attempts.wait(|record| record.dropped >= u16::BITS as usize)?;
    let ended_before = counter(PAUSES_ENDED_BY_NETWORK)?;
    ip_in(&network, &["address", "del", "127.0.0.1/8", "dev", "lo"])?;
    attempts.answer(Attempt::Served);
    ip_in(&network, &["address", "add", "127.0.0.1/8", "dev", "lo"])?;
    attempts.wait(|record| record.served > 0)?;
    assert!(
        counter(PAUSES_ENDED_BY_NETWORK)? > ended_before,
        "no change of the address ended a pause"
    );
    reconnecting.unmount()?;
    unload_module()?;
    println!(
        "vfs acceptance: a change of the address of the server ended the reconnect pause of a mount in its own network namespace, and the mount reconnected"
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
    for unreachable in [Unreachable::Dropped, Unreachable::Silent] {
        unmount_while_reconnecting(unreachable)?;
    }
    Ok(())
}
