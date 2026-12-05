use std::collections::VecDeque;
use std::path::Path;
use std::sync::mpsc::{Receiver, TryRecvError, channel};

use voidport_control::client::ClientError;
use voidport_test_host::recv_unless;

use voidport_tui::client::{Backoff, Command, Session, Worker};
use voidport_tui::event::{Effect, Event};
use voidport_tui::model::{Connection, LaunchNotes, Mode, Model, Screen};
use voidport_tui::tail::{LogRead, Tail};
use voidport_tui::update::update;

#[derive(Debug)]
pub struct Harness {
    pub model: Model,
    worker: Worker,
    /// Only the worker sends here, so the channel closes once it has stopped.
    events: Receiver<Event>,
    tail: Tail,
    /// Fed before the next event of the worker.
    reads: VecDeque<LogRead>,
    /// Sent to the worker and not answered yet.
    unanswered: usize,
}

impl Harness {
    /// # Errors
    ///
    /// Returns why the session does not connect to the socket.
    pub fn attach(socket: &Path) -> Result<Self, ClientError> {
        let session = Session::connect(socket)?;
        let (sender, events) = channel();
        let worker = Worker::spawn(session, Backoff::default(), sender);
        Ok(Self {
            model: Model::new(
                Mode::Attach,
                socket.display().to_string(),
                None::<LaunchNotes>,
            ),
            worker,
            events,
            tail: Tail::new(),
            reads: VecDeque::new(),
            unanswered: 0,
        })
    }

    /// # Panics
    ///
    /// Panics where the worker answers a command this harness did not send.
    pub fn feed(&mut self, event: Event) {
        if matches!(event, Event::Fetched { .. } | Event::Answered { .. }) {
            self.unanswered = self
                .unanswered
                .checked_sub(1)
                .expect("the worker answers only the commands of this harness");
        }
        for effect in update(&mut self.model, event) {
            match effect {
                Effect::Fetch(fetch) => self.send(Command::Fetch(fetch)),
                Effect::Mutate {
                    correlation,
                    request,
                } => self.send(Command::Mutate {
                    correlation,
                    request,
                }),
                Effect::ReadLog { path } => self.reads.push_back(self.tail.read(&path)),
                Effect::Suspend | Effect::Quit => {}
            }
        }
    }

    fn send(&mut self, command: Command) {
        self.worker.send(command);
        self.unanswered += 1;
    }

    pub fn focus(&mut self, screen: Screen) {
        self.model.screen = screen;
        self.feed(Event::Tick);
    }

    /// Feeds events until `predicate` holds, and returns whether it does. A
    /// tick asks the server again only once every command is answered, so the
    /// wait advances one round trip at a time. A wait that starts with the
    /// connection up ends at its loss, and one that starts after a loss lasts
    /// through the reconnection. Every wait ends once the worker has stopped.
    pub fn until(&mut self, predicate: impl Fn(&Model) -> bool) -> bool {
        self.until_from(None, predicate)
    }

    /// [`Self::until`] for a wait through a reconnection to a server that
    /// must stay up: the worker would retry a server that has ended for good,
    /// so the wait fails once `server_ended` reports that it has.
    ///
    /// # Panics
    ///
    /// Panics once `server_ended` reports that the server ended before
    /// `predicate` held.
    pub fn until_served(
        &mut self,
        server_ended: impl Fn() -> bool,
        predicate: impl Fn(&Model) -> bool,
    ) -> bool {
        self.until_from(Some(&server_ended), predicate)
    }

    fn until_from(
        &mut self,
        server_ended: Option<&dyn Fn() -> bool>,
        predicate: impl Fn(&Model) -> bool,
    ) -> bool {
        let reconnecting = matches!(self.model.connection, Connection::Lost { .. });
        loop {
            if predicate(&self.model) {
                return true;
            }
            let Some(event) = self.next_event(server_ended) else {
                return false;
            };
            let lost = matches!(event, Event::Disconnected { .. });
            self.feed(event);
            if lost && !reconnecting {
                return predicate(&self.model);
            }
        }
    }

    /// `None` once the worker has stopped. A wait given `server_ended` looks
    /// at it before every tick and while it waits for the worker.
    fn next_event(&mut self, server_ended: Option<&dyn Fn() -> bool>) -> Option<Event> {
        if let Some(read) = self.reads.pop_front() {
            return Some(Event::LogRead(read));
        }
        match (self.events.try_recv(), server_ended) {
            (Ok(event), _) => Some(event),
            (Err(TryRecvError::Disconnected), _) => None,
            (Err(TryRecvError::Empty), None) if self.unanswered == 0 => Some(Event::Tick),
            (Err(TryRecvError::Empty), None) => self.events.recv().ok(),
            (Err(TryRecvError::Empty), Some(ended)) if self.unanswered == 0 => {
                assert!(
                    !ended(),
                    "the server ended before the state the interface waits for"
                );
                Some(Event::Tick)
            }
            (Err(TryRecvError::Empty), Some(ended)) => recv_unless(&self.events, ended),
        }
    }

    /// # Panics
    ///
    /// Panics with the panic of the client worker thread.
    pub fn stop(&mut self) {
        if let Err(panic) = self.worker.stop() {
            std::panic::resume_unwind(panic);
        }
    }
}
