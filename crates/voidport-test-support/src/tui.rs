// SPDX-License-Identifier: GPL-3.0-only

use std::path::Path;
use std::sync::mpsc::{Receiver, channel};

use voidport_control::client::ClientError;
use voidport_test_host::recv_unless;

use voidport_tui::client::{Session, Worker};
use voidport_tui::event::Event;
use voidport_tui::model::{LaunchNotes, Mode, Model, Screen};
use voidport_tui::runner::Runner;

const DISCARDED_RECORDS: &str = "/dev/null";

#[derive(Debug)]
pub struct Harness {
    pub model: Model,
    runner: Runner,
    events: Receiver<Event>,
}

impl Harness {
    pub fn attach(socket: &Path) -> Result<Self, ClientError> {
        let session = Session::connect(socket)?;
        let (sender, events) = channel();
        let worker = Worker::spawn(session, Mode::Attach, Path::new(DISCARDED_RECORDS), sender)
            .expect("client worker starts");
        Ok(Self {
            model: Model::new(
                Mode::Attach,
                socket.display().to_string(),
                DISCARDED_RECORDS,
                None::<LaunchNotes>,
            ),
            runner: Runner::new(worker),
            events,
        })
    }

    pub fn feed(&mut self, event: Event) {
        assert!(
            !self.runner.feed(&mut self.model, event),
            "test harness does not support suspend"
        );
    }

    pub fn focus(&mut self, screen: Screen) {
        self.model.screen = screen;
        self.feed(Event::Refresh);
    }

    pub fn until(&mut self, predicate: impl Fn(&Model) -> bool) -> bool {
        loop {
            if predicate(&self.model) {
                return true;
            }
            let Ok(event) = self.events.recv() else {
                return false;
            };
            self.feed(event);
        }
    }

    pub fn until_served(
        &mut self,
        server_ended: impl Fn() -> bool,
        predicate: impl Fn(&Model) -> bool,
    ) -> bool {
        loop {
            if predicate(&self.model) {
                return true;
            }
            let Some(event) = recv_unless(&self.events, &server_ended) else {
                return false;
            };
            self.feed(event);
        }
    }

    pub fn stop(&mut self) {
        if let Err(error) = self.runner.stop() {
            panic!("{error}");
        }
    }
}
