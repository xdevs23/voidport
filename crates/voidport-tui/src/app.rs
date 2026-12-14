// SPDX-License-Identifier: GPL-3.0-only

use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvError, Sender, channel};
use std::thread::JoinHandle;

use voidport_control::client::ClientError;

use crate::client::{Session, Worker};
use crate::event::Event;
use crate::model::{LaunchNotes, Mode, Model};
use crate::runner::{Runner, RunnerError};
use crate::terminal::{Input, InputPanicked, Terminal};

pub struct Serving {
    pub notes: Option<LaunchNotes>,
    pub shutdown: Box<dyn FnOnce() + Send>,
}

impl std::fmt::Debug for Serving {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Serving")
            .field("notes", &self.notes)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub enum Presentation {
    Attach,
    Serving(Serving),
}

#[derive(Clone, Debug)]
pub struct Stopper {
    events: Sender<Event>,
    server: Sender<Result<(), String>>,
}

impl Stopper {
    pub fn stop(&self) {
        if self.events.send(Event::Stop).is_err() {
            tracing::debug!("TUI already stopped before stop signal");
        }
    }

    pub fn server_stopped(&self, outcome: Result<(), String>) {
        if self.server.send(outcome).is_err() {
            tracing::debug!("TUI already closed before server stop report");
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error(transparent)]
    Connect(#[from] ClientError),
    #[error("cannot prepare control socket reconnect wait")]
    Start(#[source] voidport_inotify::WaitError),
    #[error(transparent)]
    Stop(RunnerError),
    #[error("terminal I/O failed")]
    Terminal(#[source] std::io::Error),
    #[error("terminal input failed")]
    Input(#[source] Arc<std::io::Error>),
    #[error("failed to restore terminal state")]
    Restore(#[source] std::io::Error),
    #[error("server failed: {0}")]
    Server(String),
    #[error("server stopped while TUI was open")]
    ServerStopped,
    #[error("server exited without reporting a status")]
    ServerVanished,
    #[error(transparent)]
    Panicked(#[from] InputPanicked),
}

pub fn run(
    socket: &Path,
    interface_log: &Path,
    presentation: Presentation,
    ready: impl FnOnce(Stopper),
) -> Result<(), Error> {
    let session = Session::connect(socket)?;

    let (sender, events) = channel();
    let (report_server, server_stopped) = channel();
    ready(Stopper {
        events: sender.clone(),
        server: report_server,
    });

    let (mode, notes, supervision) = match presentation {
        Presentation::Attach => (Mode::Attach, None, None),
        Presentation::Serving(serving) => {
            let Serving { notes, shutdown } = serving;
            (Mode::Serving, notes, Some(shutdown))
        }
    };

    let mut model = Model::new(
        mode,
        socket.display().to_string(),
        interface_log.to_path_buf(),
        notes,
    );
    let worker =
        Worker::spawn(session, mode, interface_log, sender.clone()).map_err(Error::Start)?;
    let mut runner = Runner::new(worker);
    let mut input = Input::spawn(sender.clone(), interface_log);
    let mut terminal = Terminal::acquire().map_err(Error::Terminal)?;
    if let Ok(size) = terminal.size() {
        model.size = size;
    }

    let supervision = supervision.map(|shutdown| Supervision {
        shutdown,
        server: follow_server(server_stopped, sender.clone()),
    });

    drop(sender);
    let outcome = pump(&mut model, &mut terminal, &mut runner, &events);

    let restored = terminal.restore().map_err(Error::Restore);
    drop(terminal);
    let input_stopped = input.stop().map_err(Error::Panicked);

    let supervised = supervision.map(|Supervision { shutdown, server }| {
        if !matches!(outcome, Ok(Stopped::ServerStopped)) {
            shutdown();
        }
        server
    });
    let worker_stopped = runner.stop().map_err(Error::Stop);
    let server = match supervised {
        None => Ok(()),
        Some(server) => join_server(server, outcome.as_ref().ok()),
    };

    match outcome {
        Err(error) => Err(error),
        Ok(_) => server.and(restored).and(input_stopped).and(worker_stopped),
    }
}

#[derive(Debug)]
enum Stopped {
    Quit,
    ServerStopped,
}

struct Supervision {
    shutdown: Box<dyn FnOnce() + Send>,
    server: ServerThread,
}

type ServerThread = JoinHandle<Result<Result<(), String>, RecvError>>;

fn follow_server(ended: Receiver<Result<(), String>>, events: Sender<Event>) -> ServerThread {
    std::thread::spawn(move || {
        let end = ended.recv();
        if events.send(Event::ServerStopped).is_err() {
            tracing::debug!("TUI event loop exited before server stop notice");
        }
        end
    })
}

fn pump(
    model: &mut Model,
    terminal: &mut Terminal,
    runner: &mut Runner,
    events: &Receiver<Event>,
) -> Result<Stopped, Error> {
    let mut stopped = Stopped::Quit;
    terminal.draw(model).map_err(Error::Terminal)?;
    while !model.finished {
        let Ok(event) = events.recv() else {
            break;
        };
        if let Event::InputFailed(error) = event {
            return Err(Error::Input(error));
        }
        if let Event::ServerStopped = &event {
            stopped = Stopped::ServerStopped;
        }
        if runner.feed(model, event) {
            terminal.suspend(model).map_err(Error::Terminal)?;
        }
        terminal.draw(model).map_err(Error::Terminal)?;
    }
    Ok(stopped)
}

fn join_server(server: ServerThread, outcome: Option<&Stopped>) -> Result<(), Error> {
    let while_running = matches!(outcome, Some(Stopped::ServerStopped));
    match server.join() {
        Ok(Ok(Ok(()))) if while_running => Err(Error::ServerStopped),
        Ok(Ok(Err(reason))) => Err(Error::Server(reason)),
        Ok(Err(RecvError)) if while_running => Err(Error::ServerVanished),
        Ok(Ok(Ok(())) | Err(RecvError)) => Ok(()),
        Err(_panic) => Err(Error::ServerVanished),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn followed(end: Option<Result<(), String>>) -> (ServerThread, Receiver<Event>) {
        let (report, ended) = channel();
        if let Some(end) = end {
            report.send(end).expect("thread receives end");
        }
        drop(report);
        let (events, received) = channel();
        (follow_server(ended, events), received)
    }

    #[test]
    fn vanishing_server_ends_interface_with_error() {
        let (server, events) = followed(None);
        assert!(matches!(events.recv(), Ok(Event::ServerStopped)));
        assert!(matches!(
            join_server(server, Some(&Stopped::ServerStopped)),
            Err(Error::ServerVanished)
        ));
    }

    #[test]
    fn vanishing_server_after_user_quit_is_not_an_interface_error() {
        let (server, _events) = followed(None);
        assert!(join_server(server, Some(&Stopped::Quit)).is_ok());
    }

    #[test]
    fn reported_server_failure_is_propagated_after_quit() {
        let (server, _events) = followed(Some(Err("disk full".to_owned())));
        assert!(matches!(
            join_server(server, Some(&Stopped::Quit)),
            Err(Error::Server(reason)) if reason == "disk full"
        ));
    }
}
