// SPDX-License-Identifier: GPL-3.0-only

use std::collections::VecDeque;
use std::path::Path;
use std::sync::Arc;

use crate::client::{Command, StopError, Worker};
use crate::event::{Effect, Event, Retry, Shortage};
use crate::model::Model;
use crate::model::logs::Watch;
use crate::tail::{Ended, Report, Stopped, Tail, WatchError};
use crate::update::update;

#[derive(Debug)]
pub struct Runner {
    worker: Worker,
    tail: Tail,
}

impl Runner {
    #[must_use]
    pub fn new(worker: Worker) -> Self {
        Self {
            worker,
            tail: Tail::new(),
        }
    }

    pub fn feed(&mut self, model: &mut Model, event: Event) -> bool {
        let mut suspend = false;
        let mut events = VecDeque::from([event]);
        while let Some(event) = events.pop_front() {
            for effect in update(model, event) {
                match effect {
                    Effect::Suspend => suspend = true,
                    effect => events.extend(self.run(effect)),
                }
            }
        }
        suspend
    }

    fn run(&mut self, effect: Effect) -> Vec<Event> {
        match effect {
            Effect::Fetch(fetch) => self.worker.send(Command::Fetch(fetch)),
            Effect::Mutate {
                correlation,
                request,
            } => self.worker.send(Command::Mutate {
                correlation,
                request,
            }),
            Effect::FollowLog { path } => {
                self.stop_following();
                let Some(sender) = self.worker.events() else {
                    return Vec::new();
                };
                let watched = path.clone();
                let followed = self.tail.follow(&path, move |report| {
                    sender.send(reported(&watched, report)).is_ok()
                });
                return vec![match followed {
                    Ok(read) => Event::LogRead(read),
                    Err(error) => reported(&path, Report::Ended(Ended::Failed(error))),
                }];
            }
            Effect::ReadLog { path } => return vec![Event::LogRead(self.tail.read(&path))],
            Effect::RestartWaits => self.worker.restart(),
            Effect::StopFollowingLog => self.stop_following(),
            Effect::Quit | Effect::Suspend => {}
        }
        Vec::new()
    }

    fn stop_following(&mut self) {
        let Err(stopped) = self.tail.stop() else {
            return;
        };
        let error = &stopped as &(dyn std::error::Error + 'static);
        match &stopped {
            Stopped::Wake { path, .. } => tracing::warn!(
                path = %path.display(),
                error,
                "cannot wake previous log watch thread; it will exit on next file change or TUI exit"
            ),
            Stopped::Panicked(panicked) => tracing::error!(
                path = %panicked.path.display(),
                error,
                "previous log watch thread panicked while stopping"
            ),
        }
    }

    pub fn stop(&mut self) -> Result<(), RunnerError> {
        let tail = self.tail.stop().map_err(RunnerError::Log);
        let worker = self.worker.stop().map_err(RunnerError::Worker);
        tail.and(worker)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RunnerError {
    #[error(transparent)]
    Log(Stopped),
    #[error(transparent)]
    Worker(StopError),
}

fn reported(path: &Path, report: Report) -> Event {
    match report {
        Report::Changed => Event::LogChanged,
        Report::Watching => Event::LogWatch(Watch::Watching),
        Report::Retrying(retry) => {
            record_retry(path, &retry);
            Event::LogWatch(Watch::Retrying(retry))
        }
        Report::Ended(ended) => {
            record_end(path, &ended);
            Event::LogWatch(Watch::Stopped(Arc::new(ended)))
        }
    }
}

fn record_retry(path: &Path, retry: &Retry<WatchError>) {
    let path = path.display();
    let tries = retry.tries;
    let error = &*retry.cause as &(dyn std::error::Error + 'static);
    match retry.shortage {
        Shortage::Memory => tracing::info!(
            %path,
            tries,
            error,
            "log watch hit memory shortage; retrying after pause"
        ),
        Shortage::Instances => tracing::info!(
            %path,
            tries,
            error,
            "log watch hit inotify instance or open file limit; retrying after pause"
        ),
        Shortage::Files => tracing::info!(
            %path,
            tries,
            error,
            "log watch hit system open file limit; retrying after pause"
        ),
        Shortage::Watches => tracing::info!(
            %path,
            tries,
            error,
            "log watch hit inotify watch limit or memory shortage; retrying after pause"
        ),
    }
}

fn record_end(path: &Path, ended: &Ended) {
    let path = path.display();
    let error = ended as &(dyn std::error::Error + 'static);
    match ended {
        Ended::Failed(_) => tracing::error!(
            %path,
            error,
            "log watch stopped permanently; press r on Logs after resolving the cause"
        ),
        Ended::Panicked(_) => tracing::error!(
            %path,
            error,
            "log watch thread panicked; press r on Logs to restart it"
        ),
    }
}
