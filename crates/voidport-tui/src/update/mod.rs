// SPDX-License-Identifier: GPL-3.0-only

mod dialog;
mod input;

use std::path::PathBuf;

use voidport_control::{ControlError, ErrorCode, Reply};

use crate::event::{Correlation, Effect, Event, Failure, Fetch, Part};
use crate::model::{Changes, Connection, Model, Reconciled, Screen, ServerFacts, Status, View};
use crate::tail::LogRead;

pub fn update(model: &mut Model, event: Event) -> Vec<Effect> {
    let mut effects = step(model, event);
    effects.extend(reconcile(model));
    if model.status == Status::Refreshing && !model.fetches.in_flight() {
        model.status = Status::Empty;
    }
    effects
}

fn step(model: &mut Model, event: Event) -> Vec<Effect> {
    match event {
        Event::Key(key) => input::key(model, key),
        Event::Resize { width, height } => {
            model.size = (width, height);
            Vec::new()
        }
        Event::Refresh => {
            model.fetches.stale_all();
            Vec::new()
        }
        Event::Fetched { fetch, result } => {
            model.fetches.answered(&fetch);
            fetched(model, &fetch, result);
            Vec::new()
        }
        Event::LogRead(read) => {
            tailed(model, read);
            Vec::new()
        }
        Event::LogChanged => model
            .following
            .clone()
            .map(|path| Effect::ReadLog { path })
            .into_iter()
            .collect(),
        Event::Answered {
            correlation,
            result,
        } => answered(model, correlation, result),
        Event::Connected => {
            connected(model);
            Vec::new()
        }
        Event::Disconnected(outage) => {
            model.connection = Connection::Lost(outage);
            model.fetches.clear();
            Vec::new()
        }
        Event::WaitRetrying { part, retry } => {
            match part {
                Part::Answering => model.connection = Connection::Retrying(retry),
                Part::Following => model.changes = Changes::Retrying(retry),
            }
            Vec::new()
        }
        Event::WaitStopped { part, cause } => {
            match part {
                Part::Answering => model.connection = Connection::Stopped(cause),
                Part::Following => model.changes = Changes::Stopped(cause),
            }
            Vec::new()
        }
        Event::Following => {
            model.changes = Changes::Following;
            model.fetches.stale_all();
            Vec::new()
        }
        Event::NotFollowing { cause, ended } => {
            model.changes = Changes::NotFollowing { cause, ended };
            Vec::new()
        }
        Event::ServerStopped => {
            model.finished = true;
            Vec::new()
        }
        Event::LogWatch(watch) => {
            model.logs.watch = watch;
            Vec::new()
        }
        Event::Stop | Event::InputEnded | Event::InputFailed(_) => quit(model),
    }
}

pub(crate) fn quit(model: &mut Model) -> Vec<Effect> {
    model.finished = true;
    vec![Effect::Quit]
}

pub(crate) fn views(model: &Model, screen: Screen) -> Vec<Fetch> {
    match screen {
        Screen::Overview => vec![Fetch::ServerInfo, Fetch::Sessions],
        Screen::Namespaces => vec![Fetch::Namespaces],
        Screen::Rules | Screen::Ownership | Screen::Modes => {
            let mut fetches = vec![Fetch::Namespaces];
            if let Some(name) = model.selected_namespace() {
                fetches.push(Fetch::Namespace(name));
            }
            fetches
        }
        Screen::Sessions => vec![Fetch::Sessions],
        Screen::Logs => vec![Fetch::ServerInfo],
    }
}

fn reconcile(model: &mut Model) -> Vec<Effect> {
    let selected = model.selected_namespace();
    model.fetches.retain(|fetch| match fetch {
        Fetch::Namespace(name) => Some(name) == selected.as_ref(),
        Fetch::ServerInfo | Fetch::Namespaces | Fetch::Sessions => true,
    });
    let needed = if model.connection.is_connected() {
        views(model, model.screen)
    } else {
        Vec::new()
    };
    let started = model.fetches.start(&needed);
    for fetch in &started {
        match fetch {
            Fetch::ServerInfo => model.server.requested(),
            Fetch::Namespaces => model.namespaces.requested(),
            Fetch::Namespace(_) => model.namespace.requested(),
            Fetch::Sessions => model.sessions.requested(),
        }
    }
    let mut effects: Vec<Effect> = started.into_iter().map(Effect::Fetch).collect();
    effects.extend(follow_log(model));
    effects
}

fn follow_log(model: &mut Model) -> Option<Effect> {
    let wanted = (model.screen == Screen::Logs)
        .then(|| model.log_file().map(PathBuf::from))
        .flatten();
    if wanted == model.following {
        return None;
    }
    model.following.clone_from(&wanted);
    Some(if let Some(path) = wanted {
        let text = path.display().to_string();
        if model.logs.source.as_deref() != Some(text.as_str()) {
            model.logs.restart(text);
        }
        Effect::FollowLog { path }
    } else {
        model.logs.source = None;
        Effect::StopFollowingLog
    })
}

fn tailed(model: &mut Model, read: LogRead) {
    let path = read.path.display().to_string();
    if model.logs.source.as_deref() != Some(path.as_str()) {
        model.logs.restart(path);
    }
    if let Some(error) = read.trouble.as_deref()
        && model.logs.trouble != read.trouble
    {
        tracing::warn!(
            path = %read.path.display(),
            error,
            "failed to read server log file"
        );
    }
    model.logs.trouble = read.trouble;
    model.logs.append(read.lines);
}

fn fetched(model: &mut Model, fetch: &Fetch, result: Result<Reply, Failure>) {
    let result = match result {
        Ok(reply) => reply,
        Err(failure) => {
            fail(model, fetch, &failure);
            return;
        }
    };
    match (fetch, result) {
        (
            Fetch::ServerInfo,
            Reply::ServerInfo {
                version,
                state_file,
                control_socket,
                namespaces,
                listeners,
                log_file,
                ..
            },
        ) => {
            model.version = Some(version.clone());
            model.server = View::Ready(ServerFacts {
                version,
                state_file,
                control_socket,
                namespaces,
                listeners,
                log_file,
            });
        }
        (Fetch::Namespaces, Reply::NamespaceList { namespaces }) => {
            model.namespaces = View::Ready(namespaces);
            let keys = model.namespace_keys();
            if let Reconciled::Dropped(gone) = model.namespace_selection.reconcile(&keys) {
                model.status = Status::info(format!("namespace \"{gone}\" was removed"));
                model.namespace.invalidate();
            }
        }
        (Fetch::Namespace(name), Reply::Namespace { namespace }) => {
            if Some(name) == model.selected_namespace().as_ref() {
                model.adopt_namespace(namespace);
                let keys = model.rule_keys();
                if let Reconciled::Dropped(gone) = model.rule_selection.reconcile(&keys) {
                    model.status = Status::info(format!("rule {gone} was removed"));
                }
            }
        }
        (Fetch::Sessions, Reply::SessionList { sessions }) => {
            model.sessions = View::Ready(sessions);
            let keys = model.session_keys();
            if let Reconciled::Dropped(gone) = model.session_selection.reconcile(&keys) {
                model.status = Status::info(format!("session {gone} ended"));
            }
        }
        (fetch, reply) => fail(
            model,
            fetch,
            &Failure::Mismatched {
                fetch: fetch.clone(),
                reply: Box::new(reply),
            },
        ),
    }
}

fn fail(model: &mut Model, fetch: &Fetch, failure: &Failure) {
    tracing::warn!(
        view = ?fetch,
        error = ?failure,
        "failed to load view from voidportd"
    );
    let message = failure.to_string();
    match fetch {
        Fetch::ServerInfo => model.server = View::Failed(message),
        Fetch::Namespaces => model.namespaces = View::Failed(message),
        Fetch::Namespace(_) => model.namespace = View::Failed(message),
        Fetch::Sessions => model.sessions = View::Failed(message),
    }
}

fn answered(
    model: &mut Model,
    correlation: Correlation,
    result: Result<Reply, Failure>,
) -> Vec<Effect> {
    let Some(pending) = model.pending.as_ref() else {
        return Vec::new();
    };
    if pending.correlation != correlation {
        return Vec::new();
    }
    let Some(pending) = model.pending.take() else {
        return Vec::new();
    };
    match result {
        Ok(_) => {
            model.status = Status::success(format!("{}: applied", pending.description));
            if pending.origin == Screen::Modes {
                model.modes.applied();
            }
            model.fetches.stale_all();
            Vec::new()
        }
        Err(failure) => {
            tracing::warn!(
                request = %pending.description,
                error = %failure,
                "control request failed"
            );
            model.status = Status::failure(match failure {
                Failure::Rejected(ControlError {
                    code: ErrorCode::UnknownOperation,
                    ..
                }) => format!(
                    "{} failed: operation not supported by server (version mismatch)",
                    pending.description
                ),
                failure => format!("{} failed: {failure}", pending.description),
            });
            Vec::new()
        }
    }
}

fn connected(model: &mut Model) {
    model.connection = Connection::Connected;
    model.server.invalidate();
    model.namespaces.invalidate();
    model.namespace.invalidate();
    model.sessions.invalidate();
    model.fetches.clear();
}

#[cfg(test)]
mod tests;
