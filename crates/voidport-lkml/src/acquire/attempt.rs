use super::{
    AttemptLog, Session,
    error::{AttemptFailure, CollectError, IncompleteAttempt, ReplayError},
    query_arguments,
    signals::{Cancelled, Signals, UnconfirmedPublication},
};
use crate::{
    cli::Collect,
    model::{self, Attempt, AttemptState, ClockError, Outcome, Tool, Unit},
    staging::AttemptHandle,
    storage::{DataDirectory, Directory, Writer, attempt_name},
};
use std::{io::Write as _, time::Duration};
use tokio::time::Instant;

pub(super) async fn run_attempt(
    corpus: &mut Writer,
    signals: &mut Signals,
    tool: &Tool,
    options: &Collect,
    unit: Unit,
) -> Result<(), CollectError> {
    let mut id = corpus
        .state()
        .records
        .attempts
        .iter()
        .map(|attempt| attempt.id)
        .max()
        .unwrap_or(0)
        .checked_add(1)
        .ok_or(CollectError::AttemptIdsExhausted)?;
    let attempts = corpus.data_dir(DataDirectory::Attempts)?;
    while attempts
        .exists(&attempt_name(id))
        .map_err(CollectError::AttemptDirectory)?
    {
        id = id.checked_add(1).ok_or(CollectError::AttemptIdsExhausted)?;
    }
    let directory = attempts
        .mkdir(&attempt_name(id))
        .map_err(CollectError::AttemptDirectory)?;
    for name in ["home", "config", "data", "cache", "state", "temporary"] {
        directory
            .create(name)
            .map_err(CollectError::AttemptDirectory)?;
    }
    let runtime = tempfile::Builder::new()
        .prefix("vpl-")
        .tempdir()
        .map_err(CollectError::Runtime)?;
    let arguments = query_arguments(
        &corpus.state().configuration.sources[unit.source],
        &corpus.state().configuration.queries[unit.query],
    );
    let attempt = corpus.add_attempt(Attempt {
        id,
        unit,
        directory: DataDirectory::Attempts.path(&attempt_name(id)),
        runtime: runtime
            .path()
            .to_str()
            .ok_or(CollectError::RuntimePath)?
            .into(),
        tool: tool.clone(),
        arguments: arguments.clone(),
        timeout_seconds: options.timeout_seconds.get(),
        delay_seconds: options.delay_seconds.get(),
        started: model::now().map_err(CollectError::Clock)?,
        finished: None,
        state: AttemptState::Running,
        exit_code: None,
        cleanup: "not established".into(),
        errors: vec![],
        deliveries: vec![],
    })?;
    corpus.publish()?;
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(options.timeout_seconds.get()))
        .ok_or(CollectError::Deadline)?;
    let mut session = Session {
        directory,
        runtime,
        tool: tool.clone(),
        daemon: None,
    };
    let (exit_code, mut failures) = session
        .acquire(corpus, attempt, &arguments, deadline, signals)
        .await;
    let outcome = outcome(exit_code, &failures).map_err(CollectError::Clock)?;
    corpus.record_outcome(attempt, outcome)?;
    if let Err(error) = corpus.publish() {
        if failures.iter().any(AttemptFailure::is_cancellation) {
            return Err(CollectError::Cancelled(Cancelled {
                publication: Some(UnconfirmedPublication(error)),
            }));
        }
        return Err(error.into());
    }
    if !failures.is_empty() {
        let replay_failures = [AttemptLog::Setup, AttemptLog::Query, AttemptLog::Cleanup]
            .into_iter()
            .filter_map(|log| replay(&session.directory, log).err())
            .collect();
        let cancellation = signals.is_cancelled().then(|| Cancelled {
            publication: record_interruption(corpus, attempt, &mut failures),
        });
        return Err(CollectError::Incomplete(Box::new(IncompleteAttempt {
            id,
            failures,
            cancellation,
            replay: replay_failures,
        })));
    }
    Ok(())
}

fn record_interruption(
    corpus: &mut Writer,
    attempt: AttemptHandle,
    failures: &mut Vec<AttemptFailure>,
) -> Option<UnconfirmedPublication> {
    if failures.iter().any(AttemptFailure::is_cancellation) {
        return None;
    }
    let cancelled = AttemptFailure::Cancelled;
    match corpus.fail(attempt, cancelled.to_string()) {
        Ok(()) => {
            failures.push(cancelled);
            corpus.publish().err()
        }
        Err(error) => Some(error),
    }
    .map(UnconfirmedPublication)
}

fn replay(directory: &Directory, log: AttemptLog) -> Result<(), ReplayError> {
    let name = log.stderr();
    if directory
        .exists(&name)
        .map_err(|source| ReplayError::Find { log, source })?
    {
        let bytes = directory
            .read(&name)
            .map_err(|source| ReplayError::Read { log, source })?;
        std::io::stderr()
            .write_all(&bytes)
            .map_err(|source| ReplayError::Write { log, source })?;
    }
    Ok(())
}

/// The daemon is recorded as terminated when no failure of the cleanup is among
/// `failures`.
fn outcome(exit_code: Option<i32>, failures: &[AttemptFailure]) -> Result<Outcome, ClockError> {
    Ok(Outcome {
        state: if failures.is_empty() {
            AttemptState::Complete
        } else {
            AttemptState::Failed
        },
        exit_code,
        finished: model::now()?,
        cleanup: failures
            .iter()
            .find(|failure| matches!(failure, AttemptFailure::Cleanup(_)))
            .map_or_else(|| "terminated".into(), ToString::to_string),
        errors: failures.iter().map(ToString::to_string).collect(),
    })
}
