// SPDX-License-Identifier: GPL-2.0

//! Reads no kernel object: the host tests compile this file on its own.

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::num::ParseIntError;

/// A line of the trace of the kernel past its header.
#[derive(Debug)]
pub(crate) struct TraceRecord {
    /// The pid of the task that made the record. The name in front of it
    /// comes from a cache that may not contain the task yet, and then shows
    /// `<...>`.
    pub(crate) task: i32,
    line: String,
}

impl TraceRecord {
    pub(crate) fn parse(line: &str) -> Result<Self, RecordError> {
        let record = || line.to_owned();
        let (head, _) = line
            .split_once(" [")
            .ok_or_else(|| RecordError::WithoutProcessor { record: record() })?;
        let (_, task) = head
            .trim_end()
            .rsplit_once('-')
            .ok_or_else(|| RecordError::WithoutTask { record: record() })?;
        let task = task.parse().map_err(|source| RecordError::TaskNotANumber {
            record: record(),
            source,
        })?;
        Ok(Self {
            task,
            line: record(),
        })
    }

    pub(crate) fn line(&self) -> &str {
        &self.line
    }

    /// The name of the event of the record, such as `sched_waking`, which
    /// follows the time of the record.
    pub(crate) fn event(&self) -> Result<&str, RecordError> {
        self.line
            .split_once(" [")
            .and_then(|(_, after_task)| after_task.split(": ").nth(1))
            .ok_or_else(|| RecordError::WithoutEvent {
                record: self.line.clone(),
            })
    }

    /// The value of the field `name`, without its quotes.
    pub(crate) fn field(&self, name: &str) -> Result<&str, RecordError> {
        let (_, value) = self.line.split_once(&format!(" {name}=")).ok_or_else(|| {
            RecordError::WithoutField {
                record: self.line.clone(),
                name: name.to_owned(),
            }
        })?;
        Ok(match value.strip_prefix('"') {
            Some(quoted) => quoted.split('"').next().unwrap_or_default(),
            None => value.split(' ').next().unwrap_or_default(),
        })
    }
}

/// The records of `trace`, the text of the trace file.
pub(crate) fn records(trace: &str) -> Result<Vec<TraceRecord>, TraceError> {
    trace
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(TraceRecord::parse)
        .collect::<Result<_, _>>()
        .map_err(|source| TraceError::Unreadable {
            source,
            trace: trace.to_owned(),
        })
}

/// The one task in `tasks`, the tasks whose name starts with `prefix`.
pub(crate) fn only_task(prefix: &str, tasks: Vec<i32>) -> Result<i32, TaskLookupError> {
    match tasks[..] {
        [task] => Ok(task),
        [] => Err(TaskLookupError::Absent {
            prefix: prefix.to_owned(),
        }),
        _ => Err(TaskLookupError::Several {
            prefix: prefix.to_owned(),
            tasks,
        }),
    }
}

/// The one task whose name starts with `prefix` among the tasks that made
/// `records`. `name_of` reads the name of a task, and `None` once the task
/// has exited.
pub(crate) fn find_task_named_in(
    records: Vec<TraceRecord>,
    prefix: &str,
    name_of: impl Fn(i32) -> io::Result<Option<String>>,
) -> Result<i32, TraceError> {
    let tasks: BTreeSet<_> = records.iter().map(|record| record.task).collect();
    let examined = tasks
        .into_iter()
        .map(|task| match name_of(task) {
            Ok(name) => Ok(Examined { task, name }),
            Err(source) => Err(TraceError::NameUnreadable { task, source }),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let named = examined
        .iter()
        .filter(|examined| {
            examined
                .name
                .as_ref()
                .is_some_and(|name| name.starts_with(prefix))
        })
        .map(|examined| examined.task)
        .collect();
    only_task(prefix, named).map_err(|source| TraceError::Lookup {
        source,
        examined,
        records,
    })
}

/// A task that made a record, with its name, and `None` once it has exited.
pub(crate) struct Examined {
    task: i32,
    name: Option<String>,
}

pub(crate) enum RecordError {
    WithoutProcessor {
        record: String,
    },
    WithoutTask {
        record: String,
    },
    TaskNotANumber {
        record: String,
        source: ParseIntError,
    },
    WithoutEvent {
        record: String,
    },
    WithoutField {
        record: String,
        name: String,
    },
}

impl fmt::Display for RecordError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WithoutProcessor { record } => {
                write!(
                    formatter,
                    "the record does not show its processor: {record}"
                )
            }
            Self::WithoutTask { record } => {
                write!(formatter, "the record does not show its task: {record}")
            }
            Self::TaskNotANumber { record, source } => write!(
                formatter,
                "the task of the record is not a number ({source}): {record}"
            ),
            Self::WithoutEvent { record } => {
                write!(formatter, "the record does not show its event: {record}")
            }
            Self::WithoutField { record, name } => {
                write!(formatter, "the record does not show {name}: {record}")
            }
        }
    }
}

// The guest tests end with the error they return, which the test binary
// prints with `Debug`.
impl fmt::Debug for RecordError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

impl std::error::Error for RecordError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::TaskNotANumber { source, .. } => Some(source),
            _ => None,
        }
    }
}

pub(crate) enum TaskLookupError {
    Absent { prefix: String },
    Several { prefix: String, tasks: Vec<i32> },
}

impl fmt::Display for TaskLookupError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Absent { prefix } => write!(formatter, "task not found: {prefix}"),
            Self::Several { prefix, tasks } => {
                write!(formatter, "several tasks match {prefix}: {tasks:?}")
            }
        }
    }
}

impl fmt::Debug for TaskLookupError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

impl std::error::Error for TaskLookupError {}

pub(crate) enum TraceError {
    Unreadable {
        source: RecordError,
        trace: String,
    },
    NameUnreadable {
        task: i32,
        source: io::Error,
    },
    Lookup {
        source: TaskLookupError,
        examined: Vec<Examined>,
        records: Vec<TraceRecord>,
    },
}

impl fmt::Display for TraceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable { source, trace } => {
                write!(formatter, "{source}, in the trace:\n{trace}")
            }
            Self::NameUnreadable { task, source } => {
                write!(
                    formatter,
                    "the name of the task {task} cannot be read: {source}"
                )
            }
            Self::Lookup {
                source,
                examined,
                records,
            } => {
                match source {
                    TaskLookupError::Absent { prefix } => write!(
                        formatter,
                        "the trace does not contain a task named {prefix}:"
                    )?,
                    TaskLookupError::Several { prefix, .. } => write!(
                        formatter,
                        "the trace contains several tasks named {prefix}:"
                    )?,
                }
                for Examined { task, name } in examined {
                    match name {
                        Some(name) => write!(formatter, "\nthe task {task} is named {name}")?,
                        None => write!(formatter, "\nthe task {task} has exited")?,
                    }
                }
                for record in records {
                    write!(formatter, "\n{}", record.line)?;
                }
                Ok(())
            }
        }
    }
}

impl fmt::Debug for TraceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

impl std::error::Error for TraceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unreadable { source, .. } => Some(source),
            Self::NameUnreadable { source, .. } => Some(source),
            Self::Lookup { source, .. } => Some(source),
        }
    }
}
