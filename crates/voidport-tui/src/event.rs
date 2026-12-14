// SPDX-License-Identifier: GPL-3.0-only

use std::path::PathBuf;
use std::sync::Arc;

use crossterm::event::KeyEvent;
use rustix::io::Errno;
use voidport_control::client::ClientError;
use voidport_control::{ControlError, NamespaceName, Reply, Request};
use voidport_inotify::{AppearanceWatchError, WaitError};

use crate::model::Outage;
use crate::model::logs::Watch;
use crate::tail::LogRead;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Correlation(pub u64);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fetch {
    ServerInfo,
    Namespaces,
    Namespace(NamespaceName),
    Sessions,
}

impl Fetch {
    #[must_use]
    pub fn request(&self) -> Request {
        match self {
            Self::ServerInfo => Request::ServerInfo {},
            Self::Namespaces => Request::NamespaceList {},
            Self::Namespace(name) => Request::NamespaceShow { name: name.clone() },
            Self::Sessions => Request::SessionList {},
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    Rejected(ControlError),
    Transport(String),
    Unexpected(String),
    Mismatched { fetch: Fetch, reply: Box<Reply> },
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected(error) => write!(f, "{error}"),
            Self::Transport(message) | Self::Unexpected(message) => f.write_str(message),
            Self::Mismatched { .. } => f.write_str(
                "server returned an unexpected reply type; check that TUI and voidportd versions match",
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    Answering,
    Following,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shortage {
    Memory,
    Instances,
    Files,
    Watches,
}

impl Shortage {
    #[must_use]
    pub fn of_poll(errno: Errno) -> Option<Self> {
        (errno == Errno::NOMEM).then_some(Self::Memory)
    }

    #[must_use]
    pub fn of_inotify_init(errno: Errno) -> Option<Self> {
        match errno {
            Errno::MFILE => Some(Self::Instances),
            Errno::NFILE => Some(Self::Files),
            Errno::NOMEM => Some(Self::Memory),
            _ => None,
        }
    }

    #[must_use]
    pub fn of_inotify_add_watch(errno: Errno) -> Option<Self> {
        match errno {
            Errno::NOSPC => Some(Self::Watches),
            Errno::NOMEM => Some(Self::Memory),
            _ => None,
        }
    }

    #[must_use]
    pub fn of_appearance_watch(error: &AppearanceWatchError) -> Option<Self> {
        match error {
            AppearanceWatchError::Init { source, .. } => Self::of_inotify_init(*source),
            AppearanceWatchError::Add { source, .. } => Self::of_inotify_add_watch(*source),
            AppearanceWatchError::NoName { .. } | AppearanceWatchError::Read { .. } => None,
        }
    }
}

#[derive(Debug)]
pub struct Retry<E> {
    pub tries: u64,
    pub cause: Arc<E>,
    pub shortage: Shortage,
    pub widest: bool,
}

impl<E> Clone for Retry<E> {
    fn clone(&self) -> Self {
        Self {
            tries: self.tries,
            cause: Arc::clone(&self.cause),
            shortage: self.shortage,
            widest: self.widest,
        }
    }
}

#[derive(Clone, Debug)]
pub enum Event {
    Key(KeyEvent),
    Resize {
        width: u16,
        height: u16,
    },
    Refresh,
    Fetched {
        fetch: Fetch,
        result: Result<Reply, Failure>,
    },
    LogRead(LogRead),
    LogChanged,
    Answered {
        correlation: Correlation,
        result: Result<Reply, Failure>,
    },
    Connected,
    Disconnected(Outage),
    WaitRetrying {
        part: Part,
        retry: Retry<WaitError>,
    },
    WaitStopped {
        part: Part,
        cause: Arc<WaitError>,
    },
    Following,
    NotFollowing {
        cause: Arc<ClientError>,
        ended: bool,
    },
    LogWatch(Watch),
    InputFailed(Arc<std::io::Error>),
    InputEnded,
    ServerStopped,
    Stop,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    Fetch(Fetch),
    Mutate {
        correlation: Correlation,
        request: Request,
    },
    FollowLog {
        path: PathBuf,
    },
    ReadLog {
        path: PathBuf,
    },
    StopFollowingLog,
    RestartWaits,
    Suspend,
    Quit,
}

#[must_use]
pub fn describe(error: &(dyn std::error::Error + 'static)) -> String {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    message
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_fetch_maps_to_its_control_request() {
        let name = NamespaceName::new("p").expect("valid namespace name");
        assert_eq!(Fetch::ServerInfo.request(), Request::ServerInfo {});
        assert_eq!(Fetch::Namespaces.request(), Request::NamespaceList {});
        assert_eq!(
            Fetch::Namespace(name.clone()).request(),
            Request::NamespaceShow { name }
        );
        assert_eq!(Fetch::Sessions.request(), Request::SessionList {});
    }

    #[test]
    fn describe_includes_full_error_chain() {
        let error = ClientError::Connect {
            socket: PathBuf::from("/run/missing.sock"),
            source: std::io::Error::from(std::io::ErrorKind::NotFound),
        };
        let described = describe(&error);
        assert!(described.contains("/run/missing.sock"), "{described}");
        assert!(described.contains("not found"), "{described}");
    }

    #[test]
    fn temporary_errnos_map_to_shortages() {
        assert_eq!(Shortage::of_poll(Errno::NOMEM), Some(Shortage::Memory));
        assert_eq!(Shortage::of_poll(Errno::INTR), None);
        assert_eq!(
            Shortage::of_inotify_init(Errno::MFILE),
            Some(Shortage::Instances)
        );
        assert_eq!(
            Shortage::of_inotify_init(Errno::NFILE),
            Some(Shortage::Files)
        );
        assert_eq!(Shortage::of_inotify_init(Errno::INVAL), None);
        assert_eq!(
            Shortage::of_inotify_add_watch(Errno::NOSPC),
            Some(Shortage::Watches)
        );
        assert_eq!(Shortage::of_inotify_add_watch(Errno::ACCESS), None);
    }

    #[test]
    fn failure_formats_user_facing_message() {
        let rejected = Failure::Rejected(ControlError::new(
            voidport_control::ErrorCode::NotFound,
            "no namespace \"p\"",
        ));
        assert_eq!(rejected.to_string(), "not-found: no namespace \"p\"");
        assert_eq!(
            Failure::Transport("connection reset".to_owned()).to_string(),
            "connection reset"
        );
    }

    #[test]
    fn mismatched_reply_keeps_internal_details_in_debug_only() {
        let mismatched = Failure::Mismatched {
            fetch: Fetch::Sessions,
            reply: Box::new(Reply::Done {}),
        };
        let shown = mismatched.to_string();
        assert!(!shown.contains("Sessions"), "{shown}");
        assert!(!shown.contains("Done"), "{shown}");
        let logged = format!("{mismatched:?}");
        assert!(logged.contains("Sessions"), "{logged}");
        assert!(logged.contains("Done"), "{logged}");
    }
}
