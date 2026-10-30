// SPDX-License-Identifier: GPL-3.0-only

use serde::Deserialize;

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(tag = "event", rename_all = "kebab-case", deny_unknown_fields)]
pub(super) enum EventLine {
    Snapshot {
        v: u32,
        entries: Vec<EventShare>,
    },
    Added {
        v: u32,
        path: String,
        mode: EventMode,
        kind: EventKind,
    },
    Changed {
        v: u32,
        path: String,
        mode: EventMode,
        kind: EventKind,
    },
    Removed {
        v: u32,
        path: String,
    },
    Lapsed {
        v: u32,
    },
    Stalled {
        v: u32,
    },
    Disconnected {
        v: u32,
    },
    Resumed {
        v: u32,
    },
    Ended {
        v: u32,
        reason: EndReason,
    },
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct EventShare {
    pub(super) path: String,
    pub(super) mode: EventMode,
    pub(super) kind: EventKind,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum EventMode {
    Rw,
    Ro,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum EventKind {
    Unknown,
    Directory,
    File,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(super) enum EndReason {
    NamespaceRemoved,
    MountClosed,
    Other,
}
