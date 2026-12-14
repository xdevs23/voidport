// SPDX-License-Identifier: GPL-3.0-only

pub mod fetches;
pub mod form;
pub mod list;
pub mod logs;
pub mod view;

use std::path::PathBuf;
use std::sync::Arc;

use voidport_control::client::ClientError;
use voidport_control::{
    ListenerInfo, NamespaceName, NamespaceSpec, NamespaceSummary, Rule, SessionSummary,
};
use voidport_inotify::WaitError;

pub use fetches::Fetches;
pub use form::Form;
pub(crate) use form::FormKind;
pub(crate) use list::Reconciled;
pub use list::Selection;
pub use logs::Logs;
pub use view::View;

use crate::event::{Correlation, Retry};

pub(crate) fn delete_last_character(text: &mut String) {
    text.truncate(
        text.char_indices()
            .next_back()
            .map_or(0, |(index, _)| index),
    );
}

pub const MIN_WIDTH: u16 = 64;

pub const MIN_HEIGHT: u16 = 16;

pub(crate) const SCREENS: &[Screen] = &[
    Screen::Overview,
    Screen::Namespaces,
    Screen::Rules,
    Screen::Ownership,
    Screen::Modes,
    Screen::Sessions,
    Screen::Logs,
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Screen {
    #[default]
    Overview,
    Namespaces,
    Rules,
    Ownership,
    Modes,
    Sessions,
    Logs,
}

impl Screen {
    #[must_use]
    pub(crate) fn title(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Namespaces => "Namespaces",
            Self::Rules => "Rules",
            Self::Ownership => "Ownership",
            Self::Modes => "Permission/Auth",
            Self::Sessions => "Sessions",
            Self::Logs => "Logs",
        }
    }

    #[must_use]
    pub(crate) fn is_list(self) -> bool {
        matches!(self, Self::Namespaces | Self::Rules | Self::Sessions)
    }

    #[must_use]
    pub(crate) fn step(self, forward: bool) -> Self {
        let index = SCREENS
            .iter()
            .position(|screen| *screen == self)
            .unwrap_or(0);
        let len = SCREENS.len();
        SCREENS[if forward {
            (index + 1) % len
        } else {
            (index + len - 1) % len
        }]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Attach,
    Serving,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LaunchNotes {
    pub namespace: String,
    pub mounts: Vec<String>,
    pub control_command: String,
    pub auth_note: Option<String>,
}

#[derive(Clone, Debug)]
pub enum Connection {
    Connected,
    Lost(Outage),
    Retrying(Retry<WaitError>),
    Stopped(Arc<WaitError>),
}

impl Connection {
    #[must_use]
    pub fn is_connected(&self) -> bool {
        matches!(self, Self::Connected)
    }

    #[must_use]
    pub fn is_stopped(&self) -> bool {
        matches!(self, Self::Stopped(_))
    }
}

#[derive(Clone, Debug)]
pub struct Outage {
    pub cause: Arc<ClientError>,
    pub failed: u64,
    pub widest: bool,
    pub unwatched: bool,
}

impl Outage {
    #[must_use]
    pub fn new(cause: Arc<ClientError>) -> Self {
        Self {
            cause,
            failed: 0,
            widest: false,
            unwatched: false,
        }
    }
}

#[derive(Clone, Debug)]
pub enum Changes {
    Following,
    Retrying(Retry<WaitError>),
    Stopped(Arc<WaitError>),
    NotFollowing {
        cause: Arc<ClientError>,
        ended: bool,
    },
}

impl Changes {
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        matches!(
            self,
            Self::Stopped(_) | Self::NotFollowing { ended: true, .. }
        )
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Tone {
    #[default]
    Info,
    Success,
    Failure,
    Pending,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Said {
    pub message: String,
    pub tone: Tone,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Status {
    #[default]
    Empty,
    Refreshing,
    Said(Said),
}

impl Status {
    fn said(tone: Tone, message: impl Into<String>) -> Self {
        Self::Said(Said {
            message: message.into(),
            tone,
        })
    }

    #[must_use]
    pub(crate) fn info(message: impl Into<String>) -> Self {
        Self::said(Tone::Info, message)
    }

    #[must_use]
    pub(crate) fn success(message: impl Into<String>) -> Self {
        Self::said(Tone::Success, message)
    }

    #[must_use]
    pub fn failure(message: impl Into<String>) -> Self {
        Self::said(Tone::Failure, message)
    }

    #[must_use]
    pub(crate) fn pending(message: impl Into<String>) -> Self {
        Self::said(Tone::Pending, message)
    }

    #[must_use]
    pub fn tone(&self) -> Tone {
        match self {
            Self::Empty | Self::Refreshing => Tone::Info,
            Self::Said(said) => said.tone,
        }
    }

    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            Self::Empty => "",
            Self::Refreshing => "refreshing",
            Self::Said(said) => &said.message,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Pending {
    pub correlation: Correlation,
    pub description: String,
    pub origin: Screen,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Confirm {
    pub prompt: String,
    pub description: String,
    pub request: voidport_control::Request,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Dialog {
    Form(Form),
    Confirm(Confirm),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Modes {
    pub row: usize,
    pub permission: String,
    pub auth: String,
    pub namespace: Option<NamespaceName>,
    pub edited: bool,
}

impl Modes {
    fn sync(&mut self, spec: &NamespaceSpec) {
        if self.namespace.as_ref() != Some(&spec.name) {
            self.namespace = Some(spec.name.clone());
            self.edited = false;
        }
        if !self.edited {
            self.permission = spec.permission.to_string();
            self.auth = spec.auth.to_string();
        }
    }

    pub(crate) fn edit(&mut self) {
        self.edited = true;
    }

    pub(crate) fn applied(&mut self) {
        self.edited = false;
    }
}

#[derive(Clone, Debug)]
pub struct Model {
    pub screen: Screen,
    pub help: bool,
    pub help_scroll: usize,
    pub finished: bool,
    pub mode: Mode,
    pub socket: String,
    pub interface_log: PathBuf,
    pub notes: Option<LaunchNotes>,
    pub connection: Connection,
    pub changes: Changes,
    pub version: Option<String>,
    pub status: Status,
    pub size: (u16, u16),
    pub server: View<ServerFacts>,
    pub namespaces: View<Vec<NamespaceSummary>>,
    pub namespace_selection: Selection,
    pub namespace: View<NamespaceSpec>,
    pub rule_selection: Selection,
    pub modes: Modes,
    pub sessions: View<Vec<SessionSummary>>,
    pub session_selection: Selection,
    pub logs: Logs,
    pub following: Option<PathBuf>,
    pub fetches: Fetches,
    pub dialog: Option<Dialog>,
    pub(crate) pending: Option<Pending>,
    pub next_correlation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerFacts {
    pub version: String,
    pub state_file: String,
    pub control_socket: String,
    pub namespaces: usize,
    pub listeners: Vec<ListenerInfo>,
    pub log_file: Option<String>,
}

impl Model {
    #[must_use]
    pub fn new(
        mode: Mode,
        socket: impl Into<String>,
        interface_log: impl Into<PathBuf>,
        notes: Option<LaunchNotes>,
    ) -> Self {
        Self {
            screen: Screen::default(),
            help: false,
            help_scroll: 0,
            finished: false,
            mode,
            socket: socket.into(),
            interface_log: interface_log.into(),
            notes,
            connection: Connection::Connected,
            changes: Changes::Following,
            version: None,
            status: Status::Empty,
            size: (MIN_WIDTH, MIN_HEIGHT),
            server: View::Idle,
            namespaces: View::Idle,
            namespace_selection: Selection::default(),
            namespace: View::Idle,
            rule_selection: Selection::default(),
            modes: Modes::default(),
            sessions: View::Idle,
            session_selection: Selection::default(),
            logs: Logs::default(),
            following: None,
            fetches: Fetches::default(),
            dialog: None,
            pending: None,
            next_correlation: 1,
        }
    }

    #[must_use]
    pub(crate) fn fits(&self) -> bool {
        self.size.0 >= MIN_WIDTH && self.size.1 >= MIN_HEIGHT
    }

    pub(crate) fn scroll_help(&mut self, delta: isize) {
        let last = crate::keys::help_rows().saturating_sub(1);
        self.help_scroll = self.help_scroll.saturating_add_signed(delta).min(last);
    }

    #[must_use]
    pub fn log_file(&self) -> Option<&str> {
        self.server.ready()?.log_file.as_deref()
    }

    #[must_use]
    pub(crate) fn selected_namespace(&self) -> Option<NamespaceName> {
        NamespaceName::new(self.namespace_selection.selected()?).ok()
    }

    #[must_use]
    pub fn namespace_spec(&self) -> Option<&NamespaceSpec> {
        let spec = self.namespace.ready()?;
        (Some(spec.name.as_str()) == self.namespace_selection.selected()).then_some(spec)
    }

    #[must_use]
    pub fn namespace_keys(&self) -> Vec<String> {
        self.namespaces
            .ready()
            .map(|namespaces| {
                namespaces
                    .iter()
                    .map(|summary| summary.name.as_str().to_owned())
                    .collect()
            })
            .unwrap_or_default()
    }

    #[must_use]
    pub fn rule_keys(&self) -> Vec<String> {
        self.namespace_spec()
            .map(|spec| {
                spec.rules
                    .iter()
                    .map(|rule| rule.key().to_string())
                    .collect()
            })
            .unwrap_or_default()
    }

    #[must_use]
    pub(crate) fn selected_rule(&self) -> Option<&Rule> {
        let key = self.rule_selection.selected()?;
        self.namespace_spec()?
            .rules
            .iter()
            .find(|rule| rule.key().to_string() == key)
    }

    #[must_use]
    pub(crate) fn session_keys(&self) -> Vec<String> {
        self.sessions
            .ready()
            .map(|sessions| {
                sessions
                    .iter()
                    .map(|session| session.id.to_string())
                    .collect()
            })
            .unwrap_or_default()
    }

    #[must_use]
    pub(crate) fn keys(&self) -> Vec<String> {
        match self.screen {
            Screen::Namespaces => self.namespace_keys(),
            Screen::Rules => self.rule_keys(),
            Screen::Sessions => self.session_keys(),
            _ => Vec::new(),
        }
    }

    #[must_use]
    pub(crate) fn selection(&self) -> Option<&Selection> {
        match self.screen {
            Screen::Namespaces => Some(&self.namespace_selection),
            Screen::Rules => Some(&self.rule_selection),
            Screen::Sessions => Some(&self.session_selection),
            _ => None,
        }
    }

    pub(crate) fn selection_mut(&mut self) -> Option<&mut Selection> {
        match self.screen {
            Screen::Namespaces => Some(&mut self.namespace_selection),
            Screen::Rules => Some(&mut self.rule_selection),
            Screen::Sessions => Some(&mut self.session_selection),
            _ => None,
        }
    }

    pub(crate) fn adopt_namespace(&mut self, spec: NamespaceSpec) {
        self.modes.sync(&spec);
        self.namespace = View::Ready(spec);
    }

    pub(crate) fn correlate(&mut self) -> Correlation {
        let correlation = Correlation(self.next_correlation);
        self.next_correlation += 1;
        correlation
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn model() -> Model {
        Model::new(
            Mode::Attach,
            "/run/voidport/control.sock",
            "/var/lib/voidport/tui.log",
            None,
        )
    }

    #[test]
    fn screens_cycle_both_ways() {
        assert_eq!(Screen::Overview.step(true), Screen::Namespaces);
        assert_eq!(Screen::Overview.step(false), Screen::Logs);
        assert_eq!(Screen::Logs.step(true), Screen::Overview);
        for screen in SCREENS {
            assert_ne!(screen.title(), "");
        }
        assert!(Screen::Namespaces.is_list());
        assert!(!Screen::Overview.is_list());
    }

    #[test]
    fn a_new_model_knows_only_how_it_was_launched() {
        let model = model();
        assert_eq!(model.screen, Screen::Overview);
        assert!(model.connection.is_connected());
        assert!(matches!(model.changes, Changes::Following));
        assert_eq!(model.status, Status::Empty);
        assert!(model.server.ready().is_none());
        assert!(model.selected_namespace().is_none());
        assert_eq!(model.keys(), Vec::<String>::new());
        assert!(model.selection().is_none());
    }

    #[test]
    fn a_terminal_below_the_minimum_does_not_fit() {
        let mut model = model();
        model.size = (MIN_WIDTH, MIN_HEIGHT);
        assert!(model.fits());
        model.size = (MIN_WIDTH - 1, MIN_HEIGHT);
        assert!(!model.fits());
        model.size = (MIN_WIDTH, MIN_HEIGHT - 1);
        assert!(!model.fits());
    }

    #[test]
    fn the_last_character_goes_whole_and_an_empty_text_stays_empty() {
        let mut text = "añ".to_owned();
        delete_last_character(&mut text);
        assert_eq!(text, "a");
        delete_last_character(&mut text);
        delete_last_character(&mut text);
        assert_eq!(text, "");
    }

    #[test]
    fn correlation_ids_are_handed_out_once_each() {
        let mut model = model();
        assert_eq!(model.correlate(), Correlation(1));
        assert_eq!(model.correlate(), Correlation(2));
    }
}
