// SPDX-License-Identifier: GPL-3.0-only

use std::path::Path;

use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};
use voidport_control::client::ClientError;
use voidport_control::{ControlError, ErrorCode};

use super::{SEPARATOR, logged_retries_note, logged_to_note};
use crate::event::{Retry, describe};
use crate::model::{Changes, Connection, Mode, Model, Outage, Tone};

const DISCONNECTED: &str = "disconnected from voidportd; views may be stale";
const NOTICES_PAUSED: &str = "live updates unavailable";
const FREE_MEMORY_HINT: &str = "free memory if this persists";

pub(super) fn banner(model: &Model) -> Option<Paragraph<'static>> {
    let interface_log = &model.interface_log;
    let (tone, pieces) = match &model.connection {
        Connection::Connected => changes(&model.changes, interface_log)?,
        Connection::Lost(outage) => (
            Tone::Pending,
            disconnected(model.mode, outage, interface_log),
        ),
        Connection::Retrying(retry) => (
            Tone::Pending,
            [
                DISCONNECTED.to_owned(),
                failed_waits(retry),
                describe(&*retry.cause),
                FREE_MEMORY_HINT.to_owned(),
            ]
            .into_iter()
            .chain(logged_retries_note(retry.widest, interface_log))
            .collect(),
        ),
        Connection::Stopped(cause) => (
            Tone::Failure,
            vec![
                "reconnecting stopped; views may be stale".to_owned(),
                describe(&**cause),
                "fix the cause and press r to reconnect and refresh".to_owned(),
                logged_to_note(interface_log),
            ],
        ),
    };
    let style = match tone {
        Tone::Failure => Style::default().fg(Color::Black).bg(Color::Red),
        Tone::Info | Tone::Success | Tone::Pending => {
            Style::default().fg(Color::Black).bg(Color::Yellow)
        }
    };
    Some(
        Paragraph::new(Line::from(Span::styled(pieces.join(SEPARATOR), style)))
            .style(style)
            .wrap(Wrap { trim: true }),
    )
}

fn disconnected(mode: Mode, outage: &Outage, interface_log: &Path) -> Vec<String> {
    let mut pieces = vec![
        DISCONNECTED.to_owned(),
        match outage.failed {
            0 => "reconnecting now".to_owned(),
            1 => "1 reconnect attempt failed; retrying".to_owned(),
            failed => format!("{failed} reconnect attempts failed; retrying"),
        },
    ];
    if outage.unwatched {
        pieces.push(format!(
            "socket directory watch failed; retrying on pauses (details in {})",
            interface_log.display()
        ));
    }
    pieces.push(describe(&*outage.cause));
    if mode == Mode::Attach {
        pieces.push("will reconnect automatically when voidportd starts".to_owned());
    }
    pieces.extend(logged_retries_note(outage.widest, interface_log));
    pieces
}

fn changes(changes: &Changes, interface_log: &Path) -> Option<(Tone, Vec<String>)> {
    Some(match changes {
        Changes::Following => return None,
        Changes::Retrying(retry) => (
            Tone::Pending,
            [
                NOTICES_PAUSED.to_owned(),
                failed_waits(retry),
                describe(&*retry.cause),
                "press r to refresh manually; free memory if this persists".to_owned(),
            ]
            .into_iter()
            .chain(logged_retries_note(retry.widest, interface_log))
            .collect(),
        ),
        Changes::Stopped(cause) => (
            Tone::Failure,
            vec![
                NOTICES_PAUSED.to_owned(),
                describe(&**cause),
                "fix the cause and press r to restart live updates".to_owned(),
                logged_to_note(interface_log),
            ],
        ),
        Changes::NotFollowing { cause, ended } => (
            Tone::Failure,
            vec![
                NOTICES_PAUSED.to_owned(),
                format_not_following(cause),
                if *ended {
                    "press r to refresh and retry live updates"
                } else {
                    "press r to refresh manually; live updates resume after voidportd restarts"
                }
                .to_owned(),
                logged_to_note(interface_log),
            ],
        ),
    })
}

fn format_not_following(cause: &ClientError) -> String {
    match cause {
        ClientError::SubscribeRefused(ControlError {
            code: ErrorCode::UnknownOperation,
            ..
        }) => "server does not support change subscriptions; match TUI and voidportd versions"
            .to_owned(),
        cause => describe(cause),
    }
}

fn failed_waits<E>(retry: &Retry<E>) -> String {
    match retry.tries {
        1 => "socket wait failed once; retrying after pause".to_owned(),
        tries => format!("socket wait failed {tries} times; retrying after pause"),
    }
}
