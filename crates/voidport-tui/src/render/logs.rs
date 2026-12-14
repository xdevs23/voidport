// SPDX-License-Identifier: GPL-3.0-only

use std::path::Path;

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};

use super::{SEPARATOR, failed, logged_retries_note, logged_to_note, panel, placeholder, rows};
use crate::event::{Retry, Shortage, describe};
use crate::model::Model;
use crate::model::logs::{Level, Watch};
use crate::tail::{Ended, WatchError};

pub(super) fn draw(frame: &mut Frame, model: &Model, area: Rect) {
    let block = panel(" Logs ");
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let Some(source) = state_row(model) else {
        let lines = placeholder(&model.server, &model.interface_log).unwrap_or_default();
        frame.render_widget(Paragraph::new(lines), inner);
        return;
    };

    let path = model.log_file();
    let [source_area, position_area, lines_area] = Layout::vertical([
        Constraint::Length(rows(&source, inner.width)),
        Constraint::Length(1),
        Constraint::Min(0),
    ])
    .areas(inner);
    frame.render_widget(source, source_area);
    frame.render_widget(position_line(model), position_area);

    let lines = match (&model.logs.trouble, path) {
        (_, None) => Vec::new(),
        (Some(trouble), Some(_)) => failed(
            "failed to read log file",
            trouble.clone(),
            &model.interface_log,
        ),
        (None, Some(_)) if model.logs.lines().len() == 0 => {
            vec![Line::from("no log lines yet")]
        }
        (None, Some(_)) => model
            .logs
            .window(usize::from(lines_area.height))
            .into_iter()
            .map(|line| Line::from(Span::styled(line.text.clone(), style(line.level))))
            .collect(),
    };
    frame.render_widget(Paragraph::new(lines), lines_area);
}

pub(super) fn state_row(model: &Model) -> Option<Paragraph<'static>> {
    let row = || Paragraph::new(source_line(model, model.log_file())).wrap(Wrap { trim: true });
    model.server.ready().is_some().then(row)
}

fn source_line(model: &Model, path: Option<&str>) -> Line<'static> {
    let Some(path) = path else {
        return Line::from(Span::styled(
            "no server log file configured; voidportd writes logs to stderr",
            Style::default().fg(Color::Yellow),
        ));
    };
    let (pieces, color) = match &model.logs.watch {
        Watch::Watching => (vec![format!("watching {path}")], Color::Reset),
        Watch::Retrying(retry) => (retrying(retry, &model.interface_log), Color::Yellow),
        Watch::Stopped(ended) => (stopped(ended, &model.interface_log), Color::Red),
    };
    Line::from(Span::styled(
        pieces.join(SEPARATOR),
        Style::default().fg(color),
    ))
}

fn retrying(retry: &Retry<WatchError>, interface_log: &Path) -> Vec<String> {
    let mut pieces = vec![
        match retry.tries {
            1 => "log watch failed once; retrying after pause".to_owned(),
            tries => format!("log watch failed {tries} times; retrying after pause"),
        },
        describe(&*retry.cause),
        "press r to read new lines manually".to_owned(),
        match retry.shortage {
            Shortage::Memory => "free memory if this persists",
            Shortage::Instances => {
                "raise fs.inotify.max_user_instances or open-file limit if this persists"
            }
            Shortage::Files => "raise fs.file-max if system open files stay exhausted",
            Shortage::Watches => {
                "raise fs.inotify.max_user_watches or free memory if this persists"
            }
        }
        .to_owned(),
    ];
    pieces.extend(logged_retries_note(retry.widest, interface_log));
    pieces
}

const LOG_WATCH_STOPPED: &str = "log watch stopped; new lines will not appear automatically";

fn stopped(ended: &Ended, interface_log: &Path) -> Vec<String> {
    let action = match ended {
        Ended::Failed(_) => "fix the cause and press r to restart the log watch",
        Ended::Panicked(_) => "press r to restart the log watch",
    };
    vec![
        LOG_WATCH_STOPPED.to_owned(),
        describe(ended),
        action.to_owned(),
        logged_to_note(interface_log),
    ]
}

fn position_line(model: &Model) -> Line<'static> {
    let position = if model.logs.following() {
        "following".to_owned()
    } else {
        format!("{} lines up, f: follow", model.logs.offset())
    };
    Line::from(Span::styled(
        format!(
            "{position} · level >= {} (l: cycle) · {} of {} lines",
            model.logs.level().label(),
            model.logs.shown().count(),
            model.logs.lines().len(),
        ),
        Style::default().fg(Color::Gray),
    ))
}

fn style(level: Level) -> Style {
    match level {
        Level::Error => Style::default().fg(Color::Red),
        Level::Warn => Style::default().fg(Color::Yellow),
        Level::Info => Style::default(),
        Level::Debug | Level::Trace => Style::default().fg(Color::DarkGray),
    }
}
