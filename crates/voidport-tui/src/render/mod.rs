// SPDX-License-Identifier: GPL-3.0-only

mod banner;
mod logs;
mod modes;
mod namespaces;
mod overlay;
mod overview;
mod ownership;
mod rules;
mod sessions;

use std::path::Path;

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph, Wrap};

use crate::model::view::View;
use crate::model::{MIN_HEIGHT, MIN_WIDTH, Model, SCREENS, Screen, Status, Tone};

const SEPARATOR: &str = " · ";

pub fn draw(frame: &mut Frame, model: &Model) {
    let area = frame.area();
    if !model.fits() {
        frame.render_widget(too_small(model, (MIN_WIDTH, MIN_HEIGHT)), area);
        return;
    }

    let tabs = tab_bar(model);
    let banner = banner::banner(model);
    let status = status_line(model);
    let tabs_rows = rows(&tabs, area.width);
    let banner_rows = banner.as_ref().map_or(0, |banner| rows(banner, area.width));
    let status_rows = rows(&status, area.width);
    let needed = [
        tabs_rows,
        banner_rows,
        least_body_rows(model, area.width),
        status_rows,
    ]
    .into_iter()
    .fold(0, u16::saturating_add);
    if needed > area.height {
        frame.render_widget(too_small(model, (area.width, needed)), area);
        return;
    }

    let [tabs_area, banner_area, body, status_area] = Layout::vertical([
        Constraint::Length(tabs_rows),
        Constraint::Length(banner_rows),
        Constraint::Min(1),
        Constraint::Length(status_rows),
    ])
    .areas(area);

    frame.render_widget(tabs, tabs_area);
    if let Some(banner) = banner {
        frame.render_widget(banner, banner_area);
    }
    match model.screen {
        Screen::Overview => overview::draw(frame, model, body),
        Screen::Namespaces => namespaces::draw(frame, model, body),
        Screen::Rules => rules::draw(frame, model, body),
        Screen::Ownership => ownership::draw(frame, model, body),
        Screen::Modes => modes::draw(frame, model, body),
        Screen::Sessions => sessions::draw(frame, model, body),
        Screen::Logs => logs::draw(frame, model, body),
    }
    frame.render_widget(status, status_area);

    overlay::draw(frame, model, area);
}

fn too_small(model: &Model, least: (u16, u16)) -> Paragraph<'static> {
    let (width, height) = least;
    Paragraph::new(vec![
        Line::from("terminal too small"),
        Line::from(format!("voidport-tui needs at least {width}x{height}")),
        Line::from(format!("current size is {}x{}", model.size.0, model.size.1)),
    ])
    .wrap(Wrap { trim: true })
}

fn tab_bar(model: &Model) -> Paragraph<'static> {
    let mut spans = vec![Span::raw("voidport ")];
    for (index, screen) in SCREENS.iter().enumerate() {
        let label = format!(" {}:{} ", index + 1, screen.title());
        spans.push(if *screen == model.screen {
            Span::styled(
                label,
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            )
        } else {
            Span::raw(label)
        });
    }
    Paragraph::new(Line::from(spans))
}

fn rows(paragraph: &Paragraph<'_>, width: u16) -> u16 {
    u16::try_from(paragraph.line_count(width)).unwrap_or(u16::MAX)
}

fn least_body_rows(model: &Model, width: u16) -> u16 {
    let state = (model.screen == Screen::Logs)
        .then(|| logs::state_row(model))
        .flatten();
    let block = panel("");
    let inner = block.inner(Rect::new(0, 0, width, 0)).width;
    rows(&state.unwrap_or_default().block(block), inner).saturating_add(1)
}

fn status_line(model: &Model) -> Paragraph<'static> {
    let version = model.version.clone().unwrap_or_else(|| "?".to_owned());
    let message = match &model.status {
        Status::Empty => String::new(),
        Status::Refreshing => "refreshing".to_owned(),
        Status::Said(said) => said.message.clone(),
    };
    let tone = match model.status.tone() {
        Tone::Info => Style::default().fg(Color::Gray),
        Tone::Success => Style::default().fg(Color::Green),
        Tone::Failure => Style::default().fg(Color::Red),
        Tone::Pending => Style::default().fg(Color::Yellow),
    };
    Paragraph::new(Line::from(vec![
        Span::raw(format!("{} ", model.socket)),
        Span::raw(format!("· voidportd {version} · ")),
        Span::styled(message, tone),
        Span::raw("  (? for help)"),
    ]))
    .wrap(Wrap { trim: true })
}

fn panel(title: impl Into<String>) -> Block<'static> {
    Block::bordered().title(title.into())
}

fn placeholder<T>(view: &View<T>, interface_log: &Path) -> Option<Vec<Line<'static>>> {
    match view {
        View::Ready(_) => None,
        View::Idle => Some(vec![Line::from("…")]),
        View::Loading => Some(vec![Line::from("loading…")]),
        View::Failed(message) => Some(failed(
            "failed to load view from voidportd",
            message.clone(),
            interface_log,
        )),
    }
}

fn failed(what: &'static str, cause: String, interface_log: &Path) -> Vec<Line<'static>> {
    let failure = Style::default().fg(Color::Red);
    vec![
        Line::from(Span::styled(what, failure)),
        Line::from(cause),
        Line::from(Span::styled("press r to refresh", failure)),
        Line::from(logged_to_note(interface_log)),
    ]
}

fn logged_to_note(interface_log: &Path) -> String {
    format!("details logged to {}", interface_log.display())
}

fn logged_retries_note(widest: bool, interface_log: &Path) -> Option<String> {
    widest.then(|| format!("failed attempts are logged to {}", interface_log.display()))
}

fn row(columns: &[(&str, usize)]) -> String {
    columns
        .iter()
        .map(|(text, width)| format!("{text:<width$}"))
        .collect::<Vec<_>>()
        .join(" ")
        .trim_end()
        .to_owned()
}

fn header(text: String) -> Line<'static> {
    Line::from(Span::styled(
        text,
        Style::default().add_modifier(Modifier::BOLD),
    ))
}

fn selected(text: String) -> Line<'static> {
    Line::from(Span::styled(
        text,
        Style::default().add_modifier(Modifier::REVERSED),
    ))
}

fn filter_line(filter: Option<&str>, editing: bool) -> Option<Line<'static>> {
    let filter = filter?;
    Some(Line::from(Span::styled(
        if editing {
            format!("/{filter}_")
        } else {
            format!("/{filter}")
        },
        Style::default().fg(Color::Yellow),
    )))
}
