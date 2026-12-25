//! Left column: the Command log.

use super::text::{cell, fg, panel, width, wrap_line};
use super::theme;
use crate::app::{App, Focus};
use crate::commands::{Entry, Outcome};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

/// `$` marks commands that really ran, `≈` the equivalent of a direct API call.
pub(super) fn render_commands(frame: &mut Frame, app: &App, area: Rect) {
    if area.is_empty() {
        return;
    }
    let focused = app.focus == Focus::Commands;
    let entries = app.commands.entries();
    let selected = app.commands.selected().filter(|_| focused);

    const TITLE: &str = "Command log";
    // Corner notes, in order of importance; the ones that do not fit are left
    // out instead of running over the title.
    let mut notes = Vec::new();
    let failures = app.commands.failures();
    if let Some(i) = selected {
        notes.push(fg(format!(" {}/{} ", i + 1, entries.len()), theme::GRAY));
    }
    if failures > 0 {
        notes.push(fg(format!(" ▲ {failures} with issues "), theme::YELLOW));
    }
    if selected.is_none() {
        notes.push(fg(" $ executed  ≈ equivalent ", theme::GRAY));
    }
    let mut free = (area.width as usize).saturating_sub(width(TITLE) + 5);
    notes.retain(|n| {
        let fits = n.width() <= free;
        free -= if fits { n.width() } else { 0 };
        fits
    });
    notes.reverse();
    let block = panel(TITLE, Line::from(notes), focused);
    let max = area.width.saturating_sub(2) as usize;
    let visible = area.height.saturating_sub(2) as usize;

    // Rows of every entry, and which ones belong to the selected entry.
    let mut rows: Vec<Line> = Vec::new();
    let mut chosen = 0..0;
    for (i, entry) in entries.iter().enumerate() {
        let start = rows.len();
        if selected == Some(i) {
            for row in command_unfolded(entry, max) {
                let pad = " ".repeat(max.saturating_sub(row.width()));
                let mut row = row;
                row.push_span(Span::raw(pad));
                rows.push(row.style(Style::default().bg(theme::SELECTED)));
            }
            chosen = start..rows.len();
        } else {
            rows.push(command_row(entry, max));
        }
    }
    // Newest at the bottom, unless the selection is further up. An entry
    // taller than the panel shows its beginning.
    let tail = rows.len().saturating_sub(visible);
    let top = if chosen.is_empty() {
        tail
    } else {
        tail.min(chosen.start)
    };
    let rows: Vec<Line> = rows.into_iter().skip(top).take(visible).collect();
    frame.render_widget(Paragraph::new(rows).block(block), area);
}

/// `(text, color)` of the outcome column.
pub(super) fn command_status(outcome: &Outcome) -> (String, Color) {
    let time = |d: &std::time::Duration| match d.as_millis() {
        ms @ 0..1000 => format!("{ms}ms"),
        ms => format!("{:.1}s", ms as f64 / 1000.0),
    };
    match outcome {
        Outcome::Running => ("…".to_string(), theme::GRAY),
        Outcome::Live => ("● live".to_string(), theme::GREEN),
        Outcome::Cancelled => ("– cancelled".to_string(), theme::GRAY),
        Outcome::Done(d) => (format!("✓ {}", time(d)), theme::GREEN),
        Outcome::Partial(d, _) => (format!("▲ {}", time(d)), theme::YELLOW),
        Outcome::Failed(d, _) if d.is_zero() => ("✗ failed".to_string(), theme::RED),
        Outcome::Failed(d, _) => (format!("✗ {}", time(d)), theme::RED),
    }
}

pub(super) fn command_marker(entry: &Entry) -> Span<'static> {
    if entry.executed {
        fg("$ ", theme::BLUE)
    } else {
        fg("≈ ", theme::GRAY)
    }
}

/// One-line form: the command, cut to fit, and its outcome on the right.
pub(super) fn command_row(entry: &Entry, max: usize) -> Line<'static> {
    let (status, color) = command_status(&entry.outcome);
    let text_width = max.saturating_sub(2 + 1 + width(&status));
    Line::from(vec![
        command_marker(entry),
        fg(cell(&entry.text, text_width), theme::GRAY),
        Span::raw(" "),
        fg(status, color),
    ])
}

/// Full form of the selected entry: the whole command and what went wrong.
pub(super) fn command_unfolded(entry: &Entry, max: usize) -> Vec<Line<'static>> {
    let (status, color) = command_status(&entry.outcome);
    let mut command = Line::from(vec![command_marker(entry), Span::raw(entry.text.clone())]);
    let why = match &entry.outcome {
        Outcome::Failed(_, why) | Outcome::Partial(_, why) => why.as_str(),
        _ => {
            command.push_span(fg(format!("  {status}"), color));
            return wrap_line(command, max);
        }
    };
    let mut rows = wrap_line(command, max);
    for line in format!("{status}  {why}").lines() {
        rows.extend(wrap_line(Line::from(fg(format!("  {line}"), color)), max));
    }
    rows
}
