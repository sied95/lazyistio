//! What `istioctl analyze` found (`:analyze`).

use super::panels::kind_tag;
use super::text::{
    Lines, TableView, bold, cell, dashed_box, error_line, fg, heading, hint, truncate, width,
    wrap_line,
};
use super::theme;
use crate::app::App;
use crate::app::State;
use crate::mesh::analyze::{AnalyzeMessage, Severity, explain_code};
use crate::mesh::migration::advice;
use ratatui::style::Color;
use ratatui::text::{Line, Span};

pub(super) fn severity(s: Severity) -> (&'static str, Color) {
    match s {
        Severity::Error => ("✗", theme::RED),
        Severity::Warning => ("▲", theme::YELLOW),
        Severity::Info => ("○", theme::GRAY),
    }
}

pub(super) fn analyze_view(app: &App, max: usize) -> TableView {
    let only = |line: Line<'static>| (wrap_line(line, max), Vec::new(), None, Vec::new());
    let migration = app.analysis.migration;
    let all = match app.analyze.state() {
        _ if migration => match &app.analysis.findings {
            Some(all) => all,
            None => return only(hint("reading the resources of the namespace…")),
        },
        State::Ready(all) => all,
        State::Failed(error) => return only(error_line(error)),
        State::Idle | State::Loading => return only(hint("running istioctl analyze…")),
    };
    if all.is_empty() && migration {
        let mut head = migration_notes(app, max);
        head.push(Line::from(fg(
            "● nothing here needs a change for ambient mode",
            theme::GREEN,
        )));
        return (head, Vec::new(), None, Vec::new());
    }
    if all.is_empty() {
        return only(Line::from(fg("● no issues found", theme::GREEN)));
    }
    let messages = app.visible_messages();
    if messages.is_empty() {
        return only(hint("no message matches the filter"));
    }
    let at = app.analysis.cursor.min(messages.len() - 1);
    let gap = if max < 60 { " " } else { "  " };
    let widest = |f: &dyn Fn(&AnalyzeMessage) -> String| {
        messages.iter().map(|m| width(&f(m))).max().unwrap_or(0)
    };
    let name = |m: &AnalyzeMessage| short_origin(app, m);
    let codes = widest(&|m| m.code.clone()).max(4);
    let names = widest(&name)
        .max(8)
        .min(max.saturating_sub(2 + codes + gap.len()));
    // The start of the message, where there is room for something of it.
    let room = max.saturating_sub(2 + codes + names + 2 * gap.len());
    let message = |text: &str| {
        if room >= 16 {
            format!("{gap}{}", truncate(text, room))
        } else {
            String::new()
        }
    };
    let mut head = if migration {
        migration_notes(app, max)
    } else {
        Vec::new()
    };
    head.push(heading(format!(
        "  {}{gap}{}{}",
        cell("RESOURCE", names),
        cell("CODE", codes),
        message("MESSAGE")
    )));
    let body = messages
        .iter()
        .map(|m| {
            let (mark, color) = severity(m.severity);
            Line::from(vec![
                bold(format!("{mark} "), color),
                Span::raw(cell(&name(m), names)),
                fg(
                    format!("{gap}{}{}", cell(&m.code, codes), message(&m.message)),
                    theme::GRAY,
                ),
            ])
        })
        .collect();
    let foot = vec![dashed_box(message_lines(messages[at]), max)];
    (head, body, Some(at..at + 1), foot)
}

/// What the check does not cover.
fn migration_notes(app: &App, max: usize) -> Lines {
    let mut notes = Vec::new();
    if let Some(e) = &app.resources_err {
        let text = format!("▲ incomplete result: {e}");
        notes.extend(wrap_line(Line::from(fg(text, theme::YELLOW)), max));
    }
    let root = &app.profile.root_namespace;
    if app.selected_namespace() != Some(root) {
        let text = format!("resources of {root} apply here too: run it there as well");
        notes.extend(wrap_line(hint(text), max));
    }
    notes
}

/// `VS reviews` for `VirtualService default/reviews`.
fn short_origin(app: &App, m: &AnalyzeMessage) -> String {
    let home = app.selected_namespace().unwrap_or("");
    match m.about() {
        Some((kind, ns, name)) => {
            let tag = kind_tag(kind).0;
            let kind = if tag == "?" { kind } else { tag };
            if ns == home {
                format!("{kind} {name}")
            } else {
                format!("{kind} {ns}/{name}")
            }
        }
        None => m.resource.clone().unwrap_or_else(|| "-".to_string()),
    }
}

pub(super) fn message_lines(m: &AnalyzeMessage) -> Lines {
    vec![
        Line::from(bold(
            m.resource.clone().unwrap_or_else(|| "-".to_string()),
            theme::YELLOW,
        )),
        Line::from(m.message.clone()),
        Line::from(fg(
            format!(
                "{}  {}",
                m.code,
                advice(&m.code).unwrap_or_else(|| explain_code(&m.code))
            ),
            theme::GRAY,
        )),
    ]
}

/// What was found about one resource, above its details.
pub(super) fn finding_lines(messages: &[&AnalyzeMessage]) -> Lines {
    let mut text: Lines = messages
        .iter()
        .map(|m| {
            let (mark, color) = severity(m.severity);
            Line::from(vec![
                fg(format!("{mark} {}  ", m.code), color),
                Span::raw(m.message.clone()),
            ])
        })
        .collect();
    if !text.is_empty() {
        text.push(Line::default());
    }
    text
}
