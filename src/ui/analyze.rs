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
    let all = match app.analyze.state() {
        State::Ready(all) | State::Outdated(all, _) => all,
        State::Failed(error) => return only(error_line(error)),
        State::Idle | State::Loading => return only(hint("running istioctl analyze…")),
    };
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
    let head = vec![heading(format!(
        "  {}{gap}{}{}",
        cell("RESOURCE", names),
        cell("CODE", codes),
        message("MESSAGE")
    ))];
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
            format!("{}  {}", m.code, explain_code(&m.code)),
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
