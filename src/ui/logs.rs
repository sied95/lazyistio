//! Logs tab.

use super::detail::home_namespace;
use super::text::{bold, cell, error_line, fg, hint, truncate};
use super::theme;
use super::ztunnel::connection_row;
use crate::app::App;
use crate::app::State;
use crate::mesh::envoy;
use crate::mesh::{explain, observability, ztunnel};
use ratatui::style::Color;
use ratatui::text::{Line, Span};

pub(super) fn logs_body(app: &App, max: usize) -> Vec<Line<'static>> {
    let workload = app.selected_workload.as_ref();
    let ambient = workload.is_some_and(|w| app.is_ambient(w));
    let of = if ambient { "ztunnel" } else { "istio-proxy" };
    let logs = match app.logs.state() {
        State::Ready(logs) => logs,
        State::Failed(error) => return vec![error_line(error)],
        State::Idle | State::Loading => return vec![hint(format!("loading {of} logs…"))],
    };
    if logs.trim().is_empty() {
        return if ambient {
            vec![
                hint("nothing about this pod in the recent log of its ztunnel"),
                hint("connections are logged when they end"),
            ]
        } else {
            vec![hint("no istio-proxy log entries yet")]
        };
    }
    let filtered = !app.filters.logs.is_empty();
    let lines = app.log_lines();
    if lines.is_empty() {
        return vec![hint("no lines match the filter (esc to clear)")];
    }

    let home = home_namespace(app);
    if ambient {
        let row = |l: &str| match ztunnel::parse_log(l) {
            Some(c) => connection_row(&c, home, max),
            None => Line::from(fg(truncate(&l.replace('\t', " "), max), theme::GRAY)),
        };
        return lines.into_iter().map(row).collect();
    }
    let entries: Vec<(&str, Option<observability::AccessLog>)> = lines
        .into_iter()
        .map(|l| (l, observability::parse_access_log(l)))
        .collect();
    let mut text: Vec<Line> = entries
        .iter()
        .map(|(raw, entry)| match entry {
            Some(e) => log_row(e, home, max),
            None => Line::from(fg(truncate(&raw.replace('\t', " "), max), theme::GRAY)),
        })
        .collect();

    if !filtered && entries.iter().all(|(_, e)| e.is_none()) {
        text.push(Line::default());
        text.push(hint("no requests logged: access logging may be disabled."));
        text.push(hint(
            "to enable it mesh-wide: meshConfig.accessLogFile=/dev/stdout",
        ));
    }

    let mut flags: Vec<&str> = entries
        .iter()
        .filter_map(|(_, e)| e.as_ref())
        .flat_map(|e| e.flags.split(','))
        .filter(|f| !f.is_empty())
        .collect();
    flags.sort();
    flags.dedup();
    if !flags.is_empty() {
        text.push(Line::default());
    }
    for flag in flags {
        text.push(Line::from(vec![
            bold(format!("{flag:<5}"), theme::YELLOW),
            fg(explain::summary(flag), theme::GRAY),
        ]));
    }
    text
}

/// Color of a request that deserves attention; `None` when it went fine.
pub(super) fn log_color(e: &observability::AccessLog) -> Option<Color> {
    match e.status {
        500.. => Some(theme::RED),
        400..=499 => Some(theme::YELLOW),
        0 if !e.flags.is_empty() => Some(theme::YELLOW),
        _ => None,
    }
}

/// `17:41:02 GET /reviews/0        503 UH     7ms reviews · v3 :9080`
pub(super) fn log_row(e: &observability::AccessLog, home: &str, max: usize) -> Line<'static> {
    // Fixed columns: time, method, status, flags, duration + separators.
    let free = max.saturating_sub(8 + 1 + 5 + 4 + 5 + 8);
    let dest_width = if free >= 30 { (free / 2).min(36) } else { 0 };
    let path_width = free - dest_width;
    let request = if e.method.is_empty() && e.path.is_empty() {
        cell("TCP", 5 + path_width)
    } else {
        format!("{} {}", cell(&e.method, 4), cell(&e.path, path_width))
    };
    let status = match e.status {
        0 => "-".to_string(),
        s => s.to_string(),
    };
    let ok = if e.status == 0 {
        theme::GRAY
    } else {
        theme::GREEN
    };
    let color = log_color(e).unwrap_or(ok);
    let duration = match e.duration_ms.as_str() {
        "" => String::new(),
        ms => format!("{ms}ms"),
    };
    let mut spans = vec![
        fg(cell(&e.time, 8), theme::GRAY),
        Span::raw(format!(" {request}")),
        bold(format!(" {status:>3}"), color),
        fg(format!(" {}", cell(&e.flags, 4)), color),
        fg(format!("{duration:>7} "), theme::GRAY),
    ];
    if dest_width > 0 {
        let dest = envoy::short_cluster(&e.cluster, home);
        spans.push(Span::raw(truncate(&dest, dest_width)));
    }
    Line::from(spans)
}
