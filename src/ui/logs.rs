//! Logs tab.

use super::detail::home_namespace;
use super::text::{bold, cell, error_line, fg, hint, truncate};
use super::theme;
use crate::app::State;
use crate::app::{App, OpenPod};
use crate::mesh::envoy;
use crate::mesh::proxy_log::{self, AccessLogging, Severity};
use crate::mesh::{explain, observability};
use ratatui::style::Color;
use ratatui::text::{Line, Span};

/// How much the proxy writes, and whether requests are part of it.
pub(super) fn logs_head(open: &OpenPod) -> Line<'static> {
    let mut spans = match open.log_level.state() {
        State::Ready(level) | State::Outdated(level, _) => {
            let color = match level.main.as_str() {
                "debug" | "trace" => theme::YELLOW,
                _ => theme::TEXT,
            };
            // Istio itself asks for less of `misc`.
            let other = |(name, level): &&(String, String)| name != "misc" || level != "error";
            let others = level.others.iter().filter(other).count();
            let mut spans = vec![fg("level ", theme::GRAY), fg(level.main.clone(), color)];
            if others > 0 {
                spans.push(fg(format!(" (+{others} others)"), theme::GRAY));
            }
            spans
        }
        State::Failed(_) => vec![fg("level unknown", theme::GRAY)],
        State::Idle | State::Loading => vec![fg("level …", theme::GRAY)],
    };
    if let Some(envoy) = open.envoy.value() {
        spans.push(fg(" · access log ", theme::GRAY));
        spans.push(match &envoy.access_logging {
            AccessLogging::On => Span::raw("on"),
            AccessLogging::Received => Span::raw("inbound only"),
            AccessLogging::Made => Span::raw("outbound only"),
            AccessLogging::Filtered => Span::raw("on, filtered"),
            AccessLogging::Elsewhere(names) => {
                fg(format!("to {}", names.join(", ")), theme::YELLOW)
            }
            AccessLogging::Off => fg("off", theme::YELLOW),
        });
    }
    Line::from(spans)
}

/// What to say when there is no request in the log.
fn no_requests(app: &App) -> Vec<Line<'static>> {
    let enable = "to enable it mesh-wide: meshConfig.accessLogFile=/dev/stdout";
    match app.envoy().map(|e| &e.access_logging) {
        None => vec![
            hint("no requests logged: access logging may be disabled."),
            hint(enable),
        ],
        Some(AccessLogging::On) => vec![hint("no requests in these lines of the log")],
        Some(AccessLogging::Received) => {
            vec![hint(
                "no requests received; the ones it makes are not logged",
            )]
        }
        Some(AccessLogging::Made) => {
            vec![hint(
                "no requests made; the ones it receives are not logged",
            )]
        }
        Some(AccessLogging::Filtered) => {
            vec![hint(
                "no requests logged: only some of them are, see Telemetry",
            )]
        }
        Some(AccessLogging::Elsewhere(names)) => {
            let to = names.join(", ");
            vec![hint(format!("requests are logged to {to}, not here"))]
        }
        Some(AccessLogging::Off) => vec![
            hint("access logging is off: requests are not logged."),
            hint(enable),
        ],
    }
}

/// `17:40:58 warning envoy config …`
fn entry_row(entry: &proxy_log::Entry, max: usize) -> Line<'static> {
    let color = match entry.severity() {
        Severity::Error => theme::RED,
        Severity::Warning => theme::YELLOW,
        Severity::Other => theme::GRAY,
    };
    let room = max.saturating_sub(8 + 1 + entry.level.len() + 1);
    Line::from(vec![
        fg(cell(&entry.time, 8), theme::GRAY),
        fg(format!(" {} ", entry.level), color),
        fg(truncate(&entry.message, room), theme::GRAY),
    ])
}

pub(super) fn logs_body(app: &App, max: usize) -> Vec<Line<'static>> {
    let Some(open) = &app.open else {
        return Vec::new();
    };
    let logs = match open.logs.state() {
        State::Ready(logs) | State::Outdated(logs, _) => logs,
        State::Failed(error) => return vec![error_line(error)],
        State::Idle | State::Loading => return vec![hint("loading istio-proxy logs…")],
    };
    if logs.trim().is_empty() {
        let mut text = vec![hint("no istio-proxy log entries yet")];
        text.extend(no_requests(app));
        return text;
    }
    let filtered = !app.filters.logs.is_empty();
    let lines = app.log_lines();
    if lines.is_empty() {
        return vec![hint("no lines match the filter (esc to clear)")];
    }

    let home = home_namespace(app);
    let entries: Vec<(&str, Option<observability::AccessLog>)> = lines
        .into_iter()
        .map(|l| (l, observability::parse_access_log(l)))
        .collect();
    let mut text: Vec<Line> = entries
        .iter()
        .map(|(raw, entry)| match entry {
            Some(e) => log_row(e, home, max),
            None => match proxy_log::parse_entry(raw) {
                Some(entry) => entry_row(&entry, max),
                None => Line::from(fg(truncate(&raw.replace('\t', " "), max), theme::GRAY)),
            },
        })
        .collect();

    if !filtered && entries.iter().all(|(_, e)| e.is_none()) {
        text.push(Line::default());
        text.extend(no_requests(app));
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
