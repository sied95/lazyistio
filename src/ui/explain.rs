//! What the codes of Envoy mean (`:explain`).

use super::detail::home_namespace;
use super::text::{Lines, bold, cell, fg, heading, hint, truncate, width, wrap_line};
use super::theme;
use crate::app::App;
use crate::mesh::diagnose::is_inbound;
use crate::mesh::envoy;
use crate::mesh::explain::{TOPICS, Topic, topics};
use ratatui::text::{Line, Span};

const DOCS: &str =
    "https://www.envoyproxy.io/docs/envoy/latest/configuration/observability/access_log/usage";

/// Every code, one per row: `(what stays on top, what scrolls)`.
pub(super) fn explain_list(app: &App, max: usize) -> (Lines, Lines) {
    let mut head = wrap_line(
        hint("what the proxy writes in its access log when a request does not simply work"),
        max,
    );
    let rows = app.listed_topics();
    if rows.is_empty() {
        return (
            head,
            vec![hint("no code matches the filter (esc to clear)")],
        );
    }
    let codes = TOPICS
        .iter()
        .map(|t| width(t.code))
        .max()
        .unwrap_or(0)
        .min(max * 2 / 5);
    // The status goes when there is no room for it; the name does not.
    let status = if max >= 72 { 18 } else { 0 };
    let seen = if rows.iter().any(|(_, n)| *n > 0) {
        6
    } else {
        0
    };
    let names = max.saturating_sub(codes + 2 + status + seen);
    let in_log = if seen > 0 {
        format!("{:>5} ", "LOG")
    } else {
        String::new()
    };
    let name = cell("NAME", names);
    head.push(heading(format!(
        "{}  {name}{}{in_log}",
        cell("CODE", codes),
        cell("STATUS", status)
    )));
    let body = rows
        .into_iter()
        .map(|(t, n)| {
            let count = if n > 0 { n.to_string() } else { String::new() };
            Line::from(vec![
                Span::raw(cell(t.code, codes)),
                fg(
                    format!("  {}{}", cell(t.name, names), cell(t.status, status)),
                    theme::GRAY,
                ),
                bold(
                    if seen > 0 {
                        format!("{count:>5} ")
                    } else {
                        String::new()
                    },
                    theme::YELLOW,
                ),
            ])
        })
        .collect();
    (head, body)
}

pub(super) fn explain_body(app: &App, open: &[&Topic]) -> Lines {
    let mut text: Lines = Vec::new();
    for (i, t) in open.iter().enumerate() {
        if i > 0 {
            text.extend([Line::default(), hint("and also"), Line::default()]);
        }
        text.extend(entry(app, t));
    }
    text.extend([
        Line::default(),
        Line::from(vec![fg("Docs  ", theme::GRAY), Span::raw(DOCS)]),
    ]);
    text
}

fn entry(app: &App, t: &Topic) -> Lines {
    let status = match t.status {
        "-" => String::new(),
        "0" => "  no status".to_string(),
        s if s.starts_with(|c: char| c.is_ascii_digit()) => format!("  HTTP {s}"),
        s => format!("  status: {s}"),
    };
    let mut text = vec![
        Line::from(vec![
            bold(t.code, theme::YELLOW),
            Span::raw(format!("  {}", t.name)),
            fg(status, theme::GRAY),
        ]),
        Line::from(bold(t.summary, theme::TEXT)),
    ];
    text.extend(t.text.iter().map(|p| Line::from(*p)));
    text.extend(here(app, t));
    for (title, items) in [("Common causes", &t.causes), ("Check", &t.check)] {
        if !items.is_empty() {
            text.extend([Line::default(), heading(title)]);
            text.extend(
                items
                    .iter()
                    .map(|item| Line::from(vec![fg("• ", theme::BLUE), Span::raw(*item)])),
            );
        }
    }
    text.extend([
        Line::default(),
        Line::from(vec![fg("See   ", theme::GRAY), Span::raw(t.see.join(", "))]),
    ]);
    text
}

/// The requests with this code in the log of the open workload.
fn here(app: &App, t: &Topic) -> Lines {
    let Some(w) = app.pod().filter(|_| {
        app.open
            .as_ref()
            .is_some_and(|open| open.logs.value().is_some())
    }) else {
        return Vec::new();
    };
    let requests = app.requests();
    if requests.is_empty() {
        return Vec::new();
    }
    let mut text = vec![Line::default(), heading("Here")];
    let mut by_place: Vec<(String, usize)> = Vec::new();
    let mut found = 0;
    for e in requests.iter().filter(|e| topics(e).contains(&t)) {
        found += 1;
        let place = match e.cluster.as_str() {
            "" if e.authority.is_empty() => "without a destination".to_string(),
            "" => format!("for {}", e.authority),
            _ if is_inbound(e) => "received by this pod".to_string(),
            cluster => format!("to {}", envoy::short_cluster(cluster, home_namespace(app))),
        };
        match by_place.iter_mut().find(|(p, _)| *p == place) {
            Some((_, n)) => *n += 1,
            None => by_place.push((place, 1)),
        }
    }
    let all = requests.len();
    if found == 0 {
        text.push(hint(format!(
            "none of the last {all} requests in the log of {} has it",
            w.owner()
        )));
        return text;
    }
    text.push(Line::from(format!(
        "{found} of the last {all} requests in the log of {}",
        w.owner()
    )));
    by_place.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    let more = by_place.len().saturating_sub(5);
    for (place, n) in by_place.iter().take(5) {
        text.push(Line::from(vec![
            bold(format!("{n:>4} "), theme::YELLOW),
            Span::raw(truncate(place, 80)),
        ]));
    }
    if more > 0 {
        text.push(hint(format!("     {more} more")));
    }
    text
}
