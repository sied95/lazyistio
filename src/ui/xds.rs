//! xDS tab: what istiod pushed to the proxy.

use super::detail::home_namespace;
use super::text::{
    Lines, TableView, bold, cell, dashed_box, fg, heading, hint, option, truncate, width,
};
use super::theme;
use crate::app::App;
use crate::mesh::envoy;
use crate::mesh::pushed::{self, Kind, Pushed, State};
use crate::mesh::time;
use crate::mesh::xds::SyncStatus;
use ratatui::style::Color;
use ratatui::text::{Line, Span};

pub(super) fn xds_view(app: &App, max: usize, now: i64) -> TableView {
    let home = home_namespace(app);
    let items = app.visible_pushed();
    let mut head = vec![sync_line(app), kinds_line(app, max)];
    if items.is_empty() {
        let filtered = !app.filters.pushed.is_empty() || app.pushed_kind().is_some();
        let text = if filtered {
            "no resources match the filter"
        } else {
            "nothing was pushed to this proxy"
        };
        return (head, vec![hint(text)], None, Vec::new());
    }
    let at = app
        .open
        .as_ref()
        .map_or(0, |open| open.pushed_cursor)
        .min(items.len() - 1);

    const TYPE: usize = 4;
    const UPDATED: usize = 9;
    let gap = if max < 60 { " " } else { "  " };
    let push_text = |p: &Pushed| match pushed::push_number(&p.version) {
        Some(n) => format!("#{n}"),
        None if p.version.is_empty() => "–".to_string(),
        None => p.version.chars().take(8).collect(),
    };
    // With incremental xDS, Envoy keeps no version.
    let versions = items.iter().any(|p| !p.version.is_empty());
    let push = if versions {
        items
            .iter()
            .map(|p| width(&push_text(p)))
            .max()
            .unwrap_or(0)
            .max(4)
    } else {
        0
    };
    let room = max.saturating_sub(TYPE + UPDATED + push + 3 * gap.len());
    // Full names if they all fit, readable ones otherwise.
    let widest = items.iter().map(|p| width(&p.name)).max().unwrap_or(0) + 2;
    let name = |p: &Pushed| {
        if widest <= room {
            p.name.clone()
        } else {
            short_name(p, home)
        }
    };
    let name_width = items
        .iter()
        .map(|p| width(&name(p)) + 2)
        .max()
        .unwrap_or(0)
        .clamp(6, room.max(6));

    head.push(heading(format!(
        "{}{gap}{}{gap}{}{gap}{}",
        cell("TYPE", TYPE),
        cell("NAME", name_width),
        cell("UPDATED", UPDATED),
        if versions { "PUSH" } else { "" }
    )));
    let body = items
        .iter()
        .map(|p| {
            let (mark, color) = match p.state {
                State::Rejected { .. } => ("✗ ", theme::RED),
                State::Warming => ("▲ ", theme::YELLOW),
                _ => ("", theme::TEXT),
            };
            Line::from(vec![
                fg(cell(p.kind.tag(), TYPE), theme::GRAY),
                fg(
                    format!("{gap}{}", cell(&format!("{mark}{}", name(p)), name_width)),
                    color,
                ),
                Span::raw(format!("{gap}{}", cell(&ago(p.applied, now), UPDATED))),
                fg(
                    if versions {
                        format!("{gap}{}", push_text(p))
                    } else {
                        String::new()
                    },
                    theme::GRAY,
                ),
            ])
        })
        .collect();
    let foot = vec![
        dashed_box(pushed_lines(items[at], now, true), max),
        dashed_box(pushed_lines(items[at], now, false), max),
        dashed_box(brief_lines(items[at], now, max), max),
    ];
    (head, body, Some(at..at + 1), foot)
}

fn short_name(p: &Pushed, home: &str) -> String {
    match p.kind {
        Kind::Cluster | Kind::Endpoint => envoy::short_cluster(&p.name, home),
        _ => p.name.clone(),
    }
}

fn ago(at: Option<i64>, now: i64) -> String {
    at.map_or("–".to_string(), |at| {
        format!("{} ago", time::span((now - at).max(0)))
    })
}

/// Whether istiod considers this proxy up to date, and what it refused.
fn sync_line(app: &App) -> Line<'static> {
    let pod = app.pod().map(|w| format!("{}.{}", w.name, w.namespace));
    let status = app
        .sync
        .value()
        .into_iter()
        .flatten()
        .find(|s| Some(&s.pod) == pod.as_ref())
        .map(|s| &s.status);
    let sync = match status {
        Some(SyncStatus::Synced) => fg("● in sync with istiod", theme::GREEN),
        Some(SyncStatus::Rejected(kind)) => {
            fg(format!("✗ {kind} rejected by the proxy"), theme::RED)
        }
        Some(SyncStatus::Stale(kind)) => fg(
            format!("▲ {kind} sent, but not acknowledged by the proxy"),
            theme::YELLOW,
        ),
        Some(SyncStatus::NotSent) => fg("○ istiod has nothing to send for some types", theme::GRAY),
        None if app.sync.error().is_some() => {
            fg("○ sync state unavailable (see Command log)", theme::GRAY)
        }
        None => fg("○ sync state not reported", theme::GRAY),
    };
    let all = app.envoy().map_or(&[][..], |e| &e.pushed);
    let rejected = all
        .iter()
        .filter(|p| matches!(p.state, State::Rejected { .. }))
        .count();
    let warming = all.iter().filter(|p| p.state == State::Warming).count();
    let mut spans = vec![sync];
    if rejected > 0 {
        spans.push(fg(format!("  ✗ {rejected} rejected"), theme::RED));
    }
    if warming > 0 {
        spans.push(fg(format!("  ▲ {warming} warming"), theme::YELLOW));
    }
    Line::from(spans)
}

/// `all 42  LDS 8  RDS 5 …`, the shown one underlined.
fn kinds_line(app: &App, max: usize) -> Line<'static> {
    let counts = app.pushed_counts();
    let total: usize = counts.iter().map(|(_, n)| n).sum();
    let options: Vec<(Option<Kind>, &str, usize)> = std::iter::once((None, "all", total))
        .chain(counts.iter().map(|(k, n)| (Some(*k), k.tag(), *n)))
        .collect();
    let mut spans = Vec::new();
    for (kind, tag, n) in options {
        let label = format!("{tag} {n}");
        spans.push(option(label, kind == app.pushed_kind()));
        spans.push(Span::raw("  "));
    }
    let about = " t to switch";
    if Line::from(spans.clone()).width() + width(about) <= max {
        spans.push(fg(about, theme::GRAY));
    }
    Line::from(spans)
}

/// The box when there is hardly room for one: only what is wrong.
fn brief_lines(p: &Pushed, now: i64, max: usize) -> Lines {
    let State::Rejected { at, details } = &p.state else {
        return pushed_lines(p, now, false);
    };
    // About four rows; `enter` and `y` have all of it.
    let details = truncate(details, max.saturating_sub(8) * 4);
    vec![
        Line::from(bold(p.name.clone(), theme::YELLOW)),
        Line::from(fg(format!("✗ rejected {}", ago(*at, now)), theme::RED)),
        Line::from(fg(details, theme::RED)),
    ]
}

/// What the box says about a resource.
pub(super) fn pushed_lines(p: &Pushed, now: i64, complete: bool) -> Lines {
    let fact = |label: &str, value: Vec<Span<'static>>| {
        let mut spans = vec![fg(cell(label, 10), theme::GRAY)];
        spans.extend(value);
        Line::from(spans)
    };
    let when = |at: i64| {
        vec![
            Span::raw(format!("{} UTC", time::date(at))),
            fg(format!("  {}", ago(Some(at), now)), theme::GRAY),
        ]
    };
    let state = |text: &str, color: Color| vec![fg(text.to_string(), color)];
    let mut text = vec![Line::from(vec![
        bold(p.name.clone(), theme::YELLOW),
        fg(
            format!("  {} · {}", p.kind.name(), p.kind.tag()),
            theme::GRAY,
        ),
    ])];
    match &p.state {
        State::Active => text.push(fact("state", state("● in use", theme::GREEN))),
        State::Warming => text.push(fact(
            "state",
            state(
                "▲ received, waiting for what it depends on (secret, endpoints or routes)",
                theme::YELLOW,
            ),
        )),
        State::Draining => text.push(fact(
            "state",
            state(
                "○ being removed, still serves open connections",
                theme::GRAY,
            ),
        )),
        State::Rejected { at, details } => {
            let kept = if p.applied.is_some() {
                "the previous version stays in use"
            } else {
                "nothing is in use"
            };
            text.push(fact(
                "state",
                state(&format!("✗ rejected by the proxy, {kept}"), theme::RED),
            ));
            if let Some(at) = at {
                text.push(fact("rejected", when(*at)));
            }
            text.push(fact("reason", vec![fg(details.clone(), theme::RED)]));
        }
    }
    if let Some(at) = p.applied {
        text.push(fact("applied", when(at)));
    }
    if complete {
        match (
            pushed::push_number(&p.version),
            pushed::push_time(&p.version),
        ) {
            (Some(n), Some(at)) => {
                let made = format!("#{n}, computed by istiod at {} UTC", time::date(at));
                text.push(fact("push", vec![Span::raw(made)]));
            }
            _ if !p.version.is_empty() => {
                text.push(fact("version", vec![Span::raw(p.version.clone())]))
            }
            _ => {}
        }
        if p.applied.is_none() && p.kind == Kind::Endpoint {
            text.push(hint("Envoy does not record when endpoints change"));
        } else if p.applied.is_some() {
            text.push(hint(
                "pushes that did not change this resource are not counted",
            ));
        }
    }
    text
}
