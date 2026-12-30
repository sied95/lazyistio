//! istiod view (`:istiod`).

use super::text::{
    Lines, bold, cell, error_line, fg, heading, hint, truncate_pod, width, wrap_line,
};
use super::theme;
use crate::app::App;
use crate::mesh::istiod::{self, Level, Metrics, Reading, Replica};
use crate::mesh::nodes;
use crate::mesh::time;
use ratatui::style::Color;
use ratatui::text::{Line, Span};

/// `(what stays on top, what scrolls)`.
pub(super) fn istiod_view(app: &App, max: usize) -> (Lines, Lines) {
    let state = &app.istiod;
    let mut head = Vec::new();
    if let Some(e) = &state.error {
        head.push(error_line(&format!("unable to read istiod: {e}")));
    }
    let Some(reading) = &state.now else {
        if state.loading {
            head.push(hint("reading the metrics of istiod…"));
        }
        head.extend(ambient(app));
        return (Vec::new(), head);
    };
    let new = state
        .before
        .as_ref()
        .and_then(|before| Some((reading.since(before)?, before)));
    let clock = |at: i64| {
        time::date(at)
            .split(' ')
            .nth(1)
            .unwrap_or_default()
            .to_string()
    };
    let about = match &new {
        _ if state.loading => "reading again…".to_string(),
        Some((_, before)) => {
            format!(
                "compared with {} earlier",
                time::span((reading.at - before.at).max(0))
            )
        }
        None => "r reads again and compares".to_string(),
    };
    head.push(hint(format!("{} UTC · {about}", clock(reading.at))));
    let head = head.into_iter().flat_map(|l| wrap_line(l, max)).collect();

    let mut text = replicas(reading, max);
    if reading.replicas.iter().any(|r| r.metrics.is_ok()) {
        let new = new.as_ref().map(|(m, _)| m);
        for section in istiod::checks(&reading.total(), new, reading.at) {
            text.extend([Line::default(), heading(section.title)]);
            for check in section.checks {
                let (mark, color) = level(check.level);
                text.push(Line::from(vec![
                    fg(format!("{mark} "), color),
                    fg(cell(check.label, 13), theme::GRAY),
                    fg(
                        check.text,
                        if check.level > Level::Info {
                            color
                        } else {
                            theme::TEXT
                        },
                    ),
                ]));
                text.extend(check.notes.iter().map(|n| hint(format!("  └ {n}"))));
            }
        }
    }
    text.extend(ambient(app));
    (head, text)
}

/// The nodes of ambient mode, which are read on their own.
fn ambient(app: &App) -> Lines {
    let mut text = vec![Line::default(), heading("Ambient data plane")];
    let Some(nodes) = &app.istiod.nodes else {
        if !app.istiod.loading_nodes || !app.namespaces.iter().any(|n| n.ambient) {
            return Vec::new();
        }
        text.push(hint("reading ztunnel and istio-cni on each node…"));
        return text;
    };
    for (at, what) in nodes::checks(nodes) {
        let (mark, color) = level(at);
        let shown = if at > Level::Info { color } else { theme::TEXT };
        text.push(Line::from(vec![
            fg(format!("{mark} "), color),
            fg(what, shown),
        ]));
    }
    text
}

fn level(level: Level) -> (&'static str, Color) {
    match level {
        Level::Ok => ("●", theme::GREEN),
        Level::Info => ("·", theme::GRAY),
        Level::Warning => ("▲", theme::YELLOW),
        Level::Bad => ("✗", theme::RED),
    }
}

/// `1.2GB`, as the metrics of a process are read.
fn size(bytes: f64) -> String {
    match bytes {
        b if b >= 1e9 => format!("{:.1}GB", b / 1e9),
        b => format!("{:.0}MB", b / 1e6),
    }
}

fn replicas(reading: &Reading, max: usize) -> Lines {
    let gap = if max < 60 { " " } else { "  " };
    // `(title, width)` of the columns after the name.
    const COLUMNS: [(&str, usize); 5] = [
        ("PROXIES", 7),
        ("UPTIME", 7),
        ("RESTARTS", 8),
        ("MEMORY", 6),
        ("VERSION", 9),
    ];
    let needed =
        |columns: &[(&str, usize)]| columns.iter().map(|(_, w)| w + gap.len()).sum::<usize>();
    // Short of room, the last ones go.
    let mut columns = &COLUMNS[..];
    while columns.len() > 1 && needed(columns) + 14 > max {
        columns = &columns[..columns.len() - 1];
    }
    let fixed = needed(columns);
    let longest = reading
        .replicas
        .iter()
        .map(|r| width(&r.name))
        .max()
        .unwrap_or(0);
    let name_width = (longest + 2).clamp(9, max.saturating_sub(fixed).max(9));
    let titles: String = columns
        .iter()
        .map(|(t, w)| format!("{gap}{}", cell(t, *w)))
        .collect();
    let mut text = vec![heading(format!("{}{titles}", cell("REPLICA", name_width)))];
    for r in &reading.replicas {
        let (mark, color) = if r.ready {
            ("●", theme::GREEN)
        } else {
            ("✗", theme::RED)
        };
        let name = cell(&truncate_pod(&r.name, name_width - 2), name_width - 2);
        let mut spans = vec![fg(format!("{mark} "), color), Span::raw(name)];
        match &r.metrics {
            Err(e) => spans.push(fg(format!("{gap}▲ {e}"), theme::YELLOW)),
            Ok(m) => {
                let values = facts(m, r);
                for (i, (value, (_, w))) in values.iter().zip(columns).enumerate() {
                    let color = if i == 2 && r.restarts > 0 {
                        theme::YELLOW
                    } else {
                        theme::TEXT
                    };
                    spans.push(fg(format!("{gap}{}", cell(value, *w)), color));
                }
            }
        }
        text.push(Line::from(spans));
    }
    let answered = reading
        .replicas
        .iter()
        .filter(|r| r.metrics.is_ok())
        .count();
    if (1..reading.replicas.len()).contains(&answered) {
        let count = reading.replicas.len();
        text.push(Line::from(fg(
            format!("▲ the results below cover {answered} of {count} replicas"),
            theme::YELLOW,
        )));
    }
    if istiod::unbalanced(&reading.replicas) {
        text.push(Line::from(fg(
            "▲ proxies are concentrated in one replica",
            theme::YELLOW,
        )));
        text.push(hint("  └ connections stay where they are after a rollout or scale-up; they spread as proxies reconnect"));
    }
    let total = reading.total();
    let versions = total.by("pilot_xds", "version");
    let known = versions.iter().any(|(v, _)| !v.is_empty());
    if known {
        let list: Vec<String> = versions.iter().map(|(v, n)| format!("{v} ({n})")).collect();
        let mut spans = vec![fg("proxy versions  ", theme::GRAY)];
        spans.push(if versions.len() > 1 {
            bold(list.join(", "), theme::TEXT)
        } else {
            Span::raw(list.join(", "))
        });
        text.push(Line::from(spans));
    }
    text
}

fn facts(m: &Metrics, r: &Replica) -> [String; 5] {
    let or_dash = |name: &str, show: &dyn Fn(f64) -> String| {
        if m.has(name) {
            show(m.sum(name))
        } else {
            "–".to_string()
        }
    };
    let version = m
        .by("pilot_info", "version")
        .into_iter()
        .next()
        .map(|(v, _)| v);
    [
        m.sum("pilot_xds").to_string(),
        or_dash("istiod_uptime_seconds", &|v| time::span(v as i64)),
        r.restarts.to_string(),
        or_dash("process_resident_memory_bytes", &size),
        version.filter(|v| !v.is_empty()).unwrap_or("–".to_string()),
    ]
}
