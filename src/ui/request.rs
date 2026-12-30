//! Request view: Diagnosis and Full line.

use super::logs::log_color;
use super::text::{bold, cell, fg, heading, hint, width};
use super::theme;
use super::ztunnel::connection_body;
use crate::app::OpenRequest;
use crate::mesh::diagnose::{Certainty, Diagnosis, Mark};
use crate::mesh::{envoy, ztunnel};
use ratatui::text::{Line, Span};

pub(super) fn request_body(request: &OpenRequest, home: &str) -> Vec<Line<'static>> {
    let Some(e) = &request.entry else {
        return line_body(request);
    };
    let color = log_color(e).unwrap_or(theme::GREEN);
    let status = match e.status {
        0 => "TCP".to_string(),
        s => s.to_string(),
    };
    let mut text = vec![
        Line::from(vec![
            bold(
                format!("{status} {}", e.flags).trim_end().to_string(),
                color,
            ),
            Span::raw(format!("  {} {}", e.method, e.path)),
        ]),
        hint(match (e.authority.as_str(), e.cluster.as_str()) {
            (host, "") => format!("to {host}"),
            (host, cluster) => format!("to {host}  →  {}", envoy::short_cluster(cluster, home)),
        }),
        Line::default(),
    ];
    match &request.diagnosis {
        None => text.push(hint("collecting evidence…")),
        Some(d) => push_diagnosis(&mut text, d),
    }
    text
}

pub(super) fn push_diagnosis(text: &mut Vec<Line<'static>>, d: &Diagnosis) {
    let (prefix, color) = match d.certainty {
        Certainty::Fact => ("", theme::TEXT),
        Certainty::Likely => ("Likely: ", theme::YELLOW),
        Certainty::Unsure => (
            "No cause found in the current configuration: ",
            theme::YELLOW,
        ),
    };
    text.push(Line::from(vec![
        bold(prefix, color),
        bold(d.headline.clone(), theme::TEXT),
    ]));

    if !d.steps.is_empty() {
        text.push(Line::default());
        text.push(heading("Checks performed"));
        let label_width = d.steps.iter().map(|s| width(s.label)).max().unwrap_or(0);
        for s in &d.steps {
            let (mark, color) = match s.mark {
                Mark::Ok => ("✓ ", theme::GREEN),
                Mark::Bad => ("✗ ", theme::RED),
                Mark::Unknown => ("? ", theme::GRAY),
            };
            text.push(Line::from(vec![
                bold(mark, color),
                fg(cell(s.label, label_width), theme::GRAY),
                Span::raw(format!("  {}", s.text)),
            ]));
            for note in &s.notes {
                text.push(hint(format!("  {}  {note}", " ".repeat(label_width))));
            }
        }
    }
    if !d.advice.is_empty() {
        text.push(Line::default());
        text.push(heading("Next steps"));
        for item in &d.advice {
            text.push(Line::from(vec![
                fg("• ", theme::BLUE),
                Span::raw(item.clone()),
            ]));
        }
    }
    text.push(Line::default());
    text.push(hint("log: at request time · configuration: current"));
}

pub(super) fn line_body(request: &OpenRequest) -> Vec<Line<'static>> {
    let mut text = ztunnel::parse_log(&request.line).map_or_else(Vec::new, |c| connection_body(&c));
    text.push(Line::from(request.line.replace('\t', " ")));
    if let Some(e) = &request.entry {
        let fields = [
            ("requested host", &e.authority),
            ("detail", &e.details),
            ("connection error", &e.transport_failure),
            ("destination", &e.cluster),
            ("address", &e.upstream_host),
            ("request id", &e.request_id),
        ];
        text.push(Line::default());
        for (label, value) in fields.into_iter().filter(|(_, v)| !v.is_empty()) {
            text.push(Line::from(vec![
                fg(cell(label, 17), theme::GRAY),
                Span::raw(value.clone()),
            ]));
        }
    }
    text
}
