//! Left column: cluster, namespaces, workloads and Istio resources.

use super::analyze::severity;
use super::text::{
    bold, cell, fg, option, panel, position, render_list, row_width, truncate, truncate_pod, width,
    with_filter, wrap_line,
};
use super::theme;
use crate::app::{App, ClusterState, Focus};
use crate::k8s::{self, DataPlane, Injection, WorkloadInfo};
use crate::mesh::xds::SyncStatus;
use crate::palette;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::Color;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, ListItem, ListState, Paragraph};
use std::collections::HashMap;

pub(super) fn cluster_lines(app: &App, max: usize) -> Vec<Line<'static>> {
    let mut lines: Vec<Line> = Vec::new();
    match &app.cluster {
        ClusterState::Idle => lines.push(Line::from(fg("loading…", theme::GRAY))),
        ClusterState::Loading => {
            lines.push(Line::from(truncate(&app.context_name(), max)));
            lines.push(Line::from(fg("refreshing…", theme::GRAY)));
        }
        ClusterState::Loaded(c) => {
            lines.push(Line::from(truncate(&c.context, max)));
            let mut istiod = vec![fg("istiod ", theme::GRAY)];
            if c.istiod.error.is_some() {
                istiod.push(fg("✗ unavailable", theme::RED));
            } else if !c.istiod.found {
                istiod.push(fg("✗ not found · see :config", theme::RED));
            } else {
                if let Some(v) = &c.istiod.version {
                    istiod.push(Span::raw(format!("{v}  ")));
                }
                istiod.push(match c.istiod.replicas {
                    Some((ready, desired)) if ready == 0 => {
                        fg(format!("✗ {ready}/{desired} ready"), theme::RED)
                    }
                    Some((ready, desired)) if ready < desired => {
                        fg(format!("▲ {ready}/{desired} ready"), theme::YELLOW)
                    }
                    Some((ready, desired)) => {
                        fg(format!("● {ready}/{desired} ready"), theme::GREEN)
                    }
                    None => fg("replicas unknown", theme::GRAY),
                });
            }
            lines.push(Line::from(istiod));
            if let Some(err) = &c.istiod.error {
                lines.extend(wrap_line(Line::from(fg(err.as_str(), theme::RED)), max));
            }
        }
        ClusterState::Error(e) => {
            lines.push(Line::from(truncate(&app.context_name(), max)));
            lines.extend(wrap_line(Line::from(fg(format!("✗ {e}"), theme::RED)), max));
            lines.push(Line::from(fg("r to retry", theme::GRAY)));
        }
    }
    // Keep two rows at least, so a refresh does not make the column jump.
    if lines.len() < 2 {
        lines.push(Line::default());
    }
    if let Some(err) = &app.err {
        lines.extend(wrap_line(Line::from(fg(err.as_str(), theme::RED)), max));
    }
    lines
}

pub(super) fn render_namespaces(frame: &mut Frame, app: &mut App, area: Rect) {
    let focused = app.focus == Focus::Namespaces;
    let max = row_width(area);
    let visible = app.visible_namespaces();
    let items: Vec<ListItem> = visible
        .iter()
        .map(|i| &app.namespaces[*i])
        .map(|ns| {
            let (tag, color) = if ns.ambient {
                // Ambient mode (ztunnel + waypoint) supersedes the sidecar
                // injection label.
                ("● ambient".to_string(), theme::PURPLE)
            } else {
                match &ns.injection {
                    Injection::Enabled => ("● injection".to_string(), theme::GREEN),
                    Injection::Revision(rev) => (format!("● {rev}"), theme::GREEN),
                    Injection::Disabled => ("○ no injection".to_string(), theme::GRAY),
                }
            };
            let tag = truncate(&tag, max / 2);
            let name = cell(&ns.name, max.saturating_sub(width(&tag) + 1));
            ListItem::new(Line::from(vec![
                Span::raw(name),
                Span::raw(" "),
                fg(tag, color),
            ]))
        })
        .collect();

    // The list shows the visible ones; the app keeps the real index.
    let selected = app.namespaces_list.selected();
    let row = visible.iter().position(|i| Some(*i) == selected);
    let mut state = ListState::default().with_selected(row);
    let title = with_filter("Namespaces", &app.filters.namespaces);
    let block = panel(&title, position(&state, visible.len()), focused);
    render_list(frame, area, block, items, &mut state, focused);
}

pub(super) fn render_workloads(frame: &mut Frame, app: &mut App, area: Rect) {
    let focused = app.focus == Focus::Workloads;
    let title = match app.selected_namespace() {
        Some(ns) => format!("Workloads · {ns}"),
        None => "Workloads".to_string(),
    };
    let title = with_filter(&title, &app.filters.workloads);
    let workloads = app.selected_ns_workloads();
    let mut right = position(&app.workloads_list, workloads.len());
    if app.sync.error().is_some() {
        right
            .spans
            .insert(0, fg(" sync state unavailable ", theme::YELLOW));
    }
    if !app.workloads_loaded && !workloads.is_empty() {
        right.spans.insert(0, fg(" refreshing… ", theme::GRAY));
    }
    let block = panel(&title, right, focused);

    if workloads.is_empty() {
        let msg = if !app.workloads_loaded && app.selected_namespace().is_some() {
            if app.err.is_some() {
                "unable to list pods (see Command log)"
            } else {
                "loading pods…"
            }
        } else if !app.filters.workloads.is_empty() {
            "no pods match the filter (esc to clear)"
        } else if app.selected_namespace().is_some() {
            "no pods"
        } else {
            "select a namespace"
        };
        frame.render_widget(Paragraph::new(fg(msg, theme::GRAY)).block(block), area);
        return;
    }

    let max = row_width(area);
    let suffix = format!(".{}", app.selected_namespace().unwrap_or(""));
    let sync: HashMap<&str, &SyncStatus> = app
        .sync
        .value()
        .into_iter()
        .flatten()
        .filter_map(|p| Some((p.pod.strip_suffix(&suffix)?, &p.status)))
        .collect();
    let items: Vec<ListItem> = workloads
        .iter()
        .map(|w| {
            let (status, color, broken) =
                workload_status(app, w, sync.get(w.name.as_str()).copied());
            let status = truncate(&status, max / 2);
            let name_width = max.saturating_sub(width(&status) + 1);
            let name = cell(&truncate_pod(&w.name, name_width), name_width);
            let name = if broken {
                fg(name, theme::RED)
            } else {
                Span::raw(name)
            };
            ListItem::new(Line::from(vec![name, Span::raw(" "), fg(status, color)]))
        })
        .collect();
    render_list(frame, area, block, items, &mut app.workloads_list, focused);
}

/// Status column of a workload row: text, color, and whether the whole row
/// deserves attention. The text carries the state on its own, so it survives
/// terminals without color.
pub(super) fn workload_status(
    app: &App,
    w: &WorkloadInfo,
    sync: Option<&SyncStatus>,
) -> (String, Color, bool) {
    match app.data_plane(w) {
        DataPlane::Ambient => return ("ambient".to_string(), theme::PURPLE, false),
        DataPlane::Pending => return ("▲ ambient pending".to_string(), theme::YELLOW, false),
        DataPlane::Starting => return ("○ starting".to_string(), theme::GRAY, false),
        DataPlane::NotEnrolled => return ("✗ NOT ENROLLED".to_string(), theme::RED, true),
        DataPlane::HostNetwork => return ("host network".to_string(), theme::GRAY, false),
        DataPlane::Sidecar | DataPlane::Outside => {}
    }
    if !w.has_sidecar {
        let ambient = app.selected_ns_ambient().unwrap_or(false);
        // Ambient namespaces are exempt: ztunnel runs on the node, so no
        // sidecar is expected there.
        let missing = app
            .selected_ns_injection()
            .is_some_and(|inj| k8s::highlight_missing_sidecar(inj, w.has_sidecar, ambient));
        return if missing {
            ("✗ NO SIDECAR".to_string(), theme::RED, true)
        } else {
            ("no sidecar".to_string(), theme::GRAY, false)
        };
    }
    match sync {
        Some(SyncStatus::Synced) => ("● SYNCED".to_string(), theme::GREEN, false),
        Some(SyncStatus::Rejected(res)) => (format!("✗ REJECTED {res}"), theme::RED, false),
        Some(SyncStatus::Stale(res)) => (format!("▲ STALE {res}"), theme::YELLOW, false),
        Some(SyncStatus::NotSent) => ("✗ NOT SENT".to_string(), theme::RED, false),
        None => ("○ sync ?".to_string(), theme::GRAY, false),
    }
}

/// Two-letter tag and color of a resource kind.
pub(super) fn kind_tag(kind: &str) -> (&'static str, Color) {
    let color = match kind {
        "VirtualService" | "DestinationRule" | "Gateway" | "ServiceEntry" | "HTTPRoute"
        | "GRPCRoute" | "KubernetesGateway" => theme::BLUE,
        "AuthorizationPolicy" | "PeerAuthentication" | "RequestAuthentication" => theme::PURPLE,
        _ => theme::GRAY,
    };
    (palette::tag(kind), color)
}

pub(super) fn render_resources(frame: &mut Frame, app: &mut App, area: Rect) {
    let focused = app.focus == Focus::Resources;
    let title = match app.resource_kind {
        Some(kind) => format!("Resources · {kind}"),
        None => "Istio resources".to_string(),
    };
    let title = with_filter(&title, &app.filters.resources);
    let resources = app.visible_resources();
    let block = panel(
        &title,
        position(&app.resources_list, resources.len()),
        focused,
    );
    let mut inner = block.inner(area);
    frame.render_widget(block, area);

    // On a very short panel the rows matter more than the kinds.
    if !app.resources.is_empty() && inner.height >= 3 {
        let [kinds, list] =
            Layout::vertical([Constraint::Length(1), Constraint::Min(0)]).areas(inner);
        frame.render_widget(Paragraph::new(kind_bar(app, kinds.width as usize)), kinds);
        inner = list;
    }
    // The list below may be old or incomplete: say so where it is read.
    if let Some(e) = &app.resources_err
        && inner.height >= 2
    {
        let [warning, list] =
            Layout::vertical([Constraint::Length(1), Constraint::Min(0)]).areas(inner);
        let text = truncate(&format!("▲ {e}"), warning.width as usize);
        frame.render_widget(Paragraph::new(fg(text, theme::YELLOW)), warning);
        inner = list;
    }
    if resources.is_empty() {
        let msg = if app.selected_namespace().is_none() {
            "select a namespace".to_string()
        } else if !app.resources_loaded && app.resources.is_empty() {
            "loading…".to_string()
        } else if !app.filters.resources.is_empty() {
            "no resources match the filter (esc to clear)".to_string()
        } else if let Some(kind) = app.resource_kind {
            format!("no {kind} in this namespace")
        } else {
            "no resources".to_string()
        };
        frame.render_widget(Paragraph::new(fg(msg, theme::GRAY)), inner);
        return;
    }

    let max = (inner.width as usize).saturating_sub(6);
    // Once `:analyze` ran.
    let problems = app.problems();
    let longest = resources.iter().map(|r| width(&r.name)).max();
    let name_width = longest.unwrap_or(0).min(max / 2);
    let items: Vec<ListItem> = resources
        .iter()
        .map(|r| {
            let (tag, color) = kind_tag(&r.kind);
            // Summaries start with the resource name, which has its own column.
            let info = r.summary.strip_prefix(&r.name).unwrap_or(&r.summary);
            let problem = problems.get(&(r.api_kind(), r.namespace.as_str(), r.name.as_str()));
            let (mark, mark_color) = problem.map_or(("", theme::GRAY), |s| severity(*s));
            let mark = if mark.is_empty() {
                String::new()
            } else {
                format!("  {mark}")
            };
            let info = truncate(
                info.trim(),
                max.saturating_sub(name_width + 2 + width(&mark)),
            );
            ListItem::new(Line::from(vec![
                fg(format!("{tag:<2}  "), color),
                Span::raw(cell(&r.name, name_width)),
                bold(mark, mark_color),
                fg(
                    format!("{}{info}", if problem.is_some() { " " } else { "  " }),
                    theme::GRAY,
                ),
            ]))
        })
        .collect();
    render_list(
        frame,
        inner,
        Block::new(),
        items,
        &mut app.resources_list,
        focused,
    );
}

/// The kinds present in the namespace, with the one being shown highlighted.
pub(super) fn kind_bar(app: &App, max: usize) -> Line<'static> {
    let counts = app.resource_counts();
    let total = app.resources.len();
    let options: Vec<(Option<&str>, &str, usize)> = std::iter::once((None, "all", total))
        .chain(counts.iter().map(|(k, n)| (Some(*k), palette::tag(k), *n)))
        .collect();
    // With counts if there is room, otherwise only the tags.
    let labels = |counts: bool| -> Vec<String> {
        options
            .iter()
            .map(|(_, tag, n)| {
                if counts {
                    format!("{tag} {n}")
                } else {
                    tag.to_string()
                }
            })
            .collect()
    };
    let needed = |labels: &[String]| labels.iter().map(|l| width(l) + 2).sum::<usize>();
    let mut shown = labels(true);
    if needed(&shown) > max + 2 {
        shown = labels(false);
    }
    let mut spans = Vec::new();
    for ((kind, ..), label) in options.iter().zip(shown) {
        spans.push(option(label, *kind == app.resource_kind));
        spans.push(Span::raw("  "));
    }
    Line::from(spans)
}
