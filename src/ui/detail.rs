//! Right side: title, tabs, scrolling, and which body goes in it.

use super::access::access_view;
use super::analyze::{analyze_view, finding_lines};
use super::explain::{explain_body, explain_list};
use super::gateways::gateways_view;
use super::help::help_body;
use super::istiod::istiod_view;
use super::logs::logs_body;
use super::mtls::{mtls_body, unix_now};
use super::panels::kind_tag;
use super::proxy::{clusters_body, endpoints_body};
use super::request::{line_body, request_body};
use super::resource::{resource_body, yaml_body, yaml_line};
use super::routes::routes_view;
use super::settings::config_view;
use super::simulation::simulation_body;
use super::text::{
    bold, error_line, fg, hint, panel, truncate, truncate_pod, width, with_filter, wrap_line,
};
use super::theme;
use super::whereis::where_view;
use super::xds::xds_view;
use super::ztunnel::ztunnel_body;
use crate::app::{App, Focus, MTLS_TAB, XDS_TAB};
use crate::mesh::envoy;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use std::ops::Range;

/// `(full, short)` tab labels, in `App::detail_tab` order.
pub(super) const TABS: [(&str, &str); 7] = [
    ("Routes", "Route"),
    ("Clusters", "Clus"),
    ("Endpoints", "Endp"),
    ("Logs", "Logs"),
    ("Access", "Access"),
    ("mTLS", "mTLS"),
    ("xDS", "xDS"),
];

pub(super) const RESOURCE_TABS: [(&str, &str); 2] = [("Details", "Details"), ("YAML", "YAML")];

pub(super) const REQUEST_TABS: [(&str, &str); 2] =
    [("Diagnosis", "Diagnosis"), ("Full line", "Line")];

/// Request view of a line that is not an access log: nothing to diagnose.
pub(super) const LINE_TABS: [(&str, &str); 1] = [("Full line", "Line")];

/// Sides of the simulation; `e` switches.
pub(super) const SIMULATION_TABS: [(&str, &str); 2] = [
    ("From this workload", "Workload"),
    ("Through a gateway", "Gateway"),
];

pub(super) const CONFIG_TABS: [(&str, &str); 1] = [("Mesh", "Mesh")];

pub(super) const ISTIOD_TABS: [(&str, &str); 1] = [("Health", "Health")];

pub(super) const MIGRATE_TABS: [(&str, &str); 1] = [("To ambient mode", "To ambient mode")];
pub(super) const ANALYZE_TABS: [(&str, &str); 1] = [("Messages", "Messages")];

pub(super) const WHERE_TABS: [(&str, &str); 1] = [("Clusters", "Clusters")];

pub(super) const HELP_TABS: [(&str, &str); 2] =
    [("This screen", "Screen"), ("Everywhere", "Everywhere")];

pub(super) const EXPLAIN_TABS: [(&str, &str); 1] = [("Envoy codes", "Codes")];

/// The list, and one of them.
pub(super) const GATEWAYS_TABS: [(&str, &str); 2] = [("All", "All"), ("Routes", "Routes")];

/// A resource opened from the xDS tab.
pub(super) const PUSHED_TABS: [(&str, &str); 1] = [("YAML", "YAML")];

/// The most descriptive set of tab labels that fits: full names, short names,
/// or only numbers with the active tab spelled out.
pub(super) fn tab_labels(tabs: &[(&str, &str)], active: usize, max: usize) -> Vec<String> {
    let full = |i: usize| format!("{} {}", i + 1, tabs[i].0);
    let sets: [Vec<String>; 3] = [
        (0..tabs.len()).map(full).collect(),
        (0..tabs.len())
            .map(|i| format!("{} {}", i + 1, tabs[i].1))
            .collect(),
        (0..tabs.len())
            .map(|i| {
                if i == active {
                    full(i)
                } else {
                    (i + 1).to_string()
                }
            })
            .collect(),
    ];
    let fits = |set: &Vec<String>| {
        set.iter().map(|t| width(t)).sum::<usize>() + 2 * (tabs.len() - 1) <= max
    };
    let [a, b, c] = sets;
    if fits(&a) {
        a
    } else if fits(&b) {
        b
    } else {
        c
    }
}

/// Tab names on one row and a rule below them, thick under the active tab.
pub(super) fn tab_bar(tabs: &[(&str, &str)], active: usize, max: usize) -> [Line<'static>; 2] {
    let (mut names, mut rule) = (Vec::new(), Vec::new());
    let mut used = 0;
    for (i, label) in tab_labels(tabs, active, max).into_iter().enumerate() {
        if i > 0 {
            names.push(Span::raw("  "));
            rule.push(fg("──", theme::DIM));
            used += 2;
        }
        let w = width(&label);
        used += w;
        if i == active {
            names.push(bold(label, theme::BLUE));
            rule.push(fg("━".repeat(w), theme::BLUE));
        } else {
            names.push(fg(label, theme::GRAY));
            rule.push(fg("─".repeat(w), theme::DIM));
        }
    }
    rule.push(fg("─".repeat(max.saturating_sub(used)), theme::DIM));
    [Line::from(names), Line::from(rule)]
}

/// What the detail panel shows: the open resource or the selected workload.
pub(super) struct DetailView {
    title: String,
    /// Right side of the title, most to least complete; the first that fits
    /// is used.
    facts: Vec<String>,
    tabs: &'static [(&'static str, &'static str)],
    tab: usize,
    body: Vec<Line<'static>>,
    /// Body lines under the cursor, kept visible and highlighted.
    cursor: Option<Range<usize>>,
    /// Lines that stay put above and below the scrolling body.
    head: Vec<Line<'static>>,
    /// Versions of the foot, most to least complete; the first that fits
    /// under a few body rows is used.
    foot: Vec<Vec<Line<'static>>>,
}

pub(super) fn detail_view(app: &App, max: usize) -> Option<DetailView> {
    if let Some(help) = &app.help {
        return Some(DetailView {
            title: format!("Help · {}", help.page.title),
            facts: vec![String::new()],
            tabs: &HELP_TABS,
            tab: usize::from(help.everywhere),
            body: help_body(help, max),
            cursor: None,
            head: Vec::new(),
            foot: Vec::new(),
        });
    }
    if app.explain.open {
        let topics = &app.explain.topics;
        let (head, body) = match topics.is_empty() {
            true => explain_list(app, max),
            false => (Vec::new(), explain_body(app, topics)),
        };
        let codes: Vec<&str> = topics.iter().map(|t| t.code).collect();
        return Some(DetailView {
            title: with_filter(
                format!("Explain · {}", codes.join(", ")).trim_end_matches(" · "),
                &app.filters.explain,
            ),
            facts: vec![String::new()],
            tabs: &EXPLAIN_TABS,
            tab: 0,
            body,
            cursor: app
                .listing_topics()
                .then_some(app.explain.cursor..app.explain.cursor + 1),
            head,
            foot: Vec::new(),
        });
    }
    if let Some(row) = app.config_cursor {
        let (head, body, foot) = config_view(app, row, max);
        return Some(DetailView {
            title: "Settings".to_string(),
            facts: vec![format!(" {} ", app.context_name()), String::new()],
            tabs: &CONFIG_TABS,
            tab: 0,
            // Settings come first in the body.
            cursor: Some(row..row + 1),
            body,
            head,
            foot,
        });
    }
    if app.istiod.open {
        let (head, body) = istiod_view(app, max);
        return Some(DetailView {
            title: "istiod".to_string(),
            facts: vec![format!(" {} ", app.profile.istiod_namespace), String::new()],
            tabs: &ISTIOD_TABS,
            tab: 0,
            cursor: None,
            body,
            head,
            foot: Vec::new(),
        });
    }
    if app.analysis.open {
        let (head, body, cursor, foot) = analyze_view(app, max);
        return Some(DetailView {
            title: if app.analysis.migration {
                "Migrate"
            } else {
                "Analyze"
            }
            .to_string(),
            facts: vec![
                format!(" {} ", app.selected_namespace().unwrap_or("")),
                String::new(),
            ],
            tabs: if app.analysis.migration {
                &MIGRATE_TABS
            } else {
                &ANALYZE_TABS
            },
            tab: 0,
            body,
            cursor,
            head,
            foot,
        });
    }
    if app.whereis.open {
        let (head, body) = where_view(app, max);
        return Some(DetailView {
            title: format!(
                "Where · {}",
                envoy::short_service(&app.whereis.host, home_namespace(app))
            ),
            facts: vec![String::new()],
            tabs: &WHERE_TABS,
            tab: 0,
            body,
            cursor: None,
            head,
            foot: Vec::new(),
        });
    }
    if app.gateways.open {
        let (head, body, cursor, foot) = gateways_view(app, max);
        let open = app.gateways.routes.as_ref();
        return Some(DetailView {
            title: open.map_or("Gateways".to_string(), |o| {
                format!("Gateway {}", o.gateway.id.1)
            }),
            facts: vec![
                open.map_or(format!(" {} ", app.context_name()), |o| {
                    format!(" {} ", o.gateway.id.0)
                }),
                String::new(),
            ],
            tabs: &GATEWAYS_TABS,
            tab: usize::from(open.is_some()),
            body,
            cursor,
            head,
            foot,
        });
    }
    if let Some(r) = &app.selected_resource {
        return Some(DetailView {
            title: truncate(&format!("{} {}", kind_tag(&r.kind).0, r.name), max),
            facts: vec![
                format!(" {} · {} ", r.kind, r.namespace),
                format!(" {} ", r.namespace),
            ],
            tabs: &RESOURCE_TABS,
            tab: app.resource_tab,
            body: match app.resource_tab {
                0 => [finding_lines(&app.findings(r)), resource_body(r)].concat(),
                _ => yaml_body(r),
            },
            cursor: None,
            head: Vec::new(),
            foot: Vec::new(),
        });
    }
    let w = app.selected_workload.as_ref()?;
    if let Some(s) = &app.simulation {
        return Some(DetailView {
            title: "Simulation".to_string(),
            facts: vec![format!(" {} ", w.name), String::new()],
            tabs: &SIMULATION_TABS,
            tab: usize::from(s.through_gateway),
            body: simulation_body(app, s),
            cursor: None,
            head: Vec::new(),
            foot: Vec::new(),
        });
    }
    if let Some(request) = &app.request {
        let title = match &request.entry {
            Some(e) => format!(
                "Request · {}",
                if e.time.is_empty() { "-" } else { &e.time }
            ),
            None => "Log line".to_string(),
        };
        return Some(DetailView {
            title,
            facts: vec![format!(" log of {} ", w.name), String::new()],
            tabs: if request.entry.is_some() {
                &REQUEST_TABS
            } else {
                &LINE_TABS
            },
            tab: if request.entry.is_some() {
                app.request_tab
            } else {
                0
            },
            body: match app.request_tab {
                0 => request_body(request, home_namespace(app)),
                _ => line_body(request),
            },
            cursor: None,
            head: Vec::new(),
            foot: Vec::new(),
        });
    }
    if let Some(open) = app
        .open_pushed
        .as_ref()
        .filter(|_| app.detail_tab == XDS_TAB)
    {
        return Some(DetailView {
            title: truncate(&format!("{} {}", open.kind.tag(), open.name), max),
            facts: vec![format!(" pushed to {} ", w.name), String::new()],
            tabs: &PUSHED_TABS,
            tab: 0,
            body: match &open.yaml {
                Ok(yaml) => yaml.lines().map(yaml_line).collect(),
                Err(e) => vec![error_line(&format!("unable to render YAML: {e}"))],
            },
            cursor: None,
            head: open
                .rejected
                .iter()
                .flat_map(|details| {
                    let what = if open.never_applied {
                        "rejected version"
                    } else {
                        "version in use"
                    };
                    let text = format!("✗ update rejected: {details}");
                    [
                        wrap_line(Line::from(fg(text, theme::RED)), max),
                        vec![hint(format!("{what} below")), Line::default()],
                    ]
                    .concat()
                })
                .collect(),
            foot: Vec::new(),
        });
    }
    let (ns, sa) = (&w.namespace, &w.service_account);
    let version = match w.proxy_version.as_deref() {
        Some(version) => format!("proxy {version}"),
        None if app.is_ambient(w) => "ambient".to_string(),
        None => "proxy -".to_string(),
    };
    let routes = app.showing_inbound() || (app.showing_routes() && app.envoy.is_some());
    let (head, body, cursor, foot) = if routes {
        routes_view(app, max)
    } else if app.on_access_tab() {
        access_view(app, max)
    } else if app.on_xds_tab() && app.envoy.is_some() {
        xds_view(app, max, unix_now())
    } else {
        let line = app
            .log_cursor()
            .filter(|_| app.showing_logs() && app.logs.error().is_none());
        let cursor = line.map(|i| i..i + 1);
        (Vec::new(), detail_body(app, max), cursor, Vec::new())
    };
    Some(DetailView {
        title: truncate_pod(&w.name, max),
        facts: vec![
            format!(" {ns} · sa/{sa} · {version} "),
            format!(" {ns} · {version} "),
            format!(" {ns} "),
        ],
        tabs: &TABS,
        tab: app.detail_tab,
        body,
        cursor,
        head,
        foot,
    })
}

pub(super) fn render_detail(frame: &mut Frame, app: &mut App, area: Rect) {
    let focused = app.focus == Focus::Detail;
    let max = area.width.saturating_sub(2) as usize;
    // The title also needs room for its spaces and one column of border.
    let title_max = max.saturating_sub(4);
    let view = detail_view(app, max).map(|mut view| {
        if let Some(e) = stale_config(app) {
            let text = format!("▲ previous configuration, refresh failed: {e}");
            view.head
                .insert(0, Line::from(fg(truncate(&text, max), theme::YELLOW)));
        }
        view
    });
    let Some(mut view) = view else {
        let hint = hint("press enter on a workload or resource to inspect it");
        frame.render_widget(
            Paragraph::new(hint).block(panel("Detail", "", focused)),
            area,
        );
        return;
    };
    view.title = truncate(&view.title, title_max);
    let facts = view
        .facts
        .into_iter()
        .find(|f| width(f) + width(&view.title) < title_max)
        .unwrap_or_default();
    let mut block = panel(&view.title, Line::from(fg(facts, theme::GRAY)), focused);
    let [tabs_area, body_area] =
        Layout::vertical([Constraint::Length(2), Constraint::Min(0)]).areas(block.inner(area));

    let mut lines: Vec<Line> = Vec::new();
    let mut cursor: Option<Range<usize>> = None;
    for (i, line) in view.body.into_iter().enumerate() {
        let rows = wrap_line(line, max);
        if view.cursor.as_ref().is_some_and(|c| c.contains(&i)) {
            let color = if focused {
                theme::SELECTED
            } else {
                theme::SELECTED_DIM
            };
            let start = cursor.map_or(lines.len(), |c| c.start);
            cursor = Some(start..lines.len() + rows.len());
            lines.extend(rows.into_iter().map(|mut row| {
                row.push_span(" ".repeat(max.saturating_sub(row.width())));
                row.style(Style::default().bg(color))
            }));
        } else {
            lines.extend(rows);
        }
    }
    // The foot comes right after the body.
    let head = view.head.len() as u16;
    let room = body_area.height.saturating_sub(head);
    let rows = lines.len().min(u16::MAX as usize) as u16;
    let fits = |foot: &Vec<Line>| foot.len() + rows.min(4) as usize <= room as usize;
    let foot_lines = view.foot.into_iter().find(fits).unwrap_or_default();
    let foot = foot_lines.len() as u16;
    let rows = rows.min(room - foot);
    let [head_area, body_area, foot_area] = Layout::vertical([
        Constraint::Length(head),
        Constraint::Length(if foot > 0 { rows } else { room }),
        Constraint::Length(foot),
    ])
    .areas(body_area);

    let visible = body_area.height as usize;
    let max_scroll = lines.len().saturating_sub(visible).min(u16::MAX as usize);
    if let Some(cursor) = cursor {
        // On the newest log line, stay at the end (legend included);
        // otherwise scroll just enough to keep the cursor on screen.
        app.detail_scroll = if app.showing_logs() && app.logs_cursor.is_none() {
            max_scroll as u16
        } else {
            let first = cursor.end.saturating_sub(visible);
            let last = cursor.start.max(first);
            app.detail_scroll.clamp(first as u16, last as u16)
        };
    }
    app.detail_scroll = app.detail_scroll.min(max_scroll as u16);
    if max_scroll > 0 {
        let last = (app.detail_scroll as usize + visible).min(lines.len());
        let progress = fg(format!(" {last}/{} ", lines.len()), theme::GRAY);
        block = block.title_bottom(Line::from(progress).right_aligned());
    }

    let filter = if app.gateways.open {
        match app.gateways.routes {
            Some(_) => app.filters.gateway_routes.as_str(),
            None => app.filters.gateways.as_str(),
        }
    } else if app.analysis.open {
        app.filters.analysis.as_str()
    } else if app.on_access_tab() {
        app.filters.access.as_str()
    } else if app.showing_logs() {
        app.filters.logs.as_str()
    } else if app.on_routes_tab() {
        app.filters.routes.as_str()
    } else if app.on_xds_tab() {
        app.filters.pushed.as_str()
    } else {
        ""
    };
    if !filter.is_empty() {
        let filter = bold(format!(" /{filter} "), theme::BLUE);
        block = block.title_bottom(Line::from(filter));
    }

    frame.render_widget(block, area);
    let tabs = tab_bar(view.tabs, view.tab, max);
    frame.render_widget(Paragraph::new(tabs.to_vec()), tabs_area);
    frame.render_widget(Paragraph::new(view.head), head_area);
    frame.render_widget(
        Paragraph::new(lines).scroll((app.detail_scroll, 0)),
        body_area,
    );
    frame.render_widget(Paragraph::new(foot_lines), foot_area);
}

pub(super) fn detail_body(app: &App, max: usize) -> Vec<Line<'static>> {
    let workload = app.selected_workload.as_ref();
    if let Some(w) = workload.filter(|w| app.is_ambient(w) && !app.showing_logs()) {
        return ztunnel_body(app, w, max, unix_now());
    }
    match app.detail_tab {
        // With the config at hand, `routes_view` and `xds_view` take over.
        0 | XDS_TAB => config_dump_pending(app),
        1 => clusters_body(app, max),
        2 => endpoints_body(app, max),
        3 => logs_body(app, max),
        _ => mtls_body(app, unix_now()),
    }
}

/// Why the Envoy configuration on screen is an old one, if it is.
pub(super) fn stale_config(app: &App) -> Option<&str> {
    let covered = app.covered() || app.selected_resource.is_some() || app.request.is_some();
    let from_envoy =
        app.simulation.is_some() || matches!(app.detail_tab, 0..=2 | MTLS_TAB | XDS_TAB);
    let error = app.envoy_err.as_deref()?;
    (from_envoy && !covered && app.envoy.is_some()).then_some(error)
}

/// What to show while there is no config_dump: the error or a loading line.
pub(super) fn config_dump_pending(app: &App) -> Vec<Line<'static>> {
    match &app.envoy_err {
        Some(err) => vec![
            Line::from(fg("✗ unable to read the Envoy configuration", theme::RED)),
            hint(format!("  {err}")),
        ],
        None => vec![hint("loading Envoy configuration…")],
    }
}

/// Namespace the detail view looks from; hosts in it are shown unqualified.
pub(super) fn home_namespace(app: &App) -> &str {
    app.home_namespace()
}
