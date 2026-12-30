//! What `y` copies.

use super::access::access_lines;
use super::ambient::ambient_lines;
use super::analyze::message_lines;
use super::detail::{detail_body, home_namespace};
use super::explain::{explain_body, explain_list};
use super::gateways::{gateway_lines, gateway_route_lines};
use super::help::help_body;
use super::istiod::istiod_view;
use super::mtls::unix_now;
use super::request::request_body;
use super::routes::{is_first, path_lines};
use super::settings::config_view;
use super::simulation::simulation_body;
use super::whereis::where_view;
use super::xds::pushed_lines;
use crate::app::{App, ClusterState, Focus, XDS_TAB};
use crate::k8s::IstioResource;
use crate::mesh::describe;
use ratatui::text::Line;

/// Something `y` can copy.
#[derive(Debug, Clone, PartialEq)]
pub struct Copyable {
    /// What it is, for the confirmation (`YAML of VirtualService reviews`).
    pub what: String,
    pub text: String,
}

/// What `y` copies: the selected item of the panel in focus, as plain text
/// ready to paste. `None` when there is nothing there (yet).
pub fn copyable(app: &App) -> Option<Copyable> {
    let item = |what: &str, text: String| {
        let what = what.to_string();
        (!text.trim().is_empty()).then_some(Copyable { what, text })
    };
    match app.focus {
        Focus::Cluster => match &app.cluster {
            ClusterState::Loaded(info) => item("context name", info.context.clone()),
            _ => None,
        },
        Focus::Namespaces => item("namespace name", app.selected_namespace()?.to_string()),
        Focus::Workloads => {
            let index = app.workloads_list.selected()?;
            item(
                "pod name",
                app.selected_ns_workloads().get(index)?.name.clone(),
            )
        }
        Focus::Resources => {
            let index = app.resources_list.selected().unwrap_or(0);
            copy_yaml(app.visible_resources().get(index)?)
        }
        Focus::Commands => {
            let entry = &app.commands.entries()[app.commands.selected()?];
            item("command", entry.text.clone())
        }
        Focus::Detail => copy_detail(app),
    }
}

pub(super) fn copy_yaml(r: &IstioResource) -> Option<Copyable> {
    let (text, _) = describe::to_yaml(&r.manifest).ok()?;
    Some(Copyable {
        what: format!("YAML of {} {}", r.kind, r.name),
        text,
    })
}

pub(super) fn copy_detail(app: &App) -> Option<Copyable> {
    if let Some(help) = &app.help {
        return Some(Copyable {
            what: "help".to_string(),
            text: plain(&help_body(help, 120)),
        });
    }
    if app.explain.open {
        let topics = &app.explain.topics;
        let text = if topics.is_empty() {
            explain_list(app, 120).1
        } else {
            explain_body(app, topics)
        };
        return Some(Copyable {
            what: "explanation".to_string(),
            text: plain(&text),
        });
    }
    if app.config_cursor.is_some() {
        let (head, body, _) = config_view(app, 0, 400);
        let text = plain(&head) + &plain(&body);
        return Some(Copyable {
            what: "settings".to_string(),
            text,
        });
    }
    if app.whereis.open {
        app.whereis.found.as_ref()?;
        let (head, body) = where_view(app, 400);
        return Some(Copyable {
            what: "clusters of the service".to_string(),
            text: plain(&head) + &plain(&body),
        });
    }
    if app.gateways.open {
        if let Some(open) = &app.gateways.routes {
            let rows = app.visible_gateway_routes();
            let route = rows.get(open.cursor)?;
            let text = plain(&gateway_route_lines(&open.gateway, route));
            return Some(Copyable {
                what: "gateway route".to_string(),
                text,
            });
        }
        let g = *app.visible_gateways().get(app.gateways.cursor)?;
        return Some(Copyable {
            what: format!("gateway {}", g.id.1),
            text: plain(&gateway_lines(g, true)),
        });
    }
    if app.istiod.open {
        app.istiod.now.as_ref()?;
        let (head, body) = istiod_view(app, 400);
        let text = plain(&head) + &plain(&body);
        return Some(Copyable {
            what: "istiod report".to_string(),
            text,
        });
    }
    if app.analysis.open {
        let text = plain(&message_lines(
            app.visible_messages().get(app.analysis.cursor)?,
        ));
        return Some(Copyable {
            what: "message".to_string(),
            text,
        });
    }
    if let Some(r) = &app.selected_resource {
        return copy_yaml(r);
    }
    let copy = |what: &str, text: String| {
        Some(Copyable {
            what: what.to_string(),
            text,
        })
    };
    if let Some(s) = &app.simulation {
        s.route.as_ref()?;
        return copy("simulation", plain(&simulation_body(app, s)));
    }
    if let Some(request) = &app.request {
        if app.request_tab != 0 || request.entry.is_none() {
            return copy("log line", request.line.clone());
        }
        request.diagnosis.as_ref()?;
        let body = plain(&request_body(request, home_namespace(app)));
        return copy(
            "diagnosis",
            format!("{body}\nlog line:\n{}\n", request.line),
        );
    }
    if app.showing_logs() {
        return copy(
            "log line",
            app.log_lines().get(app.log_cursor()?)?.to_string(),
        );
    }
    let w = app.selected_workload.as_ref()?;
    if app.is_ambient(w) && !app.showing_inbound() && !app.on_access_tab() {
        app.ztunnel.value()?;
        return copy("report of ztunnel", plain(&detail_body(app, 400)));
    }
    if app.on_routes_tab() {
        let (rows, at) = app.table_rows();
        let item = rows.get(at)?;
        let first = is_first(&rows, at);
        return copy(
            "route path",
            plain(&path_lines(app, item, first, usize::MAX, true)),
        );
    }
    if app.on_access_tab()
        && let Some(w) = &app.selected_workload
        && app.has_ways(w)
    {
        let (report, _) = app.ambient_report()?;
        let lines = ambient_lines(app, &report, app.access_cursor);
        return (!lines.is_empty()).then(|| copy("access rule", plain(&lines)))?;
    }
    if app.on_access_tab() {
        let (report, _) = app.access_report()?;
        let at = app.access_cursor.min(report.rows.len().checked_sub(1)?);
        return copy("access rule", plain(&access_lines(app, &report, at)));
    }
    if app.on_xds_tab() {
        let pushed = app.visible_pushed();
        let p = pushed.get(app.pushed_cursor)?;
        return copy("resource status", plain(&pushed_lines(p, unix_now(), true)));
    }
    if let Some(open) = app
        .open_pushed
        .as_ref()
        .filter(|_| app.detail_tab == XDS_TAB)
    {
        return copy(
            &format!("YAML of {} {}", open.kind.name(), open.name),
            open.yaml.clone().ok()?,
        );
    }
    // Only what is loaded: not a loading or an error message.
    let (what, loaded) = match app.detail_tab {
        1 => ("clusters", app.envoy.is_some()),
        2 => ("endpoints", app.envoy.is_some()),
        _ => (
            "mTLS report",
            app.envoy.is_some() && app.peer_auth.value().is_some(),
        ),
    };
    // Wide enough for nothing to be cut.
    if loaded {
        copy(what, plain(&detail_body(app, 400)))
    } else {
        None
    }
}

/// Text of styled lines, without the padding.
pub(super) fn plain(lines: &[Line]) -> String {
    lines
        .iter()
        .map(|line| {
            let text: String = line.spans.iter().map(|s| s.content.as_ref()).collect();
            format!("{}\n", text.replace('\u{a0}', " ").trim_end())
        })
        .collect()
}
