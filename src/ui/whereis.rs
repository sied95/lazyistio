//! Where a service runs (`:where`).

use super::detail::home_namespace;
use super::text::{Lines, bold, cell, error_line, fg, heading, hint, width, wrap_line};
use super::theme;
use crate::app::{App, Place};
use crate::mesh::registry::Presence;
use crate::mesh::{envoy, time};
use ratatui::text::{Line, Span};
use std::collections::{BTreeMap, HashMap};

/// `(what stays on top, what scrolls)`.
pub(super) fn where_view(app: &App, max: usize) -> (Lines, Lines) {
    let state = &app.whereis;
    let mut head: Lines = Vec::new();
    if let Some(e) = &state.error {
        head.extend(wrap_line(
            error_line(&format!("unable to ask istiod: {e}")),
            max,
        ));
    }
    let Some(found) = &state.found else {
        let wait = "asking istiod about every service of the mesh, which can take a while…";
        let body = if state.loading {
            vec![hint(wait)]
        } else {
            Vec::new()
        };
        return (head, body);
    };
    let clock = time::date(found.at)
        .split(' ')
        .nth(1)
        .unwrap_or_default()
        .to_string();
    let again = if state.loading {
        "reading again…"
    } else {
        "r reads again"
    };
    head.extend(wrap_line(
        hint(format!(
            "as {} knew it at {clock} UTC · {again}",
            found.istiod
        )),
        max,
    ));

    // Asked from the lists, before any workload is open.
    let home = match home_namespace(app) {
        "" => app.selected_namespace().unwrap_or_default(),
        home => home,
    };
    let Some((host, places)) = found.registry.find(&state.host, home) else {
        let similar = found.registry.similar(&state.host);
        let mut text = vec![Line::from(bold(
            format!(
                "istiod does not know {} among {} services.",
                state.host,
                found.registry.len()
            ),
            theme::YELLOW,
        ))];
        if !state.host.contains('.') {
            text.push(hint(format!(
                "a short name means the namespace you are in, {home}"
            )));
        }
        for (label, hosts) in [("same name", similar.elsewhere), ("similar", similar.alike)] {
            for (i, h) in hosts.iter().take(6).enumerate() {
                let label = if i == 0 { label } else { "" };
                text.push(Line::from(vec![
                    fg(cell(label, 11), theme::GRAY),
                    Span::raw(h.clone()),
                ]));
            }
        }
        return (head, text);
    };
    let own = app.envoy.value().and_then(|e| e.node.cluster_id.as_deref());
    let mut text = verdict(host, places);
    text.push(Line::default());
    text.extend(table(
        app,
        host,
        places,
        own,
        &found.registry.short_names,
        max,
    ));
    text.extend(against_sidecar(app, host, places));
    if places.values().all(|p| p.ready == 0) && !places.is_empty() {
        text.push(Line::default());
        text.push(hint(
            "istiod does not know why: that is in the cluster itself",
        ));
        let service = host
            .split('.')
            .nth(1)
            .filter(|_| host.contains(".svc"))
            .unwrap_or(home);
        text.push(Line::from(vec![
            fg("  ", theme::GRAY),
            Span::raw(format!(
                "kubectl --context <cluster> get deploy,hpa,pods -n {service}"
            )),
        ]));
    }
    (head, text)
}

/// The answer in a sentence or two.
fn verdict(host: &str, places: &BTreeMap<String, Presence>) -> Lines {
    let with_pods = places.values().filter(|p| p.ready > 0).count();
    let plural = |n: usize| if n == 1 { "cluster" } else { "clusters" };
    let mut text = vec![Line::from(bold(host.to_string(), theme::TEXT))];
    let n = places.len();
    match (n, with_pods) {
        (0, _) => text.push(Line::from(fg(
            "▲ istiod knows the name, but no cluster that has it",
            theme::YELLOW,
        ))),
        (_, 0) => {
            text.push(Line::from(bold(
                format!(
                    "✗ Not available: it is in {n} {}, and no pod is ready.",
                    plural(n)
                ),
                theme::RED,
            )));
            text.push(hint("  calls get 503 until a pod is ready; it is not a matter of routes or of the sidecar"));
        }
        (_, up) if up < n => text.push(Line::from(bold(
            format!("▲ Available in {up} of the {n} clusters that have it."),
            theme::YELLOW,
        ))),
        _ => text.push(Line::from(bold(
            format!("● Available in {n} {}.", plural(n)),
            theme::GREEN,
        ))),
    }
    text
}

fn table(
    app: &App,
    host: &str,
    places: &BTreeMap<String, Presence>,
    own: Option<&str>,
    short: &HashMap<String, String>,
    max: usize,
) -> Lines {
    let gap = if max < 60 { " " } else { "  " };
    let name = |c: &str| short.get(c).cloned().unwrap_or_else(|| c.to_string());
    let widest = places
        .keys()
        .map(|c| width(&name(c)))
        .max()
        .unwrap_or(0)
        .max(7);
    // How it is reached goes when there is no room for it.
    let fixed = 12 + 3 * gap.len();
    let reach = max >= widest + fixed + 12;
    let clusters = widest.min(max.saturating_sub(fixed).max(10));
    let mut out = vec![heading(format!(
        "{}{gap}{}{gap}{}{gap}",
        cell("CLUSTER", clusters),
        cell("SERVICE", 7),
        cell("READY", 5)
    ))];
    // The ones with pods first.
    let mut rows: Vec<(&String, &Presence)> = places.iter().collect();
    rows.sort_by_key(|(c, p)| (p.ready == 0, *c));
    for (c, p) in rows {
        let (ready, color) = match (p.ready, p.not_ready) {
            (0, 0) => ("0".to_string(), theme::RED),
            (0, n) => (format!("0/{n}"), theme::RED),
            (up, 0) => (up.to_string(), theme::GREEN),
            (up, n) => (format!("{up}/{}", up + n), theme::YELLOW),
        };
        let service = if p.external {
            "entry"
        } else if p.service {
            "✓"
        } else {
            "–"
        };
        let how = if !reach {
            String::new()
        } else if own == Some(c.as_str()) {
            "this cluster".to_string()
        } else {
            sidecar_places(app, host)
                .into_iter()
                .find(|place| place.name.as_deref() == Some(c.as_str()))
                .map_or(String::new(), |place| format!("by {}", place.address()))
        };
        out.push(Line::from(vec![
            Span::raw(cell(&name(c), clusters)),
            fg(format!("{gap}{}", cell(service, 7)), theme::GRAY),
            fg(format!("{gap}{}", cell(&ready, 5)), color),
            fg(format!("{gap}{how}"), theme::GRAY),
        ]));
    }
    out
}

/// Where the sidecar of the open workload has endpoints of a host.
fn sidecar_places(app: &App, host: &str) -> Vec<Place> {
    let view = app.envoy.value().into_iter().flat_map(|e| &e.clusters);
    let whole = view.filter(|c| {
        envoy::parse_cluster_name(&c.name)
            .is_some_and(|c| c.direction == "outbound" && c.subset.is_none() && c.fqdn == host)
    });
    whole
        .map(|c| app.places(&c.name))
        .find(|p| !p.is_empty())
        .unwrap_or_default()
}

/// Whether the sidecar of the open workload got what istiod has.
fn against_sidecar(app: &App, host: &str, places: &BTreeMap<String, Presence>) -> Lines {
    let (Some(view), Some(w)) = (app.envoy.value(), &app.selected_workload) else {
        return Vec::new();
    };
    let ready: usize = places.values().map(|p| p.ready).sum();
    let known = view.clusters.iter().any(|c| {
        envoy::parse_cluster_name(&c.name)
            .is_some_and(|c| c.direction == "outbound" && c.fqdn == host)
    });
    let has = !sidecar_places(app, host).is_empty();
    let pod = w.owner();
    let warn = |what: String| Line::from(fg(format!("▲ {what}"), theme::YELLOW));
    match (known, has) {
        (false, _) => vec![
            Line::default(),
            warn(format!("the sidecar of {pod} does not know this service")),
            hint("  check the egress of the Sidecar resource, and exportTo"),
        ],
        (true, false) if ready > 0 => vec![
            Line::default(),
            warn(format!("the sidecar of {pod} has none of these endpoints")),
            hint(
                "  its configuration may be older (r in Routes), or something leaves them out: clusterLocal in the mesh",
            ),
            hint("  config, or pods of other networks without a sidecar (mTLS is needed to cross)"),
        ],
        _ => Vec::new(),
    }
}
