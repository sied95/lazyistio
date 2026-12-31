//! Routes tab, Outbound and Inbound.

use super::detail::home_namespace;
use super::text::{
    Lines, TableView, bold, cell, dashed_box, fg, heading, hint, short_resource, truncate, width,
};
use super::theme;
use crate::app::{App, Place};
use crate::mesh::envoy::{self, Missing, PathAction, PathDest, RouteRow};
use crate::mesh::inbound::{self, Origin, TableRow};
use crate::mesh::mtls::Outbound;
use crate::mesh::resilience::{self, Resilience, seconds};
use ratatui::style::Color;
use ratatui::text::{Line, Span};

/// `reviews:9080` cut to `max` columns. The port stays: it may be all that
/// tells two rows apart.
pub(super) fn truncate_host(host: &str, max: usize) -> String {
    match host.rsplit_once(':') {
        Some((name, port)) if width(host) > max && width(port) + 4 <= max => {
            format!("{}:{port}", truncate(name, max - width(port) - 1))
        }
        _ => truncate(host, max),
    }
}

/// Divide `free` columns among texts that want `want` each: the ones that ask
/// for less than an equal share get it all, the others split the rest.
pub(super) fn share_columns<const N: usize>(want: [usize; N], mut free: usize) -> [usize; N] {
    let mut order: Vec<usize> = (0..N).collect();
    order.sort_by_key(|i| want[*i]);
    let mut out = [0; N];
    for (done, i) in order.into_iter().enumerate() {
        out[i] = want[i].min(free / (N - done));
        free -= out[i];
    }
    out
}

/// First line of the Routes tab: which of its two sides is on screen.
pub(super) fn side_switch(inbound: bool, max: usize) -> Line<'static> {
    let side = |name: &str, active: bool| {
        if active {
            bold(format!("▸ {name}"), theme::BLUE)
        } else {
            fg(format!("  {name}"), theme::GRAY)
        }
    };
    let about = if inbound {
        "how traffic reaches this pod"
    } else {
        "destinations reachable from this pod"
    };
    let mut spans = vec![
        side("Outbound", !inbound),
        Span::raw("  "),
        side("Inbound", inbound),
    ];
    let hint = format!("   {about} · e to switch");
    if Line::from(spans.clone()).width() + width(&hint) <= max {
        spans.push(fg(hint, theme::GRAY));
    }
    Line::from(spans)
}

/// Whether requests sent to `cluster` can land on the selected pod.
pub(super) fn leads_here(app: &App, cluster: &str) -> bool {
    let Some(w) = app.pod().filter(|w| !w.ip.is_empty()) else {
        return false;
    };
    let mut endpoints = app.envoy().into_iter().flat_map(|e| &e.endpoints);
    let services = app.inbound().map_or(&[][..], |i| &i.services);
    endpoints.any(|e| e.cluster == cluster && e.address == w.ip)
        || inbound::reaches_all(cluster, &w.namespace, services)
}

/// What the Inbound side has to say besides its rows.
pub(super) fn inbound_notes(app: &App) -> Lines {
    let home = home_namespace(app);
    let Some(found) = app.inbound() else {
        return vec![hint("resolving services, VirtualServices and gateways…")];
    };
    let warn = |what: String| Line::from(fg(format!("▲ {what}"), theme::YELLOW));
    let mut notes: Lines = found
        .problems
        .iter()
        .map(|p| warn(format!("results may be incomplete, unable to read {p}")))
        .collect();
    if found.services.is_empty() {
        notes.push(warn(
            "no Service selects this pod: it is reachable by pod IP only".to_string(),
        ));
    }
    if found.east_west.is_empty() && found.entries.iter().all(|e| e.gateways.is_empty()) {
        let places = app.profile.route_namespaces(home).join(" or ");
        notes.push(hint(format!(
            "no VirtualService in {places} routes a gateway to this pod"
        )));
        notes.push(hint(
            "to search other namespaces, set gateway namespaces in :config",
        ));
    }
    for entry in found.entries.iter().filter(|e| e.hosts.is_empty()) {
        let name = short_resource(&entry.virtual_service, home);
        notes.push(hint(format!(
            "VS/{name} is a delegate: it applies through its parent VirtualService"
        )));
    }
    notes
}

/// A route match in words. Only the first route of a host sees every request.
pub(super) fn request_label(match_: &str, first: bool) -> String {
    match match_ {
        "" | "/*" if first => "all requests".to_string(),
        "" | "/*" => "other requests".to_string(),
        m => match m.split_once(' ') {
            Some(("/*", headers)) => format!("with header {headers}"),
            Some((path, headers)) => format!("{path} with header {headers}"),
            None => m.to_string(),
        },
    }
}

/// Routes tab, both sides: where the selected route comes from (fixed on top), the route
/// table (scrolls), and the path a request takes through the selected route
/// (fixed below). Read from the Envoy config, so it shows what is in effect.
pub(super) fn routes_view(app: &App, max: usize) -> TableView {
    let home = home_namespace(app);
    let (items, at) = app.table_rows();
    let notes = if app.show_inbound {
        inbound_notes(app)
    } else {
        Vec::new()
    };
    let switch = side_switch(app.show_inbound, max);
    let Some(item) = items.get(at) else {
        let mut body = notes;
        if !app.filters.routes.is_empty() {
            body.push(hint("no routes match the filter (esc to clear)"));
        } else if !app.show_inbound {
            body.push(hint("no routes in the Envoy configuration"));
        }
        return (vec![switch], body, None, Vec::new());
    };
    let rows: Vec<&RouteRow> = items.iter().map(|i| i.route.as_ref()).collect();
    let selected = rows[at];

    // Full host names if everything fits, short ones otherwise.
    let dest_text = |d: &PathDest| portless(&d.cluster, home);
    let match_long = |r: &RouteRow| match r.route.match_.split_once(' ') {
        Some((path, headers)) => format!("{path}  header {headers}"),
        None => r.route.match_.clone(),
    };
    let widest = |texts: &mut dyn Iterator<Item = String>, title: &str| {
        texts
            .map(|t| width(&t))
            .max()
            .unwrap_or(0)
            .max(width(title))
    };
    let dests = || rows.iter().flat_map(|r| envoy::destinations(&r.route));
    let match_want = widest(&mut rows.iter().map(|r| match_long(r)), "MATCH");
    let dest_want = widest(&mut dests().map(dest_text), "DESTINATION");
    let full_want = widest(&mut rows.iter().map(|r| r.vhost.clone()), "VIRTUAL HOST");
    // Weight, gaps, and the health note at the end of a broken row.
    let gap = if max < 60 { " " } else { "  " };
    let fixed = 4 * gap.len() + 4;
    let whereabouts = app.whereabouts();
    // A wide table also has room to tell where the destinations are.
    let places = dests()
        .filter_map(|d| whereabouts.get(d.cluster.as_str()))
        .map(|p| width(p) + 2);
    let note = if max >= 90 {
        places.max().unwrap_or(0).clamp(4, 24)
    } else {
        4
    };
    let full = full_want + match_want + dest_want + fixed + note <= max;
    let host_text = |r: &RouteRow| {
        let host = if full {
            r.vhost.clone()
        } else {
            envoy::short_vhost(&r.vhost, home)
        };
        match r.merged {
            0 => host,
            n => format!("{host} ×{}", n + 1),
        }
    };
    let host_title = if gap.len() == 1 {
        "HOST"
    } else {
        "VIRTUAL HOST"
    };
    let host_want = widest(&mut rows.iter().map(|r| host_text(r)), host_title);
    let free = max.saturating_sub(fixed + note);
    // Short of room, headers are shown without the path they do not narrow.
    let match_short = |r: &RouteRow| match r.route.match_.strip_prefix("/* ") {
        Some(headers) => headers.to_string(),
        None => r.route.match_.clone(),
    };
    let bare = widest(&mut rows.iter().map(|r| match_short(r)), "MATCH");
    let match_want = if host_want + match_want + dest_want <= free {
        match_want
    } else {
        bare
    };
    let (host_width, match_width, dest_width) = if gap.len() == 1 {
        // The destination matters most, and the path below has the match.
        let dest = dest_want.min(free * 2 / 5);
        let host = host_want.min((free - dest) * 2 / 3);
        (host, match_want.min(free - dest - host), dest)
    } else {
        // Half a header says little; half a host name is still a name.
        let others = host_want + dest_want;
        let match_ = match_want.min(free.saturating_sub(others).max(free * 2 / 5));
        let [host, dest] = share_columns([host_want, dest_want], free - match_);
        (host, match_, dest)
    };
    let spelled = match_want > bare;
    let match_text = |r: &RouteRow| {
        if spelled {
            match_long(r)
        } else {
            match_short(r)
        }
    };
    let spare = max.saturating_sub(host_width + match_width + dest_width + fixed);
    let long_note = host_width + match_width + dest_width + fixed + 24 <= max;

    let same_config =
        |r: &&&RouteRow| r.config == selected.config && r.listeners == selected.listeners;
    let mut hosts: Vec<&str> = rows
        .iter()
        .filter(same_config)
        .map(|r| r.vhost.as_str())
        .collect();
    hosts.dedup();
    let mut sources: Vec<String> = rows
        .iter()
        .filter(same_config)
        .filter_map(|r| r.route.virtual_service.as_ref())
        .map(|vs| format!("VS/{}", short_resource(vs, home)))
        .collect();
    sources.sort();
    sources.dedup();
    let mut origin = Vec::new();
    match item.from {
        Origin::Gateway {
            gateway: (ns, name),
            ..
        } => {
            origin.extend([
                fg("gateway ", theme::GRAY),
                Span::raw(format!("{ns}/{name}")),
            ]);
        }
        Origin::EastWest {
            gateway: (ns, name),
        } => {
            origin.extend([
                fg("east-west gateway ", theme::GRAY),
                Span::raw(format!("{ns}/{name}")),
            ]);
        }
        Origin::Mesh => origin.push(Span::raw("caller sidecar")),
        Origin::Own => {
            if let Some(listener) = selected.listeners.first() {
                origin.extend([
                    fg("own listener ", theme::GRAY),
                    Span::raw(listener.clone()),
                ]);
            }
        }
    }
    if !selected.config.is_empty() {
        if !origin.is_empty() {
            origin.push(fg(" → ", theme::GRAY));
        }
        origin.extend([
            fg("route ", theme::GRAY),
            Span::raw(format!("\"{}\"", selected.config)),
        ]);
        if item.from == Origin::Own {
            origin.push(fg(format!("   {} virtual hosts", hosts.len()), theme::GRAY));
        }
    }
    // VirtualServices do nothing there.
    if matches!(item.from, Origin::EastWest { .. }) {
        sources.clear();
    }
    if !sources.is_empty() {
        let used = Line::from(origin.clone()).width() + width(" · source: ");
        // The path below names the source of the selected route anyway.
        if used + width(&sources[0]) <= max {
            origin.push(fg(" · source: ", theme::GRAY));
            origin.push(fg(truncate(&sources.join(", "), max - used), theme::PURPLE));
        }
    }
    let head = vec![
        switch,
        Line::from(origin),
        heading(format!(
            "{}{gap}{}{gap}{}{gap}{}",
            cell(host_title, host_width),
            cell("MATCH", match_width),
            cell("DESTINATION", dest_width),
            "WEIGHT",
        )),
    ];

    let mut body: Lines = Vec::new();
    let mut cursor = None;
    let mut previous: Option<(&str, &str)> = None;
    let mut group = None;
    for (i, (item, r)) in items.iter().zip(&rows).enumerate() {
        let mutual = match item.from {
            Origin::Gateway { gateway, .. } => {
                let scenario = app.inbound().and_then(|i| i.scenario(gateway, &r.config));
                scenario.is_some_and(|s| s.is_for_mesh())
            }
            _ => false,
        };
        if group != Some((item.from, mutual)) {
            group = Some((item.from, mutual));
            previous = None;
            match item.from {
                Origin::Own => {}
                Origin::Gateway {
                    gateway: (ns, name),
                    ..
                } => {
                    let who = if mutual { "other clusters" } else { "external" };
                    body.push(hint(format!("{who}, via gateway {ns}/{name}")));
                }
                Origin::EastWest {
                    gateway: (ns, name),
                } => {
                    body.push(hint(format!("other networks, via {ns}/{name}")));
                }
                Origin::Mesh => body.push(hint("in-mesh")),
            }
        }
        let start = body.len();
        // A host is named once; its other routes line up below it.
        let key = (r.vhost.as_str(), r.config.as_str());
        let host = if previous == Some(key) {
            String::new()
        } else {
            host_text(r)
        };
        previous = Some(key);
        let lead = |first: bool| {
            let (host, what) = if first {
                (host.clone(), match_text(r))
            } else {
                (String::new(), String::new())
            };
            Span::raw(format!(
                "{}{gap}{}{gap}",
                cell(&truncate_host(&host, host_width), host_width),
                cell(&what, match_width)
            ))
        };
        match &r.route.action {
            _ if item.problem.is_some() => {
                let why = item.problem.as_deref().unwrap_or_default();
                let room = max.saturating_sub(host_width + gap.len());
                body.push(Line::from(vec![
                    Span::raw(format!(
                        "{}{gap}",
                        cell(&truncate_host(&host, host_width), host_width)
                    )),
                    fg(truncate(&format!("▲ {why}"), room), theme::YELLOW),
                ]));
            }
            PathAction::Forward(dests) => {
                for (i, d) in dests.iter().enumerate() {
                    let why = if item.from == Origin::Own {
                        missing(app, d)
                    } else {
                        None
                    };
                    let filler = why.as_ref().is_some_and(|w| is_filler(w, d, &r.config));
                    let (mut note, color) = route_note(d, why.as_ref(), filler, long_note);
                    if app.show_inbound && note.is_empty() && leads_here(app, &d.cluster) {
                        note = if spare >= 10 { "◀ this pod" } else { "◀" }.to_string();
                    }
                    let mut color = color;
                    if note.is_empty() && resilience::has_fault(r) {
                        note = if spare >= 7 { "▲ fault" } else { "▲" }.to_string();
                        color = Some(theme::YELLOW);
                    }
                    // In a mesh of several clusters: where it goes from here.
                    let place = whereabouts
                        .get(d.cluster.as_str())
                        .filter(|_| color.is_none())
                        .map(|place| {
                            let text = format!("⇄ {place}");
                            let gap = if note.is_empty() { "" } else { " " };
                            let room = spare.saturating_sub(width(&note) + gap.len());
                            format!(
                                "{gap}{}",
                                if width(&text) <= room {
                                    text
                                } else {
                                    "⇄".to_string()
                                }
                            )
                        });
                    body.push(Line::from(vec![
                        lead(i == 0),
                        fg(
                            cell(&dest_text(d), dest_width),
                            color.unwrap_or(theme::TEXT),
                        ),
                        Span::raw(format!("{gap}{:>3}%", d.weight)),
                        fg(format!("{gap}{note}"), color.unwrap_or(theme::TEXT)),
                        fg(place.unwrap_or_default(), theme::BLUE),
                    ]));
                }
            }
            action => {
                let text = envoy_answer(action);
                body.push(Line::from(vec![lead(true), fg(text, theme::GRAY)]));
            }
        }
        if i == at {
            cursor = Some(start..body.len());
        }
    }
    body.extend(notes);
    let first = is_first(&items, at);
    let foot = [true, false]
        .map(|complete| path_box(app, item, first, max, complete))
        .to_vec();
    (head, body, cursor, foot)
}

/// `reviews · v1`: a cluster's short name, for places where the port is
/// already in sight.
pub(super) fn portless(cluster: &str, home: &str) -> String {
    let text = envoy::short_cluster(cluster, home);
    match text.rsplit_once(" :") {
        Some((name, _)) => name.to_string(),
        None => text,
    }
}

/// Health note of a destination in the table: only when something is wrong.
pub(super) fn route_note(
    d: &PathDest,
    missing: Option<&Missing>,
    filler: bool,
    long: bool,
) -> (String, Option<Color>) {
    match d.endpoints {
        _ if filler => (
            if long { "no port 80" } else { "NC" }.to_string(),
            Some(theme::GRAY),
        ),
        _ if missing.is_some() && d.weight > 0 => (
            if long {
                "✗ cluster not found"
            } else {
                "✗NC"
            }
            .to_string(),
            Some(theme::RED),
        ),
        Some((0, total)) if d.weight > 0 => (
            if long {
                "✗ no healthy endpoints".to_string()
            } else {
                format!("✗0/{total}")
            },
            Some(theme::RED),
        ),
        Some((ok, total)) if ok < total && d.weight > 0 => (
            if long {
                format!("▲ {ok} of {total} healthy")
            } else {
                format!("▲{ok}/{total}")
            },
            Some(theme::YELLOW),
        ),
        _ => (String::new(), None),
    }
}

/// What Envoy does by itself on routes that forward nowhere.
pub(super) fn envoy_answer(action: &PathAction) -> String {
    match action {
        PathAction::Respond(status) => format!("direct response {status} from Envoy"),
        PathAction::Redirect => "redirect".to_string(),
        PathAction::Forward(_) => String::new(),
    }
}

/// Whether row `at` is the first route of its host. Routes are tried in order:
/// the others only get what the ones before let through.
pub(super) fn is_first(rows: &[TableRow], at: usize) -> bool {
    let key = |r: &TableRow| {
        (r.from, &r.route.vhost, &r.route.config) == {
            let selected = &rows[at];
            (selected.from, &selected.route.vhost, &selected.route.config)
        }
    };
    rows.iter().position(key) == Some(at)
}

/// The dashed box under the route table: the way of a request that takes the
/// selected route, if the pod sends one, to the health of each destination. The
/// short version keeps the destinations and leaves out what the table and its
/// header already say.
pub(super) fn path_box(
    app: &App,
    item: &TableRow,
    first: bool,
    max: usize,
    complete: bool,
) -> Lines {
    let inner = max.saturating_sub(4);
    dashed_box(path_lines(app, item, first, inner, complete), max)
}

/// What the box says, for `inner` columns.
pub(super) fn path_lines(
    app: &App,
    item: &TableRow,
    first: bool,
    inner: usize,
    complete: bool,
) -> Lines {
    let r = item.route.as_ref();
    let home = home_namespace(app);
    let what = request_label(&r.route.match_, first);
    let rest = if first || matches!(r.route.match_.as_str(), "" | "/*") {
        ""
    } else {
        "  (if not matched earlier)"
    };
    let host = match r.vhost.as_str() {
        "allow_any" => "an unknown host".to_string(),
        "block_all" => "an unknown host (blocked)".to_string(),
        host => envoy::short_vhost(host, home),
    };
    let name = app.pod().map_or("?", |w| w.owner());
    let mutual = match item.from {
        Origin::Gateway { gateway, .. } => app
            .inbound()
            .and_then(|i| i.scenario(gateway, &r.config))
            .is_some_and(|s| s.is_for_mesh()),
        _ => false,
    };
    let (who, start) = match item.from {
        Origin::Own => ("this pod", name),
        Origin::Gateway { .. } if mutual => {
            ("a pod in another cluster", "client in another cluster")
        }
        Origin::Gateway { .. } => ("a client", "external client"),
        Origin::EastWest { .. } => ("a pod in another network", "client in another network"),
        Origin::Mesh => ("another pod", "in-mesh client"),
    };
    let mut text = vec![Line::from(vec![
        bold(format!("When {who} calls {host}"), theme::YELLOW),
        fg(format!("  {what}{rest}"), theme::GRAY),
    ])];
    if complete {
        text.push(Line::default());
    }

    let mut origin = vec![Span::raw(start.to_string())];
    match item.from {
        Origin::Own if complete => origin.push(fg("  (app)", theme::GRAY)),
        _ if complete && mutual => {
            origin.push(fg(
                " ─▶ its own sidecar  (its egress must list the host)",
                theme::GRAY,
            ));
        }
        _ if complete => {}
        Origin::Gateway {
            gateway: (ns, name),
            ..
        } => {
            origin.extend([
                fg(" ─▶ gateway ", theme::GRAY),
                Span::raw(format!("{ns}/{name}")),
            ]);
        }
        Origin::EastWest { .. } => {
            origin.push(fg(" ─▶ its own sidecar ─▶ east-west gateway", theme::GRAY));
        }
        Origin::Own | Origin::Mesh => origin.push(fg(" ─▶ its own sidecar", theme::GRAY)),
    }
    text.push(Line::from(origin));
    // The proxy that chooses the route. Its listener and route are steps inside
    // it, not places the request travels to: only the arrows are hops.
    let label_width = if complete { 9 } else { 0 };
    let depth = if complete { 5 } else { 1 };
    if complete {
        let (proxy, about) = match item.from {
            Origin::Gateway {
                gateway: (ns, name),
                pod,
            } => (
                format!("gateway  {ns}/{name}"),
                pod.as_ref()
                    .map(|(ns, pod)| format!("  ·  pod {ns}/{pod}"))
                    .unwrap_or_default(),
            ),
            Origin::EastWest { .. } => (
                "sidecar of the client".to_string(),
                "  (its egress must list the host)".to_string(),
            ),
            Origin::Mesh => (
                "sidecar of the client".to_string(),
                "  (in the same pod as the client)".to_string(),
            ),
            Origin::Own => ("sidecar of this pod".to_string(), String::new()),
        };
        text.push(Line::from(vec![
            fg(" └─▶ ", theme::GRAY),
            Span::raw(proxy),
            fg(about, theme::GRAY),
        ]));
        let mut step = |label: &str, value: Vec<Span<'static>>| {
            let mut spans = vec![fg(
                format!("     │  {}", cell(label, label_width)),
                theme::GRAY,
            )];
            spans.extend(value);
            text.push(Line::from(spans));
        };
        // Seen from the destination, the listener is not known.
        if let Some(listener) = r.listeners.first().filter(|_| item.from == Origin::Own) {
            step("listener", vec![Span::raw(listener.clone())]);
        }
        if !r.config.is_empty() {
            let used = 8 + label_width + width(&r.config) + 11;
            let vhost = if used + width(&r.vhost) <= inner {
                r.vhost.clone()
            } else {
                envoy::short_vhost(&r.vhost, home)
            };
            step(
                "route",
                vec![
                    Span::raw(r.config.clone()),
                    fg("  ·  vhost ", theme::GRAY),
                    Span::raw(vhost),
                ],
            );
        }
        for (label, value) in r.spec.resilience.iter().flat_map(resilience_rows) {
            step(label, value);
        }
    } else if let Some(limits) = r.spec.resilience.as_ref().filter(|l| !l.is_default()) {
        text.push(Line::from(fg(
            format!(
                " │  timeout {}  ·  retries {}",
                limits.timeout_text(),
                limits.retries_text()
            ),
            theme::GRAY,
        )));
        if let Some(fault) = &limits.fault {
            text.push(Line::from(fg(
                format!(" │  ▲ fault: {}", fault.text()),
                theme::YELLOW,
            )));
        }
    }
    let dests = envoy::destinations(&r.route);
    let own = item.from == Origin::Own;
    // Where the request goes on the network, if it does.
    let leaves =
        |d: &PathDest| d.cluster != envoy::BLACK_HOLE && !(own && missing(app, d).is_some());
    if complete && item.problem.is_none() && dests.iter().any(leaves) {
        let place = if matches!(item.from, Origin::Gateway { .. }) {
            "gateway"
        } else {
            "pod"
        };
        text.push(hint("     │"));
        text.push(Line::from(vec![
            fg("╌╌╌╌╌┼╌╌", theme::DIM),
            fg(format!(" leaves the {place} "), theme::BLUE),
            fg("╌".repeat(12), theme::DIM),
        ]));
        if let Origin::EastWest {
            gateway: (ns, name),
        } = item.from
        {
            text.push(Line::from(vec![
                fg("     │  gateway  ", theme::GRAY),
                Span::raw(format!("{ns}/{name}")),
            ]));
            text.push(hint(
                "     │  east-west: passes mTLS on by SNI, without routes or policies",
            ));
        }
    }
    let node = |connector: &str, label: &str, value: Vec<Span<'static>>| {
        let mut spans = vec![
            Span::raw(" ".repeat(depth)),
            fg(format!("{connector}─▶ "), theme::GRAY),
            fg(cell(label, label_width), theme::GRAY),
        ];
        spans.extend(value);
        Line::from(spans)
    };
    if let Some(why) = &item.problem {
        text.push(node("└", "", vec![fg(format!("▲ {why}"), theme::YELLOW)]));
    } else if dests.is_empty() {
        text.push(node(
            "└",
            "response",
            vec![Span::raw(envoy_answer(&r.route.action))],
        ));
    }
    // Envoy's own names if they fit next to the health, else the short ones.
    let longest = dests.iter().map(|d| width(&d.cluster)).max().unwrap_or(0);
    let full = depth + 4 + label_width + longest + 30 <= inner;
    let names: Vec<String> = dests
        .iter()
        .map(|d| match (full, complete) {
            (true, _) => d.cluster.clone(),
            (false, true) => envoy::short_cluster(&d.cluster, home),
            (false, false) => portless(&d.cluster, home),
        })
        .collect();
    let name_width = names.iter().map(|n| width(n)).max().unwrap_or(0);
    for (i, (d, name)) in dests.iter().zip(&names).enumerate() {
        let connector = if i + 1 == dests.len() { "└" } else { "├" };
        let health = if own {
            health_span(app, d, &r.config)
        } else {
            known_health(d)
        };
        let mut value = vec![
            Span::raw(cell(name, name_width)),
            Span::styled(format!("  {:>3}%  ", d.weight), health.style),
            health,
        ];
        // The first thing to check when a subset has no endpoint.
        if d.endpoints.is_some_and(|(ok, _)| ok == 0)
            && let Some(labels) = subset_labels(app, d)
        {
            value.push(fg(format!("  ({labels})"), theme::GRAY));
        }
        if app.show_inbound && leads_here(app, &d.cluster) {
            value.push(bold("  ◀\u{a0}this\u{a0}pod", theme::BLUE));
        }
        text.push(node(connector, "cluster", value));
        let here = app.show_inbound && leads_here(app, &d.cluster);
        if complete
            && leaves(d)
            && let Some((what, color)) = arrival(app, d, here)
        {
            let trunk = if i + 1 == dests.len() { " " } else { "│" };
            text.push(Line::from(vec![
                fg(format!("     {trunk}     arrives at "), theme::GRAY),
                fg(what, color),
            ]));
        }
    }
    let lacking = dests.iter().filter(|d| complete && own && d.weight > 0);
    if let Some((d, why)) = lacking
        .into_iter()
        .find_map(|d| Some((d, missing(app, d)?)))
    {
        text.push(Line::default());
        text.extend(missing_reason(&why, d, r, home));
    }
    // Not one endpoint, healthy or not: it may be down everywhere.
    if complete
        && own
        && dests
            .iter()
            .any(|d| d.weight > 0 && d.endpoints == Some((0, 0)))
    {
        text.push(hint(
            "istiod sent no endpoints for it: w tells in which clusters it runs",
        ));
    }
    if r.merged > 0 {
        text.push(hint(format!("same rule on {} ports", r.merged + 1)));
    }
    if !app.show_inbound && dests.iter().any(|d| leads_here(app, &d.cluster)) {
        text.push(hint("served by this pod; for its callers, see Inbound (e)"));
    }

    let mut rules: Vec<String> = dests
        .iter()
        .filter_map(|d| d.destination_rule.as_ref())
        .map(|dr| format!("DR/{}", short_resource(dr, home)))
        .collect();
    rules.sort();
    rules.dedup();
    let source = r.route.virtual_service.as_ref();
    let mut from: Vec<String> = source
        .map(|vs| format!("VS/{}", short_resource(vs, home)))
        .into_iter()
        .collect();
    from.extend(rules);
    if complete && !from.is_empty() {
        text.push(Line::default());
        text.push(Line::from(vec![
            fg("defined by ", theme::GRAY),
            fg(from.join(", "), theme::PURPLE),
        ]));
    }
    text
}

/// Timeout, retries and injected faults of a route. What nobody configured fits
/// in a line; the rest tells what it comes to.
pub(super) fn resilience_rows(r: &Resilience) -> Vec<(&'static str, Vec<Span<'static>>)> {
    let (timeout, retries) = (r.timeout_text(), r.retries_text());
    if r.is_default() {
        let text = format!("{timeout}  ·  retries {retries}");
        return vec![("timeout", vec![fg(text, theme::GRAY)])];
    }
    let warn = |text: String| vec![fg(format!("▲ {text}"), theme::YELLOW)];
    let mut rows = Vec::new();
    if let Some(fault) = &r.fault {
        rows.push(("fault", warn(fault.text())));
    }
    rows.push(("timeout", vec![Span::raw(timeout)]));
    rows.push(("retries", vec![Span::raw(retries)]));
    // Nothing is sent when all of it is answered by the fault.
    if r.fault.as_ref().and_then(|f| f.stops_all()).is_none() {
        rows.push(("if slow", vec![Span::raw(when_slow(r))]));
    }
    rows.extend(r.warnings().into_iter().map(|w| ("", warn(w))));
    rows
}

/// What a destination that never answers comes to.
fn when_slow(r: &Resilience) -> String {
    let slow = r.when_slow();
    let requests = match slow.requests {
        1 => "1 request sent".to_string(),
        n => format!("{n} requests sent"),
    };
    match slow.wait {
        Some(wait) => format!("504 after {}, with {requests}", seconds(wait)),
        None => format!("waits for as long as the client does, with {requests}"),
    }
}

fn named_like_a_gateway(fqdn: &str) -> bool {
    let service = fqdn.split('.').next().unwrap_or_default();
    service.contains("gateway") || service.contains("waypoint")
}

/// Who receives the request at the other end. `None` when nobody does.
fn arrival(app: &App, d: &PathDest, here: bool) -> Option<(String, Color)> {
    let plain = |what: &str| Some((what.to_string(), theme::TEXT));
    if here {
        let w = app.pod()?;
        let ports = app.envoy().map(|e| envoy::inbound_ports(&e.clusters));
        let ports: String = ports
            .unwrap_or_default()
            .iter()
            .map(|p| format!(" :{p}"))
            .collect();
        let sidecar = if w.has_sidecar {
            "its sidecar ─▶ "
        } else {
            "the app, without sidecar: "
        };
        return Some((format!("{sidecar}{}{ports}", w.owner()), theme::TEXT));
    }
    if d.cluster == envoy::PASSTHROUGH {
        return plain("the address the app asked for, unknown to the mesh");
    }
    if d.endpoints.is_some_and(|(_, total)| total == 0) {
        return None;
    }
    let fqdn = envoy::parse_cluster_name(&d.cluster)?.fqdn;
    let is_service = fqdn.split('.').nth(2) == Some("svc");
    // In a mesh of several clusters.
    let places = app.places(&d.cluster);
    let away: Vec<&Place> = places.iter().filter(|p| p.remote.is_some()).collect();
    match &away[..] {
        [] => {}
        [p] if places.len() == 1 => return Some((p.text(), theme::TEXT)),
        _ => {
            let here = if away.len() < places.len() {
                "pods here, and "
            } else {
                ""
            };
            let text: Vec<String> = away.iter().map(|p| p.text()).collect();
            return plain(&format!("{here}{}", text.join("; ")));
        }
    }
    match app.is_gateway(&d.cluster) {
        Some(true) => return plain("a gateway, which routes it further"),
        // Its pods were not read: the name is a reason not to claim more.
        None if is_service && named_like_a_gateway(&fqdn) => return plain("the other pod"),
        _ => {}
    }
    let tls = app
        .envoy()
        .into_iter()
        .flat_map(|e| &e.outbound_tls)
        .find(|(name, _)| *name == d.cluster);
    match tls.map(|(_, tls)| *tls) {
        Some(Outbound::Auto(meshed, total) | Outbound::Required(meshed, total))
            if total > 0 && (is_service || meshed > 0) =>
        {
            if meshed == total {
                plain("the other pod's sidecar ─▶ app")
            } else if meshed == 0 {
                plain("the other pod's app directly: no sidecar there")
            } else {
                plain(&format!(
                    "the other pod: {meshed} of {total} have a sidecar before the app"
                ))
            }
        }
        _ if !is_service => plain("a host outside the mesh, known through a ServiceEntry"),
        _ => plain("the other pod"),
    }
}

/// Why the pod's own proxy lacks the cluster its route names, if it does.
pub(super) fn missing(app: &App, d: &PathDest) -> Option<Missing> {
    app.envoy()
        .filter(|_| d.endpoints.is_none())?
        .missing(&d.cluster)
}

/// Whether the route is only there because Istio repeats VirtualServices on
/// port 80, whether or not the service has it. A wrong port in the
/// VirtualService shows up on the other routes too, and is an error.
fn is_filler(why: &Missing, d: &PathDest, config: &str) -> bool {
    matches!(why, Missing::Port(_))
        && config == "80"
        && envoy::parse_cluster_name(&d.cluster).is_some_and(|c| c.port == 80)
}

/// Health of a destination of the pod's own proxy, reached from the route
/// configuration `config`.
pub(super) fn health_span(app: &App, d: &PathDest, config: &str) -> Span<'static> {
    match missing(app, d) {
        None => known_health(d),
        // Nobody is expected to call it: not an alert.
        Some(why) if is_filler(&why, d, config) => fg("no port 80 (503)", theme::GRAY),
        Some(_) if d.weight == 0 => fg("missing", theme::GRAY),
        Some(_) => fg("missing → 503 NC", theme::RED),
    }
}

/// What a missing cluster comes down to.
fn missing_reason(why: &Missing, d: &PathDest, r: &RouteRow, home: &str) -> Lines {
    let Some(c) = envoy::parse_cluster_name(&d.cluster) else {
        return vec![hint("the sidecar does not have this cluster")];
    };
    let service = envoy::short_service(&c.fqdn, home);
    match why {
        Missing::Port(ports) => {
            let served: Vec<String> = ports.iter().map(|p| p.to_string()).collect();
            let served = served.join(", ");
            let mut text = vec![hint(format!(
                "Service {service} has no port {}, it is served on {served}",
                c.port
            ))];
            if is_filler(why, d, &r.config) {
                text.push(hint(format!(
                    "Istio repeats every VirtualService on port 80: harmless unless an app calls {service}:80"
                )));
            }
            text
        }
        Missing::Subset => {
            let subset = c.subset.unwrap_or_default();
            vec![hint(format!(
                "no DestinationRule defines subset {subset} of {service}"
            ))]
        }
        Missing::Service => vec![hint(format!(
            "the sidecar does not know {service}: check the Service, and exportTo and Sidecar resources"
        ))],
    }
}

pub(super) fn known_health(d: &PathDest) -> Span<'static> {
    match d.endpoints {
        // No traffic reaches a zero-weight destination: not an alert.
        Some((0, total)) if d.weight == 0 => fg(format!("0/{total} healthy"), theme::GRAY),
        Some((0, total)) => fg(format!("0/{total} healthy → 503 UH"), theme::RED),
        Some((ok, total)) if ok < total => fg(format!("{ok}/{total} healthy"), theme::YELLOW),
        Some((ok, total)) => fg(format!("{ok}/{total} healthy"), theme::GREEN),
        None if d.cluster == envoy::PASSTHROUGH => fg("passthrough", theme::GRAY),
        None if d.cluster == envoy::BLACK_HOLE => fg("dropped", theme::GRAY),
        None => fg("no endpoint data", theme::GRAY),
    }
}

/// Pod labels the destination's subset selects (`version=v1`): the first
/// thing to check when a subset has no endpoint.
pub(super) fn subset_labels(app: &App, d: &PathDest) -> Option<String> {
    let subset = envoy::parse_cluster_name(&d.cluster)?.subset?;
    let (ns, name) = d.destination_rule.as_ref()?;
    let rule = app
        .resources()
        .iter()
        .find(|r| r.kind == "DestinationRule" && r.name == *name && r.namespace == *ns)?;
    let labels = rule.manifest["spec"]["subsets"]
        .as_array()?
        .iter()
        .find(|s| s["name"].as_str() == Some(subset.as_str()))?["labels"]
        .as_object()?;
    let pairs: Vec<String> = labels
        .iter()
        .map(|(k, v)| format!("{k}={}", v.as_str().unwrap_or("?")))
        .collect();
    Some(pairs.join(","))
}
