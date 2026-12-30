//! Simulation view: where a request would go, and why.

use super::detail::home_namespace;
use super::routes::{envoy_answer, health_span, known_health, missing};
use super::text::{Lines, bold, cell, fg, heading, hint, source_label, width};
use super::theme;
use crate::app::{AmbientWay, App, Gate, Place, PodProxy, Reach, Remote, Simulation};
use crate::mesh::authz::Decision;
use crate::mesh::diagnose;
use crate::mesh::envoy::{self, PathAction, PathDest, RouteRow};
use crate::mesh::inbound::EastWest;
use crate::mesh::sidecar::{self, Egress};
use crate::mesh::simulate::{Answer, Outcome, Request, Resolution};
use ratatui::style::Color;
use ratatui::text::{Line, Span};

/// Routes that did not match shown before the rest is only counted.
const SHOWN: usize = 6;

pub(super) fn simulation_body(app: &App, s: &Simulation) -> Lines {
    let home = home_namespace(app);
    let mut text = vec![Line::from(bold(request_line(&s.request), theme::TEXT))];
    text.extend(
        s.request
            .headers
            .iter()
            .map(|(k, v)| hint(format!("  {k}: {v}"))),
    );
    let workload = app.selected_workload.as_ref();
    let ambient = !s.through_gateway && workload.is_some_and(|w| app.is_ambient(w));
    let gateway = s.route.as_ref().and_then(|r| r.gateway.as_ref());
    let east_west = s.route.as_ref().and_then(|r| r.east_west.as_ref());
    let mutual = s.route.as_ref().is_some_and(|r| r.is_mutual());
    text.push(match (s.through_gateway, gateway) {
        (false, _) => {
            let name = app.selected_workload.as_ref().map_or("?", |w| w.owner());
            hint(format!("from this workload ({name})"))
        }
        (true, None) => hint(match east_west.map(|e| &e.gateway) {
            Some((ns, name)) => {
                format!("from a workload in another network, via east-west gateway {ns}/{name}")
            }
            None => "from a client outside the mesh, via gateway".to_string(),
        }),
        (true, Some(((ns, name), (pod_ns, pod)))) => {
            let who = if mutual {
                "a workload in another cluster"
            } else {
                "a client outside the mesh"
            };
            hint(format!(
                "from {who}, via gateway {ns}/{name}  ·  pod {pod_ns}/{pod}"
            ))
        }
    });
    text.push(Line::default());

    let Some(route) = &s.route else {
        text.push(match (&app.envoy_err, s.through_gateway) {
            // It has no Envoy: that is no news.
            _ if ambient => match app.ztunnel.error().or(app.waypoint.error()) {
                Some(e) => Line::from(fg(format!("✗ {e}"), theme::RED)),
                None => match app.unnamed_waypoint() {
                    Some(address) => Line::from(fg(
                        format!("✗ its waypoint is {address}, an address of no service that ztunnel knows"),
                        theme::RED,
                    )),
                    None => hint("reading its ztunnel, and the waypoint…"),
                },
            },
            (Some(e), false) => Line::from(fg(
                format!("✗ unable to read the Envoy configuration: {e}"),
                theme::RED,
            )),
            _ => hint("reading routes…"),
        });
        return text;
    };
    let r = &route.resolution;
    let (headline, color) = headline(app, s, r, gateway.is_some() || east_west.is_some());
    let doubts = r.doubts();
    if doubts.is_empty() {
        text.push(Line::from(bold(headline, color)));
    } else {
        text.push(Line::from(vec![
            bold("Uncertain: ", theme::YELLOW),
            bold(headline, theme::TEXT),
        ]));
        text.push(Line::from(fg(
            "▲ a route before it has conditions that cannot be evaluated here",
            theme::YELLOW,
        )));
    }
    if s.through_gateway && gateway.is_none() && east_west.is_none() {
        return text;
    }
    text.extend(unlisted_notes(app, s, r));
    if let Some(listener) = &r.via_http_proxy {
        text.push(Line::from(fg(
            format!("▲ only if the application uses {listener} as its HTTP proxy (egress of a Sidecar resource)"),
            theme::YELLOW,
        )));
    }

    if route.is_from_mesh() {
        text.extend([Line::default(), heading("On the way")]);
        let host = route.full_host.as_ref().unwrap_or(&s.request.host);
        text.push(step("?", theme::YELLOW, "caller", vec![Span::raw(format!(
            "its sidecar must know {host}: if a Sidecar resource applies there, list it in spec.egress"
        ))]));
    }
    if let Some(host) = &route.full_host {
        text.push(step(
            "▲",
            theme::YELLOW,
            "host",
            vec![Span::raw(format!(
                "must arrive as {host}: with the short name the gateway answers 404"
            ))],
        ));
    }
    if let Some(server) = &route.server {
        if !route.is_from_mesh() {
            text.extend([Line::default(), heading("On the way")]);
        }
        let about = fg(format!("  {}", server.scenario.about()), theme::GRAY);
        text.push(step(
            "✓",
            theme::GREEN,
            "gateway",
            vec![Span::raw(server.listens()), about],
        ));
    }
    if let Some(e) = east_west {
        text.push(if exposed(e, r) {
            step("✓", theme::GREEN, "gateway", vec![Span::raw(
                "passes the mTLS connection on by SNI; it has no HTTP routes and applies no policies",
            )])
        } else {
            step("✗", theme::RED, "gateway", vec![Span::raw(format!("it only exposes {}", e.hosts.join(", ")))])
        });
    }
    if matches!(r.outcome, Outcome::UnknownHost | Outcome::UnknownPort)
        && let Some((id, _)) = gateway
    {
        push_gateway(&mut text, app, s, id);
    }
    if let Some(way) = &route.ambient {
        push_path(&mut text, app, s, way);
    }
    push_route(&mut text, r, home);
    if east_west.is_some() && r.vhost.is_some() {
        text.push(hint(
            "  routes as the sidecar of this pod has them: the caller's cluster may have others",
        ));
    }
    if let Some(reach) = app.gateway_gate(s) {
        text.extend([Line::default(), heading("Policies on the gateway")]);
        push_reach(&mut text, &reach);
    }
    if let Outcome::Route(row) = &r.outcome {
        push_destinations(&mut text, app, s, envoy::destinations(&row.route), home);
    }
    if let Outcome::Connection { tls, dests } = &r.outcome {
        push_destinations(&mut text, app, s, dests, home);
        let ambient = route.ambient.as_ref();
        let why = if ambient.is_some_and(|way| way.waypoint.is_none()) {
            "without a waypoint, ztunnel only looks at the connection"
        } else if *tls {
            "the application starts TLS itself"
        } else {
            "the port is not HTTP"
        };
        if ambient.is_some() {
            text.push(hint(format!("  {why}: HTTP routes do not apply")));
        } else if east_west.is_none() {
            text.push(hint(format!(
                "  {why}: HTTP routes do not apply, and policies are not checked"
            )));
        }
    }
    text.push(Line::default());
    text.push(hint("no traffic was sent"));
    text.push(hint(
        "not simulated: EnvoyFilter, JWT, fault injection, timeouts",
    ));
    text
}

fn request_line(r: &Request) -> String {
    let scheme = if r.https { "https" } else { "http" };
    format!("{} {scheme}://{}{}", r.method, r.authority(), r.path)
}

fn target_name(d: &PathDest, home: &str) -> String {
    envoy::short_cluster(&d.cluster, home)
}

/// The answer in one sentence.
fn headline(app: &App, s: &Simulation, r: &Resolution, has_gateway: bool) -> (String, Color) {
    let proxy = if s.through_gateway {
        "gateway"
    } else if s.route.as_ref().is_some_and(|r| r.ambient.is_some()) {
        "waypoint"
    } else {
        "sidecar"
    };
    let host = &s.request.host;
    let ambient = s.route.as_ref().and_then(|r| r.ambient.as_ref());
    let row = match &r.outcome {
        Outcome::Route(row) => row,
        // From another network, to a service whose routes are not known here.
        Outcome::Connection { dests, .. }
            if ambient.is_some() || s.route.as_ref().is_some_and(|r| r.east_west.is_some()) =>
        {
            return match &dests[..] {
                [d] => through(s, r, fate(app, s, d, home_namespace(app))),
                _ => connection(app, dests, home_namespace(app)),
            };
        }
        Outcome::Connection { dests, .. } => return connection(app, dests, home_namespace(app)),
        Outcome::Opaque => return unlisted(app, s, r),
        Outcome::UnknownHost if ambient.is_some() => {
            let text = format!(
                "ztunnel does not know {host}: it goes straight to its address, without mTLS."
            );
            return (text, theme::YELLOW);
        }
        Outcome::UnknownPort if ambient.is_some() => {
            let text = format!(
                "The connection is closed: {host} is served on port {}, not on {}.",
                numbers(&r.other_ports),
                s.request.port
            );
            return (text, theme::RED);
        }
        Outcome::UnknownHost if s.through_gateway && !has_gateway => {
            return (
                "No gateway routes to this workload.".to_string(),
                theme::YELLOW,
            );
        }
        // Whoever calls it is sent to where it runs, not to this gateway.
        Outcome::UnknownHost if s.through_gateway && runs_elsewhere(app, s) => {
            let text = format!(
                "{host} runs in another cluster: calls to it do not come in by this gateway."
            );
            return (text, theme::YELLOW);
        }
        Outcome::UnknownHost => {
            return (
                format!("404: the {proxy} has no virtual host for {host}."),
                theme::RED,
            );
        }
        Outcome::UnknownPort if s.through_gateway => {
            let scheme = if s.request.https {
                "HTTPS"
            } else {
                "plain HTTP"
            };
            return (
                format!("No port of the gateway takes {scheme} requests."),
                theme::YELLOW,
            );
        }
        Outcome::UnknownPort => return unlisted(app, s, r),
        Outcome::NoRoute => {
            return (
                format!("404: no route of {host} matches this request."),
                theme::RED,
            );
        }
        Outcome::HttpsOnly => {
            return (
                "301: the gateway redirects this host to HTTPS.".to_string(),
                theme::YELLOW,
            );
        }
    };
    if let Some(Reach::Pods(gates)) = app.gateway_gate(s)
        && let Some((Gate::Policies(Decision::Denied(_)), _)) = gates.first()
    {
        return (
            "403: the request is denied at the gateway.".to_string(),
            theme::RED,
        );
    }
    let dests = match &row.route.action {
        PathAction::Forward(dests) => dests,
        action => {
            return (
                format!("The {proxy} answers by itself: {}.", envoy_answer(action)),
                theme::TEXT,
            );
        }
    };
    let home = home_namespace(app);
    let live: Vec<&PathDest> = dests.iter().filter(|d| d.weight > 0).collect();
    match live[..] {
        [] => (
            "The route has no destination that gets traffic.".to_string(),
            theme::RED,
        ),
        [d] if d.cluster == envoy::PASSTHROUGH || d.cluster == envoy::BLACK_HOLE => {
            unlisted(app, s, r)
        }
        [d] => through(s, r, fate(app, s, d, home)),
        _ => {
            let shares: Vec<String> = live
                .iter()
                .map(|d| format!("{} ({}%)", target_name(d, home), d.weight))
                .collect();
            let split = format!("The request is split between {}.", shares.join(" and "));
            let failing = live
                .iter()
                .filter(|d| fate(app, s, d, home).1 == theme::RED)
                .count();
            match failing {
                0 => (split, theme::TEXT),
                n if n == live.len() => (format!("{split} It fails in all of them."), theme::RED),
                n => (format!("{split} It fails in {n} of them."), theme::YELLOW),
            }
        }
    }
}

/// The answer for a host the sidecar does not know on this port, and why.
fn unlisted(app: &App, s: &Simulation, r: &Resolution) -> (String, Color) {
    let (host, port) = (&s.request.host, s.request.port);
    // The policy for unknown hosts shows in the catch-all of the routes.
    let blocks = app
        .envoy
        .iter()
        .flat_map(|e| &e.routes)
        .any(|r| r.vhost == "block_all");
    let (what, color) = if blocks {
        ("it is dropped (REGISTRY_ONLY)", theme::RED)
    } else {
        (
            "it goes straight to its address, without mesh routing or mTLS",
            theme::YELLOW,
        )
    };
    let why = match app.egress_of(&s.request) {
        Some((name, Egress::NotListed)) => {
            format!("{host} is left out by the egress of Sidecar/{name}")
        }
        Some((name, Egress::OtherPorts(ports))) => {
            format!(
                "Sidecar/{name} only lists {host} on port {}",
                numbers(&ports)
            )
        }
        _ if !r.other_ports.is_empty() => {
            format!(
                "The sidecar knows {host} on port {}, not on {port}",
                numbers(&r.other_ports)
            )
        }
        _ => format!("The sidecar does not know {host}"),
    };
    (format!("{why}: {what}."), color)
}

fn numbers<T: ToString>(ports: &[T]) -> String {
    ports
        .iter()
        .map(T::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Where to look when a host is not known, for the cases the answer does not
/// settle by itself.
fn unlisted_notes(app: &App, s: &Simulation, r: &Resolution) -> Lines {
    let known = match &r.outcome {
        Outcome::Route(row) => !envoy::is_catch_all(&row.vhost),
        outcome => !matches!(
            outcome,
            Outcome::UnknownHost | Outcome::UnknownPort | Outcome::Opaque
        ),
    };
    if s.route.as_ref().is_some_and(|r| r.ambient.is_some()) {
        let lost = matches!(r.outcome, Outcome::UnknownHost);
        let text = "check that a Service or ServiceEntry has this host; a Sidecar resource does \
                    nothing in ambient mode";
        return if lost { vec![hint(text)] } else { Vec::new() };
    }
    if s.through_gateway || known {
        return Vec::new();
    }
    // The same service in another namespace, when that is what is known.
    let clusters = app.envoy.iter().flat_map(|e| &e.clusters);
    let names: Vec<String> = clusters
        .filter_map(|c| envoy::parse_cluster_name(&c.name))
        .filter(|c| c.direction == "outbound")
        .map(|c| c.fqdn)
        .collect();
    let elsewhere = sidecar::similar(&s.request.host, names.iter().map(String::as_str)).elsewhere;
    if r.other_ports.is_empty() && !elsewhere.is_empty() {
        let mut text = Vec::new();
        push_similar(
            &mut text,
            app,
            &s.request.host,
            elsewhere.iter().map(String::as_str).collect(),
        );
        return text;
    }
    let root = &app.profile.root_namespace;
    match app.egress_of(&s.request) {
        Some((name, Egress::NotListed)) => vec![hint(format!(
            "it may still be in the mesh: to route it, add it to spec.egress of Sidecar/{name}"
        ))],
        Some((_, Egress::OtherPorts(_))) => Vec::new(),
        Some((name, Egress::Listed)) => vec![hint(format!(
            "Sidecar/{name} lists it: check that the Service or ServiceEntry exists, has this port, and is exported here (exportTo)"
        ))],
        _ if !r.other_ports.is_empty() => Vec::new(),
        found => {
            let mut text = vec![hint(
                "check that a Service or ServiceEntry has this host, and its exportTo",
            )];
            if found.is_none() {
                text.push(hint(format!(
                    "no Sidecar resource in this namespace applies to the workload; one in {root} could still limit it"
                )));
            }
            text
        }
    }
}

/// The answer for a connection the sidecar does not look into.
fn connection(app: &App, dests: &[PathDest], home: &str) -> (String, Color) {
    let live: Vec<&PathDest> = dests.iter().filter(|d| d.weight > 0).collect();
    let names: Vec<String> = live.iter().map(|d| target_name(d, home)).collect();
    let names = names.join(" and ");
    let down = |d: &&PathDest| matches!(d.endpoints, Some((0, _))) || missing(app, d).is_some();
    if !live.is_empty() && live.iter().all(down) {
        return (
            format!("The connection fails: {names} has no healthy endpoints."),
            theme::RED,
        );
    }
    (
        format!("The connection goes to {names}. The sidecar does not see the request inside."),
        theme::TEXT,
    )
}

/// What a gateway listens on and the hosts it routes, to tell why one is not
/// there.
fn push_gateway(text: &mut Lines, app: &App, s: &Simulation, id: &(String, String)) {
    let mut found = app
        .inbound
        .value()
        .into_iter()
        .flat_map(|i| &i.gateway_routes);
    let Some(g) = found.find(|g| g.gateway == *id) else {
        return;
    };
    text.extend([Line::default(), heading("What the gateway has")]);
    for s in &g.servers {
        text.push(Line::from(vec![
            fg("  listens  ", theme::GRAY),
            Span::raw(s.listens()),
            fg(
                format!("  {}  ·  for {}", s.hosts.join(", "), s.scenario.clients()),
                theme::GRAY,
            ),
        ]));
    }
    let distinct = |rows: &[&RouteRow]| {
        let mut hosts: Vec<String> = rows.iter().map(|r| r.vhost.clone()).collect();
        hosts.sort();
        hosts.dedup();
        hosts
    };
    // Istio joins hosts with the same routes: the domains tell them all.
    let domains = || {
        g.routes
            .iter()
            .flat_map(|r| r.spec.domains.iter())
            .map(|d| d.split(':').next().unwrap_or(d))
    };
    let mut all: Vec<&str> = domains().collect();
    all.sort();
    all.dedup();
    text.push(Line::from(vec![
        fg("  routes   ", theme::GRAY),
        Span::raw(match all.len() {
            0 => "no hosts: no VirtualService is bound to this gateway".to_string(),
            n => format!("{n} hosts, not this one"),
        }),
    ]));
    push_similar(text, app, &s.request.host, all);
    // Going out is another matter: this gateway is about coming in.
    let home = home_namespace(app);
    let known = app
        .envoy
        .as_ref()
        .map_or(Vec::new(), |e| e.ports_of(&s.request.host, home));
    let places: Vec<Place> = known
        .iter()
        .flat_map(|(_, cluster)| app.places(cluster))
        .collect();
    if places.iter().any(|p| p.remote.is_none()) {
        text.push(Line::from(fg(
            "  ▲ it does run in this cluster: calls from other clusters that come by this gateway get this answer",
            theme::YELLOW,
        )));
    } else if !known.is_empty() {
        for p in &places {
            text.push(Line::from(vec![
                fg(cell("  runs in", 11), theme::GRAY),
                Span::raw(p.text()),
            ]));
        }
        text.push(Line::from(fg(
            "  ▲ press e to call it from this workload instead",
            theme::YELLOW,
        )));
    }
    // The ones worth trying: they lead to the open workload.
    let entries = app
        .inbound
        .value()
        .into_iter()
        .flat_map(|i| &i.entries)
        .flat_map(|e| &e.gateways);
    let rows = entries
        .filter(|e| e.gateway == *id)
        .filter_map(|e| e.routes.as_ref().ok());
    let here = distinct(&rows.flat_map(|(_, rows)| rows).collect::<Vec<_>>());
    let more = here.len().saturating_sub(5);
    for (i, host) in here.iter().take(5).enumerate() {
        let label = if i == 0 { "  to here  " } else { "           " };
        text.push(Line::from(vec![
            fg(label, theme::GRAY),
            Span::raw(host.clone()),
        ]));
    }
    if more > 0 {
        text.push(hint(format!("           and {more} more")));
    }
}

/// Hosts that may be the ones that were meant.
fn push_similar(text: &mut Lines, app: &App, host: &str, known: Vec<&str>) {
    const SHOWN: usize = 5;
    let found = sidecar::similar(host, known);
    let mut push = |label: &str, hosts: &[String]| {
        for (i, h) in hosts.iter().take(SHOWN).enumerate() {
            let label = if i == 0 { label } else { "" };
            text.push(Line::from(vec![
                fg(cell(label, 11), theme::GRAY),
                Span::raw(h.clone()),
            ]));
        }
        if hosts.len() > SHOWN {
            text.push(hint(format!("           and {} more", hosts.len() - SHOWN)));
        }
    };
    push("  it has", &found.elsewhere);
    push("  similar", &found.alike);
    if !found.elsewhere.is_empty() {
        let home = home_namespace(app);
        let how = if host.contains('.') {
            format!(
                "  ▲ same service name in another namespace: simulate GET {}/",
                found.elsewhere[0]
            )
        } else {
            format!(
                "  ▲ a short name means the namespace of the caller, taken here as {home}: simulate GET {}/",
                found.elsewhere[0]
            )
        };
        text.push(Line::from(fg(how, theme::YELLOW)));
    }
}

/// Whether the gateway takes connections to every destination.
fn exposed(e: &EastWest, r: &Resolution) -> bool {
    let dests = match &r.outcome {
        Outcome::Route(row) => envoy::destinations(&row.route),
        Outcome::Connection { dests, .. } => dests,
        _ => &[],
    };
    let mut names = dests
        .iter()
        .filter_map(|d| envoy::parse_cluster_name(&d.cluster));
    names.all(|c| e.exposes(&c.fqdn))
}

/// The answer at the destination, unless an east-west gateway stands in the
/// way.
fn through(s: &Simulation, r: &Resolution, answer: (String, Color)) -> (String, Color) {
    let Some(route) = s.route.as_ref().filter(|r| r.is_from_mesh()) else {
        return answer;
    };
    if route.east_west.as_ref().is_some_and(|e| !exposed(e, r)) {
        return (
            format!("The east-west gateway does not expose {}.", s.request.host),
            theme::RED,
        );
    }
    match answer {
        (text, theme::GREEN) => {
            let text = text.trim_end_matches('.');
            (
                format!("{text}, as long as the caller's sidecar knows the host."),
                theme::GREEN,
            )
        }
        other => other,
    }
}

/// Whether the host is a service known here, with no endpoint here.
fn runs_elsewhere(app: &App, s: &Simulation) -> bool {
    let home = home_namespace(app);
    let known = app
        .envoy
        .as_ref()
        .map_or(Vec::new(), |e| e.ports_of(&s.request.host, home));
    !known.is_empty() && known.iter().all(|(_, cluster)| app.is_elsewhere(cluster))
}

/// What becomes of the request at one destination.
fn fate(app: &App, s: &Simulation, d: &PathDest, home: &str) -> (String, Color) {
    let name = target_name(d, home);
    let way = s.route.as_ref().and_then(|r| r.ambient.as_ref());
    if let Some((0, _)) = d.endpoints {
        if way.is_some_and(|way| way.waypoint.is_none()) {
            return (
                format!("The connection fails: {name} has no healthy endpoints."),
                theme::RED,
            );
        }
        return (
            format!("503 UH: {name} has no healthy endpoints."),
            theme::RED,
        );
    }
    if !s.through_gateway && missing(app, d).is_some() {
        return (
            format!("503 NC: the sidecar has no cluster for {name}."),
            theme::RED,
        );
    }
    let gates = match app.reach(s, &d.cluster) {
        Reach::External => return (format!("The request reaches {name}."), theme::GREEN),
        Reach::Loading | Reach::Unknown(_) => {
            return (format!("The request is routed to {name}."), theme::TEXT);
        }
        Reach::Pods(gates) => gates,
    };
    let (remote, gates): (Vec<_>, Vec<_>) =
        gates.into_iter().partition(|(g, _)| *g == Gate::Remote);
    if gates.is_empty() {
        return (
            format!("The request is routed to {name}, in another cluster."),
            theme::TEXT,
        );
    }
    // ztunnel closes the connection: there is no answer of HTTP in it.
    let closed = |g: &Gate| match g {
        Gate::Ztunnel { decision, .. } => matches!(decision, Decision::Denied(_)),
        Gate::Waypoint {
            policies, pod, by, ..
        } => {
            *by == PodProxy::Ztunnel
                && !matches!(policies, Decision::Denied(_))
                && matches!(pod, Decision::Denied(_))
        }
        _ => false,
    };
    let (text, color) = if gates.iter().all(|(g, _)| g.is_open()) {
        (format!("The request reaches {name}."), theme::GREEN)
    } else if gates.iter().all(|(g, _)| *g == Gate::NoMtls) {
        (
            format!("The connection is refused: {name} only accepts mTLS."),
            theme::RED,
        )
    } else if gates.iter().all(|(g, _)| *g == Gate::NoSidecar) {
        (
            format!("{name} is not reachable from other networks: its pods have no sidecar."),
            theme::RED,
        )
    } else if gates.iter().all(|(g, _)| closed(g)) {
        (
            format!("The connection is refused by the ztunnel of {name}."),
            theme::RED,
        )
    } else if gates.iter().all(|(g, _)| g.is_shut()) {
        (format!("403: {name} denies the request."), theme::RED)
    } else {
        (
            format!("The request is routed to {name}, which may deny it."),
            theme::YELLOW,
        )
    };
    match (remote.is_empty(), color) {
        (true, _) => (text, color),
        // What is refused here may pass there.
        (false, theme::RED) => (
            format!("{text} Part of the traffic goes to another cluster, not checked."),
            theme::YELLOW,
        ),
        (false, _) => (
            format!("{text} Part of the traffic goes to another cluster, not checked."),
            color,
        ),
    }
}

/// `mark  label  text`.
fn step(mark: &str, color: Color, label: &str, text: Vec<Span<'static>>) -> Line<'static> {
    let mut spans = vec![
        bold(format!("{mark} "), color),
        fg(cell(label, 10), theme::GRAY),
    ];
    spans.extend(text);
    Line::from(spans)
}

/// Every hop of a request that leaves by ztunnel, and where it stops.
fn push_path(text: &mut Lines, app: &App, s: &Simulation, way: &AmbientWay) {
    let Some(r) = s.route.as_ref().map(|r| &r.resolution) else {
        return;
    };
    let Some((ns, service)) = &way.service else {
        return;
    };
    let dests = match &r.outcome {
        Outcome::Route(row) => envoy::destinations(&row.route),
        Outcome::Connection { dests, .. } => &dests[..],
        _ => &[],
    };
    text.extend([Line::default(), heading("Path")]);
    let live = dests.iter().filter(|d| d.weight > 0);
    let reached: Vec<Reach> = live.map(|d| app.reach(s, &d.cluster)).collect();
    let gates: Vec<&Gate> = reached
        .iter()
        .filter_map(|r| match r {
            Reach::Pods(gates) => Some(gates.iter().map(|(gate, _)| gate)),
            _ => None,
        })
        .flatten()
        .collect();
    let known = !gates.is_empty() && reached.iter().all(|r| matches!(r, Reach::Pods(_)));
    // The worst news and the best, for a step that several pods share.
    let verdict = |all: Vec<Option<&Decision>>| {
        let denied = |d: &Option<&Decision>| matches!(d, Some(Decision::Denied(_)));
        let doubt = |d: &Option<&Decision>| matches!(d, Some(Decision::Depends(_)));
        if !known || all.is_empty() {
            ("·", theme::GRAY, "")
        } else if all.iter().all(denied) {
            ("✗", theme::RED, ": refuses it, and it stops here")
        } else if all.iter().any(denied) {
            ("▲", theme::YELLOW, ": refuses it for some of the pods")
        } else if all.iter().any(doubt) {
            ("?", theme::YELLOW, ": it depends")
        } else {
            ("✓", theme::GREEN, ": lets it through")
        }
    };
    let next = match &way.waypoint {
        Some(((ns, name), _)) => format!("to waypoint {ns}/{name}, by HBONE"),
        None => "straight to a pod: no waypoint".to_string(),
    };
    let mut open = !matches!(r.outcome, Outcome::UnknownPort);
    let what = format!("of this node: takes it {next}");
    let (mark, color) = if open {
        ("✓", theme::GREEN)
    } else {
        ("✗", theme::RED)
    };
    let what = if open {
        what
    } else {
        format!("Service {ns}/{service} does not have this port")
    };
    text.push(step(mark, color, "ztunnel", vec![Span::raw(what)]));
    if !open {
        return;
    }
    if let Some((id, (_, pod))) = &way.waypoint {
        let own = gates.iter().map(|g| match g {
            Gate::Waypoint { policies, .. } => Some(policies),
            _ => None,
        });
        let answered = matches!(&r.outcome, Outcome::Route(row) if dests.is_empty()
            && !matches!(row.route.action, PathAction::Forward(_)));
        let (mark, color, said) = if matches!(r.outcome, Outcome::NoRoute) || answered {
            ("✗", theme::YELLOW, ": answers by itself")
        } else {
            verdict(own.collect())
        };
        open = mark != "✗";
        let what = format!("{}/{}{said}", id.0, id.1);
        let pod = fg(format!("  pod {pod}"), theme::GRAY);
        text.push(step(mark, color, "waypoint", vec![Span::raw(what), pod]));
    }
    if dests.is_empty() {
        return;
    }
    let at_pod = gates.iter().map(|g| match g {
        Gate::Ztunnel { decision, .. } | Gate::Policies(decision) => Some(decision),
        Gate::Waypoint { pod, .. } => Some(pod),
        _ => None,
    });
    let who = gates.iter().map(|g| match g {
        Gate::Ztunnel { .. } => PodProxy::Ztunnel,
        Gate::Waypoint { by, .. } => *by,
        Gate::Policies(Decision::NotEnforced) => PodProxy::None,
        _ => PodProxy::Sidecar,
    });
    let who: Vec<PodProxy> = who.collect();
    let label = match who.first() {
        Some(PodProxy::Sidecar) if !who.contains(&PodProxy::Ztunnel) => "sidecar",
        Some(PodProxy::None) if who.iter().all(|w| *w == PodProxy::None) => "",
        _ => "ztunnel",
    };
    if !label.is_empty() {
        let (mark, color, said) = if open {
            verdict(at_pod.collect())
        } else {
            ("·", theme::GRAY, ": not reached")
        };
        open = open && mark != "✗";
        let what = format!("of the destination{said}");
        text.push(step(mark, color, label, vec![Span::raw(what)]));
    }
    let healthy = dests
        .iter()
        .any(|d| d.endpoints.is_none_or(|(ok, _)| ok > 0));
    let (mark, color, what) = match (open, known, healthy) {
        (true, _, false) => ("✗", theme::RED, "none is healthy"),
        (true, true, _) => ("✓", theme::GREEN, "gets the request"),
        (true, false, _) => ("·", theme::GRAY, "not known yet"),
        (false, ..) => ("·", theme::GRAY, "not reached"),
    };
    text.push(step(mark, color, "pod", vec![Span::raw(what)]));
}

fn push_route(text: &mut Lines, r: &Resolution, home: &str) {
    let Some((config, vhost)) = &r.vhost else {
        return;
    };
    text.extend([Line::default(), heading("Route")]);
    let config = fg(format!("  route config {config}"), theme::GRAY);
    text.push(step(
        "✓",
        theme::GREEN,
        "host",
        vec![Span::raw(envoy::short_vhost(vhost, home)), config],
    ));
    let label = |l: &str| {
        if l.is_empty() {
            "/*".to_string()
        } else {
            l.to_string()
        }
    };
    let missed = r
        .tried
        .iter()
        .filter(|t| matches!(t.answer, Answer::No(_)))
        .count();
    let mut left = missed.saturating_sub(SHOWN);
    if left > 0 {
        text.push(hint(format!("  {left} routes did not match")));
    }
    let shown = label_width(r);
    for (i, t) in r.tried.iter().enumerate() {
        let n = format!("route {}", i + 1);
        let name = Span::raw(cell(&label(&t.label), shown));
        text.push(match &t.answer {
            // The ones closest to the route taken are the ones that matter.
            Answer::No(_) if left > 0 => {
                left -= 1;
                continue;
            }
            Answer::No(why) => step(
                "✗",
                theme::GRAY,
                &n,
                vec![name, fg(format!("  {why}"), theme::GRAY)],
            ),
            Answer::Unknown(why) => step(
                "?",
                theme::YELLOW,
                &n,
                vec![name, fg(format!("  {why}"), theme::YELLOW)],
            ),
            Answer::Yes => step("✓", theme::GREEN, &n, vec![name]),
        });
    }
    if r.skipped > 0 {
        text.push(hint(format!("  {} more after it, not reached", r.skipped)));
    }
    if let Outcome::Route(row) = &r.outcome {
        if let Some(source) = &row.route.source {
            let source = fg(source_label(source, home), theme::PURPLE);
            text.push(Line::from(vec![fg("  defined by ", theme::GRAY), source]));
        }
        if let Some(what) = &r.unknown_rewrite {
            text.push(Line::from(fg(
                format!("▲ {what}: policies below were checked against the original path"),
                theme::YELLOW,
            )));
        }
        let rewritten = text_of_rewrite(r);
        text.extend(
            rewritten.map(|sent| step("→", theme::BLUE, "rewritten", vec![Span::raw(sent)])),
        );
    }
}

/// Column for the conditions, as wide as the ones shown need.
fn label_width(r: &Resolution) -> usize {
    r.tried
        .iter()
        .map(|t| width(&t.label))
        .max()
        .unwrap_or(0)
        .clamp(2, 40)
}

/// The request at the destination, when a rewrite changed it.
fn text_of_rewrite(r: &Resolution) -> Option<String> {
    let row = match &r.outcome {
        Outcome::Route(row) => row,
        _ => return None,
    };
    let any = row.spec.rewrite.as_object().is_some_and(|m| !m.is_empty());
    (any && r.unknown_rewrite.is_none()).then(|| request_line(&r.sent))
}

fn push_destinations(text: &mut Lines, app: &App, s: &Simulation, dests: &[PathDest], home: &str) {
    if dests.is_empty() {
        return;
    }
    let ambient = s.route.as_ref().is_some_and(|r| r.ambient.is_some());
    text.extend([Line::default(), heading("Destination")]);
    let name_width = dests
        .iter()
        .map(|d| width(&target_name(d, home)))
        .max()
        .unwrap_or(0);
    for d in dests {
        text.push(Line::from(vec![
            Span::raw(cell(&target_name(d, home), name_width)),
            Span::raw(format!("  {:>3}%  ", d.weight)),
            // Someone does call it here: whatever is missing is an error.
            if s.through_gateway || ambient {
                known_health(d)
            } else {
                health_span(app, d, "")
            },
        ]));
        if !s.through_gateway && !ambient {
            push_places(text, app, d);
            if d.weight > 0 && d.endpoints == Some((0, 0)) {
                text.push(hint(
                    "    istiod sent no endpoints for it: w tells in which clusters it runs",
                ));
            }
        }
        let opaque = matches!(
            s.route.as_ref().map(|r| &r.resolution.outcome),
            Some(Outcome::Connection { .. })
        );
        if d.weight > 0 && d.cluster != envoy::PASSTHROUGH && d.cluster != envoy::BLACK_HOLE {
            if !opaque || ambient || s.route.as_ref().is_some_and(|r| r.east_west.is_some()) {
                push_reach(text, &app.reach(s, &d.cluster));
            }
            if !s.through_gateway && app.is_gateway(&d.cluster) == Some(true) {
                text.push(hint(
                    "    a gateway: where it sends the request next is not simulated",
                ));
            }
        }
    }
}

/// Where the endpoints of a destination are, when not all of them are here.
fn push_places(text: &mut Lines, app: &App, d: &PathDest) {
    let places = app.places(&d.cluster);
    if places.iter().all(|p| p.remote.is_none()) {
        return;
    }
    let total: u32 = places.iter().map(|p| p.weight).sum();
    for p in &places {
        // Shares only add up among endpoints that are used together.
        let share = match p.priority {
            0 if places.iter().all(|p| p.priority == 0) => {
                format!(
                    "  about {}%",
                    (p.weight * 100 + total / 2).checked_div(total).unwrap_or(0)
                )
            }
            0 => "  first choice".to_string(),
            _ => "  only if the ones before fail".to_string(),
        };
        let share = if places.len() > 1 {
            share
        } else {
            String::new()
        };
        text.push(Line::from(vec![
            fg("  → ", theme::BLUE),
            Span::raw(p.text()),
            fg(share, theme::GRAY),
        ]));
    }
    if places.iter().any(|p| p.remote == Some(Remote::Gateway)) {
        text.push(hint(
            "    healthy means the gateway address: the pods behind it are not visible from here",
        ));
    }
    let no_service = matches!(
        app.simulation.as_ref().and_then(|s| {
            let service = diagnose::kubernetes_service(&d.cluster)?;
            s.evidence.as_ref()?.pods.get(&service).cloned()
        }),
        Some(Err(e)) if e.ends_with("not found")
    );
    if no_service {
        let dns = app.envoy.as_ref().is_some_and(|e| e.node.dns_proxy);
        text.push(if dns {
            hint("    no Service in this cluster: the name resolves by the DNS proxy of the sidecar")
        } else {
            Line::from(fg(
                "  ▲ no Service in this cluster, and the DNS proxy of the sidecar is off: the name may not resolve",
                theme::YELLOW,
            ))
        });
    }
}

fn push_reach(text: &mut Lines, reach: &Reach) {
    let gates = match reach {
        Reach::Loading => return text.push(hint("    reading policies…")),
        Reach::External => return text.push(hint(
            "    known through a ServiceEntry, but runs outside the mesh: no policy applies there",
        )),
        Reach::Unknown(why) => {
            return text.push(Line::from(fg(
                format!("  ? policies not checked: {why}"),
                theme::YELLOW,
            )));
        }
        Reach::Pods(gates) => gates,
    };
    for (gate, count) in gates {
        let pods = match gates.len() {
            1 => String::new(),
            _ if *gate == Gate::Remote => String::new(),
            _ => format!("  ({count} {})", if *count == 1 { "pod" } else { "pods" }),
        };
        let plain = |t: &str| vec![Span::raw(t.to_string())];
        let (mark, color, what, why) = match gate {
            Gate::NoMtls => (
                "✗",
                theme::RED,
                "refused",
                plain("only mTLS is accepted, and the caller has no sidecar"),
            ),
            Gate::Remote => (
                "?",
                theme::YELLOW,
                "remote",
                plain(
                    "the gateway and the policies of the other cluster are not visible from here",
                ),
            ),
            Gate::NoSidecar => (
                "✗",
                theme::RED,
                "refused",
                plain("the gateway only passes mTLS on, and this pod has no sidecar"),
            ),
            Gate::Policies(decision) => {
                push_decision(text, decision, "", &pods);
                continue;
            }
            Gate::Ztunnel { decision, skipped } => {
                push_decision(text, decision, "by ztunnel, which reads only L4", &pods);
                if let Some((ns, name)) = skipped {
                    text.push(hint(format!(
                        "    waypoint {ns}/{name} is not on the way of this caller: its policies do not apply"
                    )));
                }
                continue;
            }
            Gate::Waypoint {
                id: (ns, name),
                policies,
                pod,
                by,
            } => {
                push_decision(text, policies, &format!("by waypoint {ns}/{name}"), &pods);
                if !matches!(policies, Decision::Denied(_)) {
                    let by = match by {
                        PodProxy::Ztunnel => "by ztunnel, about the waypoint",
                        PodProxy::Sidecar => "by its sidecar, about the waypoint",
                        PodProxy::None => "",
                    };
                    push_decision(text, pod, by, &pods);
                }
                continue;
            }
        };
        let mut spans = vec![bold(format!("  {mark} "), color), fg(cell(what, 10), color)];
        spans.extend(why);
        spans.push(fg(pods, theme::GRAY));
        text.push(Line::from(spans));
    }
}

/// What the policies say, and who applies them when it is not a sidecar.
fn push_decision(text: &mut Lines, decision: &Decision, by_whom: &str, pods: &str) {
    let policy = |(id, rule): &(String, usize)| {
        vec![
            fg(format!("AP/{id}"), theme::PURPLE),
            Span::raw(format!(" rule {rule}")),
        ]
    };
    let plain = |t: &str| vec![Span::raw(t.to_string())];
    let (mark, color, what, why) = match decision {
        Decision::Allowed(Some(by)) => ("✓", theme::GREEN, "allowed", policy(by)),
        Decision::Allowed(None) => (
            "✓",
            theme::GREEN,
            "allowed",
            plain("no ALLOW policy applies"),
        ),
        Decision::Denied(Some(by)) => ("✗", theme::RED, "denied", policy(by)),
        Decision::Denied(None) => (
            "✗",
            theme::RED,
            "denied",
            plain("no ALLOW rule matches this request"),
        ),
        Decision::NotEnforced => (
            "○",
            theme::GRAY,
            "open",
            plain("no sidecar: policies are not enforced"),
        ),
        Decision::Depends(doubts) => {
            for doubt in doubts {
                text.push(Line::from(vec![
                    bold("  ? ", theme::YELLOW),
                    fg(cell("depends", 10), theme::YELLOW),
                    Span::raw(format!("{doubt}{pods}")),
                ]));
            }
            return;
        }
    };
    let mut spans = vec![bold(format!("  {mark} "), color), fg(cell(what, 10), color)];
    spans.extend(why);
    if !by_whom.is_empty() {
        spans.push(fg(format!("  {by_whom}"), theme::GRAY));
    }
    spans.push(fg(pods.to_string(), theme::GRAY));
    text.push(Line::from(spans));
}
