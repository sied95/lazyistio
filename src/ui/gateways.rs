//! Gateways view (`:gws`).

use super::routes::{envoy_answer, share_columns};
use super::text::{
    Lines, TableView, bold, cell, dashed_box, error_line, fg, heading, hint, short_resource,
    truncate, width, wrap_line,
};
use super::theme;
use crate::app::{App, GatewayRouteList, State};
use crate::mesh::envoy::{self, RouteRow};
use crate::mesh::gateway::{self, Gateway, Scenario};
use crate::mesh::inbound::TLS_ROUTE;
use ratatui::text::{Line, Span};

pub(super) fn gateways_view(app: &App, max: usize) -> TableView {
    match &app.gateways.routes {
        Some(open) => routes_of(app, open, max),
        None => list(app, max),
    }
}

fn list(app: &App, max: usize) -> TableView {
    let state = &app.gateways;
    let mut head: Lines = Vec::new();
    if let Some(e) = &state.error {
        head.extend(wrap_line(
            error_line(&format!("unable to list gateways: {e}")),
            max,
        ));
    }
    let Some((_, problems)) = &state.list else {
        let body = if state.loading {
            vec![hint("reading gateways…")]
        } else {
            Vec::new()
        };
        return (head, body, None, Vec::new());
    };
    for p in problems {
        head.extend(wrap_line(
            Line::from(fg(format!("▲ {p}"), theme::YELLOW)),
            max,
        ));
    }
    let items = app.visible_gateways();
    if items.is_empty() {
        let none = if app.filters.gateways.is_empty() {
            "no gateways in this cluster"
        } else {
            "no gateways match the filter"
        };
        return (head, vec![hint(none)], None, Vec::new());
    }
    let at = state.cursor.min(items.len() - 1);
    let gap = if max < 60 { " " } else { "  " };
    const PODS: usize = 5;
    // Short of room, the box has the rest.
    let narrow = max < 60;
    let name = |g: &Gateway| {
        if narrow {
            g.id.1.clone()
        } else {
            format!("{}/{}", g.id.0, g.id.1)
        }
    };
    let ports = |g: &Gateway| {
        let ports: Vec<String> = g
            .servers
            .iter()
            .map(|s| format!("{} {}", s.port, s.protocol))
            .collect();
        ports.join(" · ")
    };
    let widest = |f: &dyn Fn(&Gateway) -> String, title: &str| {
        items
            .iter()
            .map(|g| width(&f(g)))
            .max()
            .unwrap_or(0)
            .max(width(title))
    };
    let clients = widest(&|g| g.clients().to_string(), "FOR");
    let free = max.saturating_sub(PODS + clients + 3 * gap.len());
    let listens = if narrow { 0 } else { widest(&ports, "LISTENS") };
    let [names, listens] = share_columns([widest(&name, "GATEWAY"), listens], free);
    head.push(heading(format!(
        "{}{gap}{}{gap}{}{gap}{}",
        cell("GATEWAY", names),
        cell("PODS", PODS),
        cell("FOR", clients),
        if narrow {
            String::new()
        } else {
            cell("LISTENS", listens)
        }
    )));
    let body = items
        .iter()
        .map(|g| {
            let (pods, color) = match &g.pods {
                Err(_) => ("?".to_string(), theme::YELLOW),
                Ok(pods) => {
                    let color = match g.ready() {
                        0 => theme::RED,
                        n if n < pods.len() => theme::YELLOW,
                        _ => theme::GREEN,
                    };
                    (format!("{}/{}", g.ready(), pods.len()), color)
                }
            };
            Line::from(vec![
                Span::raw(format!("{}{gap}", cell(&name(g), names))),
                fg(cell(&pods, PODS), color),
                fg(
                    format!("{gap}{}{gap}", cell(g.clients(), clients)),
                    theme::GRAY,
                ),
                Span::raw(if narrow {
                    String::new()
                } else {
                    cell(&ports(g), listens)
                }),
            ])
        })
        .collect();
    let foot = [true, false]
        .map(|full| dashed_box(gateway_lines(items[at], full), max))
        .to_vec();
    (head, body, Some(at..at + 1), foot)
}

/// What the box says about a gateway: one line per port, and what it means.
pub(super) fn gateway_lines(g: &Gateway, full: bool) -> Lines {
    let kind = match &g.class {
        Some(class) => format!("  Gateway API · class {class}"),
        None => "  Istio Gateway".to_string(),
    };
    let mut text = vec![Line::from(vec![
        bold(format!("{}/{}", g.id.0, g.id.1), theme::YELLOW),
        fg(kind, theme::GRAY),
    ])];
    text.extend(
        g.problems()
            .into_iter()
            .map(|p| Line::from(fg(format!("▲ {p}"), theme::YELLOW))),
    );
    for s in &g.servers {
        text.push(Line::from(vec![
            bold(s.listens(), theme::BLUE),
            fg(format!("  for {}", s.scenario.clients()), theme::TEXT),
            fg(format!("  {}", s.hosts.join(", ")), theme::GRAY),
        ]));
        if full {
            text.push(hint(format!("  {}", s.scenario.about())));
        }
    }
    if full && let Ok(pods) = &g.pods {
        for ((ns, pod), ready) in pods.iter().take(4) {
            let (mark, color) = if *ready {
                ("●", theme::GREEN)
            } else {
                ("✗", theme::RED)
            };
            text.push(Line::from(vec![
                fg(format!("{mark} "), color),
                fg(format!("pod {ns}/{pod}"), theme::GRAY),
            ]));
        }
        if pods.len() > 4 {
            text.push(hint(format!("  and {} more pods", pods.len() - 4)));
        }
    }
    text
}

fn routes_of(app: &App, open: &GatewayRouteList, max: usize) -> TableView {
    let g = &open.gateway;
    let mut head = Vec::new();
    let Some((_, pod)) = &open.pod else {
        let mut body: Lines = Vec::new();
        if g.has_routes() {
            body.extend(
                g.problems()
                    .into_iter()
                    .map(|p| Line::from(fg(format!("▲ {p}"), theme::YELLOW))),
            );
        } else {
            body.push(hint("nothing to list here:"));
        }
        body.extend(gateway_lines(g, true).into_iter().skip(1));
        return (head, body, None, Vec::new());
    };
    head.push(hint(format!("in effect on pod {pod}")));
    let others = app.gateways.list.iter().flat_map(|(all, _)| all).any(|o| {
        let plain = |g: &Gateway| g.servers.iter().any(|s| s.scenario == Scenario::Http);
        o.id != g.id && o.pods == g.pods && plain(o) && plain(g)
    });
    if others {
        head.push(hint(
            "its pods also serve other Gateways: plain HTTP routes may be theirs",
        ));
    }
    let head: Lines = head.into_iter().flat_map(|l| wrap_line(l, max)).collect();
    match open.rows.state() {
        State::Idle | State::Loading => {
            return (head, vec![hint("reading routes…")], None, Vec::new());
        }
        State::Failed(e) => return (head, vec![error_line(e)], None, Vec::new()),
        State::Ready(_) | State::Outdated(..) => {}
    }
    let mut head = head;
    let rows = app.visible_gateway_routes();
    if rows.is_empty() {
        let none = if app.filters.gateway_routes.is_empty() {
            "no routes: no VirtualService binds a host to this gateway"
        } else {
            "no routes match the filter"
        };
        return (head, vec![hint(none)], None, Vec::new());
    }
    let at = open.cursor.min(rows.len() - 1);
    let gap = if max < 60 { " " } else { "  " };
    let dest = |r: &RouteRow| match envoy::destinations(&r.route) {
        [] => envoy_answer(&r.route.action),
        dests => {
            let all: Vec<String> = dests
                .iter()
                .map(|d| {
                    let name = envoy::short_cluster(&d.cluster, "");
                    if dests.len() == 1 {
                        name
                    } else {
                        format!("{name} {}%", d.weight)
                    }
                })
                .collect();
            all.join(" · ")
        }
    };
    let host = |r: &RouteRow| {
        r.vhost
            .rsplit_once(':')
            .map_or(r.vhost.clone(), |(h, _)| h.to_string())
    };
    let widest = |f: &dyn Fn(&RouteRow) -> String, title: &str| {
        rows.iter()
            .map(|r| width(&f(r)))
            .max()
            .unwrap_or(0)
            .max(width(title))
    };
    let free = max.saturating_sub(2 * gap.len());
    let want = [
        widest(&host, "HOST"),
        widest(&|r| r.route.match_.clone(), "MATCH"),
        widest(&dest, "DESTINATION"),
    ];
    let [hosts, matches, dests] = share_columns(want, free);
    head.push(heading(format!(
        "{}{gap}{}{gap}{}",
        cell("HOST", hosts),
        cell("MATCH", matches),
        cell("DESTINATION", dests)
    )));
    let mut previous = None;
    let body = rows
        .iter()
        .map(|r| {
            // A host is named once; its other routes line up below it.
            let key = (&r.config, &r.vhost);
            let name = if previous == Some(key) {
                String::new()
            } else {
                host(r)
            };
            previous = Some(key);
            Line::from(format!(
                "{}{gap}{}{gap}{}",
                cell(&name, hosts),
                cell(&r.route.match_, matches),
                truncate(&dest(r), dests)
            ))
        })
        .collect();
    let foot = vec![dashed_box(gateway_route_lines(g, rows[at]), max)];
    (head, body, Some(at..at + 1), foot)
}

/// What the box says about a route of a gateway.
pub(super) fn gateway_route_lines(g: &Gateway, r: &RouteRow) -> Lines {
    let fact = |label: &str, value: Span<'static>| {
        Line::from(vec![fg(cell(label, 9), theme::GRAY), value])
    };
    let host = r
        .vhost
        .rsplit_once(':')
        .map_or(r.vhost.as_str(), |(h, _)| h);
    let mut text = vec![Line::from(vec![
        bold(host.to_string(), theme::YELLOW),
        fg(format!("  {}", r.route.match_), theme::GRAY),
    ])];
    let server = if r.config == TLS_ROUTE {
        g.servers.iter().find(|s| s.scenario == Scenario::Sni)
    } else {
        gateway::server_of(&g.servers, &g.id, &r.config)
    };
    if let Some(s) = server {
        text.push(fact(
            "port",
            Span::raw(format!("{}  for {}", s.listens(), s.scenario.clients())),
        ));
        text.push(hint(format!("         {}", s.scenario.about())));
    }
    let dests = envoy::destinations(&r.route);
    if dests.is_empty() {
        text.push(fact("answer", Span::raw(envoy_answer(&r.route.action))));
    }
    for (i, d) in dests.iter().enumerate() {
        let label = if i == 0 { "to" } else { "" };
        text.push(fact(
            label,
            Span::raw(format!("{}  {}%", d.cluster, d.weight)),
        ));
    }
    if let Some(vs) = &r.route.virtual_service {
        text.push(fact(
            "source",
            fg(format!("VS/{}", short_resource(vs, "")), theme::PURPLE),
        ));
    }
    text
}
