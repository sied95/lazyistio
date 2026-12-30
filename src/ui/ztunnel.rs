//! Tabs of a pod in ambient mode, from the ztunnel of its node.

use super::detail::home_namespace;
use super::mtls::{mtls_fact, push_accepts, push_certificates};
use super::text::{Lines, bold, cell, error_line, fg, heading, hint, truncate, width, wrap_line};
use super::theme;
use crate::app::{App, MTLS_TAB, State, XDS_TAB};
use crate::k8s::WorkloadInfo;
use crate::mesh::envoy::short_service;
use crate::mesh::ztunnel::{Connection, Service, View, explain_error};
use ratatui::text::{Line, Span};

pub(super) fn ztunnel_body(app: &App, w: &WorkloadInfo, max: usize, now: i64) -> Lines {
    let view = match app.ztunnel.state() {
        State::Ready(view) => view,
        State::Failed(e) => return wrap_line(error_line(e), max),
        State::Idle | State::Loading => return vec![hint("reading the ztunnel of its node…")],
    };
    let home = home_namespace(app);
    let mut text = match app.detail_tab {
        0 => routes(view, home, max),
        1 => services(view, home, max),
        2 => endpoints(view, home, max),
        MTLS_TAB => mtls(app, w, view, now),
        XDS_TAB => received(view, max),
        _ => Vec::new(),
    };
    if view.workload.is_none() {
        let what =
            "✗ this ztunnel does not know the pod: istiod has not told it, or it just started";
        text.insert(0, Line::from(fg(what, theme::RED)));
    }
    text
}

/// ztunnel has no routes: what matters is who has them.
fn routes(view: &View, home: &str, max: usize) -> Lines {
    let mut text = wrap_line(
        hint(
            "ztunnel does not route HTTP: it takes each connection to a pod of the service, or to \
             the waypoint of the service, which has the routes",
        ),
        max,
    );
    text.push(Line::default());
    let with: Vec<&Service> = view
        .services
        .iter()
        .filter(|s| s.waypoint.is_some())
        .collect();
    if with.is_empty() {
        text.push(Line::raw(
            "no service has a waypoint: HTTP routes apply to none",
        ));
        return text;
    }
    let first = with
        .iter()
        .map(|s| width(&short_service(&s.hostname, home)))
        .max()
        .unwrap_or(0);
    let first = first.clamp(7, 40);
    text.push(heading(format!("{}  ROUTED BY", cell("SERVICE", first))));
    for s in with {
        text.push(Line::from(vec![
            Span::raw(cell(&short_service(&s.hostname, home), first)),
            fg(
                format!("  waypoint {}", s.waypoint.as_deref().unwrap_or("")),
                theme::PURPLE,
            ),
        ]));
    }
    text.push(Line::default());
    text.push(hint("open the pod of a waypoint to see its routes"));
    text
}

fn services(view: &View, home: &str, max: usize) -> Lines {
    if view.services.is_empty() {
        return vec![hint("this ztunnel knows no services")];
    }
    let (ports, pods) = (14, 9);
    let left = max.saturating_sub(ports + pods + 3);
    let name = (left / 2).max(12);
    let waypoint = left.saturating_sub(name);
    let mut text = vec![heading(format!(
        "{} {} {} {}",
        cell("SERVICE", name),
        cell("PORTS", ports),
        cell("HEALTHY", pods),
        truncate("WAYPOINT", waypoint)
    ))];
    for s in &view.services {
        let numbers: Vec<String> = s.ports.iter().map(u64::to_string).collect();
        let (healthy, all) = (s.healthy(), s.endpoints.len());
        let color = match (healthy, all) {
            (_, 0) => theme::GRAY,
            (0, _) => theme::RED,
            (h, n) if h < n => theme::YELLOW,
            _ => theme::GREEN,
        };
        text.push(Line::from(vec![
            Span::raw(cell(&short_service(&s.hostname, home), name)),
            fg(format!(" {}", cell(&numbers.join(","), ports)), theme::GRAY),
            fg(
                format!(" {}", cell(&format!("{healthy}/{all}"), pods)),
                color,
            ),
            fg(
                format!(
                    " {}",
                    truncate(s.waypoint.as_deref().unwrap_or("-"), waypoint)
                ),
                theme::GRAY,
            ),
        ]));
    }
    text
}

fn endpoints(view: &View, home: &str, max: usize) -> Lines {
    let (address, tunnel, health) = (16, 6, 11);
    let left = max.saturating_sub(address + tunnel + health + 4);
    let name = (left * 3 / 5).max(12);
    let service = left.saturating_sub(name);
    let mut text = vec![heading(format!(
        "{} {} {} {} {}",
        cell("ENDPOINT", address),
        cell("VIA", tunnel),
        cell("HEALTH", health),
        cell("POD", name),
        truncate("SERVICE", service)
    ))];
    for s in &view.services {
        for e in &s.endpoints {
            let (mark, color) = if e.healthy {
                ("● HEALTHY", theme::GREEN)
            } else {
                ("✗ UNHEALTHY", theme::RED)
            };
            // Plain TCP carries no identity and no encryption.
            let (via, how) = if e.hbone {
                ("HBONE", theme::GREEN)
            } else {
                ("TCP", theme::YELLOW)
            };
            text.push(Line::from(vec![
                Span::raw(cell(&e.address, address)),
                fg(format!(" {}", cell(via, tunnel)), how),
                fg(format!(" {}", cell(mark, health)), color),
                Span::raw(format!(" {}", cell(&e.name, name))),
                fg(
                    format!(" {}", truncate(&short_service(&s.hostname, home), service)),
                    theme::GRAY,
                ),
            ]));
        }
    }
    text
}

fn mtls(app: &App, w: &WorkloadInfo, view: &View, now: i64) -> Lines {
    let mut text = vec![heading("Certificates")];
    match view.certificate.as_deref() {
        None => text.push(error_line(
            "ztunnel has no certificate for this service account: mTLS connections fail; check \
             istiod and the ztunnel log",
        )),
        Some("Available") => push_certificates(&mut text, w, &view.secrets, now),
        Some(state) => text.push(error_line(&format!(
            "ztunnel cannot use its certificate: {state}"
        ))),
    }
    text.extend([Line::default(), heading("Inbound connections")]);
    push_accepts(&mut text, app, w);
    text.extend([Line::default(), heading("Outbound connections")]);
    // To the waypoint, always by HBONE, whatever the pods behind it take.
    let plain: Vec<&Service> = view
        .services
        .iter()
        .filter(|s| s.waypoint.is_none() && s.endpoints.iter().any(|e| !e.hbone))
        .collect();
    let live = view.services.iter().filter(|s| !s.endpoints.is_empty());
    let all = live.count();
    let mutual = all.saturating_sub(plain.len());
    text.push(Line::raw(format!(
        "{mutual} of {all} services are called by HBONE, with mTLS"
    )));
    let home = home_namespace(app);
    for s in plain {
        let n = s.endpoints.iter().filter(|e| !e.hbone).count();
        text.push(Line::from(vec![
            Span::raw(format!("  {}  ", short_service(&s.hostname, home))),
            fg(
                format!(
                    "plaintext to {n} of {} pods, outside the mesh",
                    s.endpoints.len()
                ),
                theme::GRAY,
            ),
        ]));
    }
    text
}

/// What istiod sent about the pod.
fn received(view: &View, max: usize) -> Lines {
    let mut text = vec![
        heading("ztunnel"),
        mtls_fact("node", vec![Span::raw(view.node.clone())]),
        mtls_fact(
            "version",
            vec![Span::raw(
                view.version.clone().unwrap_or_else(|| "?".into()),
            )],
        ),
        Line::default(),
        heading("This pod, as ztunnel has it"),
    ];
    if let Some(w) = &view.workload {
        text.push(mtls_fact(
            "protocol",
            vec![if w.hbone {
                fg("HBONE: others call it with mTLS", theme::GREEN)
            } else {
                fg("▲ TCP: others call it in plaintext", theme::YELLOW)
            }],
        ));
        text.push(mtls_fact(
            "health",
            vec![if w.healthy {
                fg("● healthy", theme::GREEN)
            } else {
                fg(
                    "✗ not healthy: it gets no traffic of its services",
                    theme::RED,
                )
            }],
        ));
        let services = if w.services.is_empty() {
            "none selects it".to_string()
        } else {
            w.services.join(", ")
        };
        text.push(mtls_fact("services", vec![Span::raw(services)]));
        if let Some(waypoint) = &w.waypoint {
            text.push(mtls_fact(
                "waypoint",
                vec![Span::raw(format!("{waypoint}, for its IP"))],
            ));
        }
    }
    text.extend([Line::default(), heading("AuthorizationPolicies in force")]);
    if view.policies.is_empty() {
        text.push(hint("none: ztunnel lets everyone in"));
    }
    for p in &view.policies {
        let (note, color) = match (p.rules, p.action.as_str()) {
            _ if p.dry_run => ("dry run: it decides nothing".to_string(), theme::GRAY),
            // Istio dropped the ones about HTTP, or it never had any.
            (0, "ALLOW") => ("▲ no rule: it refuses everyone".to_string(), theme::YELLOW),
            (0, _) => ("no rule: it has no effect".to_string(), theme::GRAY),
            (1, _) => ("1 rule".to_string(), theme::TEXT),
            (n, _) => (format!("{n} rules"), theme::TEXT),
        };
        text.push(Line::from(vec![
            fg(cell(&p.action, 7), theme::GRAY),
            fg(format!("AP/{}", p.id), theme::PURPLE),
            fg(format!("  {note}"), color),
        ]));
    }
    text.push(Line::default());
    text.extend(wrap_line(
        hint("a policy of the cluster that is not here has not reached this ztunnel, or is for waypoints"),
        max,
    ));
    text
}

/// `12:31:04 ← legacy/curl-8b4d9c49b-jffqp  :9080  mTLS   0ms  ✗ policy…`.
pub(super) fn connection_row(c: &Connection, home: &str, max: usize) -> Line<'static> {
    let peer = |(ns, name): &(String, String), address: &str| match name.as_str() {
        "" => address.to_string(),
        name if ns == home => name.to_string(),
        name => format!("{ns}/{name}"),
    };
    let (arrow, mut who) = if c.inbound {
        ("←", peer(&c.source, &c.source_address))
    } else {
        let pod = peer(&c.destination, &c.destination_address);
        match (&c.service, c.waypoint()) {
            (Some(s), Some(waypoint)) => (
                "→",
                format!(
                    "{} via {waypoint}",
                    crate::mesh::envoy::short_service(s, home)
                ),
            ),
            _ => ("→", pod),
        }
    };
    who = truncate(&who, max.saturating_sub(31).max(12));
    let error = c.error.as_deref();
    let color = if error.is_some() {
        theme::RED
    } else {
        theme::GREEN
    };
    let (lock, how) = if c.identity.is_some() && c.tunnel.is_some() {
        ("mTLS ", theme::GREEN)
    } else {
        ("plain", theme::YELLOW)
    };
    let mut spans = vec![
        fg(cell(&c.time, 8), theme::GRAY),
        bold(format!(" {arrow} "), color),
        Span::raw(who),
        fg(format!(" :{} ", c.port()), theme::GRAY),
        fg(lock, how),
        fg(format!(" {}", c.duration), theme::GRAY),
    ];
    let used: usize = spans.iter().map(|s| width(&s.content)).sum();
    let left = max.saturating_sub(used + 1);
    if left > 3 {
        let text = error.map_or_else(
            || format!("↑{} ↓{}", c.sent, c.received),
            |e| format!("✗ {}", e.trim_start_matches("connection closed due to ")),
        );
        let color = if error.is_some() {
            theme::RED
        } else {
            theme::GRAY
        };
        spans.push(fg(format!(" {}", truncate(&text, left)), color));
    }
    Line::from(spans)
}

/// The same with everything in it.
pub(super) fn connection_body(c: &Connection) -> Lines {
    let pod = |(ns, name): &(String, String), address: &str| match name.as_str() {
        "" => address.to_string(),
        name => format!("{ns}/{name}  {address}"),
    };
    let mut text = match &c.error {
        None => vec![Line::from(bold(
            "The connection went through.",
            theme::GREEN,
        ))],
        Some(e) => {
            let mut text = vec![Line::from(bold(e.clone(), theme::RED))];
            text.extend(explain_error(e).map(Line::raw));
            text
        }
    };
    text.push(Line::default());
    let identity = match (&c.identity, &c.tunnel) {
        (Some(id), Some(_)) => id.clone(),
        _ => "none: it came in plaintext".to_string(),
    };
    let mut fields = vec![
        ("from", pod(&c.source, &c.source_address)),
        ("identity", identity),
        ("to", pod(&c.destination, &c.destination_address)),
    ];
    fields.extend(c.service.clone().map(|s| ("service", s)));
    fields.extend(c.tunnel.clone().map(|t| ("in the tunnel", t)));
    fields.extend(c.waypoint().map(|w| ("waypoint", w.to_string())));
    fields.push(("sent", format!("{} bytes", c.sent)));
    fields.push(("received", format!("{} bytes", c.received)));
    fields.push(("duration", c.duration.clone()));
    text.extend(fields.into_iter().map(|(label, value)| {
        Line::from(vec![fg(cell(label, 17), theme::GRAY), Span::raw(value)])
    }));
    text.push(Line::default());
    text
}
