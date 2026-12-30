//! mTLS tab.

use super::detail::{config_dump_pending, home_namespace};
use super::text::{bold, cell, error_line, fg, heading, hint, width};
use super::theme;
use crate::app::App;
use crate::k8s::WorkloadInfo;
use crate::mesh::envoy;
use crate::mesh::mtls::{self, Cert, Mode, Outbound, Secret, Validity};
use crate::mesh::time;
use ratatui::text::{Line, Span};

pub(super) fn unix_now() -> i64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    since.map_or(0, |d| d.as_secs() as i64)
}

pub(super) fn mtls_body(app: &App, now: i64) -> Vec<Line<'static>> {
    let Some(w) = &app.selected_workload else {
        return Vec::new();
    };
    let mut text = vec![heading("Certificates")];
    match &app.envoy {
        None => text.extend(config_dump_pending(app)),
        Some(envoy) => push_certificates(&mut text, w, &envoy.secrets, now),
    }
    text.extend([Line::default(), heading("Inbound connections")]);
    push_accepts(&mut text, app, w);
    if let Some(envoy) = &app.envoy {
        text.extend([Line::default(), heading("Outbound connections")]);
        push_outbound(&mut text, home_namespace(app), &envoy.outbound_tls);
    }
    text
}

/// `label  value`, aligned.
pub(super) fn mtls_fact(label: &str, value: Vec<Span<'static>>) -> Line<'static> {
    let mut spans = vec![fg(cell(label, 10), theme::GRAY)];
    spans.extend(value);
    Line::from(spans)
}

/// `● 21h left`, by how much of a certificate is left.
pub(super) fn validity_span(cert: &Cert, now: i64, renewed: bool) -> Span<'static> {
    let left = time::span(cert.not_after - now);
    match mtls::validity(cert, now, renewed) {
        Validity::Ok => fg(format!("● {left} left"), theme::GREEN),
        Validity::Ending if renewed => fg(format!("▲ {left} left, renewal overdue"), theme::YELLOW),
        Validity::Ending => fg(format!("▲ {left} left"), theme::YELLOW),
        Validity::Expired => fg(format!("✗ expired {left} ago"), theme::RED),
        Validity::NotYet => {
            let wait = time::span(cert.not_before - now);
            fg(format!("✗ not valid for another {wait}"), theme::RED)
        }
    }
}

pub(super) fn push_certificates(
    text: &mut Vec<Line<'static>>,
    w: &WorkloadInfo,
    secrets: &[Secret],
    now: i64,
) {
    let certs = |name: &str| {
        secrets
            .iter()
            .find(|s| s.name == name)
            .map_or(&[][..], |s| s.certs.as_slice())
    };
    let (chain, roots) = (certs(mtls::IDENTITY), certs(mtls::TRUST));
    match chain.first() {
        None => text.push(error_line(
            "the proxy has no workload certificate: mTLS connections fail; check istiod and the istio-proxy log",
        )),
        Some(cert) => {
            let id = cert.spiffe_id().unwrap_or("no SPIFFE identity").to_string();
            text.push(mtls_fact("identity", vec![Span::raw(id.clone())]));
            if mtls::identity(&id) != Some((w.namespace.as_str(), w.service_account.as_str())) {
                let expected = format!("▲ expected ns/{}/sa/{}", w.namespace, w.service_account);
                text.push(mtls_fact("", vec![fg(expected, theme::YELLOW)]));
            }
            let range = format!("{} → {} UTC  ", time::date(cert.not_before), time::date(cert.not_after));
            text.push(mtls_fact("valid", vec![Span::raw(range), validity_span(cert, now, true)]));
            let mut issuer = vec![Span::raw(cert.issuer.clone())];
            if !roots.is_empty() && !mtls::issuer_is_trusted(chain, roots) {
                issuer.push(fg("  ▲ not among the root CAs below", theme::YELLOW));
            }
            text.push(mtls_fact("issuer", issuer));
        }
    }
    if roots.is_empty() {
        text.push(mtls_fact(
            "root CA",
            vec![fg("▲ none loaded: peers cannot be verified", theme::YELLOW)],
        ));
    }
    for (i, ca) in roots.iter().enumerate() {
        let label = if i == 0 { "root CA" } else { "" };
        let subject = Span::raw(format!("{}  ", ca.subject));
        text.push(mtls_fact(
            label,
            vec![subject, validity_span(ca, now, false)],
        ));
    }
    // Certificates served by gateways or named in DestinationRules.
    let own = [mtls::IDENTITY, mtls::TRUST];
    for s in secrets.iter().filter(|s| !own.contains(&s.name.as_str())) {
        text.push(Line::default());
        text.push(mtls_fact("secret", vec![Span::raw(s.name.clone())]));
        match s.certs.first() {
            None => text.push(mtls_fact(
                "",
                vec![fg("✗ not delivered to the proxy", theme::RED)],
            )),
            Some(cert) => {
                let names = if cert.names.is_empty() {
                    cert.subject.clone()
                } else {
                    cert.names.join(", ")
                };
                text.push(mtls_fact("names", vec![Span::raw(names)]));
                let end = Span::raw(format!("until {} UTC  ", time::date(cert.not_after)));
                text.push(mtls_fact(
                    "valid",
                    vec![end, validity_span(cert, now, false)],
                ));
            }
        }
    }
}

pub(super) fn push_accepts(text: &mut Vec<Line<'static>>, app: &App, w: &WorkloadInfo) {
    if !app.as_peer(w).in_mesh {
        text.push(Line::from(vec![
            bold("○ NOT ENFORCED", theme::YELLOW),
            Span::raw("  no sidecar: PeerAuthentication has no effect on this workload"),
        ]));
        return;
    }
    let Some((policies, missing)) = app.peer_auth.value() else {
        text.push(hint("loading PeerAuthentications…"));
        return;
    };
    let about = |mode: Mode| match mode {
        Mode::Strict => ("●", theme::GREEN, "only mTLS is accepted"),
        Mode::Permissive => ("▲", theme::YELLOW, "mTLS and plaintext are accepted"),
        // HBONE always comes with mTLS: ztunnel does not read this mode.
        Mode::Disable if app.is_ambient(w) => (
            "▲",
            theme::YELLOW,
            "not supported in ambient mode, and ignored: mTLS and plaintext are accepted",
        ),
        Mode::Disable => (
            "▲",
            theme::YELLOW,
            "mTLS is disabled: only plaintext is accepted",
        ),
    };
    let accepts = mtls::accepts(
        policies,
        &w.namespace,
        &w.labels,
        &app.profile.root_namespace,
    );
    let (mark, color, why) = about(accepts.mode);
    text.push(Line::from(vec![
        bold(format!("{mark} {}", accepts.mode.name()), color),
        Span::raw(format!("  {why}")),
    ]));
    let source = match &accepts.policy {
        Some(id) => vec![
            fg("set by ", theme::GRAY),
            fg(format!("PA/{id}"), theme::PURPLE),
        ],
        None => vec![fg(
            "Istio default: no PeerAuthentication sets a mode",
            theme::GRAY,
        )],
    };
    text.push(Line::from([vec![Span::raw("  ")], source].concat()));
    for (port, mode) in &accepts.ports {
        let (mark, color, why) = about(*mode);
        text.push(Line::from(vec![
            Span::raw(format!("  port {port}  ")),
            fg(format!("{mark} {}", mode.name()), color),
            fg(format!("  {why}"), theme::GRAY),
        ]));
    }
    if let Some(missing) = missing {
        text.push(Line::from(fg(
            format!("▲ incomplete result: {missing}"),
            theme::YELLOW,
        )));
    }
}

/// How many destinations use mTLS, then the ones that do not.
pub(super) fn push_outbound(
    text: &mut Vec<Line<'static>>,
    home: &str,
    clusters: &[(String, Outbound)],
) {
    if clusters.is_empty() {
        text.push(hint("no outbound clusters in the Envoy configuration"));
        return;
    }
    let mutual = |t: &Outbound| match t {
        Outbound::Auto(meshed, total) | Outbound::Required(meshed, total) => meshed == total,
        _ => false,
    };
    let empty = |t: &Outbound| matches!(t, Outbound::Auto(_, 0) | Outbound::Required(_, 0));
    let ok = clusters
        .iter()
        .filter(|(_, t)| mutual(t) && !empty(t))
        .count();
    let unknown = clusters
        .iter()
        .filter(|(_, t)| *t == Outbound::AutoUnknown)
        .count();
    let idle = clusters.iter().filter(|(_, t)| empty(t)).count();
    text.push(Line::from(vec![
        Span::raw(format!("{ok} of {} destinations use mTLS", clusters.len())),
        fg(
            if idle > 0 {
                format!("  ·  {idle} without endpoints")
            } else {
                String::new()
            },
            theme::GRAY,
        ),
    ]));
    if unknown > 0 {
        text.push(hint(format!(
            "{unknown} with auto mTLS: this proxy does not report which endpoints have a sidecar"
        )));
    }
    // What fails first, then the rest by name.
    let failing = |t: &Outbound| matches!(t, Outbound::Required(meshed, total) if meshed < total);
    let mut others: Vec<_> = clusters
        .iter()
        .filter(|(_, t)| !mutual(t) && *t != Outbound::AutoUnknown)
        .collect();
    others.sort_by_key(|(_, t)| !failing(t));
    let names: Vec<String> = others
        .iter()
        .map(|(c, _)| envoy::short_cluster(c, home))
        .collect();
    let name_width = names.iter().map(|n| width(n)).max().unwrap_or(0).min(48);
    for ((_, tls), name) in others.iter().zip(names) {
        let (what, color) = match tls {
            Outbound::Required(meshed, total) => (
                format!(
                    "✗ mTLS required, but {} of {total} endpoints have no sidecar",
                    total - meshed
                ),
                theme::RED,
            ),
            Outbound::Auto(0, _) => (
                "plaintext: no sidecar at the destination".to_string(),
                theme::GRAY,
            ),
            Outbound::Auto(meshed, total) => (
                format!(
                    "▲ plaintext to {} of {total} endpoints, without sidecar",
                    total - meshed
                ),
                theme::YELLOW,
            ),
            Outbound::AutoUnknown => (String::new(), theme::GRAY),
            Outbound::Tls => (
                "TLS set by a DestinationRule, without the mesh identity".to_string(),
                theme::GRAY,
            ),
            Outbound::Plaintext => ("plaintext".to_string(), theme::GRAY),
        };
        text.push(Line::from(vec![
            Span::raw(format!("  {}  ", cell(&name, name_width))),
            fg(what, color),
        ]));
    }
}
