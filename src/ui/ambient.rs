//! Access tab of a pod in ambient mode: a section for each way to get to it,
//! since each has another enforcer.

use super::access::{Columns, NO_EFFECT, access_lines, boxes, mark, warning};
use super::detail::home_namespace;
use super::text::{Lines, TableView, bold, cell, error_line, fg, hint, short_resource, wrap_line};
use super::theme;
use crate::app::App;
use crate::k8s::{DataPlane, WorkloadInfo};
use crate::mesh::access::{Effect, Report};
use crate::mesh::ambient::{
    AmbientReport, Note, NotedRow, Section, Served, Unusable, Way, is_trust_domain,
};
use crate::mesh::authz::Verdict;
use crate::mesh::inbound::Ref;
use crate::mesh::mtls::{Accepts, Mode};
use ratatui::style::Color;
use ratatui::text::{Line, Span};

pub(super) fn ambient_view(app: &App, w: &WorkloadInfo, max: usize) -> TableView {
    let only = |line: Line<'static>| (wrap_line(line, max), Vec::new(), None, Vec::new());
    if let Some(e) = app.authz.error() {
        return only(error_line(e));
    }
    let (Some((report, accepts)), Some(ev)) = (app.ambient_report(), app.ambient.value()) else {
        return only(hint("reading what ztunnel and the waypoint enforce…"));
    };
    let mut head = Vec::new();
    let mut say = |line: Line<'static>| head.extend(wrap_line(line, max));
    if w.is_waypoint() {
        say(hint(
            "it enforces HTTP for what it serves; each pod also has ztunnel",
        ));
        if ev.served.is_empty() && ev.missing.is_empty() {
            say(warning(
                "it serves nothing: no Service or namespace has the label istio.io/use-waypoint \
                 with its name"
                    .to_string(),
            ));
        }
    } else {
        enforcers(&report, ev.ztunnel_version.as_deref(), &mut say);
        accepted(&accepts, &mut say);
    }
    if app.data_plane(w) == DataPlane::Pending {
        say(warning(
            "the pod is not fully enrolled yet: this is what will be enforced".to_string(),
        ));
    }
    let missing = ev.missing.iter().map(|m| format!("unable to read {m}"));
    let policies = app.authz.value().and_then(|(_, m)| m.clone());
    let peer_auth = app.peer_auth.value().and_then(|(_, m)| m.clone());
    for m in missing.chain(policies).chain(peer_auth) {
        say(warning(format!("incomplete result: {m}")));
    }
    let through = |s: &Section| matches!(s.way, Way::Waypoint { .. });
    if report.sections.iter().any(through) {
        let gateways = if report.ingress_skips.is_empty() {
            ""
        } else {
            ", nor ingress gateways"
        };
        say(hint(format!(
            "callers with a sidecar do not go through the waypoint{gateways}"
        )));
    }
    if report.bypass {
        say(warning(
            "the waypoint can be bypassed: ztunnel also lets in callers that do not go through it"
                .to_string(),
        ));
    }

    let rows: Vec<_> = report
        .sections
        .iter()
        .flat_map(|s| s.applied.rows.iter().map(|r| &r.row))
        .collect();
    if rows.is_empty() {
        let none = vec![hint("no rule matches the filter")];
        return (head, none, None, Vec::new());
    }
    let at = app.access_cursor.min(rows.len() - 1);
    let columns = Columns::new(&rows, home_namespace(app), max);
    let mut body: Lines = without_effect(&report)
        .into_iter()
        .map(|text| hint(format!("{NO_EFFECT} {text}")))
        .collect();
    let (mut seen, mut cursor) = (0, 0);
    for section in report
        .sections
        .iter()
        .filter(|s| !s.applied.rows.is_empty())
    {
        if !body.is_empty() {
            body.push(Line::default());
        }
        body.push(Line::from(bold(
            capitalized(&way(section, home_namespace(app))),
            theme::BLUE,
        )));
        match section.waypoint_gets_in {
            Some(Verdict::Denied) => body.push(warning(
                "ztunnel refuses the waypoint: nothing below gets through".to_string(),
            )),
            Some(Verdict::Conditional) => body.push(warning(
                "ztunnel lets the waypoint in only for some connections: see below".to_string(),
            )),
            _ => {}
        }
        if seen == 0 {
            body.push(columns.heading());
        }
        for r in &section.applied.rows {
            if seen == at {
                cursor = body.len();
            }
            seen += 1;
            body.push(columns.line(&r.row, mark_in(section, r)));
        }
    }
    let foot = boxes(ambient_lines(app, &report, at), max);
    (head, body, Some(cursor..cursor + 1), foot)
}

/// Who enforces what on this pod.
fn enforcers(report: &AmbientReport, version: Option<&str>, say: &mut dyn FnMut(Line<'static>)) {
    let mut waypoints: Vec<&Ref> = report
        .sections
        .iter()
        .filter_map(|s| match &s.way {
            Way::Waypoint { id, .. } => Some(id),
            Way::Direct | Way::Serves(_) => None,
        })
        .collect();
    waypoints.dedup();
    let unread = report
        .unusable
        .iter()
        .any(|(_, why)| *why == Unusable::Unread);
    let mut text = match version {
        Some(version) => format!("ztunnel {version} enforces L4"),
        None => "ztunnel enforces L4".to_string(),
    };
    if !waypoints.is_empty() {
        let names: Vec<String> = waypoints
            .iter()
            .map(|(ns, n)| format!("{ns}/{n}"))
            .collect();
        text += &format!(" · waypoint {} enforces HTTP", names.join(", "));
    } else if !unread {
        text += " · no waypoint: only L4 is enforced";
    }
    say(hint(text));
    if unread {
        say(warning(
            "unable to tell whether there is a waypoint: its policies may refuse more".to_string(),
        ));
    }
    for ((ns, name), why) in &report.unusable {
        let why = match why {
            Unusable::Unread => continue,
            Unusable::Missing => "it does not exist".to_string(),
            Unusable::NoAddress => "it has no address yet".to_string(),
            Unusable::NotAdmitted => "it does not admit this namespace".to_string(),
            Unusable::Traffic(t) => format!("it is for other traffic (waypoint-for: {t})"),
        };
        say(warning(format!(
            "waypoint {ns}/{name} is not in use: {why}"
        )));
    }
}

/// What the pod takes before any policy is looked at. HBONE has an identity
/// even where a PeerAuthentication turns mTLS off.
fn accepted(accepts: &Accepts, say: &mut dyn FnMut(Line<'static>)) {
    let by = accepts
        .policy
        .as_ref()
        .map_or(String::new(), |id| format!(" (PA/{id})"));
    say(hint(match accepts.mode {
        Mode::Strict => {
            format!("only mTLS is accepted{by}: callers outside the mesh are refused")
        }
        _ => format!(
            "mTLS and plaintext are accepted{by}: a caller outside the mesh has no identity"
        ),
    }));
    let strict = |mode: &Mode| *mode == Mode::Strict;
    for (port, mode) in &accepts.ports {
        if strict(mode) != strict(&accepts.mode) {
            let text = if strict(mode) {
                "only mTLS is accepted"
            } else {
                "mTLS and plaintext are accepted"
            };
            say(hint(format!("  except on port {port}: {text}")));
        }
    }
}

/// Policies that nobody enforces, and why.
fn without_effect(report: &AmbientReport) -> Vec<String> {
    let mut out = Vec::new();
    for section in &report.sections {
        for (id, why) in &section.applied.ignored {
            out.push(match why.as_str() {
                "dry-run" => format!("AP/{id} has no effect: it is a dry run"),
                "AUDIT" if section.way != Way::Direct => {
                    format!("AP/{id} only logs (AUDIT)")
                }
                action => format!("AP/{id} has no effect: ztunnel does not support {action}"),
            });
        }
    }
    for (id, why) in &report.unbound {
        out.push(format!("AP/{id} has no effect: {why}"));
    }
    let mut seen = std::collections::BTreeSet::new();
    out.retain(|line| seen.insert(line.clone()));
    out
}

fn way(section: &Section, home: &str) -> String {
    match &section.way {
        Way::Waypoint {
            id: (ns, name),
            service: Some((_, service)),
        } => format!("through waypoint {ns}/{name}, to Service {service}"),
        Way::Waypoint {
            id: (ns, name),
            service: None,
        } => format!("through waypoint {ns}/{name}, to the IP of the pod"),
        Way::Direct => "straight to the pod, by ztunnel".to_string(),
        Way::Serves(all) => {
            let name = |s: &Served| format!("{} {}", s.kind, short_resource(&s.id, home));
            let some: Vec<String> = all.iter().take(3).map(name).collect();
            let more = match all.len() - some.len() {
                0 => String::new(),
                n => format!(" and {n} others"),
            };
            format!("to {}{more}", some.join(", "))
        }
    }
}

fn capitalized(text: &str) -> String {
    let (first, rest) = text.split_at(1);
    first.to_uppercase() + rest
}

fn noted_mark(r: &NotedRow) -> (&'static str, Color) {
    match &r.note {
        Some(Note::Dropped(_) | Note::NoEffect(_)) => (NO_EFFECT, theme::GRAY),
        Some(Note::Unknown(_)) => ("?", theme::YELLOW),
        Some(Note::Wider(_) | Note::Open(_) | Note::Partial(_)) | None => mark(&r.row),
    }
}

/// Whether what goes this way stops at ztunnel, whatever the waypoint says.
fn shut(section: &Section) -> bool {
    section.waypoint_gets_in == Some(Verdict::Denied)
}

fn mark_in(section: &Section, r: &NotedRow) -> (&'static str, Color) {
    match r.row.effect {
        Effect::Allow | Effect::Ask if shut(section) => ("✗", theme::RED),
        _ => noted_mark(r),
    }
}

/// What the box says about row `at`, counting through the sections.
pub(super) fn ambient_lines(app: &App, report: &AmbientReport, at: usize) -> Lines {
    let total: usize = report.sections.iter().map(|s| s.applied.rows.len()).sum();
    let mut at = at.min(total.saturating_sub(1));
    for section in &report.sections {
        let rows = &section.applied.rows;
        let Some(r) = rows.get(at) else {
            at -= rows.len();
            continue;
        };
        // Rules known to have no effect say nothing about the others.
        let dead = |r: &NotedRow| matches!(r.note, Some(Note::Dropped(_) | Note::NoEffect(_)));
        let counts = |(i, r): &(usize, &NotedRow)| *i == at || !dead(r);
        let before = rows[..at].iter().filter(|r| !dead(r)).count();
        let live = rows.iter().enumerate().filter(counts);
        let plain = Report {
            rows: live.map(|(_, r)| r.row.clone()).collect(),
            allow: section.applied.allow.clone(),
            ..Default::default()
        };
        let mut lines = access_lines(app, &plain, before);
        let (_, color) = mark_in(section, r);
        if let Some(note) = &r.note {
            lines[1] = Line::from(fg(explained(note), color));
        } else if shut(section) && r.row.effect != Effect::Deny && r.row.blocked.is_none() {
            let text = "allowed by the waypoint, and then refused by ztunnel";
            lines[1] = Line::from(fg(text, color));
        } else if section.way != Way::Direct && r.row.rule.is_none() && plain.allow.is_empty() {
            let text = "allowed: no ALLOW policy is attached to the waypoint or the Service";
            lines[1] = Line::from(fg(text, color));
        }
        lines.insert(
            2,
            Line::from(vec![
                fg(cell("way", 9), theme::GRAY),
                Span::raw(way(section, home_namespace(app))),
            ]),
        );
        return lines;
    }
    Vec::new()
}

fn explained(note: &Note) -> String {
    let http = |lost: &[String]| {
        let (domains, others): (Vec<&str>, Vec<&str>) = lost
            .iter()
            .map(String::as_str)
            .partition(|l| is_trust_domain(l));
        let mut why = Vec::new();
        if !domains.is_empty() {
            why.push(format!(
                "ztunnel does not get {} from this version of istiod, or not with these values",
                domains.join(", ")
            ));
        }
        if !others.is_empty() {
            why.push(format!(
                "ztunnel does not read HTTP ({})",
                others.join(", ")
            ));
        }
        why.join(", and ")
    };
    match note {
        Note::Dropped(lost) => format!(
            "{}: this ALLOW is dropped, and what it lists is refused",
            http(lost)
        ),
        Note::NoEffect(lost) => format!("{}: this DENY has no effect", http(lost)),
        Note::Wider(lost) => format!("refuses more than it says: {}", http(lost)),
        Note::Open(lost) => format!("lets in more than it says: {}", http(lost)),
        Note::Partial(lost) => format!(
            "{}: only the part of this rule shown here is enforced",
            http(lost)
        ),
        Note::Unknown(lost) if lost.iter().any(|l| is_trust_domain(l)) => format!(
            "depends on the version of istiod, which is not known: older ones do not send {} to \
             ztunnel",
            lost.join(", ")
        ),
        Note::Unknown(_) => "depends on the version of ztunnel, which is not known: no effect, or \
                             refuses all it covers"
            .to_string(),
    }
}
