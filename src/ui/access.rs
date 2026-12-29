//! Access tab: who can call the open workload.

use super::detail::home_namespace;
use super::routes::share_columns;
use super::text::{
    Lines, TableView, bold, cell, dashed_box, error_line, fg, heading, hint, truncate, width,
    wrap_line,
};
use super::theme;
use crate::app::App;
use crate::mesh::access::{Blocked, Caller, Effect, Report, Row};
use crate::mesh::mtls::{Accepts, Mode};
use ratatui::style::Color;
use ratatui::text::{Line, Span};
use std::collections::BTreeSet;

pub(super) fn access_view(app: &App, max: usize) -> TableView {
    let only = |line: Line<'static>| (wrap_line(line, max), Vec::new(), None, Vec::new());
    let Some(w) = app.pod() else {
        return (Vec::new(), Vec::new(), None, Vec::new());
    };
    if !app.as_peer(w).in_mesh {
        let text =
            "  no sidecar: policies are not enforced, and anyone who reaches this pod can call it";
        return only(Line::from(vec![
            bold("○ NOT ENFORCED", theme::YELLOW),
            Span::raw(text),
        ]));
    }
    if let Some(e) = app.authz.error() {
        return only(error_line(e));
    }
    let Some((report, accepts)) = app.access_report() else {
        return only(hint(
            "reading AuthorizationPolicies and PeerAuthentications…",
        ));
    };
    let mut head = Vec::new();
    let mut say = |line: Line<'static>| head.extend(wrap_line(line, max));
    accepted(&accepts, &mut say);
    let missing = [
        &app.authz.value().and_then(|(_, missing)| missing.clone()),
        &app.peer_auth
            .value()
            .and_then(|(_, missing)| missing.clone()),
    ];
    for m in missing.into_iter().flatten() {
        say(warning(format!("incomplete result: {m}")));
    }
    // They matter to pods behind one, and to the gateways themselves.
    if report.attached > 0 && !w.has_sidecar {
        say(warning(format!(
            "{} policies attached to a gateway or waypoint are not considered here",
            report.attached
        )));
    }
    if report.rows.is_empty() {
        return (
            head,
            vec![hint("no rule matches the filter")],
            None,
            Vec::new(),
        );
    }

    let at = app
        .open
        .as_ref()
        .map_or(0, |open| open.access_cursor)
        .min(report.rows.len() - 1);
    let gap = if max < 60 { " " } else { "  " };
    let home = home_namespace(app);
    let any = |r: &Row| r.what.clone().unwrap_or_else(|| "any request".to_string());
    let policy = |r: &Row| {
        r.rule.as_ref().map_or(String::new(), |(id, _)| {
            format!(
                "AP/{}",
                id.strip_prefix(home)
                    .and_then(|n| n.strip_prefix('/'))
                    .unwrap_or(id)
            )
        })
    };
    let widest = |f: &dyn Fn(&Row) -> String, title: &str| {
        report
            .rows
            .iter()
            .map(|r| width(&f(r)))
            .max()
            .unwrap_or(0)
            .max(width(title))
    };
    // Short of room, the box has the rest.
    let policies = if max < 60 {
        0
    } else {
        widest(&policy, "POLICY")
    };
    let free = max.saturating_sub(2 + gap.len() + if policies > 0 { gap.len() } else { 0 });
    let what = widest(&any, "REQUEST");
    // The caller is what matters most: the others give way first.
    let from =
        widest(&|r| r.from.clone(), "FROM").min(free - what.min(free / 4) - policies.min(free / 4));
    let [what, policies] = share_columns([what, policies], free - from);
    let last = if policies > 0 {
        format!("{gap}POLICY")
    } else {
        String::new()
    };
    head.push(heading(format!(
        "  {}{gap}{}{last}",
        cell("FROM", from),
        cell("REQUEST", what)
    )));
    let body = report
        .rows
        .iter()
        .map(|r| {
            let (mark, color) = mark(r);
            let text = if r.blocked.is_some() {
                theme::GRAY
            } else {
                theme::TEXT
            };
            Line::from(vec![
                bold(format!("{mark} "), color),
                fg(cell(&r.from, from), text),
                fg(format!("{gap}{}", cell(&any(r), what)), theme::GRAY),
                fg(
                    if policies > 0 {
                        format!("{gap}{}", truncate(&policy(r), policies))
                    } else {
                        String::new()
                    },
                    theme::PURPLE,
                ),
            ])
        })
        .collect();
    let full = access_lines(app, &report, at);
    // Short of room, what the table does not say: the verdict and the policy.
    let is_policy = |l: &&Line| {
        l.spans
            .first()
            .is_some_and(|s| s.content.starts_with("policy"))
    };
    let short: Lines = full
        .iter()
        .skip(1)
        .take(1)
        .chain(full.iter().filter(is_policy))
        .cloned()
        .collect();
    let foot = vec![dashed_box(full, max), dashed_box(short, max)];
    (head, body, Some(at..at + 1), foot)
}

fn warning(text: String) -> Line<'static> {
    Line::from(fg(format!("▲ {text}"), theme::YELLOW))
}

/// What the pod takes before any policy is looked at.
fn accepted(accepts: &Accepts, say: &mut dyn FnMut(Line<'static>)) {
    let by = accepts
        .policy
        .as_ref()
        .map_or(String::new(), |id| format!(" (PA/{id})"));
    match accepts.mode {
        Mode::Strict => say(hint(format!(
            "only mTLS is accepted{by}: callers without a sidecar are refused"
        ))),
        Mode::Permissive => {
            say(hint(format!(
                "mTLS and plaintext are accepted{by}: a caller without a sidecar has no identity"
            )));
        }
        Mode::Disable => {
            say(warning(format!(
                "mTLS is off{by}: callers have no identity, so rules that name them match nobody"
            )));
        }
    }
    for (port, mode) in &accepts.ports {
        let text = match mode {
            Mode::Strict => "only mTLS is accepted",
            Mode::Permissive => "mTLS and plaintext are accepted",
            Mode::Disable => "mTLS is off, and callers have no identity",
        };
        say(hint(format!("  except on port {port}: {text}")));
    }
}

fn mark(r: &Row) -> (&'static str, Color) {
    match (r.effect, &r.blocked) {
        // A DENY that matches nobody keeps nobody out.
        (Effect::Deny, Some(_)) => ("○", theme::GRAY),
        (_, Some(_)) | (Effect::Deny, None) => ("✗", theme::RED),
        (Effect::Ask, None) => ("?", theme::YELLOW),
        (Effect::Allow, None) => ("✓", theme::GREEN),
    }
}

/// What the box says about a row.
pub(super) fn access_lines(app: &App, report: &Report, at: usize) -> Lines {
    let Some(r) = report.rows.get(at) else {
        return Vec::new();
    };
    let (_, color) = mark(r);
    let verdict = match (r.effect, &r.blocked) {
        (_, Some(Blocked::NoIdentity)) => {
            "matches nobody: without mTLS, callers have no identity".to_string()
        }
        (_, Some(Blocked::By(id))) => format!("refused: AP/{id} denies it, and DENY always wins"),
        (Effect::Deny, None) if r.rule.is_none() => "refused: no ALLOW rule matches".to_string(),
        (Effect::Deny, None) => "refused, whatever the ALLOW policies say".to_string(),
        (Effect::Ask, None) => {
            "an external authorizer decides (CUSTOM); the other policies still apply".to_string()
        }
        (Effect::Allow, None) if r.rule.is_none() => {
            "allowed: no ALLOW policy applies to this pod".to_string()
        }
        (Effect::Allow, None)
            if report
                .rows
                .iter()
                .any(|d| d.effect == Effect::Deny && d.rule.is_some()) =>
        {
            "allowed, unless one of the DENY rules above matches".to_string()
        }
        (Effect::Allow, None) => "allowed".to_string(),
    };
    let mut text = vec![
        Line::from(bold(r.from.clone(), theme::YELLOW)),
        Line::from(fg(verdict, color)),
    ];
    let mut fact = |label: &str, value: Span<'static>| {
        text.push(Line::from(vec![fg(cell(label, 9), theme::GRAY), value]));
    };
    if let Some((id, rule)) = &r.rule {
        fact(
            "request",
            Span::raw(r.what.clone().unwrap_or_else(|| "any".to_string())),
        );
        fact("source", Span::raw(r.source.clone()));
        fact("policy", fg(format!("AP/{id} rule {rule}"), theme::PURPLE));
    } else if !report.allow.is_empty() {
        let names: Vec<String> = report.allow.iter().map(|id| format!("AP/{id}")).collect();
        fact(
            "because",
            Span::raw("with an ALLOW policy on the pod, only what it lists gets in"),
        );
        fact("policies", fg(names.join(", "), theme::PURPLE));
    }
    if r.rule.is_none() && !report.audit.is_empty() {
        fact(
            "audit",
            Span::raw(format!("{} (only logs)", report.audit.join(", "))),
        );
    }
    if let Some(who) = who(app, &r.caller) {
        fact("here", fg(who, theme::GRAY));
    }
    text
}

/// What this cluster has for a caller, when that is known.
fn who(app: &App, caller: &Caller) -> Option<String> {
    let exists =
        |ns: &str| app.namespaces.is_empty() || app.namespaces.iter().any(|n| n.name == ns);
    match caller {
        Caller::Namespace(ns) | Caller::Workload { namespace: ns, .. } if !exists(ns) => {
            Some(format!("no namespace {ns} in this cluster"))
        }
        Caller::Workload { namespace, account } => {
            let pods = app.ns_workloads();
            // Only the pods of one namespace are loaded.
            if !app.workloads_loaded || !pods.iter().any(|w| w.namespace == *namespace) {
                return None;
            }
            let used: BTreeSet<String> = pods
                .iter()
                .filter(|w| w.service_account == *account)
                .map(|w| w.owner().to_string())
                .collect();
            Some(match used.len() {
                0 => "no pod uses this service account now".to_string(),
                _ => format!(
                    "used by {}",
                    used.into_iter().collect::<Vec<_>>().join(", ")
                ),
            })
        }
        _ => None,
    }
}
