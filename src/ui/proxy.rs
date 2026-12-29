//! Clusters and Endpoints tabs.

use super::detail::{config_dump_pending, home_namespace};
use super::text::{cell, fg, heading, hint, truncate, width};
use super::theme;
use crate::app::{App, Remote};
use crate::mesh::envoy;
use ratatui::text::{Line, Span};

pub(super) fn clusters_body(app: &App, max: usize) -> Vec<Line<'static>> {
    let Some(view) = app.envoy.value() else {
        return config_dump_pending(app);
    };
    let home = home_namespace(app);
    let mut clusters: Vec<_> = view.clusters.iter().collect();
    clusters.sort_by_cached_key(|c| envoy::short_cluster(&c.name, home));
    if clusters.is_empty() {
        return vec![hint("no clusters in the Envoy configuration")];
    }
    let (kind_width, lb_width) = (13, 14);
    let name_width = max.saturating_sub(kind_width + lb_width + 2).max(16);
    let mut text = vec![heading(format!(
        "{} {} {}",
        cell("CLUSTER", name_width),
        cell("TYPE", kind_width),
        cell("LB POLICY", lb_width),
    ))];
    for c in clusters {
        text.push(Line::from(vec![
            Span::raw(cell(&envoy::short_cluster(&c.name, home), name_width)),
            fg(format!(" {}", cell(&c.kind, kind_width)), theme::GRAY),
            fg(format!(" {}", cell(&c.lb_policy, lb_width)), theme::GRAY),
        ]));
    }
    text
}

pub(super) fn endpoints_body(app: &App, max: usize) -> Vec<Line<'static>> {
    let Some(view) = app.envoy.value() else {
        return config_dump_pending(app);
    };
    let home = home_namespace(app);
    let endpoints = &view.endpoints;
    if endpoints.is_empty() {
        return vec![hint("no endpoints in the Envoy configuration")];
    }
    let (addr_width, health_width) = (21, 11);
    let name_width = max.saturating_sub(addr_width + health_width + 2).max(12);
    let mut text = Vec::new();
    if endpoints
        .iter()
        .any(|e| app.is_remote(e) == Some(Remote::Gateway))
    {
        text.push(hint(
            "⇄ gateway of another cluster: it stands for the pods there, whose health is not shown",
        ));
    }
    text.push(heading(format!(
        "{} {} {}",
        cell("ENDPOINT", addr_width),
        cell("HEALTH", health_width),
        cell("CLUSTER", name_width),
    )));
    for e in endpoints {
        let (mark, color) = match e.health.as_str() {
            "HEALTHY" => ("●", theme::GREEN),
            "UNHEALTHY" | "TIMEOUT" => ("✗", theme::RED),
            "DRAINING" | "DEGRADED" => ("▲", theme::YELLOW),
            _ => ("○", theme::GRAY),
        };
        // Pipes and internal listeners have no IP:port.
        let address = match e.address.as_str() {
            "" => "-".to_string(),
            ip => format!("{ip}:{}", e.port),
        };
        let name = envoy::short_cluster(&e.cluster, home);
        let place = match (app.is_remote(e), &e.origin) {
            (None, _) => String::new(),
            (Some(remote), origin) => {
                let mark = if remote == Remote::Gateway {
                    "⇄"
                } else {
                    "·"
                };
                let name = origin.as_deref().map(|o| app.short_cluster_name(o));
                format!("  {mark} {}", name.as_deref().unwrap_or("other cluster"))
            }
        };
        let room = name_width.saturating_sub(width(&place));
        text.push(Line::from(vec![
            Span::raw(cell(&address, addr_width)),
            fg(
                format!(" {}", cell(&format!("{mark} {}", e.health), health_width)),
                color,
            ),
            Span::raw(format!(" {}", truncate(&name, room))),
            fg(place, theme::BLUE),
        ]));
    }
    text
}
