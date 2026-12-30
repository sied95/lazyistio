//! The gateways of the cluster and what is behind them.

use super::inbound::pod_labels;
use super::pods::{GATEWAY_NAME, pod_facts, pods_anywhere};
use super::proxy::{fetch_listener_dump, fetch_route_dump};
use super::resources::list_kind_in;
use crate::mesh::envoy::{self, PathAction, PathRoute, RouteRow};
use crate::mesh::gateway::{self, Gateway, Scenario};
use crate::mesh::inbound::{Ref, TLS_ROUTE};
use anyhow::{Context, Result};
use k8s_openapi::api::core::v1::Pod;
use kube::Client;
use kube::api::{Api, ListParams};
use serde_json::Value;
use std::collections::BTreeMap;
use std::time::Duration;

/// Every gateway, of Istio's API and of the Gateway API, and what could not be
/// read. Without access to the whole cluster, only the ones in `places`.
pub async fn fetch_gateways(
    client: Client,
    places: Vec<String>,
) -> Result<(Vec<Gateway>, Vec<String>)> {
    const APIS: [&str; 2] = ["networking.istio.io", "gateway.networking.k8s.io"];
    let mut problems = Vec::new();
    let mut found: Vec<(Ref, Option<String>, Vec<gateway::Server>, Selector)> = Vec::new();
    let lists = APIS.map(|api| list_kind_in(&client, None, api, "Gateway", "gateways"));
    for (api, list) in APIS.iter().zip(futures::future::join_all(lists).await) {
        let manifests = match list {
            Ok(list) => list,
            // That API is not installed.
            Err(kube::Error::Api(e)) if e.code == 404 => continue,
            Err(kube::Error::Api(e)) if e.code == 403 => {
                problems.push(format!(
                    "{api} gateways of the whole cluster: not allowed, only {} shown",
                    places.join(", ")
                ));
                let near = places
                    .iter()
                    .map(|p| list_kind_in(&client, Some(p), api, "Gateway", "gateways"));
                futures::future::join_all(near)
                    .await
                    .into_iter()
                    .filter_map(Result::ok)
                    .flatten()
                    .collect()
            }
            Err(e) => {
                problems.push(format!("{api} gateways: {e}"));
                continue;
            }
        };
        found.extend(manifests.iter().map(|m| describe(m, *api == APIS[0])));
    }

    // Gateways often share pods: ask once for each selector.
    let mut selectors: Vec<Selector> = found.iter().map(|(.., s)| s.clone()).collect();
    selectors.sort();
    selectors.dedup();
    let pods = futures::future::join_all(selectors.iter().map(|s| pods_of(&client, s))).await;
    let pods: BTreeMap<Selector, _> = selectors.into_iter().zip(pods).collect();
    let mut out: Vec<Gateway> = found
        .into_iter()
        .map(|(id, class, servers, selector)| Gateway {
            id,
            class,
            servers,
            pods: pods[&selector].clone(),
        })
        .collect();
    out.sort_by(|a, b| a.id.cmp(&b.id));
    Ok((out, problems))
}

/// `(namespace, labels)`; the namespace when only that one counts.
type Selector = (Option<String>, String, String);

fn describe(m: &Value, istio: bool) -> (Ref, Option<String>, Vec<gateway::Server>, Selector) {
    let text = |key: &str| m["metadata"][key].as_str().unwrap_or_default().to_string();
    let id = (text("namespace"), text("name"));
    if istio {
        let labels = m["spec"]["selector"]
            .as_object()
            .map(pod_labels)
            .unwrap_or_default();
        let selector = (None, labels, id.0.clone());
        return (id, None, gateway::servers_of(m), selector);
    }
    // Istio labels the pods it deploys for them.
    let labels = format!("{GATEWAY_NAME}={}", id.1);
    let selector = (Some(id.0.clone()), labels, id.0.clone());
    let class = m["spec"]["gatewayClassName"]
        .as_str()
        .unwrap_or("?")
        .to_string();
    (id, Some(class), gateway::listeners_of(m), selector)
}

async fn pods_of(
    client: &Client,
    (only, labels, near): &Selector,
) -> Result<Vec<(Ref, bool)>, String> {
    if labels.is_empty() {
        return Err("it has no selector".to_string());
    }
    let pods = match only {
        None => pods_anywhere(client, labels, near).await?,
        Some(ns) => {
            let api: Api<Pod> = Api::namespaced(client.clone(), ns);
            let query = ListParams::default().labels(labels).match_any();
            let list = api.list(&query).await;
            list.map_err(|e| format!("unable to list pods with {labels}: {e}"))?
                .items
        }
    };
    let mut out: Vec<(Ref, bool)> = pods
        .into_iter()
        .filter_map(|p| {
            let ns = p.metadata.namespace.clone().unwrap_or_default();
            let facts = pod_facts(p)?;
            Some(((ns, facts.name), facts.ready))
        })
        .collect();
    out.sort();
    Ok(out)
}

/// What the Envoy of a gateway pod routes: HTTP, and TLS by server name when
/// the gateway has such a port.
pub async fn fetch_gateway_routes(
    client: Client,
    pod: Ref,
    gateway: Gateway,
    admin_port: u16,
) -> Result<Vec<RouteRow>> {
    let sni = gateway.servers.iter().any(|s| s.scenario == Scenario::Sni);
    let read = async {
        let routes = fetch_route_dump(client.clone(), &pod.0, &pod.1, admin_port).await?;
        let mut rows = envoy::route_rows(&routes);
        if sni {
            let listeners = fetch_listener_dump(client, &pod.0, &pod.1, admin_port).await?;
            rows.extend(tls_rows(&listeners));
        }
        anyhow::Ok(rows)
    };
    let rows = tokio::time::timeout(Duration::from_secs(30), read)
        .await
        .with_context(|| format!("Envoy on {} did not respond within 30s", pod.1))??;
    Ok(gateway::own_routes(rows, &gateway))
}

fn tls_rows(listeners: &Value) -> Vec<RouteRow> {
    let mut out = Vec::new();
    for route in envoy::parse_tls_routes(listeners) {
        // The names of `AUTO_PASSTHROUGH` are clusters, not hosts.
        for name in route.names.iter().filter(|n| !n.starts_with("outbound_")) {
            out.push(RouteRow {
                config: TLS_ROUTE.to_string(),
                listeners: Vec::new(),
                vhost: name.clone(),
                merged: 0,
                route: PathRoute {
                    match_: "TLS (SNI)".to_string(),
                    source: None,
                    action: PathAction::Forward(route.dests.clone()),
                },
                spec: Default::default(),
            });
        }
    }
    out
}
