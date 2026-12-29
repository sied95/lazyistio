//! Gathers what [`crate::mesh::inbound`] needs: who sends traffic to a pod.

use super::pods::{PodInfo, pod_facts, pods_anywhere, proxy_container_image};
use super::proxy::fetch_route_dump;
use super::resources::{get_networking, list_kind, to_map};
use crate::mesh::gateway;
use crate::mesh::inbound::{self, EastWest, Entry, GatewayEntry, GatewayRoutes, Inbound};
use anyhow::Result;
use k8s_openapi::api::core::v1::Service;
use kube::Client;
use kube::api::{Api, ListParams};
use std::collections::BTreeMap;
use std::time::Duration;

/// Find out how traffic reaches a workload: see [`inbound`]. VirtualServices
/// are looked for in `places`.
pub async fn fetch_inbound(
    client: Client,
    workload: PodInfo,
    places: Vec<String>,
    admin_port: u16,
) -> Inbound {
    let ns = workload.namespace.as_str();
    let mut out = Inbound::default();
    let services: Api<Service> = Api::namespaced(client.clone(), ns);
    let (services, lists, gateways_near) = tokio::join!(
        async { services.list(&ListParams::default()).await },
        futures::future::join_all(places.iter().map(|place| {
            list_kind(
                &client,
                place,
                "networking.istio.io",
                "VirtualService",
                "virtualservices",
            )
        })),
        // East-west gateways are not named in any VirtualService.
        futures::future::join_all(places.iter().map(|place| {
            list_kind(&client, place, "networking.istio.io", "Gateway", "gateways")
        })),
    );
    match services {
        Ok(list) => {
            let selectors: Vec<_> = list
                .items
                .into_iter()
                .map(|s| {
                    (
                        s.metadata.name.unwrap_or_default(),
                        to_map(s.spec.and_then(|s| s.selector)),
                    )
                })
                .collect();
            out.services = inbound::services_of(&selectors, &workload.labels);
        }
        Err(e) => out.problems.push(format!("Services in {ns}: {e}")),
    }
    let mut found: Vec<serde_json::Value> = Vec::new();
    for (place, list) in places.iter().zip(lists) {
        match list {
            Ok(items) => found.extend(items),
            Err(e) => out
                .problems
                .push(format!("VirtualServices in {place}: {e}")),
        }
    }
    found.retain(|vs| inbound::routes_to(vs, ns, &out.services));

    // VirtualServices often share a gateway: read each gateway once.
    let mut wanted: Vec<inbound::Ref> = found
        .iter()
        .flat_map(|vs| inbound::gateways_of(vs).1)
        .collect();
    wanted.sort();
    wanted.dedup();
    let manifests = futures::future::join_all(wanted.iter().map(|g| get_gateway(&client, g))).await;
    for (place, list) in places.iter().zip(gateways_near) {
        match list {
            Ok(items) => out
                .east_west
                .extend(items.iter().filter_map(EastWest::from_manifest)),
            Err(kube::Error::Api(e)) if e.code == 404 => {}
            Err(e) => out.problems.push(format!("Gateways in {place}: {e}")),
        }
    }
    out.east_west.extend(
        manifests
            .iter()
            .flatten()
            .filter_map(EastWest::from_manifest),
    );
    out.east_west.sort_by(|a, b| a.gateway.cmp(&b.gateway));
    out.east_west.dedup_by(|a, b| a.gateway == b.gateway);
    let servers: BTreeMap<inbound::Ref, _> = wanted
        .iter()
        .zip(&manifests)
        .filter_map(|(id, m)| Some((id.clone(), gateway::servers_of(m.as_ref().ok()?))))
        .collect();
    let east_west = &out.east_west;
    let read = wanted.iter().zip(manifests).map(async |(id, manifest)| {
        let manifest = manifest?;
        // Nothing to read there: it has no routes.
        if east_west.iter().any(|e| e.only && e.gateway == *id) {
            return Err("east-west gateway".to_string());
        }
        read_gateway(&client, &id.0, manifest, admin_port).await
    });
    let gateways: BTreeMap<&inbound::Ref, _> = wanted
        .iter()
        .zip(futures::future::join_all(read).await)
        .collect();

    for vs in &found {
        let text = |key: &str| vs["metadata"][key].as_str().unwrap_or_default().to_string();
        let virtual_service = (text("namespace"), text("name"));
        let (mesh, names) = inbound::gateways_of(vs);
        out.entries.push(Entry {
            hosts: vs["spec"]["hosts"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|h| h.as_str().map(String::from))
                .collect(),
            mesh,
            http: vs["spec"]["http"].is_array(),
            tls: inbound::tls_rows(vs),
            gateways: names
                .into_iter()
                .map(|gateway| GatewayEntry {
                    routes: gateways[&gateway]
                        .clone()
                        .map(|(pod, rows)| (pod, inbound::rows_from(&rows, &virtual_service))),
                    gateway,
                })
                .collect(),
            virtual_service,
        });
    }
    out.gateway_routes = gateways
        .into_iter()
        .filter_map(|(gateway, read)| {
            let (pod, routes) = read.ok()?;
            let servers = servers.get(gateway).cloned().unwrap_or_default();
            Some(GatewayRoutes {
                gateway: gateway.clone(),
                pod,
                routes,
                servers,
            })
        })
        .collect();
    out
}

/// A label query out of a selector.
pub(super) fn pod_labels(selector: &serde_json::Map<String, serde_json::Value>) -> String {
    let pairs: Vec<String> = selector
        .iter()
        .map(|(k, v)| format!("{k}={}", v.as_str().unwrap_or_default()))
        .collect();
    pairs.join(",")
}

async fn get_gateway(
    client: &Client,
    (ns, name): &inbound::Ref,
) -> Result<serde_json::Value, String> {
    get_networking(client.clone(), ns, "Gateway", "gateways", name)
        .await?
        .ok_or_else(|| "Gateway not found".to_string())
}

/// Routes of one of the pods behind a Gateway of `ns`, and which pod that is.
async fn read_gateway(
    client: &Client,
    ns: &str,
    gateway: serde_json::Value,
    admin_port: u16,
) -> Result<(inbound::Ref, Vec<crate::mesh::envoy::RouteRow>), String> {
    let selector = gateway["spec"]["selector"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    if selector.is_empty() {
        return Err("Gateway has no selector".to_string());
    }
    let labels = pod_labels(&selector);
    let pods = pods_anywhere(client, &labels, ns).await?;
    let pod = pods
        .into_iter()
        .filter(|p| {
            p.spec
                .as_ref()
                .is_some_and(|s| proxy_container_image(s).is_some())
        })
        .filter_map(|p| {
            let ns = p.metadata.namespace.clone().unwrap_or_default();
            Some((ns, pod_facts(p)?))
        })
        .find(|(_, p)| p.ready)
        .map(|(ns, p)| (ns, p.name))
        .ok_or_else(|| format!("no ready pod with {labels}"))?;
    let dump = fetch_route_dump(client.clone(), &pod.0, &pod.1, admin_port);
    let dump = match tokio::time::timeout(Duration::from_secs(30), dump).await {
        Ok(result) => {
            result.map_err(|e| format!("unable to read configuration of {}: {e:#}", pod.1))?
        }
        Err(_) => return Err(format!("Envoy on {} did not respond within 30s", pod.1)),
    };
    let rows = crate::mesh::envoy::route_rows(&dump);
    Ok((pod, rows))
}
