//! Gathers what [`crate::mesh::inbound`] needs: who sends traffic to a pod.

use super::ambient::gather_ambient;
use super::pods::{GATEWAY_NAME, WorkloadInfo, pod_facts, pods_anywhere, proxy_container_image};
use super::proxy::{fetch_config_dump, fetch_route_dump, fetch_waypoint_routes};
use super::resources::{GATEWAY_API, get_in_group, get_networking, list_kind, to_map};
use crate::mesh::ambient;
use crate::mesh::envoy::{EnvoyView, Source};
use crate::mesh::gateway;
use crate::mesh::inbound::{
    self, ByAmbient, EastWest, Entry, GatewayEntry, GatewayRoutes, Inbound,
};
use anyhow::{Context, Result, anyhow};
use k8s_openapi::api::core::v1::{Pod, Service};
use kube::Client;
use kube::api::{Api, ListParams};
use std::collections::BTreeMap;
use std::time::Duration;

/// Find out how traffic reaches a workload: see [`inbound`]. VirtualServices
/// and routes are looked for in `places`. `ambient` has the namespace of istiod
/// and the root one, for a pod in that mode.
pub async fn fetch_inbound(
    client: Client,
    workload: WorkloadInfo,
    places: Vec<String>,
    admin_port: u16,
    ambient: Option<(String, String)>,
) -> Inbound {
    let ns = workload.namespace.as_str();
    let mut out = Inbound::default();
    let services: Api<Service> = Api::namespaced(client.clone(), ns);
    let (services, lists, gateways_near, routes) = tokio::join!(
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
        futures::future::join_all(places.iter().flat_map(|place| {
            [("HTTPRoute", "httproutes"), ("GRPCRoute", "grpcroutes")]
                .map(|(kind, plural)| list_kind(&client, place, GATEWAY_API, kind, plural))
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

    let mut api_routes: Vec<serde_json::Value> = Vec::new();
    for list in routes {
        match list {
            Ok(items) => api_routes.extend(items),
            Err(kube::Error::Api(e)) if e.code == 404 => {}
            Err(e) => out.problems.push(format!("HTTPRoutes and GRPCRoutes: {e}")),
        }
    }
    api_routes.retain(|r| inbound::route_leads_to(r, ns, &out.services));

    // VirtualServices often share a gateway: read each gateway once.
    let mut wanted: Vec<GatewayId> = found
        .iter()
        .flat_map(|vs| inbound::gateways_of(vs).1)
        .map(|id| (GatewayApi::Istio, id))
        .collect();
    let of_routes = api_routes.iter().flat_map(|r| inbound::parents_of(r).1);
    wanted.extend(of_routes.map(|id| (GatewayApi::Kubernetes, id)));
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
    let servers: BTreeMap<GatewayId, _> = wanted
        .iter()
        .zip(&manifests)
        .filter_map(|(id, m)| {
            let m = m.as_ref().ok()?;
            let servers = match id.0 {
                GatewayApi::Istio => gateway::servers_of(m),
                GatewayApi::Kubernetes => gateway::listeners_of(m),
            };
            Some((id.clone(), servers))
        })
        .collect();
    let east_west = &out.east_west;
    let read = wanted
        .iter()
        .zip(manifests)
        .map(async |((api, id), manifest)| {
            let manifest = manifest?;
            if *api == GatewayApi::Kubernetes {
                return read_pods(&client, id, admin_port, false).await;
            }
            // Nothing to read there: it has no routes.
            if east_west.iter().any(|e| e.only && e.gateway == *id) {
                return Err("east-west gateway".to_string());
            }
            read_gateway(&client, &id.0, manifest, admin_port).await
        });
    let gateways: BTreeMap<&GatewayId, _> = wanted
        .iter()
        .zip(futures::future::join_all(read).await)
        .collect();

    for vs in &found {
        let text = |key: &str| vs["metadata"][key].as_str().unwrap_or_default().to_string();
        let source = Source::virtual_service((text("namespace"), text("name")));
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
                    routes: gateways[&(GatewayApi::Istio, gateway.clone())]
                        .clone()
                        .map(|(pod, rows)| (pod, inbound::rows_from(&rows, &source))),
                    gateway,
                })
                .collect(),
            source,
        });
    }
    for r in &api_routes {
        let text = |key: &str| r["metadata"][key].as_str().unwrap_or_default().to_string();
        let source = Source::http_route((text("namespace"), text("name")));
        let (services, names) = inbound::parents_of(r);
        let hosts = r["spec"]["hostnames"].as_array().into_iter().flatten();
        let mut hosts: Vec<String> = hosts.filter_map(|h| h.as_str().map(String::from)).collect();
        // Attached to a Service, it takes the calls to it.
        hosts.extend(services.iter().map(|(ns, name)| format!("{name}.{ns}")));
        if hosts.is_empty() {
            hosts.push("*".to_string());
        }
        out.entries.push(Entry {
            hosts,
            mesh: !services.is_empty(),
            http: true,
            tls: Vec::new(),
            gateways: names
                .into_iter()
                .map(|gateway| GatewayEntry {
                    routes: gateways[&(GatewayApi::Kubernetes, gateway.clone())]
                        .clone()
                        .map(|(pod, rows)| (pod, inbound::rows_from(&rows, &source))),
                    gateway,
                })
                .collect(),
            source,
        });
    }
    out.gateway_routes = gateways
        .into_iter()
        .filter_map(|(gateway, read)| {
            let (pod, routes) = read.ok()?;
            let servers = servers.get(gateway).cloned().unwrap_or_default();
            Some(GatewayRoutes {
                gateway: gateway.1.clone(),
                pod,
                routes,
                servers,
            })
        })
        .collect();
    if let Some((istiod, root)) = ambient {
        let ev = gather_ambient(client.clone(), workload.clone(), istiod, root).await;
        out.problems.extend(ev.missing.iter().cloned());
        let ids = ambient::waypoints_of(&ev, ns);
        let read = ids
            .iter()
            .map(|id| read_pods(&client, id, admin_port, true));
        let read = futures::future::join_all(read).await;
        let waypoints = ids.iter().zip(read).map(|(id, routes)| GatewayEntry {
            gateway: id.clone(),
            routes: routes.map(|(pod, rows)| (pod, inbound::rows_for(rows, ns, &out.services))),
        });
        out.ambient = Some(ByAmbient {
            waypoints: waypoints.collect(),
        });
    }
    out
}

/// The API a Gateway belongs to: one of each can have the same name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum GatewayApi {
    Istio,
    Kubernetes,
}

type GatewayId = (GatewayApi, inbound::Ref);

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
    (api, (ns, name)): &GatewayId,
) -> Result<serde_json::Value, String> {
    let client = client.clone();
    let found = match api {
        GatewayApi::Istio => get_networking(client, ns, "Gateway", "gateways", name).await,
        GatewayApi::Kubernetes => {
            get_in_group(client, GATEWAY_API, ns, "Gateway", "gateways", name).await
        }
    };
    found?.ok_or_else(|| "Gateway not found".to_string())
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
    read_first(client, pods, &labels, admin_port, false).await
}

/// Pods of a Gateway of the Gateway API, or of a waypoint, and their label.
async fn deployed_for(
    client: &Client,
    (ns, name): &inbound::Ref,
) -> Result<(Vec<Pod>, String), String> {
    let labels = format!("{GATEWAY_NAME}={name}");
    let mut pods = pods_anywhere(client, &labels, ns).await?;
    pods.retain(|p| p.metadata.namespace.as_ref() == Some(ns));
    Ok((pods, labels))
}

/// The same of one of those.
async fn read_pods(
    client: &Client,
    id: &inbound::Ref,
    admin_port: u16,
    waypoint: bool,
) -> Result<(inbound::Ref, Vec<crate::mesh::envoy::RouteRow>), String> {
    let (pods, labels) = deployed_for(client, id).await?;
    read_first(client, pods, &labels, admin_port, waypoint).await
}

/// Routes of the first pod that is ready.
async fn read_first(
    client: &Client,
    pods: Vec<Pod>,
    labels: &str,
    admin_port: u16,
    waypoint: bool,
) -> Result<(inbound::Ref, Vec<crate::mesh::envoy::RouteRow>), String> {
    let pod = first_ready(pods, labels)?;
    let dump = async {
        let client = client.clone();
        if waypoint {
            fetch_waypoint_routes(client, &pod.0, &pod.1, admin_port).await
        } else {
            fetch_route_dump(client, &pod.0, &pod.1, admin_port).await
        }
    };
    let dump = match tokio::time::timeout(Duration::from_secs(30), dump).await {
        Ok(result) => {
            result.map_err(|e| format!("unable to read configuration of {}: {e:#}", pod.1))?
        }
        Err(_) => return Err(format!("Envoy on {} did not respond within 30s", pod.1)),
    };
    let rows = crate::mesh::envoy::route_rows(&dump);
    Ok((pod, rows))
}

/// All that the Envoy of a waypoint has, and which of its pods that is.
pub async fn fetch_waypoint(
    client: Client,
    id: inbound::Ref,
    admin_port: u16,
) -> Result<(inbound::Ref, EnvoyView)> {
    let found = deployed_for(&client, &id).await;
    let (pods, labels) = found.map_err(|e| anyhow!(e))?;
    let pod = first_ready(pods, &labels).map_err(|e| anyhow!(e))?;
    let dump = fetch_config_dump(client, &pod.0, &pod.1, admin_port);
    let dump = tokio::time::timeout(Duration::from_secs(30), dump)
        .await
        .with_context(|| format!("Envoy on {} did not respond within 30s", pod.1))??;
    Ok((pod, EnvoyView::new(&dump)))
}

fn first_ready(pods: Vec<Pod>, labels: &str) -> Result<inbound::Ref, String> {
    pods.into_iter()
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
        .ok_or_else(|| format!("no ready pod with {labels}"))
}
