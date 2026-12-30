//! How traffic gets to a workload (pure).
//!
//! A sidecar only knows where its own pod can call. Who sends traffic *to* the
//! pod is pieced together from the outside: the Services that select it, the
//! VirtualServices that route to them, the gateways those are bound to, and
//! the routes the gateway pods actually have.

use crate::mesh::envoy::{self, PathAction, PathDest, PathRoute, RouteRow, Source};
use crate::mesh::gateway::{self, Scenario};
use serde_json::{Map, Value};
use std::borrow::Cow;
use std::collections::BTreeMap;

/// `(namespace, name)`.
pub type Ref = (String, String);

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Inbound {
    /// Services that select the pod, in its namespace.
    pub services: Vec<String>,
    pub entries: Vec<Entry>,
    /// Everything the gateways above route, not only to this pod: another
    /// VirtualService may take a request first.
    pub gateway_routes: Vec<GatewayRoutes>,
    /// Gateways that let other networks of the mesh in.
    pub east_west: Vec<EastWest>,
    /// Only for a pod in ambient mode.
    pub ambient: Option<ByAmbient>,
    /// What could not be read; the picture is then incomplete.
    pub problems: Vec<String>,
}

/// How callers in ambient mode get to a pod.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ByAmbient {
    /// Each with the routes it has for the services of the pod.
    pub waypoints: Vec<GatewayEntry>,
}

/// A Gateway in `AUTO_PASSTHROUGH` mode (east-west): it passes the mTLS
/// connections of other networks on by SNI. It has no virtual hosts, reads no
/// VirtualService and applies no AuthorizationPolicy, and only pods with a
/// sidecar are behind it.
#[derive(Debug, Clone, PartialEq)]
pub struct EastWest {
    pub gateway: Ref,
    /// None of its ports does anything else.
    pub only: bool,
    /// Hosts it exposes, such as `*.local`.
    pub hosts: Vec<String>,
}

impl EastWest {
    /// `None` for other kinds of Gateway.
    pub fn from_manifest(gateway: &Value) -> Option<Self> {
        let servers = gateway::servers_of(gateway);
        let passes = |s: &&gateway::Server| s.scenario == Scenario::EastWest;
        servers.iter().find(passes)?;
        let text = |key: &str| {
            gateway["metadata"][key]
                .as_str()
                .unwrap_or_default()
                .to_string()
        };
        Some(Self {
            gateway: (text("namespace"), text("name")),
            only: servers.iter().all(|s| s.scenario == Scenario::EastWest),
            hosts: servers
                .iter()
                .filter(passes)
                .flat_map(|s| s.hosts.clone())
                .collect(),
        })
    }

    pub fn exposes(&self, fqdn: &str) -> bool {
        self.hosts.iter().any(|h| match h.strip_prefix('*') {
            Some(suffix) => fqdn.ends_with(suffix),
            None => h == fqdn,
        })
    }
}

/// One VirtualService, or route of the Gateway API, that leads to the services.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub source: Source,
    pub hosts: Vec<String>,
    /// Applies to calls from inside the mesh.
    pub mesh: bool,
    pub gateways: Vec<GatewayEntry>,
    /// Has HTTP rules. TLS and TCP ones are not in the route config.
    pub http: bool,
    /// The TLS ones.
    pub tls: Vec<RouteRow>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GatewayEntry {
    pub gateway: Ref,
    /// Pod whose config was read, and the routes it has from the
    /// VirtualService. `Err` tells how far the search got.
    pub routes: Result<(Ref, Vec<RouteRow>), String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GatewayRoutes {
    pub gateway: Ref,
    /// Pod whose config was read.
    pub pod: Ref,
    pub routes: Vec<RouteRow>,
    /// What the Gateway resource says it listens on.
    pub servers: Vec<gateway::Server>,
}

impl Inbound {
    /// How a gateway treats requests that take a route of this config.
    pub fn scenario(&self, gateway: &Ref, config: &str) -> Option<Scenario> {
        if config == TLS_ROUTE {
            return Some(Scenario::Sni);
        }
        let g = self.gateway_routes.iter().find(|g| g.gateway == *gateway)?;
        gateway::server_of(&g.servers, gateway, config).map(|s| s.scenario)
    }
}

/// Stands for the route config of `tls` rules, which have none.
pub const TLS_ROUTE: &str = "tls";

/// The `tls` rules of a VirtualService, one row per server name.
pub fn tls_rows(vs: &Value) -> Vec<RouteRow> {
    let text = |key: &str| vs["metadata"][key].as_str().unwrap_or_default().to_string();
    let id = (text("namespace"), text("name"));
    let mut out = Vec::new();
    for rule in vs["spec"]["tls"].as_array().into_iter().flatten() {
        for m in rule["match"].as_array().into_iter().flatten() {
            let port = m["port"].as_u64().unwrap_or(443);
            let routes = rule["route"].as_array().into_iter().flatten();
            let dests: Vec<PathDest> = routes
                .filter_map(|r| {
                    let to = &r["destination"];
                    let host = to["host"].as_str()?;
                    let host = if host.contains('.') {
                        host.to_string()
                    } else {
                        format!("{host}.{}.svc.cluster.local", id.0)
                    };
                    let port = to["port"]["number"].as_u64().unwrap_or(port);
                    Some(PathDest {
                        cluster: format!(
                            "outbound|{port}|{}|{host}",
                            to["subset"].as_str().unwrap_or("")
                        ),
                        weight: r["weight"].as_u64().unwrap_or(100) as u32,
                        endpoints: None,
                        destination_rule: None,
                    })
                })
                .collect();
            for name in m["sniHosts"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                out.push(RouteRow {
                    config: TLS_ROUTE.to_string(),
                    listeners: Vec::new(),
                    vhost: name.to_string(),
                    merged: 0,
                    route: PathRoute {
                        match_: "TLS (SNI)".to_string(),
                        source: Some(Source::virtual_service(id.clone())),
                        action: PathAction::Forward(dests.clone()),
                    },
                    spec: Default::default(),
                });
            }
        }
    }
    out
}

/// Names of the Services whose selector matches the pod labels.
pub fn services_of(
    services: &[(String, Map<String, Value>)],
    labels: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut out: Vec<String> = services
        .iter()
        .filter(|(_, selector)| {
            // A Service without selector has hand-made endpoints.
            !selector.is_empty()
                && selector
                    .iter()
                    .all(|(k, v)| labels.get(k).map(String::as_str) == v.as_str())
        })
        .map(|(name, _)| name.clone())
        .collect();
    out.sort();
    out
}

/// Whether `host`, as written in a resource of `from_ns`, is Service `name`
/// of `ns`.
fn is_service(host: &str, from_ns: &str, ns: &str, name: &str) -> bool {
    if host.contains('.') {
        let fqdn = format!("{name}.{ns}.svc.cluster.local");
        fqdn == host || fqdn.starts_with(&format!("{host}."))
    } else {
        host == name && from_ns == ns
    }
}

/// Whether a VirtualService sends traffic to one of the services of `ns`.
pub fn routes_to(vs: &Value, ns: &str, services: &[String]) -> bool {
    let from = vs["metadata"]["namespace"].as_str().unwrap_or("");
    ["http", "tls", "tcp"]
        .iter()
        .filter_map(|kind| vs["spec"][*kind].as_array())
        .flatten()
        .filter_map(|rule| rule["route"].as_array())
        .flatten()
        .filter_map(|d| d["destination"]["host"].as_str())
        .any(|host| services.iter().any(|s| is_service(host, from, ns, s)))
}

/// `(applies inside the mesh, gateways)` of a VirtualService.
pub fn gateways_of(vs: &Value) -> (bool, Vec<Ref>) {
    let ns = vs["metadata"]["namespace"].as_str().unwrap_or("");
    let names: Vec<&str> = vs["spec"]["gateways"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if names.is_empty() {
        // Without hosts it is a delegate: it works through its parent.
        let hosts = vs["spec"]["hosts"]
            .as_array()
            .is_some_and(|h| !h.is_empty());
        return (hosts, Vec::new());
    }
    let gateways = names
        .iter()
        .filter(|n| **n != "mesh")
        .map(|n| match n.split_once('/') {
            Some((ns, name)) => (ns.to_string(), name.to_string()),
            None => (ns.to_string(), n.to_string()),
        })
        .collect();
    (names.contains(&"mesh"), gateways)
}

/// Rows that come from a resource.
pub fn rows_from(rows: &[RouteRow], source: &Source) -> Vec<RouteRow> {
    rows.iter()
        .filter(|r| r.route.source.as_ref() == Some(source))
        .cloned()
        .collect()
}

/// Who sends a request that takes a route of the Routes tab.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Origin<'a> {
    /// The selected pod itself (Outbound).
    Own,
    /// A client outside the mesh, through a gateway and one of its pods.
    Gateway {
        gateway: &'a Ref,
        pod: Option<&'a Ref>,
    },
    /// A pod of another network, through an east-west gateway.
    EastWest { gateway: &'a Ref },
    /// Another pod with a sidecar.
    Mesh,
    /// Another pod in ambient mode, by the waypoint of the service.
    Waypoint { id: &'a Ref, pod: Option<&'a Ref> },
    /// The same without a waypoint: ztunnel picks a pod of the service.
    Ztunnel,
}

/// A row of the Routes tab, on either of its sides.
#[derive(Debug, Clone, PartialEq)]
pub struct TableRow<'a> {
    pub from: Origin<'a>,
    pub route: Cow<'a, RouteRow>,
    /// Why there is no route to show, when that is the case.
    pub problem: Option<String>,
}

/// The Inbound table: gateways first, then calls from inside the mesh. `own`
/// is what the sidecar of the pod knows; mesh rules are the same in every
/// sidecar.
pub fn table<'a>(found: &'a Inbound, own: &'a [RouteRow], ns: &str) -> Vec<TableRow<'a>> {
    let blank = |vhost: String, source: Option<Source>, action: PathAction| {
        Cow::Owned(RouteRow {
            config: String::new(),
            listeners: Vec::new(),
            vhost,
            merged: 0,
            route: PathRoute {
                match_: "/*".to_string(),
                source,
                action,
            },
            spec: Default::default(),
        })
    };
    let missing = |entry: &Entry, from, problem: &str| TableRow {
        from,
        route: blank(
            entry.hosts.join(", "),
            Some(entry.source.clone()),
            PathAction::Forward(Vec::new()),
        ),
        problem: Some(problem.to_string()),
    };

    let mut out = Vec::new();
    let mut gateways: Vec<(&Entry, &GatewayEntry)> = found
        .entries
        .iter()
        .flat_map(|e| e.gateways.iter().map(move |g| (e, g)))
        .collect();
    // The ones that work first: that is what the user came to see.
    let broken = |e: &Entry, g: &GatewayEntry| !matches!(&g.routes, Ok((_, rows)) if !rows.is_empty() || !e.tls.is_empty());
    gateways.sort_by_key(|(e, g)| (broken(e, g), &g.gateway));
    // VirtualServices do nothing on an east-west gateway.
    gateways.retain(|(_, g)| {
        !found
            .east_west
            .iter()
            .any(|e| e.only && e.gateway == g.gateway)
    });
    for (entry, g) in gateways {
        match &g.routes {
            Err(why) => {
                out.push(missing(
                    entry,
                    Origin::Gateway {
                        gateway: &g.gateway,
                        pod: None,
                    },
                    why,
                ));
            }
            Ok((pod, rows)) => {
                let from = Origin::Gateway {
                    gateway: &g.gateway,
                    pod: Some(pod),
                };
                let rows = if rows.is_empty() { &entry.tls } else { rows };
                if rows.is_empty() {
                    let why = if entry.http {
                        "gateway Envoy has no route from this resource"
                    } else {
                        "TCP rules are not shown here"
                    };
                    out.push(missing(entry, from, why));
                }
                out.extend(rows.iter().map(|r| TableRow {
                    from,
                    route: Cow::Owned(with_health(r, own)),
                    problem: None,
                }));
            }
        }
    }

    for e in &found.east_west {
        for name in &found.services {
            let fqdn = format!("{name}.{ns}.svc.cluster.local");
            if !e.exposes(&fqdn) {
                continue;
            }
            let mut known: Vec<(u32, Option<(usize, usize)>)> = own
                .iter()
                .flat_map(|r| envoy::destinations(&r.route))
                .filter_map(|d| Some((envoy::parse_cluster_name(&d.cluster)?, d.endpoints)))
                .filter(|(c, _)| c.fqdn == fqdn)
                .map(|(c, endpoints)| (c.port, endpoints.filter(|_| c.subset.is_none())))
                .collect();
            known.sort_by_key(|(port, endpoints)| (*port, endpoints.is_none()));
            known.dedup_by_key(|(port, _)| *port);
            let ports = if known.is_empty() {
                vec![(None, None)]
            } else {
                known
                    .into_iter()
                    .map(|(port, endpoints)| (Some(port), endpoints))
                    .collect()
            };
            for (port, endpoints) in ports {
                let vhost = port.map_or(fqdn.clone(), |p| format!("{fqdn}:{p}"));
                let dest = PathDest {
                    cluster: name.clone(),
                    weight: 100,
                    endpoints,
                    destination_rule: None,
                };
                out.push(TableRow {
                    from: Origin::EastWest {
                        gateway: &e.gateway,
                    },
                    route: blank(vhost, None, PathAction::Forward(vec![dest])),
                    problem: None,
                });
            }
        }
    }

    if let Some(ambient) = &found.ambient {
        by_ambient(found, ambient, ns, &mut out);
        return out;
    }

    let ours = |d: &PathDest| is_ours(&d.cluster, ns, &found.services);
    let mesh: Vec<&Entry> = found.entries.iter().filter(|e| e.mesh).collect();
    let from_mesh_vs = |r: &RouteRow| {
        let source = r.route.source.as_ref();
        source.is_some_and(|s| mesh.iter().any(|e| e.source == *s))
    };
    let before = out.len();
    out.extend(
        own.iter()
            .filter(|r| from_mesh_vs(r) || envoy::destinations(&r.route).iter().any(ours))
            .map(|r| TableRow {
                from: Origin::Mesh,
                route: Cow::Borrowed(r),
                problem: None,
            }),
    );
    for entry in &mesh {
        let known = own
            .iter()
            .any(|r| r.route.source.as_ref() == Some(&entry.source));
        if !known {
            out.push(missing(entry, Origin::Mesh, "host unknown to this sidecar"));
        }
    }
    if out.len() == before {
        out.extend(found.services.iter().map(|name| {
            let dest = PathDest {
                cluster: name.clone(),
                weight: 100,
                endpoints: None,
                destination_rule: None,
            };
            TableRow {
                from: Origin::Mesh,
                route: blank(name.clone(), None, PathAction::Forward(vec![dest])),
                problem: None,
            }
        }));
    }
    out
}

/// Calls from inside the mesh to a pod in ambient mode.
fn by_ambient<'a>(
    found: &'a Inbound,
    ambient: &'a ByAmbient,
    ns: &str,
    out: &mut Vec<TableRow<'a>>,
) {
    let plain = |from, vhost: &str, source, problem: Option<&str>| {
        let dest = PathDest {
            cluster: vhost.to_string(),
            weight: 100,
            endpoints: None,
            destination_rule: None,
        };
        let dests = if problem.is_none() {
            vec![dest]
        } else {
            vec![]
        };
        TableRow {
            from,
            route: Cow::Owned(RouteRow {
                config: String::new(),
                listeners: Vec::new(),
                vhost: vhost.to_string(),
                merged: 0,
                route: PathRoute {
                    match_: "/*".to_string(),
                    source,
                    action: PathAction::Forward(dests),
                },
                spec: Default::default(),
            }),
            problem: problem.map(String::from),
        }
    };
    let mut routed: Vec<&str> = Vec::new();
    for w in &ambient.waypoints {
        match &w.routes {
            Ok((pod, rows)) => {
                let from = Origin::Waypoint {
                    id: &w.gateway,
                    pod: Some(pod),
                };
                routed.extend(rows.iter().map(|r| r.vhost.as_str()));
                out.extend(rows.iter().map(|r| TableRow {
                    from,
                    route: Cow::Borrowed(r),
                    problem: None,
                }));
            }
            Err(why) => {
                let from = Origin::Waypoint {
                    id: &w.gateway,
                    pod: None,
                };
                out.push(plain(from, "", None, Some(why)));
            }
        }
    }
    let unread = ambient.waypoints.iter().any(|w| w.routes.is_err());
    for name in &found.services {
        let host = format!("{name}.{ns}.");
        if !unread && !routed.iter().any(|vhost| vhost.starts_with(&host)) {
            out.push(plain(Origin::Ztunnel, name, None, None));
        }
    }
    // Someone wrote them for calls that ztunnel does not route.
    let known = |e: &Entry| {
        let rows = ambient
            .waypoints
            .iter()
            .filter_map(|w| w.routes.as_ref().ok());
        let mut rows = rows.flat_map(|(_, rows)| rows);
        rows.any(|r| r.route.source.as_ref() == Some(&e.source))
    };
    for e in found
        .entries
        .iter()
        .filter(|e| e.mesh && !unread && !known(e))
    {
        let why = "no waypoint applies it: only callers with a sidecar do";
        let source = Some(e.source.clone());
        out.push(plain(
            Origin::Ztunnel,
            &e.hosts.join(", "),
            source,
            Some(why),
        ));
    }
}

/// Rows of a waypoint for calls to the services of a pod, or that end there.
pub fn rows_for(rows: Vec<RouteRow>, ns: &str, services: &[String]) -> Vec<RouteRow> {
    let ours = |r: &RouteRow| {
        let named = |s: &String| r.vhost.starts_with(&format!("{s}.{ns}."));
        let ends = |d: &PathDest| is_ours(&d.cluster, ns, services);
        services.iter().any(named) || envoy::destinations(&r.route).iter().any(ends)
    };
    rows.into_iter().filter(ours).collect()
}

/// Whether a route of the Gateway API sends traffic to a service of `ns`.
pub fn route_leads_to(route: &Value, ns: &str, services: &[String]) -> bool {
    let from = route["metadata"]["namespace"].as_str().unwrap_or("");
    let rules = route["spec"]["rules"].as_array().into_iter().flatten();
    let mut to = rules.flat_map(|r| r["backendRefs"].as_array().into_iter().flatten());
    to.any(|b| {
        b["kind"].as_str().unwrap_or("Service") == "Service"
            && b["namespace"].as_str().unwrap_or(from) == ns
            && b["name"]
                .as_str()
                .is_some_and(|n| services.iter().any(|s| s == n))
    })
}

/// `(Services it is attached to, Gateways)` of a route of the Gateway API.
pub fn parents_of(route: &Value) -> (Vec<Ref>, Vec<Ref>) {
    let from = route["metadata"]["namespace"].as_str().unwrap_or("");
    let (mut services, mut gateways) = (Vec::new(), Vec::new());
    for p in route["spec"]["parentRefs"].as_array().into_iter().flatten() {
        let Some(name) = p["name"].as_str() else {
            continue;
        };
        let id = (
            p["namespace"].as_str().unwrap_or(from).to_string(),
            name.to_string(),
        );
        let out = match p["kind"].as_str().unwrap_or("Gateway") {
            "Gateway" => &mut gateways,
            "Service" => &mut services,
            _ => continue,
        };
        // Once for each listener or port it names.
        if !out.contains(&id) {
            out.push(id);
        }
    }
    (services, gateways)
}

/// Whether a cluster is one of the services of the pod, whatever the subset.
fn is_ours(cluster: &str, ns: &str, services: &[String]) -> bool {
    envoy::parse_cluster_name(cluster).is_some_and(|c| {
        services
            .iter()
            .any(|s| c.fqdn == format!("{s}.{ns}.svc.cluster.local"))
    })
}

/// Whether every pod of the services gets requests sent to `cluster`: a
/// subset may leave some out.
pub fn reaches_all(cluster: &str, ns: &str, services: &[String]) -> bool {
    services.iter().any(|s| s == cluster)
        || is_ours(cluster, ns, services)
            && envoy::parse_cluster_name(cluster).is_some_and(|c| c.subset.is_none())
}

/// A gateway is only asked for its routes; what the sidecar knows about the
/// same clusters completes them.
pub fn with_health(row: &RouteRow, own: &[RouteRow]) -> RouteRow {
    let mut row = row.clone();
    if let PathAction::Forward(dests) = &mut row.route.action {
        for d in dests {
            let mut known = own.iter().flat_map(|r| envoy::destinations(&r.route));
            if let Some(same) = known.find(|k| k.cluster == d.cluster) {
                d.endpoints = same.endpoints;
                d.destination_rule = same.destination_rule.clone();
            }
        }
    }
    row
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;
    use serde_json::json;

    fn map(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn services_that_select_the_pod() {
        let services = [
            (
                "stable".to_string(),
                map(json!({"app": "relay", "hash": "a"})),
            ),
            (
                "canary".to_string(),
                map(json!({"app": "relay", "hash": "b"})),
            ),
            ("all".to_string(), map(json!({"app": "relay"}))),
            ("manual".to_string(), map(json!({}))),
        ];
        let labels = [("app", "relay"), ("hash", "a"), ("x", "y")]
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .into();
        assert_eq!(services_of(&services, &labels), ["all", "stable"]);
    }

    #[rstest]
    #[case("shop", "relay", true)]
    #[case("shop", "relay.shop.svc.cluster.local", true)]
    #[case("edge", "relay.shop", true)]
    // A short name means a service next to the VirtualService.
    #[case("edge", "relay", false)]
    #[case("shop", "relay-canary", false)]
    fn virtual_services_that_lead_to_a_service(
        #[case] ns: &str,
        #[case] host: &str,
        #[case] hit: bool,
    ) {
        let vs = json!({"metadata": {"namespace": ns}, "spec": {"http": [
            {"route": [{"destination": {"host": "other"}}, {"destination": {"host": host}}]}]}});
        assert_eq!(routes_to(&vs, "shop", &["relay".to_string()]), hit);
    }

    #[test]
    fn gateways_and_the_implicit_mesh() {
        let vs = |gateways: Value| json!({"metadata": {"namespace": "shop"}, "spec": {"hosts": ["h"], "gateways": gateways}});
        let gw = |ns: &str, name: &str| (ns.to_string(), name.to_string());
        assert_eq!(gateways_of(&vs(json!(null))), (true, vec![]));
        assert_eq!(gateways_of(&json!({"spec": {"http": []}})), (false, vec![]));
        assert_eq!(
            gateways_of(&vs(json!(["edge/public"]))),
            (false, vec![gw("edge", "public")])
        );
        assert_eq!(
            gateways_of(&vs(json!(["mesh", "own"]))),
            (true, vec![gw("shop", "own")])
        );
    }

    fn row(vhost: &str, vs: Option<&Ref>, clusters: &[&str]) -> RouteRow {
        let dests = clusters.iter().map(|c| PathDest {
            cluster: c.to_string(),
            weight: 100,
            endpoints: None,
            destination_rule: None,
        });
        RouteRow {
            config: "80".into(),
            listeners: vec![],
            vhost: vhost.into(),
            merged: 0,
            spec: Default::default(),
            route: PathRoute {
                match_: "/*".into(),
                source: vs.cloned().map(Source::virtual_service),
                action: PathAction::Forward(dests.collect()),
            },
        }
    }

    #[test]
    fn table_lists_gateways_then_the_mesh() {
        let r = |ns: &str, name: &str| (ns.to_string(), name.to_string());
        let vs = r("shop", "relay");
        let relay = "outbound|80||relay.shop.svc.cluster.local";
        let mut known = row("relay.shop.svc.cluster.local:80", None, &[relay]);
        if let PathAction::Forward(dests) = &mut known.route.action {
            dests[0].endpoints = Some((1, 2));
        }
        let own = [
            row(
                "other.shop.svc.cluster.local:80",
                None,
                &["outbound|80||other.shop.svc.cluster.local"],
            ),
            known,
        ];
        let gateway = |name: &str, routes| GatewayEntry {
            gateway: r("edge", name),
            routes,
        };
        let mut found = Inbound {
            ambient: None,
            east_west: Vec::new(),
            services: vec!["relay".into()],
            gateway_routes: vec![],
            problems: vec![],
            entries: vec![Entry {
                source: Source::virtual_service(vs.clone()),
                hosts: vec!["relay.example.com".into()],
                mesh: false,
                http: true,
                tls: vec![],
                gateways: vec![
                    gateway(
                        "public",
                        Ok((
                            r("edge", "pod"),
                            vec![row("relay.example.com:80", Some(&vs), &[relay])],
                        )),
                    ),
                    gateway("empty", Ok((r("edge", "pod"), vec![]))),
                ],
            }],
        };
        let rows = table(&found, &own, "shop");
        let hosts: Vec<_> = rows
            .iter()
            .map(|r| (r.route.vhost.as_str(), r.problem.is_some()))
            .collect();
        assert_eq!(
            hosts,
            [
                ("relay.example.com:80", false),
                ("relay.example.com", true),
                ("relay.shop.svc.cluster.local:80", false),
            ]
        );
        // The gateway was asked for routes only: health comes from the sidecar.
        assert_eq!(
            crate::mesh::envoy::destinations(&rows[0].route.route)[0].endpoints,
            Some((1, 2))
        );
        assert_eq!(rows[2].from, Origin::Mesh);

        // Nobody knows a route: calls to the service go straight to it.
        found.entries.clear();
        let rows = table(&found, &[], "shop");
        assert_eq!((rows.len(), rows[0].route.vhost.as_str()), (1, "relay"));
    }

    #[test]
    fn east_west_gateways() {
        let gateway = |mode: &str| {
            json!({"metadata": {"namespace": "istio-system", "name": "cross"}, "spec": {"servers": [
            {"port": {"number": 15443, "protocol": "TLS"}, "tls": {"mode": mode}, "hosts": ["*.local", "shop/one.example.com"]}]}})
        };
        assert_eq!(EastWest::from_manifest(&gateway("SIMPLE")), None);
        let cross = EastWest::from_manifest(&gateway("AUTO_PASSTHROUGH")).unwrap();
        assert!(cross.exposes("relay.shop.svc.cluster.local") && cross.exposes("one.example.com"));
        assert!(!cross.exposes("two.example.com"));

        // A VirtualService bound to it is not looked for there.
        let id = cross.gateway.clone();
        let found = Inbound {
            services: vec!["relay".into()],
            entries: vec![Entry {
                source: Source::virtual_service(("shop".into(), "relay".into())),
                hosts: vec!["relay".into()],
                mesh: false,
                http: true,
                tls: vec![],
                gateways: vec![GatewayEntry {
                    gateway: id.clone(),
                    routes: Err("unread".into()),
                }],
            }],
            east_west: vec![cross],
            ..Default::default()
        };
        let rows = table(&found, &[], "shop");
        assert_eq!(rows[0].from, Origin::EastWest { gateway: &id });
        assert_eq!(rows[0].route.vhost, "relay.shop.svc.cluster.local");
        assert!(rows.iter().all(|r| r.problem.is_none()), "{rows:?}");
    }

    #[test]
    fn tls_rules_are_rows_too() {
        let vs = json!({"metadata": {"namespace": "shop", "name": "db"}, "spec": {"tls": [{
            "match": [{"port": 443, "sniHosts": ["db.example.com"]}],
            "route": [{"destination": {"host": "db", "port": {"number": 5432}}}]}]}});
        let rows = tls_rows(&vs);
        assert_eq!((rows[0].vhost.as_str(), rows.len()), ("db.example.com", 1));
        assert_eq!(
            envoy::destinations(&rows[0].route)[0].cluster,
            "outbound|5432||db.shop.svc.cluster.local"
        );
    }

    #[test]
    fn routes_of_the_gateway_api() {
        let route = json!({"metadata": {"namespace": "shop", "name": "web"}, "spec": {
            "parentRefs": [{"name": "edge", "namespace": "infra", "sectionName": "a"},
                {"name": "edge", "namespace": "infra", "sectionName": "b"},
                {"group": "", "kind": "Service", "name": "web"}],
            "rules": [{"backendRefs": [{"name": "web", "port": 80}, {"name": "far", "namespace": "other"}]}]}});
        let r = |ns: &str, name: &str| (ns.to_string(), name.to_string());
        assert_eq!(
            parents_of(&route),
            (vec![r("shop", "web")], vec![r("infra", "edge")])
        );
        assert!(route_leads_to(&route, "shop", &["web".into()]));
        assert!(route_leads_to(&route, "other", &["far".into()]));
        assert!(!route_leads_to(&route, "shop", &["far".into()]));
    }

    #[test]
    fn ambient_callers_go_by_the_waypoint_or_by_ztunnel() {
        let r = |ns: &str, name: &str| (ns.to_string(), name.to_string());
        let host = "web.shop.svc.cluster.local:80";
        let rows = vec![
            row(
                host,
                None,
                &["inbound-vip|80|http|web.shop.svc.cluster.local"],
            ),
            row(
                "no.shop.svc.cluster.local:80",
                None,
                &["inbound-vip|80|http|no.shop.svc.cluster.local"],
            ),
        ];
        let services = vec!["direct".to_string(), "web".to_string()];
        let rows = rows_for(rows, "shop", &services);
        let entry = Entry {
            source: Source::http_route(r("shop", "lost")),
            hosts: vec!["direct".into()],
            mesh: true,
            http: true,
            tls: vec![],
            gateways: vec![],
        };
        let id = r("shop", "waypoint");
        let waypoint = |routes| GatewayEntry {
            gateway: r("shop", "waypoint"),
            routes,
        };
        let mut found = Inbound {
            services,
            entries: vec![entry],
            ambient: Some(ByAmbient {
                waypoints: vec![waypoint(Ok((r("shop", "wp-1"), rows)))],
            }),
            ..Default::default()
        };
        let pod = r("shop", "wp-1");
        let table_rows = table(&found, &[], "shop");
        let shown: Vec<_> = table_rows
            .iter()
            .map(|r| (r.from, r.route.vhost.as_str(), r.problem.is_some()))
            .collect();
        assert_eq!(
            shown,
            [
                (
                    Origin::Waypoint {
                        id: &id,
                        pod: Some(&pod)
                    },
                    host,
                    false
                ),
                (Origin::Ztunnel, "direct", false),
                (Origin::Ztunnel, "direct", true),
            ]
        );
        // What the waypoint has is not known: nothing is said of the rest.
        found.ambient = Some(ByAmbient {
            waypoints: vec![waypoint(Err("no pod".into()))],
        });
        assert_eq!(table(&found, &[], "shop").len(), 1);
    }
}
