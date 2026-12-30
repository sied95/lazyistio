//! Envoy's `/config_dump` and cluster names (pure).

use crate::mesh::mtls;
use crate::mesh::pushed::{self, Pushed};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Static listeners are under `listener`, dynamic ones under `active_state`.
fn listener_of(entry: &Value) -> Option<&Value> {
    entry
        .get("listener")
        .or_else(|| entry.get("active_state").and_then(|s| s.get("listener")))
}

fn listener_name(listener: &Value, entry: &Value) -> String {
    [listener.get("name"), entry.get("name")]
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .next()
        .unwrap_or("")
        .to_string()
}

fn is_hcm(name: Option<&str>) -> bool {
    matches!(
        name,
        Some("envoy.filters.network.http_connection_manager")
            | Some("envoy.http_connection_manager")
    )
}

fn match_key(m: Option<&Value>) -> String {
    let Some(m) = m else {
        return String::new();
    };
    for key in ["prefix", "path", "path_separated_prefix"] {
        if let Some(v) = m.get(key).and_then(Value::as_str) {
            return v.to_string();
        }
    }
    if let Some(regex) = m
        .get("safe_regex")
        .and_then(|r| r.get("regex"))
        .and_then(Value::as_str)
    {
        return format!("regex:{regex}");
    }
    String::new()
}

/// The path and the headers, as in `/* end-user=jason`: by the path alone, two
/// routes of a virtual host can look the same.
fn match_label(m: Option<&Value>) -> String {
    let path = |key: &str| m.and_then(|m| m.get(key)).and_then(Value::as_str);
    let mut label = if let Some(p) = path("prefix") {
        format!("{p}*")
    } else if let Some(p) = path("path_separated_prefix") {
        format!("{p}/*")
    } else if let Some(p) = path("path") {
        p.to_string()
    } else {
        match_key(m).replacen("regex:", "~", 1)
    };
    let headers = m
        .and_then(|m| m.get("headers"))
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    for h in headers {
        let Some(name) = h.get("name").and_then(Value::as_str) else {
            continue;
        };
        if !label.is_empty() {
            label.push(' ');
        }
        if h.get("invert_match").and_then(Value::as_bool) == Some(true) {
            label.push('!');
        }
        label.push_str(name);
        if let Some(v) = header_value(h) {
            label.push('=');
            label.push_str(&v);
        }
    }
    label
}

/// Value a header matcher compares against. `None` means presence-only (or a
/// matcher type we do not render).
fn header_value(h: &Value) -> Option<String> {
    // Current Envoy nests under `string_match`; older ones use `*_match`.
    let sm = h.get("string_match");
    let field = |new: &str, old: &str| sm.and_then(|m| m.get(new)).or_else(|| h.get(old));
    if let Some(v) = field("exact", "exact_match").and_then(Value::as_str) {
        return Some(v.to_string());
    }
    if let Some(v) = field("prefix", "prefix_match").and_then(Value::as_str) {
        return Some(format!("{v}*"));
    }
    if let Some(v) = field("suffix", "suffix_match").and_then(Value::as_str) {
        return Some(format!("*{v}"));
    }
    field("safe_regex", "safe_regex_match")
        .and_then(|r| r.get("regex"))
        .and_then(Value::as_str)
        .map(|v| format!("~{v}"))
}

#[derive(Debug, Clone, PartialEq)]
pub struct PathTarget {
    pub vhost: String,
    /// Host names the virtual host answers for (`reviews`, `reviews.default`,
    /// the service IP, ...).
    pub domains: Vec<String>,
    pub routes: Vec<PathRoute>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PathRoute {
    pub match_: String,
    /// What it was generated from. `None` for the default ones.
    pub source: Option<Source>,
    pub action: PathAction,
}

impl PathRoute {
    pub fn virtual_service(&self) -> Option<&(String, String)> {
        let source = self.source.as_ref()?;
        (source.kind == SourceKind::VirtualService).then_some(&source.id)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SourceKind {
    VirtualService,
    /// An `HTTPRoute` or a `GRPCRoute`: Envoy has nothing to tell them apart.
    HttpRoute,
}

/// The resource a route was generated from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Source {
    pub kind: SourceKind,
    /// `(namespace, name)`.
    pub id: (String, String),
}

impl Source {
    pub fn virtual_service(id: (String, String)) -> Self {
        let kind = SourceKind::VirtualService;
        Self { kind, id }
    }

    pub fn http_route(id: (String, String)) -> Self {
        let kind = SourceKind::HttpRoute;
        Self { kind, id }
    }

    pub fn tag(&self) -> &'static str {
        match self.kind {
            SourceKind::VirtualService => "VS",
            SourceKind::HttpRoute => "HR",
        }
    }
}

/// istiod turns the routes of the Gateway API into VirtualServices that exist
/// only in its memory. Their names have what no resource can have, `~`, and
/// each Envoy route is called `<namespace>.<name>.<rule>`.
fn route_source(route: &Value) -> Option<Source> {
    let id = istio_source(route, "virtual-service")?;
    if !id.1.contains('~') && !id.1.ends_with("istio-autogenerated-k8s-gateway") {
        return Some(Source::virtual_service(id));
    }
    let (ns, rest) = route["name"].as_str()?.split_once('.')?;
    let (name, _) = rest.rsplit_once('.')?;
    Some(Source::http_route((ns.to_string(), name.to_string())))
}

#[derive(Debug, Clone, PartialEq)]
pub enum PathAction {
    Forward(Vec<PathDest>),
    /// Envoy answers by itself (`direct_response`) with this status.
    Respond(u64),
    Redirect,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PathDest {
    pub cluster: String,
    pub weight: u32,
    /// `(healthy, total)` endpoints; `None` when EDS has no data for the
    /// cluster (e.g. ORIGINAL_DST). Outlier ejections are not in config_dump.
    pub endpoints: Option<(usize, usize)>,
    /// DestinationRule applied to the cluster, as `(namespace, name)`.
    pub destination_rule: Option<(String, String)>,
}

/// Where a route forwards to (nothing for the ones Envoy answers itself).
pub fn destinations(route: &PathRoute) -> &[PathDest] {
    match &route.action {
        PathAction::Forward(dests) => dests,
        _ => &[],
    }
}

/// Istio records which resource generated a route or cluster under
/// `metadata.filter_metadata.istio.config`, as
/// `/apis/networking.istio.io/v1/namespaces/<ns>/<kind>/<name>`.
fn istio_source(v: &Value, kind: &str) -> Option<(String, String)> {
    let config = v
        .get("metadata")?
        .get("filter_metadata")?
        .get("istio")?
        .get("config")?
        .as_str()?;
    let parts: Vec<&str> = config.rsplit('/').take(3).collect();
    match parts.as_slice() {
        [name, k, ns] if *k == kind => Some((ns.to_string(), name.to_string())),
        _ => None,
    }
}

/// Entries of the given sections of a config_dump, wherever they are.
fn sections<'a>(
    config_dump: &'a Value,
    keys: [&'static str; 2],
) -> impl Iterator<Item = &'a Value> {
    config_dump
        .get("configs")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .flat_map(move |c| keys.into_iter().filter_map(|k| c.get(k)?.as_array()))
        .flatten()
}

/// Cluster Istio routes to when a destination is blocked.
pub const BLACK_HOLE: &str = "BlackHoleCluster";
/// Cluster for destinations Istio knows nothing about: straight to the
/// address the client asked for.
pub const PASSTHROUGH: &str = "PassthroughCluster";

/// What is known about each cluster besides its name.
struct ClusterFacts {
    /// `(healthy, total)` endpoints.
    health: HashMap<String, (usize, usize)>,
    /// DestinationRule applied, as `(namespace, name)`.
    rules: HashMap<String, (String, String)>,
}

impl ClusterFacts {
    fn new(config_dump: &Value) -> Self {
        let mut health: HashMap<String, (usize, usize)> = HashMap::new();
        for e in parse_endpoints(config_dump) {
            let entry = health.entry(e.cluster).or_default();
            entry.1 += 1;
            // Envoy still routes to UNKNOWN endpoints: treat them as usable.
            if matches!(e.health.as_str(), "HEALTHY" | "UNKNOWN") {
                entry.0 += 1;
            }
        }
        // A cluster that EDS lists with no endpoint at all counts as 0/0.
        let keys = ["dynamic_endpoint_configs", "static_endpoint_configs"];
        for ec in sections(config_dump, keys) {
            if let Some(name) = ec
                .get("endpoint_config")
                .and_then(|c| c.get("cluster_name"))
                .and_then(Value::as_str)
            {
                health.entry(name.to_string()).or_default();
            }
        }

        let mut rules = HashMap::new();
        for entry in sections(config_dump, ["dynamic_active_clusters", "static_clusters"]) {
            let Some(cluster) = entry.get("cluster") else {
                continue;
            };
            if let (Some(name), Some(dr)) = (
                cluster.get("name").and_then(Value::as_str),
                istio_source(cluster, "destination-rule"),
            ) {
                rules.insert(name.to_string(), dr);
            }
            // These send to whatever address the client asked for (or drop
            // everything): an empty endpoint list is normal, not an outage.
            let name = cluster.get("name").and_then(Value::as_str).unwrap_or("");
            let kind = cluster.get("type").and_then(Value::as_str);
            if kind == Some("ORIGINAL_DST") || name == BLACK_HOLE {
                health.remove(name);
            }
        }
        // The passthrough clusters may also come without their definition.
        health.retain(|name, _| {
            !name.starts_with("inbound|") && !name.contains("PassthroughCluster")
        });
        Self { health, rules }
    }

    fn dest(&self, cluster: &str, weight: u32) -> PathDest {
        PathDest {
            cluster: cluster.to_string(),
            weight,
            endpoints: self.health.get(cluster).copied(),
            destination_rule: self.rules.get(cluster).cloned(),
        }
    }
}

/// Routes of a virtual host, in the order Envoy tries them.
fn vhost_routes(vhost: &Value, facts: &ClusterFacts) -> Vec<PathRoute> {
    routes_with_source(vhost, facts)
        .into_iter()
        .map(|(route, _)| route)
        .collect()
}

/// Routes of a virtual host, each with its Envoy definition.
fn routes_with_source<'a>(vhost: &'a Value, facts: &ClusterFacts) -> Vec<(PathRoute, &'a Value)> {
    vhost
        .get("routes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|r| {
            let route = PathRoute {
                match_: match_label(r.get("match")),
                source: route_source(r),
                action: path_action(r, &|c, w| facts.dest(c, w))?,
            };
            Some((route, r))
        })
        .collect()
}

/// The route configs Envoy got over RDS (or statically).
fn route_configs(config_dump: &Value) -> impl Iterator<Item = &Value> {
    // Asking Envoy for one resource type returns the entries bare, without
    // their section around them.
    let bare = config_dump
        .get("configs")
        .and_then(Value::as_array)
        .into_iter()
        .flatten();
    let entries = sections(
        config_dump,
        ["dynamic_route_configs", "static_route_configs"],
    );
    let all: Vec<(&Value, &str)> = entries
        .chain(bare)
        .filter_map(|entry| {
            let config = entry
                .get("route_config")
                .or_else(|| entry.get("active_state")?.get("route_config"))?;
            Some((config, entry["last_updated"].as_str().unwrap_or("")))
        })
        .collect();
    // After a change, the listener that is being drained is still there, with
    // its routes inside: only the newest of each name is in use.
    let mut newest: HashMap<&str, &str> = HashMap::new();
    for (config, updated) in &all {
        let known = newest
            .entry(config["name"].as_str().unwrap_or(""))
            .or_default();
        *known = (*updated).max(*known);
    }
    all.into_iter()
        .filter(move |(config, updated)| {
            let name = config["name"].as_str().unwrap_or("");
            name.is_empty() || newest[name] == *updated
        })
        .map(|(config, _)| config)
}

fn vhosts_of(route_config: &Value) -> impl Iterator<Item = &Value> {
    route_config
        .get("virtual_hosts")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

/// Every outbound virtual host of the sidecar, resolved down to endpoint
/// health. Hosts governed by a VirtualService come first, then alphabetical.
pub fn path_targets(config_dump: &Value) -> Vec<PathTarget> {
    let facts = ClusterFacts::new(config_dump);
    let mut seen = HashSet::new();
    let mut out: Vec<PathTarget> = Vec::new();
    for vhost in route_configs(config_dump).flat_map(vhosts_of) {
        let name = vhost.get("name").and_then(Value::as_str).unwrap_or("");
        // Skip catch-all, inbound and admin virtual hosts.
        if !name.contains('.') || name.starts_with("inbound|") || !seen.insert(name) {
            continue;
        }
        let routes = vhost_routes(vhost, &facts);
        if !routes.is_empty() {
            out.push(PathTarget {
                vhost: name.to_string(),
                domains: vhost
                    .get("domains")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect(),
                routes,
            });
        }
    }
    out.sort_by_key(|t| {
        let governed = t.routes.iter().any(|r| r.source.is_some());
        (!governed, t.vhost.clone())
    });
    out
}

/// One route of the Routes tab, with where it hangs in the Envoy config.
#[derive(Debug, Clone, PartialEq)]
pub struct RouteRow {
    /// Route config name (`9080`).
    pub config: String,
    /// `address:port` of the listeners that use the route config.
    pub listeners: Vec<String>,
    pub vhost: String,
    /// How many identical catch-alls of other ports this row stands for.
    pub merged: usize,
    pub route: PathRoute,
    pub spec: RouteSpec,
}

/// What it takes to tell whether a request uses a route, as Envoy has it.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct RouteSpec {
    /// Domains of the virtual host.
    pub domains: Arc<[String]>,
    /// `RouteMatch`.
    pub matcher: Value,
    /// The rewrites of the `RouteAction`.
    pub rewrite: Value,
    /// The virtual host redirects plain HTTP to HTTPS.
    pub https_only: bool,
}

/// Virtual hosts of the proxy itself (metrics, health) and of inbound traffic.
fn is_internal(vhost: &str) -> bool {
    matches!(vhost, "backend" | "agent") || vhost.starts_with("inbound|")
}

/// Virtual hosts Istio adds for hosts it does not know.
pub fn is_catch_all(vhost: &str) -> bool {
    matches!(vhost, "allow_any" | "block_all")
}

/// The rewrites of a `RouteAction`, without the rest.
fn rewrites(action: &Value) -> Value {
    ["prefix_rewrite", "regex_rewrite", "host_rewrite_literal"]
        .into_iter()
        .filter_map(|key| Some((key.to_string(), action.get(key)?.clone())))
        .collect::<serde_json::Map<_, _>>()
        .into()
}

/// Every route a proxy uses to send requests out: services in alphabetical
/// order, then the catch-all. Inbound routes and the proxy's own (metrics,
/// health) are left out.
pub fn route_rows(config_dump: &Value) -> Vec<RouteRow> {
    let facts = ClusterFacts::new(config_dump);
    let mut listeners: HashMap<&str, Vec<String>> = HashMap::new();
    for entry in sections(config_dump, ["dynamic_listeners", "static_listeners"]) {
        let Some(listener) = listener_of(entry) else {
            continue;
        };
        let address = listener_address(listener);
        for hcm in http_managers(listener) {
            let rds = hcm.get("rds").and_then(|r| r.get("route_config_name"));
            if let Some(name) = rds.and_then(Value::as_str) {
                let users = listeners.entry(name).or_default();
                if !users.contains(&address) {
                    users.push(address.clone());
                }
            }
        }
    }

    let mut out: Vec<RouteRow> = Vec::new();
    let mut catch_alls: Vec<RouteRow> = Vec::new();
    let mut seen = HashSet::new();
    for route_config in route_configs(config_dump) {
        let config = route_config
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("");
        // A waypoint has one for each Service, and takes any host in it.
        let served = config
            .starts_with(SERVED)
            .then(|| parse_cluster_name(config))
            .flatten()
            .map(|c| format!("{}:{}", c.fqdn, c.port));
        let config = served.as_deref().unwrap_or(config);
        for vhost in vhosts_of(route_config) {
            let name = vhost.get("name").and_then(Value::as_str).unwrap_or("");
            let name = served.as_deref().unwrap_or(name);
            let catch_all = is_catch_all(name);
            if is_internal(name) || !seen.insert((config.to_string(), name.to_string())) {
                continue;
            }
            let domains = vhost["domains"].as_array().into_iter().flatten();
            let mut domains: Vec<String> = domains
                .filter_map(|d| d.as_str().map(String::from))
                .collect();
            if domains.is_empty() {
                domains.push(name.to_string());
            }
            let domains: Arc<[String]> = domains.into();
            let https_only = vhost["require_tls"].as_str().is_some_and(|v| v != "NONE");
            for (route, source) in routes_with_source(vhost, &facts) {
                // How a waypoint takes the tunnel itself.
                if source["match"].get("connect_matcher").is_some() {
                    continue;
                }
                // Every port has the same catch-all: one row is enough.
                if catch_all && let Some(known) = catch_alls.iter_mut().find(|r| r.route == route) {
                    known.merged += 1;
                    continue;
                }
                let row = RouteRow {
                    config: config.to_string(),
                    listeners: listeners.get(config).cloned().unwrap_or_default(),
                    vhost: name.to_string(),
                    merged: 0,
                    route,
                    spec: RouteSpec {
                        domains: domains.clone(),
                        matcher: source["match"].clone(),
                        rewrite: rewrites(&source["route"]),
                        https_only,
                    },
                };
                if catch_all {
                    catch_alls.push(row)
                } else {
                    out.push(row)
                }
            }
        }
    }
    // Stable: routes of a virtual host stay in the order they are tried.
    out.sort_by(|a, b| (&a.vhost, &a.config).cmp(&(&b.vhost, &b.config)));
    out.extend(catch_alls);
    out
}

/// A filter chain picked by the server name (SNI) of a TLS connection.
#[derive(Debug, Clone, PartialEq)]
pub struct TlsRoute {
    pub port: u16,
    pub names: Vec<String>,
    pub dests: Vec<PathDest>,
}

/// The outbound listeners that pass TLS through by server name.
pub fn parse_tls_routes(config_dump: &Value) -> Vec<TlsRoute> {
    let facts = ClusterFacts::new(config_dump);
    let mut out = Vec::new();
    for entry in sections(config_dump, ["dynamic_listeners", "static_listeners"]) {
        let Some(listener) = listener_of(entry) else {
            continue;
        };
        let port = listener["address"]["socket_address"]["port_value"].as_u64();
        let inbound = listener["traffic_direction"].as_str() == Some("INBOUND");
        let Some(port) = port
            .and_then(|p| u16::try_from(p).ok())
            .filter(|_| !inbound)
        else {
            continue;
        };
        for chain in listener["filter_chains"].as_array().into_iter().flatten() {
            let names = chain["filter_chain_match"]["server_names"]
                .as_array()
                .into_iter()
                .flatten();
            let names: Vec<String> = names
                .filter_map(|n| n.as_str().map(str::to_lowercase))
                .collect();
            let filters = chain["filters"].as_array().into_iter().flatten();
            let proxy = filters
                .map(|f| &f["typed_config"])
                .find(|c| c["cluster"].is_string() || c["weighted_clusters"].is_object());
            let Some(proxy) = proxy.filter(|_| !names.is_empty()) else {
                continue;
            };
            let dests = match proxy["cluster"].as_str() {
                Some(cluster) => vec![facts.dest(cluster, 100)],
                None => weighted(&proxy["weighted_clusters"], &facts),
            };
            out.push(TlsRoute { port, names, dests });
        }
    }
    out
}

/// Destinations of a TCP proxy, with weights as percentages.
fn weighted(clusters: &Value, facts: &ClusterFacts) -> Vec<PathDest> {
    let list = || clusters["clusters"].as_array().into_iter().flatten();
    let weight = |c: &Value| c["weight"].as_u64().unwrap_or(0);
    let total: u64 = list().map(weight).sum();
    list()
        .filter_map(|c| {
            let share = (weight(c) * 100).checked_div(total).unwrap_or(0);
            Some(facts.dest(c["name"].as_str()?, share as u32))
        })
        .collect()
}

/// Ports on which the sidecar hands requests to the application.
pub fn inbound_ports(clusters: &[ClusterEntry]) -> Vec<u32> {
    let mut ports: Vec<u32> = clusters
        .iter()
        .filter_map(|c| parse_cluster_name(&c.name))
        .filter(|c| c.direction == "inbound")
        .map(|c| c.port)
        .collect();
    ports.sort();
    ports.dedup();
    ports
}

/// `0.0.0.0:9080`, or the listener's name when it has no socket address.
fn listener_address(listener: &Value) -> String {
    let socket = listener
        .get("address")
        .and_then(|a| a.get("socket_address"));
    match (
        socket
            .and_then(|s| s.get("address"))
            .and_then(Value::as_str),
        socket
            .and_then(|s| s.get("port_value"))
            .and_then(Value::as_u64),
    ) {
        (Some(address), Some(port)) => format!("{address}:{port}"),
        _ => listener_name(listener, listener),
    }
}

/// HTTP connection managers in every filter chain of a listener.
fn http_managers(listener: &Value) -> impl Iterator<Item = &Value> {
    listener
        .get("filter_chains")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .chain(listener.get("default_filter_chain"))
        .filter_map(|chain| chain.get("filters")?.as_array())
        .flatten()
        .filter(|f| is_hcm(f.get("name").and_then(Value::as_str)))
        .filter_map(|f| f.get("typed_config").or_else(|| f.get("config")))
}

/// What the workload view shows of a config_dump. Dumps of a large mesh run
/// to tens of megabytes, so they are reduced once and thrown away.
#[derive(Debug, Clone, Default)]
pub struct EnvoyView {
    pub routes: Vec<RouteRow>,
    pub clusters: Vec<ClusterEntry>,
    pub endpoints: Vec<EndpointEntry>,
    pub secrets: Vec<mtls::Secret>,
    pub outbound_tls: Vec<(String, mtls::Outbound)>,
    pub pushed: Vec<Pushed>,
    /// Where TLS connections started by applications go.
    pub tls_routes: Vec<TlsRoute>,
    pub node: Node,
    /// Kubernetes clusters seen in the endpoints, by a name that fits.
    pub short_names: HashMap<String, String>,
}

/// Why a proxy has no cluster for a destination.
#[derive(Debug, Clone, PartialEq)]
pub enum Missing {
    /// The service is served on these ports, not on this one.
    Port(Vec<u32>),
    /// The service and port exist, the subset does not.
    Subset,
    /// Nothing about the service.
    Service,
}

impl EnvoyView {
    /// Ports of a host, as called from `home`, that this proxy has a cluster
    /// for, each with the name of the cluster of the whole service.
    pub fn ports_of(&self, host: &str, home: &str) -> Vec<(u32, &str)> {
        let mut out: Vec<(u32, &str)> = self
            .clusters
            .iter()
            .filter_map(|c| Some((parse_cluster_name(&c.name)?, c.name.as_str())))
            .filter(|(c, _)| c.direction == "outbound" && c.subset.is_none())
            .filter(|(c, _)| super::sidecar::is_same_host(host, &c.fqdn, home))
            .map(|(c, name)| (c.port, name))
            .collect();
        out.sort();
        out.dedup_by_key(|(port, _)| *port);
        out
    }

    /// A destination that gets everything sent to `cluster`.
    pub fn whole(&self, cluster: &str) -> PathDest {
        let endpoints: Vec<_> = self
            .endpoints
            .iter()
            .filter(|e| e.cluster == cluster)
            .collect();
        let ok = endpoints
            .iter()
            .filter(|e| matches!(e.health.as_str(), "HEALTHY" | "UNKNOWN"))
            .count();
        PathDest {
            cluster: cluster.to_string(),
            weight: 100,
            endpoints: (!endpoints.is_empty()).then_some((ok, endpoints.len())),
            destination_rule: None,
        }
    }

    /// Why this proxy does not have a cluster that a route names, in which case
    /// Envoy answers 503 (NC). `None` when it does have it, or without a list
    /// of clusters to tell.
    pub fn missing(&self, name: &str) -> Option<Missing> {
        if self.clusters.is_empty() || name.contains(PASSTHROUGH) || name == BLACK_HOLE {
            return None;
        }
        // The second list includes the ones still warming.
        let pushed = self
            .pushed
            .iter()
            .filter(|p| p.kind == pushed::Kind::Cluster);
        let known: Vec<&str> = self
            .clusters
            .iter()
            .map(|c| c.name.as_str())
            .chain(pushed.map(|p| p.name.as_str()))
            .collect();
        if known.contains(&name) {
            return None;
        }
        let Some(wanted) = parse_cluster_name(name) else {
            return Some(Missing::Service);
        };
        let mut ports: Vec<u32> = known
            .iter()
            .filter_map(|n| parse_cluster_name(n))
            .filter(|c| c.direction == wanted.direction && c.fqdn == wanted.fqdn)
            .map(|c| c.port)
            .collect();
        ports.sort();
        ports.dedup();
        Some(if ports.contains(&wanted.port) {
            Missing::Subset
        } else if ports.is_empty() {
            Missing::Service
        } else {
            Missing::Port(ports)
        })
    }

    pub fn new(config_dump: &Value) -> Self {
        let endpoints = parse_endpoints(config_dump);
        let node = parse_node(config_dump);
        let origins = endpoints.iter().filter_map(|e| e.origin.as_deref());
        let short_names = super::registry::short_names(origins.chain(node.cluster_id.as_deref()));
        Self {
            routes: route_rows(config_dump),
            clusters: parse_clusters(config_dump),
            endpoints,
            secrets: mtls::parse_secrets(config_dump),
            outbound_tls: mtls::parse_outbound(config_dump),
            pushed: pushed::parse(config_dump),
            tls_routes: parse_tls_routes(config_dump),
            node,
            short_names,
        }
    }
}

fn path_action(route: &Value, dest: &impl Fn(&str, u32) -> PathDest) -> Option<PathAction> {
    if let Some(status) = route.get("direct_response").and_then(|d| d.get("status")) {
        return Some(PathAction::Respond(status.as_u64().unwrap_or(0)));
    }
    if route.get("redirect").is_some() {
        return Some(PathAction::Redirect);
    }
    let action = route.get("route")?;
    if let Some(cluster) = action.get("cluster").and_then(Value::as_str) {
        return Some(PathAction::Forward(vec![dest(cluster, 100)]));
    }
    let weighted = action
        .get("weighted_clusters")?
        .get("clusters")?
        .as_array()?;
    Some(PathAction::Forward(
        weighted
            .iter()
            .filter_map(|wc| {
                let weight = wc.get("weight").and_then(Value::as_u64).unwrap_or(0) as u32;
                Some(dest(wc.get("name")?.as_str()?, weight))
            })
            .collect(),
    ))
}

/// Shorten a Kubernetes service host: `reviews.default.svc.cluster.local` ->
/// `reviews` when seen from `default`, `reviews.default` from elsewhere.
/// External hosts are returned untouched.
pub fn short_service(host: &str, from_namespace: &str) -> String {
    let mut labels = host.split('.');
    match (labels.next(), labels.next(), labels.next()) {
        (Some(name), Some(ns), Some("svc")) if ns == from_namespace => name.to_string(),
        (Some(name), Some(ns), Some("svc")) => format!("{name}.{ns}"),
        _ => host.to_string(),
    }
}

/// `reviews.default.svc.cluster.local:9080` -> `reviews:9080`.
pub fn short_vhost(vhost: &str, home: &str) -> String {
    match vhost.rsplit_once(':') {
        Some((host, port)) => format!("{}:{port}", short_service(host, home)),
        None => short_service(vhost, home),
    }
}

/// Readable form of an Istio cluster name:
/// `outbound|9080|v1|reviews.default.svc.cluster.local` -> `reviews · v1 :9080`.
/// Names that do not follow the convention are returned untouched.
pub fn short_cluster(name: &str, from_namespace: &str) -> String {
    let Some(c) = parse_cluster_name(name) else {
        return name.to_string();
    };
    let service = if c.fqdn.is_empty() {
        c.direction
    } else {
        short_service(&c.fqdn, from_namespace)
    };
    match c.subset {
        Some(subset) => format!("{service} · {subset} :{}", c.port),
        None => format!("{service} :{}", c.port),
    }
}

/// Direction of the clusters and routes of a waypoint, for each Service it
/// serves.
const SERVED: &str = "inbound-vip";

/// A parsed Istio cluster name: `outbound|9080|v1|reviews.bookinfo.svc.cluster.local`.
#[derive(Debug, Clone, PartialEq)]
pub struct ClusterName {
    pub direction: String,
    pub port: u32,
    pub subset: Option<String>,
    pub fqdn: String,
}

/// `None` when the name does not follow the convention.
pub fn parse_cluster_name(name: &str) -> Option<ClusterName> {
    let parts: Vec<&str> = name.split('|').collect();
    let (direction, port, subset, fqdn) = match parts.as_slice() {
        [dir, port, fqdn] => (*dir, *port, None, *fqdn),
        [dir, port, subset, fqdn] => (
            *dir,
            *port,
            if subset.is_empty() {
                None
            } else {
                Some(subset.to_string())
            },
            *fqdn,
        ),
        _ => return None,
    };
    // Of a waypoint: `inbound-vip|9080|http/v1|reviews...` has the protocol
    // before the subset. Seen from there, it goes out.
    let (direction, subset) = match direction {
        "inbound" | "outbound" => (direction, subset),
        SERVED => {
            let subset = subset.and_then(|s| Some(s.split_once('/')?.1.to_string()));
            ("outbound", subset)
        }
        _ => return None,
    };
    let port: u32 = port.parse().ok()?;
    // Outbound clusters always carry a service FQDN; inbound ones
    // (`inbound|9080||`) legitimately have an empty last field.
    if fqdn.is_empty() && direction != "inbound" {
        return None;
    }
    Some(ClusterName {
        direction: direction.to_string(),
        port,
        subset,
        fqdn: fqdn.to_string(),
    })
}

#[derive(Debug, Clone, PartialEq)]
pub struct ClusterEntry {
    pub name: String,
    pub kind: String,
    pub lb_policy: String,
}

pub fn parse_clusters(config_dump: &Value) -> Vec<ClusterEntry> {
    let mut out = Vec::new();
    let Some(configs) = config_dump.get("configs").and_then(Value::as_array) else {
        return out;
    };
    for config in configs {
        for key in ["dynamic_active_clusters", "static_clusters"] {
            let Some(clusters) = config.get(key).and_then(Value::as_array) else {
                continue;
            };
            for entry in clusters {
                let Some(cluster) = entry.get("cluster") else {
                    continue;
                };
                out.push(ClusterEntry {
                    name: cluster
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    kind: cluster
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    lb_policy: cluster
                        .get("lb_policy")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                });
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct EndpointEntry {
    pub cluster: String,
    pub address: String,
    pub port: u32,
    pub health: String,
    /// Share of the traffic it asks for; 1 when Envoy does not say.
    pub weight: u32,
    /// 0 is used first; the others only when the ones before fail.
    pub priority: u32,
    /// Kubernetes cluster it is in, when istiod tells.
    pub origin: Option<String>,
}

pub fn parse_endpoints(config_dump: &Value) -> Vec<EndpointEntry> {
    let mut out = Vec::new();
    for entry in sections(
        config_dump,
        ["dynamic_endpoint_configs", "static_endpoint_configs"],
    ) {
        let config = &entry["endpoint_config"];
        let cluster = config["cluster_name"].as_str().unwrap_or("");
        for locality in config["endpoints"].as_array().into_iter().flatten() {
            for lb in locality["lb_endpoints"].as_array().into_iter().flatten() {
                let address = &lb["endpoint"]["address"];
                let socket = &address["socket_address"];
                // Pods in ambient mode are behind a listener of this same Envoy,
                // which takes the connection to them by HBONE.
                let tunnel = address["envoy_internal_address"]["endpoint_id"]
                    .as_str()
                    .and_then(|id| id.rsplit_once(':'));
                let (ip, port) = match tunnel {
                    Some((ip, port)) => (ip, port.parse().unwrap_or(0)),
                    None => (
                        socket["address"].as_str().unwrap_or(""),
                        socket["port_value"].as_u64().unwrap_or(0) as u32,
                    ),
                };
                // `workload;namespace;service;revision;cluster`.
                let workload = lb["metadata"]["filter_metadata"]["istio"]["workload"].as_str();
                let origin = workload
                    .and_then(|w| w.split(';').nth(4))
                    .filter(|c| !c.is_empty());
                out.push(EndpointEntry {
                    cluster: cluster.to_string(),
                    address: ip.to_string(),
                    port,
                    health: lb["health_status"]
                        .as_str()
                        .unwrap_or("UNKNOWN")
                        .to_string(),
                    weight: lb["load_balancing_weight"].as_u64().unwrap_or(1) as u32,
                    priority: locality["priority"].as_u64().unwrap_or(0) as u32,
                    origin: origin.map(String::from),
                });
            }
        }
    }
    out
}

/// What the proxy was told about itself when it started.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Node {
    /// Kubernetes cluster it runs in, by the name istiod uses.
    pub cluster_id: Option<String>,
    /// Istio answers DNS for the pod: names without a Service here resolve too.
    pub dns_proxy: bool,
}

fn parse_node(config_dump: &Value) -> Node {
    let configs = config_dump["configs"].as_array().into_iter().flatten();
    let mut metadata = configs
        .map(|c| &c["bootstrap"]["node"]["metadata"])
        .filter(|m| m.is_object());
    let metadata = metadata.next().unwrap_or(&Value::Null);
    let on = |v: &Value| v.as_bool() == Some(true) || v.as_str() == Some("true");
    Node {
        cluster_id: metadata["CLUSTER_ID"].as_str().map(String::from),
        dns_proxy: on(&metadata["DNS_CAPTURE"])
            || on(&metadata["PROXY_CONFIG"]["proxyMetadata"]["ISTIO_META_DNS_CAPTURE"]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;
    use serde_json::json;

    fn cluster(direction: &str, port: u32, subset: Option<&str>, fqdn: &str) -> ClusterName {
        ClusterName {
            direction: direction.to_string(),
            port,
            subset: subset.map(str::to_string),
            fqdn: fqdn.to_string(),
        }
    }

    #[rstest]
    #[case(
        "outbound|9080|v1|reviews.bookinfo.svc.cluster.local",
        Some(cluster("outbound", 9080, Some("v1"), "reviews.bookinfo.svc.cluster.local"))
    )]
    #[case(
        "outbound|9080||reviews.bookinfo.svc.cluster.local",
        Some(cluster("outbound", 9080, None, "reviews.bookinfo.svc.cluster.local"))
    )]
    #[case(
        "outbound|9080|reviews.bookinfo.svc.cluster.local",
        Some(cluster("outbound", 9080, None, "reviews.bookinfo.svc.cluster.local"))
    )]
    #[case("inbound|9080||", Some(cluster("inbound", 9080, None, "")))]
    #[case(
        "inbound|15090|v1|reviews.bookinfo.svc.cluster.local",
        Some(cluster("inbound", 15090, Some("v1"), "reviews.bookinfo.svc.cluster.local"))
    )]
    #[case("", None)]
    #[case("reviews", None)]
    #[case("sideways|9080|v1|reviews.bookinfo.svc.cluster.local", None)]
    #[case("outbound|abc|v1|reviews.bookinfo.svc.cluster.local", None)]
    #[case("outbound||v1|reviews.bookinfo.svc.cluster.local", None)]
    #[case("outbound|-1|v1|reviews.bookinfo.svc.cluster.local", None)]
    #[case("outbound|9080|v1|reviews.bookinfo.svc.cluster.local|extra", None)]
    #[case("outbound|9080|v1|", None)]
    fn parse_cluster_name_table(#[case] input: &str, #[case] expected: Option<ClusterName>) {
        assert_eq!(parse_cluster_name(input), expected);
    }

    #[test]
    fn parses_clusters_and_endpoints_from_dump() {
        let dump = serde_json::from_str::<serde_json::Value>(
            r#"{
  "configs": [
    {"@type": "type.googleapis.com/envoy.admin.v3.ClustersConfigDump",
     "dynamic_active_clusters": [
       {"cluster": {"name": "outbound|9080|v1|reviews.bookinfo.svc.cluster.local", "type": "EDS", "lb_policy": "ROUND_ROBIN"}}
     ]},
    {"@type": "type.googleapis.com/envoy.admin.v3.EndpointsConfigDump",
     "dynamic_endpoint_configs": [
       {"endpoint_config": {"cluster_name": "outbound|9080|v1|reviews.bookinfo.svc.cluster.local",
         "endpoints": [{"lb_endpoints": [{"endpoint": {"address": {"socket_address": {"address": "10.244.0.10", "port_value": 9080}}}, "health_status": "HEALTHY"}]}]}}
     ]}
  ]
}"#,
        )
        .unwrap();
        let clusters = parse_clusters(&dump);
        assert_eq!(clusters.len(), 1);
        assert_eq!(
            clusters[0].name,
            "outbound|9080|v1|reviews.bookinfo.svc.cluster.local"
        );
        assert_eq!(clusters[0].kind, "EDS");
        let endpoints = parse_endpoints(&dump);
        assert_eq!(endpoints.len(), 1);
        assert_eq!(
            endpoints[0].cluster,
            "outbound|9080|v1|reviews.bookinfo.svc.cluster.local"
        );
        assert_eq!(endpoints[0].address, "10.244.0.10");
        assert_eq!(endpoints[0].port, 9080);
        assert_eq!(endpoints[0].health, "HEALTHY");
    }

    #[test]
    fn short_cluster_hides_what_the_reader_already_knows() {
        let v1 = "outbound|9080|v1|reviews.default.svc.cluster.local";
        assert_eq!(short_cluster(v1, "default"), "reviews · v1 :9080");
        assert_eq!(short_cluster(v1, "payments"), "reviews.default · v1 :9080");
        assert_eq!(
            short_cluster("outbound|443||api.example.com", "default"),
            "api.example.com :443"
        );
        assert_eq!(short_cluster("inbound|9080||", "default"), "inbound :9080");
        assert_eq!(
            short_cluster("PassthroughCluster", "default"),
            "PassthroughCluster"
        );
    }

    #[test]
    fn match_label_includes_headers() {
        let m = json!({"prefix": "/", "headers": [
            {"name": "end-user", "string_match": {"exact": "jason"}},
            {"name": "x-old", "exact_match": "1"},
            {"name": "x-any", "present_match": true},
        ]});
        assert_eq!(match_label(Some(&m)), "/* end-user=jason x-old=1 x-any");
    }

    #[test]
    fn path_targets_joins_route_rule_and_health() {
        let v = |s: &str| format!("outbound|9080|{s}|reviews.default.svc.cluster.local");
        let dump = json!({"configs": [
            {"dynamic_active_clusters": [{"cluster": {"name": v("v1"), "metadata": {"filter_metadata":
                {"istio": {"config": "/apis/networking.istio.io/v1/namespaces/default/destination-rule/reviews"}}}}}]},
            {"dynamic_endpoint_configs": [
                {"endpoint_config": {"cluster_name": v("v1"), "endpoints": [{"lb_endpoints": [
                    {"health_status": "HEALTHY"}, {"health_status": "UNHEALTHY"}]}]}},
                {"endpoint_config": {"cluster_name": v("v3")}}]},
            {"dynamic_route_configs": [{"route_config": {"name": "9080", "virtual_hosts": [
                {"name": "allow_any", "routes": [{"match": {"prefix": "/"}, "route": {"cluster": "PassthroughCluster"}}]},
                {"name": "a.default.svc.cluster.local:80", "routes": [
                    {"match": {"prefix": "/"}, "direct_response": {"status": 503}}]},
                {"name": "reviews.default.svc.cluster.local:9080", "routes": [{"match": {"prefix": "/"},
                    "metadata": {"filter_metadata": {"istio": {"config":
                        "/apis/networking.istio.io/v1/namespaces/default/virtual-service/reviews"}}},
                    "route": {"weighted_clusters": {"clusters": [
                        {"name": v("v1"), "weight": 80}, {"name": v("v3"), "weight": 20}]}}}]}]}}]},
        ]});
        let targets = path_targets(&dump);
        // The VirtualService-governed host wins over alphabetical order, and
        // the catch-all virtual host is left out.
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[1].routes[0].action, PathAction::Respond(503));
        let route = &targets[0].routes[0];
        let reviews = Some(("default".to_string(), "reviews".to_string()));
        assert_eq!(route.virtual_service().cloned(), reviews);
        let PathAction::Forward(dests) = &route.action else {
            panic!("expected a forward action");
        };
        assert_eq!((dests[0].weight, dests[0].endpoints), (80, Some((1, 2))));
        assert_eq!(dests[0].destination_rule, reviews);
        assert_eq!((dests[1].weight, dests[1].endpoints), (20, Some((0, 0))));
    }

    #[test]
    fn route_rows_keep_only_what_goes_out() {
        let route =
            |cluster: &str| json!({"match": {"prefix": "/"}, "route": {"cluster": cluster}});
        let any = json!({"name": "allow_any", "routes": [route("PassthroughCluster")]});
        let dump = json!({"configs": [
            {"dynamic_listeners": [{"active_state": {"listener": {"name": "0.0.0.0_80",
                "address": {"socket_address": {"address": "0.0.0.0", "port_value": 80}},
                "default_filter_chain": {"filters": [{
                    "name": "envoy.filters.network.http_connection_manager",
                    "typed_config": {"rds": {"route_config_name": "80"}}}]}}}}]},
            {"dynamic_active_clusters": [
                {"cluster": {"name": "PassthroughCluster", "type": "ORIGINAL_DST"}},
                {"cluster": {"name": "b1", "type": "EDS"}}]},
            // Envoy lists every cluster here, also the ones without endpoints
            // by design.
            {"dynamic_endpoint_configs": [
                {"endpoint_config": {"cluster_name": "PassthroughCluster"}},
                {"endpoint_config": {"cluster_name": "b1"}}]},
            {"static_route_configs": [{"route_config": {"virtual_hosts": [
                {"name": "backend", "routes": [route("prometheus_stats")]}]}},
                {"route_config": {"name": "inbound|80||", "virtual_hosts": [
                    {"name": "inbound|http|80", "routes": [route("inbound|80||")]}]}}]},
            {"dynamic_route_configs": [
                {"route_config": {"name": "80", "virtual_hosts": [
                    any.clone(),
                    {"name": "b.x.svc.cluster.local:80", "routes": [route("b1"), route("b2")]},
                    {"name": "a.x.svc.cluster.local:80", "routes": [route("a")]}]}},
                {"route_config": {"name": "8080", "virtual_hosts": [any.clone()]}},
                {"route_config": {"name": "9090", "virtual_hosts": [any]}}]},
        ]});
        let rows = route_rows(&dump);
        let summary: Vec<_> = rows
            .iter()
            .map(|r| {
                let d = &destinations(&r.route)[0];
                (d.cluster.as_str(), r.merged, d.endpoints)
            })
            .collect();
        assert_eq!(
            summary,
            [
                ("a", 0, None),
                ("b1", 0, Some((0, 0))),
                ("b2", 0, None),
                // One row for the three ports, and no false alarm.
                ("PassthroughCluster", 2, None),
            ]
        );
        assert_eq!(rows[0].listeners, ["0.0.0.0:80"]);
    }

    #[test]
    fn route_rows_read_a_dump_of_routes_only() {
        let dump = json!({"configs": [{"version_info": "1", "route_config": {
            "name": "http.8080", "virtual_hosts": [{"name": "shop.example.com:80", "routes": [
                {"match": {"prefix": "/"}, "route": {"cluster": "c"}}]}]}}]});
        assert_eq!(route_rows(&dump)[0].vhost, "shop.example.com:80");
    }

    #[test]
    fn inbound_ports_come_from_the_clusters() {
        let clusters = [
            "inbound|8080||",
            "outbound|80||a.b.svc.cluster.local",
            "inbound|8080||",
            "agent",
        ]
        .map(|name| ClusterEntry {
            name: name.into(),
            kind: String::new(),
            lb_policy: String::new(),
        });
        assert_eq!(inbound_ports(&clusters), [8080]);
    }

    #[test]
    fn match_label_tells_prefix_from_exact() {
        let label = |m: Value| match_label(Some(&m));
        assert_eq!(label(json!({"prefix": "/"})), "/*");
        assert_eq!(label(json!({"prefix": "/api"})), "/api*");
        assert_eq!(label(json!({"path": "/api"})), "/api");
        assert_eq!(label(json!({"path_separated_prefix": "/api"})), "/api/*");
        assert_eq!(label(json!({"safe_regex": {"regex": "/v[12]"}})), "~/v[12]");
    }

    #[test]
    fn endpoints_tell_their_cluster_when_istiod_does() {
        let lb = |ip: &str, port: u32, workload: &str, weight: u32| {
            json!({"health_status": "HEALTHY",
            "load_balancing_weight": weight, "metadata": {"filter_metadata": {"istio": {"workload": workload}}},
            "endpoint": {"address": {"socket_address": {"address": ip, "port_value": port}}}})
        };
        let dump = json!({"configs": [
            {"bootstrap": {"node": {"metadata": {"CLUSTER_ID": "east", "DNS_CAPTURE": "true"}}}},
            {"dynamic_endpoint_configs": [{"endpoint_config": {"cluster_name": "c", "endpoints": [
                {"lb_endpoints": [lb("10.0.0.1", 8080, "web;shop;web;v1;east", 1)]},
                {"priority": 1, "lb_endpoints": [lb("10.51.0.1", 15443, ";;;;west", 6)]}]}}]}]});
        let view = EnvoyView::new(&dump);
        assert_eq!(
            view.node,
            Node {
                cluster_id: Some("east".into()),
                dns_proxy: true
            }
        );
        let west = &view.endpoints[1];
        assert_eq!(
            (west.origin.as_deref(), west.weight, west.priority),
            (Some("west"), 6, 1)
        );
        assert_eq!(EnvoyView::new(&json!({})).node, Node::default());
    }

    // As istiod 1.29.4 sends them.
    #[test]
    fn a_waypoint_has_a_route_config_for_each_service() {
        let host = "reviews.default.svc.cluster.local";
        let endpoint = json!({"endpoint": {"address": {"envoy_internal_address": {
            "server_listener_name": "connect_originate", "endpoint_id": "10.244.0.29:9080"}}},
            "health_status": "HEALTHY"});
        let name = |s: &str| format!("inbound-vip|9080|{s}|{host}");
        let dump = json!({"configs": [
            {"static_route_configs": [
                {"route_config": {"name": "default", "virtual_hosts": [{"name": "default", "domains": ["*"],
                    "routes": [{"match": {"connect_matcher": {}}, "route": {"cluster": "main_internal"}}]}]}},
                {"route_config": {"name": name("http"), "virtual_hosts": [{"name": "inbound|http|9080",
                    "domains": ["*"], "routes": [{"match": {"prefix": "/"}, "route": {"cluster": name("http/v1")}}]}]}}]},
            {"dynamic_endpoint_configs": [{"endpoint_config": {"cluster_name": name("http/v1"),
                "endpoints": [{"lb_endpoints": [endpoint]}]}}]},
        ]});
        let rows = route_rows(&dump);
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].vhost, format!("{host}:9080"));
        let dest = &destinations(&rows[0].route)[0];
        assert_eq!(dest.endpoints, Some((1, 1)));
        assert_eq!(
            short_cluster(&dest.cluster, "default"),
            "reviews · v1 :9080"
        );
        let found = &parse_endpoints(&dump)[0];
        assert_eq!((found.address.as_str(), found.port), ("10.244.0.29", 9080));
        // Whatever the host says, a request to the service takes them.
        let request = crate::mesh::simulate::Request::parse("GET reviews:9080/x").unwrap();
        let proxy = crate::mesh::simulate::Proxy::Sidecar("default");
        let found = crate::mesh::simulate::resolve(&rows, &request, proxy);
        assert!(matches!(
            found.outcome,
            crate::mesh::simulate::Outcome::Route(_)
        ));
    }

    #[rstest]
    #[case(
        "lazyistio~edge~istio-autogenerated-k8s-gateway~http~*",
        "HR",
        "web.v1"
    )]
    #[case("shop~80~web.shop.svc.cluster.local", "HR", "web.v1")]
    #[case("web-0-istio-autogenerated-k8s-gateway", "HR", "web.v1")]
    #[case("reviews", "VS", "reviews")]
    fn routes_of_the_gateway_api_are_named_by_their_resource(
        #[case] generated: &str,
        #[case] tag: &str,
        #[case] name: &str,
    ) {
        let config =
            format!("/apis/networking.istio.io/v1/namespaces/shop/virtual-service/{generated}");
        let route = json!({"name": "shop.web.v1.0",
            "metadata": {"filter_metadata": {"istio": {"config": config}}}});
        let source = route_source(&route).unwrap();
        assert_eq!((source.tag(), source.id.1.as_str()), (tag, name));
    }

    #[test]
    fn routes_that_are_being_drained_do_not_count() {
        let config = |path: &str, at: &str| {
            json!({"last_updated": at, "route_config": {
                "name": "inbound-vip|80|http|web.shop.svc.cluster.local",
                "virtual_hosts": [{"name": "inbound|http|80", "domains": ["*"],
                    "routes": [{"match": {"prefix": path}, "route": {"cluster": "x"}}]}]}})
        };
        let dump = json!({"configs": [{"static_route_configs": [
            config("/old", "2026-12-29T12:43:56.391Z"), config("/new", "2026-12-29T12:45:50.703Z")]}]});
        let rows = route_rows(&dump);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].route.match_, "/new*");
    }
}
