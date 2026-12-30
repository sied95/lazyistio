//! What is selected, filtered and visible.

use super::{App, ClusterState, LOGS_TAB, ROUTES_TAB};
use crate::k8s::{self, DataPlane, IstioResource, WorkloadInfo};
use crate::mesh::authz::Peer;
use crate::mesh::diagnose;
use crate::mesh::envoy::{self, EndpointEntry, RouteRow};
use crate::mesh::inbound::{self, Origin, TableRow};
use crate::mesh::mtls;
use crate::palette::KINDS;
use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};

pub(super) fn has_text(text: &str, filter: &str) -> bool {
    filter.is_empty() || text.to_lowercase().contains(&filter.to_lowercase())
}

/// By host, match, destination or VirtualService.
/// Names of `home` also count the way they are shown.
pub(super) fn route_has_text(r: &RouteRow, filter: &str, home: &str) -> bool {
    let destinations = envoy::destinations(&r.route);
    let source = r.route.source.as_ref();
    has_text(&r.vhost, filter)
        || has_text(&envoy::short_vhost(&r.vhost, home), filter)
        || has_text(&r.route.match_, filter)
        || destinations.iter().any(|d| has_text(&d.cluster, filter))
        || source.is_some_and(|s| has_text(&s.id.1, filter))
}

/// How an endpoint of another cluster is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Remote {
    /// By the gateway there: the address is not of a pod.
    Gateway,
    /// Directly: both clusters share the network.
    Pod,
}

/// Endpoints of a service that are together.
#[derive(Debug, Clone, PartialEq)]
pub struct Place {
    /// `None` for this cluster.
    pub remote: Option<Remote>,
    /// Name of the cluster, when istiod tells.
    pub name: Option<String>,
    /// The same, without what all the names share.
    pub short: String,
    pub addresses: Vec<String>,
    pub weight: u32,
    pub priority: u32,
}

impl Place {
    /// `10.51.0.1:15443 +2`.
    pub fn address(&self) -> String {
        let first = self.addresses.first().map_or("", String::as_str);
        match self.addresses.len() {
            0 | 1 => first.to_string(),
            n => format!("{first} +{}", n - 1),
        }
    }

    /// `cluster west, by its gateway 10.51.0.1:15443 +2`.
    pub fn text(&self) -> String {
        let name = match (&self.name, self.remote) {
            (_, None) => return "this cluster".to_string(),
            (Some(_), _) => format!("cluster {}", self.short),
            // istiod does not always tell which one.
            (None, _) => "outside this cluster".to_string(),
        };
        match self.remote {
            Some(Remote::Gateway) => format!("{name}, by the gateway there {}", self.address()),
            _ => format!("{name}, pod {}", self.address()),
        }
    }
}

impl App {
    pub fn log_lines(&self) -> Vec<&str> {
        self.logs
            .value()
            .map_or("", String::as_str)
            .lines()
            .filter(|l| has_text(l, &self.filters.logs))
            .collect()
    }

    pub fn log_cursor(&self) -> Option<usize> {
        let last = self.log_lines().len().checked_sub(1)?;
        Some(self.logs_cursor.map_or(last, |c| c.min(last)))
    }

    pub fn visible_resources(&self) -> Vec<&IstioResource> {
        self.resources
            .iter()
            .filter(|r| self.resource_kind.is_none_or(|k| k == r.kind))
            .filter(|r| {
                // The summary also has hosts and subsets, worth searching.
                has_text(&r.name, &self.filters.resources)
                    || has_text(&r.summary, &self.filters.resources)
            })
            .collect()
    }

    /// `(kind, count)` of the kinds present in the namespace, display order.
    pub fn resource_counts(&self) -> Vec<(&'static str, usize)> {
        KINDS
            .iter()
            .map(|(_, kind, _)| {
                let count = self.resources.iter().filter(|r| r.kind == *kind).count();
                (*kind, count)
            })
            .filter(|(_, count)| *count > 0)
            .collect()
    }

    pub fn visible_namespaces(&self) -> Vec<usize> {
        (0..self.namespaces.len())
            .filter(|i| has_text(&self.namespaces[*i].name, &self.filters.namespaces))
            .collect()
    }

    /// Namespace of the open workload: names in it are shown without it.
    pub fn home_namespace(&self) -> &str {
        let workload = self.selected_workload.as_ref();
        workload.map_or("", |w| w.namespace.as_str())
    }

    /// Whether the pods of a destination are gateways. `None` when they were not
    /// read: Envoy does not tell, and the name of a Service proves nothing.
    pub fn is_gateway(&self, cluster: &str) -> Option<bool> {
        let any =
            |pods: &[&WorkloadInfo]| (!pods.is_empty()).then(|| pods.iter().any(|p| p.is_gateway));
        let evidence = self.simulation.as_ref().and_then(|s| s.evidence.as_ref());
        let read = evidence.and_then(|e| {
            let pods = e.pods.get(&diagnose::kubernetes_service(cluster)?)?;
            any(&pods.as_ref().ok()?.iter().collect::<Vec<_>>())
        });
        read.or_else(|| {
            let endpoints = self.envoy.as_ref()?.endpoints.iter();
            let addresses: BTreeSet<&str> = endpoints
                .filter(|e| e.cluster == cluster && !e.address.is_empty())
                .map(|e| e.address.as_str())
                .collect();
            let here = self.workloads.iter();
            any(&here
                .filter(|w| addresses.contains(w.ip.as_str()))
                .collect::<Vec<_>>())
        })
    }

    /// Whether an endpoint stands for pods of another cluster or network: the
    /// address of the gateway there, or a pod istiod says is elsewhere.
    pub fn is_remote(&self, e: &EndpointEntry) -> Option<Remote> {
        let service_port = envoy::parse_cluster_name(&e.cluster)?.port;
        // The port Istio uses for that, or the one of a gateway of the mesh
        // seen here.
        let gateways = self
            .inbound
            .value()
            .into_iter()
            .flat_map(|i| &i.gateway_routes)
            .flat_map(|g| &g.servers);
        let mut ports = gateways
            .filter(|s| s.scenario.is_for_mesh())
            .map(|s| s.port as u32);
        if e.port != service_port
            && (e.port == u32::from(self.profile.east_west_port) || ports.any(|p| p == e.port))
        {
            return Some(Remote::Gateway);
        }
        let own = self.envoy.as_ref()?.node.cluster_id.as_ref()?;
        e.origin
            .as_ref()
            .is_some_and(|c| c != own)
            .then_some(Remote::Pod)
    }

    /// Name of a Kubernetes cluster without the ending they all have here.
    pub fn short_cluster_name(&self, name: &str) -> String {
        let short = self.envoy.as_ref().and_then(|e| e.short_names.get(name));
        short.cloned().unwrap_or_else(|| name.to_string())
    }

    /// Where the endpoints of a cluster are, the ones here first.
    pub fn places(&self, cluster: &str) -> Vec<Place> {
        let mut out: Vec<Place> = Vec::new();
        for e in self
            .envoy
            .iter()
            .flat_map(|e| &e.endpoints)
            .filter(|e| e.cluster == cluster)
        {
            let remote = self.is_remote(e);
            let name = remote.and(e.origin.clone());
            match out
                .iter_mut()
                .find(|p| p.remote == remote && p.name == name)
            {
                Some(p) => {
                    p.addresses.push(format!("{}:{}", e.address, e.port));
                    p.weight += e.weight;
                    p.priority = p.priority.min(e.priority);
                }
                None => out.push(Place {
                    remote,
                    short: name
                        .as_deref()
                        .map(|n| self.short_cluster_name(n))
                        .unwrap_or_default(),
                    name,
                    addresses: vec![format!("{}:{}", e.address, e.port)],
                    weight: e.weight,
                    priority: e.priority,
                }),
            }
        }
        out.sort_by(|a, b| (a.remote.is_some(), &a.name).cmp(&(b.remote.is_some(), &b.name)));
        out
    }

    /// A few words about where each cluster with remote endpoints is, all at
    /// once: `west`, `here + 2 clusters`.
    pub fn whereabouts(&self) -> HashMap<&str, String> {
        let mut found: HashMap<&str, (bool, BTreeSet<Option<&str>>)> = HashMap::new();
        for e in self.envoy.iter().flat_map(|e| &e.endpoints) {
            let entry = found.entry(e.cluster.as_str()).or_default();
            match self.is_remote(e) {
                Some(_) => {
                    entry.1.insert(e.origin.as_deref());
                }
                None => entry.0 = true,
            }
        }
        found.retain(|_, (_, away)| !away.is_empty());
        let text = |(here, away): (bool, BTreeSet<Option<&str>>)| {
            let names: Vec<&str> = away.iter().flatten().copied().collect();
            let away = match (&names[..], away.len()) {
                ([name], 1) => self.short_cluster_name(name),
                // Without names, there is no telling how many they are.
                ([], _) => "elsewhere".to_string(),
                (_, n) => format!("{n} clusters"),
            };
            if here { format!("here + {away}") } else { away }
        };
        found
            .into_iter()
            .map(|(cluster, places)| (cluster, text(places)))
            .collect()
    }

    /// Whether a service has endpoints, and none in this cluster.
    pub fn is_elsewhere(&self, cluster: &str) -> bool {
        let places = self.places(cluster);
        !places.is_empty() && places.iter().all(|p| p.remote.is_some())
    }

    pub fn data_plane(&self, w: &WorkloadInfo) -> DataPlane {
        let ns_ambient = self
            .namespaces
            .iter()
            .any(|ns| ns.name == w.namespace && ns.ambient);
        w.data_plane(ns_ambient)
    }

    /// Whether ztunnel carries the traffic of this pod, or is about to.
    pub fn is_ambient(&self, w: &WorkloadInfo) -> bool {
        matches!(self.data_plane(w), DataPlane::Ambient | DataPlane::Pending)
    }

    /// Whether its Access tab has a section for each way in, or out.
    pub fn has_ways(&self, w: &WorkloadInfo) -> bool {
        self.is_ambient(w) || w.is_waypoint()
    }

    /// Its version tells what it sends to ztunnel.
    pub(super) fn istiod_version(&self) -> Option<&str> {
        match &self.cluster {
            ClusterState::Loaded(info) => info.istiod.version.as_deref(),
            _ => None,
        }
    }

    /// Of the mesh, as the certificate of the open pod has it.
    pub(super) fn trust_domain(&self) -> Option<String> {
        let secrets = match (&self.envoy, self.ztunnel.value()) {
            (Some(envoy), _) => &envoy.secrets,
            (None, Some(ztunnel)) => &ztunnel.secrets,
            (None, None) => return None,
        };
        let own = secrets.iter().find(|s| s.name == mtls::IDENTITY)?;
        own.certs.first()?.trust_domain().map(String::from)
    }

    pub fn as_peer(&self, w: &WorkloadInfo) -> Peer {
        Peer {
            namespace: w.namespace.clone(),
            service_account: w.service_account.clone(),
            labels: w.labels.clone(),
            in_mesh: w.has_sidecar || self.is_ambient(w),
            trust_domain: self.trust_domain(),
        }
    }

    pub fn showing_routes(&self) -> bool {
        self.on_routes_tab() && !self.show_inbound
    }

    pub fn showing_inbound(&self) -> bool {
        self.on_routes_tab() && self.show_inbound
    }

    /// Whether the detail view shows this tab, with nothing on top of it.
    pub(super) fn showing_tab(&self, tab: usize) -> bool {
        self.selected_workload.is_some()
            && !self.covered()
            && self.selected_resource.is_none()
            && self.request.is_none()
            && self.simulation.is_none()
            && self.detail_tab == tab
    }

    pub fn on_routes_tab(&self) -> bool {
        self.showing_tab(ROUTES_TAB)
    }

    pub fn visible_routes(&self) -> Vec<&RouteRow> {
        let rows = self.envoy.iter().flat_map(|e| &e.routes);
        rows.filter(|r| route_has_text(r, &self.filters.routes, self.home_namespace()))
            .collect()
    }

    /// Rows of the side of Routes on screen that pass the filter, and the
    /// selected one.
    pub fn table_rows(&self) -> (Vec<TableRow<'_>>, usize) {
        let (rows, cursor) = if self.show_inbound {
            let own = self.envoy.as_ref().map_or(&[][..], |e| &e.routes);
            let home = self.home_namespace();
            let mut rows = self
                .inbound
                .value()
                .map_or_else(Vec::new, |found| inbound::table(found, own, home));
            rows.retain(|r| route_has_text(&r.route, &self.filters.routes, home));
            (rows, self.inbound_cursor)
        } else {
            let own = |route| TableRow {
                from: Origin::Own,
                route: Cow::Borrowed(route),
                problem: None,
            };
            (
                self.visible_routes().into_iter().map(own).collect(),
                self.routes_cursor,
            )
        };
        let last = rows.len().saturating_sub(1);
        (rows, cursor.min(last))
    }

    pub fn showing_logs(&self) -> bool {
        self.showing_tab(LOGS_TAB)
    }

    pub fn selected_namespace(&self) -> Option<&str> {
        self.namespaces_list
            .selected()
            .and_then(|i| self.namespaces.get(i))
            .map(|ns| ns.name.as_str())
    }

    pub fn selected_ns_injection(&self) -> Option<&k8s::Injection> {
        self.namespaces_list
            .selected()
            .and_then(|i| self.namespaces.get(i))
            .map(|ns| &ns.injection)
    }

    pub fn selected_ns_ambient(&self) -> Option<bool> {
        self.namespaces_list
            .selected()
            .and_then(|i| self.namespaces.get(i))
            .map(|ns| ns.ambient)
    }

    pub fn selected_ns_workloads(&self) -> Vec<&WorkloadInfo> {
        let mut workloads = self.ns_workloads();
        workloads.retain(|w| has_text(&w.name, &self.filters.workloads));
        workloads
    }

    pub fn ns_workloads(&self) -> Vec<&WorkloadInfo> {
        match self.selected_namespace() {
            Some(ns) => self
                .workloads
                .iter()
                .filter(|w| w.namespace == ns)
                .collect(),
            None => Vec::new(),
        }
    }
}
