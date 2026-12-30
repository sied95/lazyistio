//! Simulating a request: where it would go and who would let it in. No
//! traffic is sent.

use super::events::AppEvent;
use super::{App, Focus, Prompt, PromptKind};
use crate::k8s::{self, SimulationEvidence, WorkloadInfo};
use crate::mesh::ambient::{self, Choice, Reads, Unusable};
use crate::mesh::authz::{self, AuthzPolicy, Call, Decision, Peer};
use crate::mesh::envoy::{EndpointEntry, PathDest, RouteRow};
use crate::mesh::gateway::{self, Scenario, Server};
use crate::mesh::inbound::{self, EastWest, GatewayRoutes, Inbound, Ref};
use crate::mesh::mtls::{self, Mode, Outbound};
use crate::mesh::sidecar::{self, Egress};
use crate::mesh::simulate::{self, Outcome, Proxy, Request, Resolution};
use crate::mesh::{diagnose, envoy, ztunnel};
use std::cmp::Reverse;
use std::collections::BTreeMap;

pub struct Simulation {
    id: u64,
    /// As typed, to edit it again.
    pub text: String,
    pub request: Request,
    /// Sent by a client outside the mesh, instead of the open workload.
    pub through_gateway: bool,
    /// `None` while the routes are being read.
    pub route: Option<SimulatedRoute>,
    /// `None` while it is being gathered.
    pub evidence: Option<SimulationEvidence>,
}

pub struct SimulatedRoute {
    pub resolution: Resolution,
    /// Gateway the request comes through, and the pod whose routes were read.
    pub gateway: Option<(Ref, Ref)>,
    /// Port of the gateway that takes it.
    pub server: Option<Server>,
    /// Name the request must arrive with, when it was given a short one that
    /// the gateway does not know.
    pub full_host: Option<String>,
    /// East-west gateway instead, for callers in another network.
    pub east_west: Option<EastWest>,
    /// How it leaves, when the caller is in ambient mode.
    pub ambient: Option<AmbientWay>,
}

/// What the ztunnel of the caller does with the request.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct AmbientWay {
    /// The service that is called. `None` when ztunnel does not know the host.
    pub service: Option<Ref>,
    /// The waypoint in front of it, and the pod whose routes were read.
    pub waypoint: Option<(Ref, Ref)>,
    /// Of the destinations, as the last one that chooses among them has them.
    pub endpoints: Vec<EndpointEntry>,
}

/// The Service a pod was called by, on which port of it, and by whom.
type Called<'a> = (&'a Ref, Option<u32>, CallerKind);

impl SimulatedRoute {
    fn new(resolution: Resolution) -> Self {
        Self {
            resolution,
            gateway: None,
            server: None,
            full_host: None,
            east_west: None,
            ambient: None,
        }
    }

    /// Whether the gateway ends the mTLS of the mesh.
    pub fn is_mutual(&self) -> bool {
        self.server
            .as_ref()
            .is_some_and(|s| s.scenario.is_for_mesh())
    }

    /// Whether the caller is a workload of the mesh, though not known which.
    pub fn is_from_mesh(&self) -> bool {
        self.is_mutual() || self.east_west.is_some()
    }
}

/// How good an answer is, best first.
fn rank(outcome: &Outcome) -> u8 {
    match outcome {
        Outcome::Route(_) | Outcome::Connection { .. } => 0,
        Outcome::NoRoute => 1,
        Outcome::HttpsOnly => 2,
        Outcome::UnknownHost => 3,
        _ => 4,
    }
}

/// Follow a request through a gateway: by every port that takes this kind of
/// request, keeping the best answer.
fn through_gateway(
    g: &GatewayRoutes,
    found: &Inbound,
    request: &Request,
    home: &str,
    own: &[RouteRow],
) -> SimulatedRoute {
    let gateway = Some((g.gateway.clone(), g.pod.clone()));
    let mut best: Option<SimulatedRoute> = None;
    let mut keep = |new: SimulatedRoute| {
        if best
            .as_ref()
            .is_none_or(|b| rank(&new.resolution.outcome) < rank(&b.resolution.outcome))
        {
            best = Some(new);
        }
    };
    let mut plain = false;
    for server in &g.servers {
        let (mut resolution, full_host) = match server.scenario {
            // Their routes are all together, whatever the port.
            Scenario::Http | Scenario::HttpsRedirect if !request.https && !plain => {
                plain = true;
                let rows = g.routes.iter().filter(|r| r.config.starts_with("http."));
                resolve_names(&rows.cloned().collect::<Vec<_>>(), request, home)
            }
            // Workloads of the mesh call with plain HTTP, and their sidecar
            // makes it the mTLS that this port takes.
            Scenario::Https | Scenario::HttpsWithClientCert | Scenario::MeshHttp
                if request.https || server.scenario == Scenario::MeshHttp =>
            {
                let ours = |r: &&RouteRow| {
                    gateway::server_of(&g.servers, &g.gateway, &r.config) == Some(server)
                };
                let rows: Vec<RouteRow> = g.routes.iter().filter(ours).cloned().collect();
                resolve_names(&rows, request, home)
            }
            Scenario::Sni if request.https => {
                let bound = |e: &&inbound::Entry| e.gateways.iter().any(|x| x.gateway == g.gateway);
                let rows = found.entries.iter().filter(bound).flat_map(|e| &e.tls);
                (simulate::resolve_sni(rows, request), None)
            }
            _ => continue,
        };
        if let Outcome::Route(row) = &mut resolution.outcome {
            **row = inbound::with_health(row, own);
        }
        keep(SimulatedRoute {
            resolution,
            gateway: gateway.clone(),
            server: Some(server.clone()),
            full_host,
            east_west: None,
            ambient: None,
        });
    }
    best.unwrap_or_else(|| {
        let mut resolution = simulate::resolve(&[], request, Proxy::Gateway);
        resolution.outcome = Outcome::UnknownPort;
        SimulatedRoute {
            gateway,
            ..SimulatedRoute::new(resolution)
        }
    })
}

/// Resolve among the routes of one port. The second value is the full name of
/// the host, when only a short one was given: virtual hosts of a gateway have
/// none of those.
fn resolve_names(rows: &[RouteRow], request: &Request, home: &str) -> (Resolution, Option<String>) {
    let https = rows.iter().any(|r| r.config.starts_with("https."));
    let resolve = |request: &Request| {
        let mut r = simulate::resolve(
            rows,
            &Request {
                https,
                ..request.clone()
            },
            Proxy::Gateway,
        );
        r.sent.https = request.https;
        r
    };
    let resolution = resolve(request);
    if resolution.outcome != Outcome::UnknownHost {
        return (resolution, None);
    }
    let domains = rows.iter().flat_map(|r| r.spec.domains.iter());
    let mut names = domains.map(|d| d.split(':').next().unwrap_or(d));
    match names.find(|d| d.contains(".svc.") && sidecar::is_same_host(&request.host, d, home)) {
        Some(full) => (
            resolve(&Request {
                host: full.to_string(),
                ..request.clone()
            }),
            Some(full.to_string()),
        ),
        None => (resolution, None),
    }
}

/// What a pod does with the request before the application sees it.
#[derive(Debug, Clone, PartialEq)]
pub enum Gate {
    /// The pod only takes mTLS, and the caller cannot provide it.
    NoMtls,
    /// An east-west gateway only reaches pods with a sidecar.
    NoSidecar,
    /// An endpoint that is not a pod of this cluster: what happens there is
    /// not visible.
    Remote,
    Policies(Decision),
    /// A pod in ambient mode, called without a waypoint in between. ztunnel
    /// closes the connections it refuses. `skipped` is the waypoint this caller
    /// does not go through, though the Service has it.
    Ztunnel {
        decision: Decision,
        skipped: Option<Ref>,
    },
    /// The waypoint `id` decides, and then the pod does about the waypoint.
    Waypoint {
        id: Ref,
        policies: Decision,
        pod: Decision,
        by: PodProxy,
    },
}

/// What a pod has in front of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PodProxy {
    Ztunnel,
    Sidecar,
    None,
}

impl Gate {
    /// What each one on the way decides.
    fn decisions(&self) -> Vec<&Decision> {
        match self {
            Gate::Policies(d) | Gate::Ztunnel { decision: d, .. } => vec![d],
            Gate::Waypoint { policies, pod, .. } => vec![policies, pod],
            Gate::NoMtls | Gate::NoSidecar | Gate::Remote => Vec::new(),
        }
    }

    pub fn is_shut(&self) -> bool {
        matches!(self, Gate::NoMtls | Gate::NoSidecar)
            || (self.decisions().iter()).any(|d| matches!(d, Decision::Denied(_)))
    }

    pub fn is_open(&self) -> bool {
        let all = self.decisions();
        let open = |d: &&Decision| matches!(d, Decision::Allowed(_) | Decision::NotEnforced);
        !all.is_empty() && all.iter().all(open)
    }
}

/// Who calls, as far as waypoints are concerned.
#[derive(Clone, Copy, PartialEq)]
enum CallerKind {
    /// Its ztunnel sends the request to the waypoint.
    Ambient,
    /// Goes to the waypoint only when told to.
    Gateway,
    /// Calls the pods itself.
    Other,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Reach {
    Loading,
    /// Not a Service of this cluster: the mesh has no say there.
    External,
    Unknown(String),
    /// How many pods give each answer.
    Pods(Vec<(Gate, usize)>),
}

impl App {
    /// Ask for a request to simulate, starting from the last one, or from one
    /// that takes the selected route.
    pub(super) fn ask_request(&mut self) {
        let text = match &self.simulation {
            Some(s) => s.text.clone(),
            None if self.on_routes_tab() => {
                let home = self.selected_workload.as_ref().map_or("", |w| &w.namespace);
                let (rows, at) = self.table_rows();
                rows.get(at)
                    .filter(|r| r.problem.is_none() && !envoy::is_catch_all(&r.route.vhost))
                    .map_or_else(String::new, |r| simulate::example(&r.route, home))
            }
            None => String::new(),
        };
        self.prompt = Some(Prompt {
            kind: PromptKind::Request,
            text,
            picked: None,
            error: None,
        });
    }

    pub(super) fn start_simulation(&mut self, text: &str) -> Result<(), String> {
        let request = Request::parse(text)?;
        // From the side of Routes on screen; the same one when edited.
        let through_gateway = self
            .simulation
            .as_ref()
            .map_or(self.show_inbound, |s| s.through_gateway);
        self.simulation = Some(Simulation {
            id: 0,
            text: text.trim().to_string(),
            request,
            through_gateway,
            route: None,
            evidence: None,
        });
        self.selected_resource = None;
        self.uncover();
        self.request = None;
        self.detail_scroll = 0;
        self.focus = Focus::Detail;
        self.resolve_simulation();
        Ok(())
    }

    /// Simulate the same request from the other side.
    pub(super) fn switch_simulation(&mut self) {
        if let Some(s) = &mut self.simulation {
            s.through_gateway = !s.through_gateway;
            self.detail_scroll = 0;
            self.resolve_simulation();
        }
    }

    #[cfg(test)]
    pub fn request_id(&self) -> u64 {
        self.request_id
    }

    /// Whether the simulation is what the detail view is showing.
    pub fn simulating(&self) -> bool {
        self.simulation.is_some() && !self.covered() && self.selected_resource.is_none()
    }

    pub(super) fn simulating_gateway(&self) -> bool {
        self.simulation.as_ref().is_some_and(|s| s.through_gateway)
    }

    /// Follow the request with the routes at hand, then ask for what it meets
    /// at the destination. Called again when newer routes arrive.
    pub(super) fn resolve_simulation(&mut self) {
        let Some(s) = &self.simulation else {
            return;
        };
        let own = self.envoy.as_ref().map_or(&[][..], |e| &e.routes);
        let home = self
            .selected_workload
            .as_ref()
            .map_or(String::new(), |w| w.namespace.clone());
        let route = if s.through_gateway {
            let entrance = self
                .inbound
                .value()
                .and_then(|found| self.through_east_west(found, &s.request, &home));
            entrance.or_else(|| {
                self.inbound.value().map(|found| {
                    let tried = found
                        .gateway_routes
                        .iter()
                        .map(|g| through_gateway(g, found, &s.request, &home, own));
                    // The first of the best: usually only one knows the host.
                    tried
                        .min_by_key(|r| rank(&r.resolution.outcome))
                        .unwrap_or_else(|| {
                            SimulatedRoute::new(simulate::resolve(&[], &s.request, Proxy::Gateway))
                        })
                })
            })
        } else if self.simulating_ambient() {
            self.through_ztunnel(&s.request, &home)
        } else {
            self.envoy
                .as_ref()
                .map(|e| SimulatedRoute::new(simulate::resolve_outbound(e, &s.request, &home)))
        };
        if let Some(s) = &mut self.simulation {
            s.route = route;
            s.evidence = None;
        }
        self.spawn_simulation_evidence();
    }

    /// Whether a request of the open workload is simulated, and ztunnel is what
    /// takes it.
    pub(super) fn simulating_ambient(&self) -> bool {
        let w = self.selected_workload.as_ref();
        self.simulation.as_ref().is_some_and(|s| !s.through_gateway)
            && w.is_some_and(|w| self.is_ambient(w))
    }

    /// The service a request is for, as the ztunnel of the caller knows it.
    fn called_service(&self, request: &Request) -> Option<&ztunnel::Service> {
        let home = &self.selected_workload.as_ref()?.namespace;
        let all = &self.ztunnel.value()?.services;
        let found = all.iter().filter(|s| {
            s.hostname == request.host || sidecar::is_same_host(&request.host, &s.hostname, home)
        });
        // An exact name comes before a wildcard, and a longer one before others.
        found.min_by_key(|s| {
            let wildcard = s.hostname.starts_with('*');
            Reverse(if wildcard {
                s.hostname.len()
            } else {
                usize::MAX
            })
        })
    }

    /// The address of the waypoint in the way of the simulation, when it cannot
    /// be told whose it is.
    pub fn unnamed_waypoint(&self) -> Option<&str> {
        let s = self
            .simulation
            .as_ref()
            .filter(|_| self.simulating_ambient())?;
        let service = self.called_service(&s.request)?;
        let unnamed = service.waypoint_ref().is_none();
        service.waypoint.as_deref().filter(|_| unnamed)
    }

    /// The waypoint whose routes the simulation needs.
    pub(super) fn waypoint_on_the_way(&self) -> Option<Ref> {
        let s = self
            .simulation
            .as_ref()
            .filter(|_| self.simulating_ambient())?;
        self.called_service(&s.request)?.waypoint_ref()
    }

    /// Follow a request through the ztunnel of the open workload, and through
    /// the waypoint when there is one. `None` until all of it is read.
    fn through_ztunnel(&self, request: &Request, home: &str) -> Option<SimulatedRoute> {
        self.ztunnel.value()?;
        let mut resolution = simulate::resolve(&[], request, Proxy::Gateway);
        let Some(service) = self.called_service(request) else {
            resolution.outcome = Outcome::UnknownHost;
            return Some(SimulatedRoute {
                ambient: Some(AmbientWay::default()),
                ..SimulatedRoute::new(resolution)
            });
        };
        let mut way = AmbientWay {
            service: Some((service.namespace.clone(), service.name.clone())),
            ..AmbientWay::default()
        };
        let port = u64::from(request.port);
        if !service.ports.contains(&port) {
            resolution.outcome = Outcome::UnknownPort;
            resolution.other_ports = service.ports.iter().map(|p| *p as u32).collect();
        } else if let Some(id) = self.waypoint_on_the_way() {
            if self.waypoint.of() != Some(&format!("{}/{}", id.0, id.1)) {
                return None;
            }
            let (pod, view) = self.waypoint.value()?;
            // Its routes have the full name; a wildcard has no other.
            resolution = simulate::resolve_outbound(view, request, home);
            way.endpoints = view.endpoints.clone();
            way.waypoint = Some((id, pod.clone()));
        } else if service.waypoint.is_some() {
            // Going around it would tell something else.
            return None;
        } else {
            let cluster = format!("outbound|{port}||{}", service.hostname);
            way.endpoints = service
                .endpoints
                .iter()
                .map(|e| EndpointEntry {
                    cluster: cluster.clone(),
                    address: e.address.clone(),
                    port: e.ports.get(&port).copied().unwrap_or(port) as u32,
                    health: if e.healthy { "HEALTHY" } else { "UNHEALTHY" }.to_string(),
                    weight: 1,
                    priority: 0,
                    origin: None,
                })
                .collect();
            resolution.outcome = Outcome::Connection {
                tls: request.https,
                dests: vec![PathDest {
                    cluster,
                    weight: 100,
                    endpoints: Some((service.healthy(), service.endpoints.len())),
                    destination_rule: None,
                }],
            };
        }
        Some(SimulatedRoute {
            ambient: Some(way),
            ..SimulatedRoute::new(resolution)
        })
    }

    /// The way of a request from another network. `None` when the host is not a
    /// service, or no east-west gateway is there to take it.
    fn through_east_west(
        &self,
        found: &Inbound,
        request: &Request,
        home: &str,
    ) -> Option<SimulatedRoute> {
        let service = |fqdn: &str| sidecar::is_same_host(&request.host, fqdn, home);
        // Services of the pod, or any other its sidecar knows.
        let own = found
            .services
            .iter()
            .map(|s| format!("{s}.{home}.svc.cluster.local"));
        let view = self.envoy.as_ref()?;
        let known = view
            .clusters
            .iter()
            .filter_map(|c| Some(envoy::parse_cluster_name(&c.name)?.fqdn));
        let mut names = own.chain(known);
        let fqdn = names
            .find(|f| f.contains(".svc.") && service(f))
            .or_else(|| {
                // Not known here: a bare name still means a service next to it.
                let bare = !request.host.contains('.');
                bare.then(|| format!("{}.{home}.svc.cluster.local", request.host))
            })?;
        let gateway = found
            .east_west
            .iter()
            .find(|g| g.exposes(&fqdn))
            .or(found.east_west.first())?;
        // The sidecar of the caller picks the route. The mesh rules are taken
        // from the one of this pod.
        let mut resolution = simulate::resolve_outbound(view, request, home);
        let lost = match &resolution.outcome {
            Outcome::Route(row) => envoy::is_catch_all(&row.vhost),
            Outcome::UnknownHost | Outcome::UnknownPort | Outcome::Opaque => true,
            _ => false,
        };
        if lost {
            // Its own egress may leave the service out; the caller's may not.
            let cluster = format!("outbound|{}||{fqdn}", request.port);
            resolution.vhost = None;
            resolution.tried.clear();
            resolution.outcome = Outcome::Connection {
                tls: request.https,
                dests: vec![view.whole(&cluster)],
            };
        }
        Some(SimulatedRoute {
            east_west: Some(gateway.clone()),
            ..SimulatedRoute::new(resolution)
        })
    }

    fn spawn_simulation_evidence(&mut self) {
        self.request_id += 1;
        let id = self.request_id;
        let Some(s) = &mut self.simulation else {
            return;
        };
        s.id = id;
        let Some(route) = &s.route else {
            return;
        };
        let mut services: Vec<Ref> = match &route.resolution.outcome {
            Outcome::Route(row) => envoy::destinations(&row.route)
                .iter()
                .filter(|d| d.weight > 0)
                .filter_map(|d| diagnose::kubernetes_service(&d.cluster))
                .collect(),
            Outcome::Connection { dests, .. }
                if route.east_west.is_some() || route.ambient.is_some() =>
            {
                dests
                    .iter()
                    .filter_map(|d| diagnose::kubernetes_service(&d.cluster))
                    .collect()
            }
            _ => Vec::new(),
        };
        services.sort();
        services.dedup();
        let gateway = route.gateway.as_ref().map(|(_, pod)| pod.clone());
        if services.is_empty() && gateway.is_none() {
            s.evidence = Some(SimulationEvidence::default());
            return;
        }
        // The policies of a waypoint are where it is, or where the service is.
        let mut others: Vec<String> = Vec::new();
        if let Some(way) = &route.ambient
            && let Some((id, _)) = &way.waypoint
        {
            others.push(id.0.clone());
            others.extend(way.service.iter().map(|(ns, _)| ns.clone()));
        }
        let mut namespaces: Vec<&str> = services.iter().map(|(ns, _)| ns.as_str()).collect();
        namespaces.extend(gateway.iter().map(|(ns, _)| ns.as_str()));
        namespaces.extend(others.iter().map(String::as_str));
        namespaces.push(&self.profile.root_namespace);
        namespaces.sort();
        namespaces.dedup();
        let commands: Vec<String> = services
            .iter()
            .map(|(ns, name)| format!("kubectl get pods -n {ns} -l <selector of {name}>"))
            .chain(
                namespaces
                    .iter()
                    .map(|ns| format!("kubectl get ap,pa -n {ns} -o yaml")),
            )
            .collect();
        let client = self.client.clone();
        let root = self.profile.root_namespace.clone();
        let istiod = self.profile.istiod_namespace.clone();
        self.spawn_logged(
            (commands.join("; "), false),
            async move {
                Ok(k8s::gather_simulation(client, services, gateway, root, istiod, others).await)
            },
            |evidence| {
                let errors = evidence.errors();
                (!errors.is_empty()).then(|| errors.join("; "))
            },
            move |result| AppEvent::Simulated {
                id,
                evidence: result.unwrap_or_default(),
            },
        );
    }

    pub(super) fn set_simulation_evidence(&mut self, id: u64, evidence: SimulationEvidence) {
        if let Some(s) = self.simulation.as_mut().filter(|s| s.id == id) {
            s.evidence = Some(evidence);
        }
    }

    /// The `Sidecar` resource in effect for the open workload, among the ones of
    /// its namespace, and what its egress says about the host of a request.
    pub fn egress_of(&self, request: &Request) -> Option<(String, Egress)> {
        let w = self.selected_workload.as_ref()?;
        let all = self
            .resources
            .iter()
            .filter(|r| r.kind == "Sidecar" && r.namespace == w.namespace);
        let found = sidecar::in_effect(all.map(|r| &r.manifest), &w.labels)?;
        let name = found["metadata"]["name"]
            .as_str()
            .unwrap_or("?")
            .to_string();
        Some((
            name,
            sidecar::egress(found, &request.host, request.port, &w.namespace),
        ))
    }

    /// What the gateway itself does with the request.
    pub fn gateway_gate(&self, s: &Simulation) -> Option<Reach> {
        let route = s.route.as_ref()?;
        route.gateway.as_ref()?;
        let Some(evidence) = &s.evidence else {
            return Some(Reach::Loading);
        };
        Some(match evidence.gateway.as_ref()? {
            Err(e) => Reach::Unknown(e.clone()),
            Ok(pod) => {
                // `http.8080` or `https.443.<name>`: the port it listens on.
                let config = route
                    .resolution
                    .vhost
                    .as_ref()
                    .map(|(config, _)| config.as_str());
                let port = config.and_then(|c| c.split('.').nth(1)?.parse().ok());
                let source = Peer {
                    in_mesh: route.is_mutual(),
                    ..Peer::default()
                };
                let mut request = s.request.clone();
                request.host = route.full_host.clone().unwrap_or(request.host);
                let to = (pod, None);
                match self.gate(evidence, &source, to, &request, port, route.is_mutual()) {
                    Ok(gate) => Reach::Pods(vec![(gate, 1)]),
                    Err(e) => Reach::Unknown(e),
                }
            }
        })
    }

    /// What the pods of a destination do with the request.
    pub fn reach(&self, s: &Simulation, cluster: &str) -> Reach {
        let way = s.route.as_ref().and_then(|r| r.ambient.as_ref());
        let Some(service) = diagnose::kubernetes_service(cluster) else {
            if let Some(((ns, name), _)) = way.and_then(|w| w.waypoint.as_ref()) {
                return Reach::Unknown(format!(
                    "waypoint {ns}/{name} may have some for this ServiceEntry: see its Access tab"
                ));
            }
            // A ServiceEntry can also describe workloads of the mesh.
            let tls = self
                .envoy
                .iter()
                .flat_map(|e| &e.outbound_tls)
                .find(|(name, _)| name == cluster);
            return match tls {
                Some((_, Outbound::Auto(meshed, _) | Outbound::Required(meshed, _))) if *meshed > 0 => {
                    Reach::Unknown("part of the mesh through a ServiceEntry, whose workloads are not looked up".to_string())
                }
                _ => Reach::External,
            };
        };
        let (Some(evidence), Some(route)) = (&s.evidence, &s.route) else {
            return Reach::Loading;
        };
        let east_west = route.east_west.is_some();
        let source = match &evidence.gateway {
            // Someone with a sidecar, or the gateway would not take them.
            _ if east_west => Peer {
                in_mesh: true,
                ..Peer::default()
            },
            Some(Ok(pod)) => self.as_peer(pod),
            Some(Err(e)) => return Reach::Unknown(e.clone()),
            None => match &self.selected_workload {
                Some(w) => self.as_peer(w),
                None => return Reach::Loading,
            },
        };
        let caller = match (&evidence.gateway, &self.selected_workload) {
            (Some(_), _) => CallerKind::Gateway,
            (None, Some(w)) if !east_west && self.is_ambient(w) => CallerKind::Ambient,
            _ => CallerKind::Other,
        };
        // The addresses Envoy has for the cluster tell which pods of the
        // Service are in it: a subset leaves some out.
        let known = match way {
            Some(way) => &way.endpoints[..],
            None => self.envoy.as_ref().map_or(&[][..], |e| &e.endpoints),
        };
        let endpoints: Vec<_> = known.iter().filter(|e| e.cluster == cluster).collect();
        let pods = match evidence.pods.get(&service) {
            None => return Reach::Loading,
            // In a mesh of several clusters, the Service may be only in others.
            Some(Err(e)) if e.ends_with("not found") => {
                if !endpoints.is_empty() {
                    return Reach::Pods(vec![(Gate::Remote, endpoints.len())]);
                }
                return Reach::Unknown(format!(
                    "{e} in this cluster; if it runs in another one, they are there"
                ));
            }
            Some(Err(e)) => return Reach::Unknown(e.clone()),
            Some(Ok(pods)) => pods,
        };
        let subset = envoy::parse_cluster_name(cluster).is_some_and(|c| c.subset.is_some());
        if endpoints.is_empty() && subset {
            return Reach::Unknown(
                "the pods of this subset are not known to this sidecar".to_string(),
            );
        }
        let called_on = envoy::parse_cluster_name(cluster).map(|c| c.port);
        let mut gates: Vec<(Gate, usize)> = Vec::new();
        for pod in pods {
            let endpoint = endpoints.iter().find(|e| e.address == pod.ip);
            if !endpoints.is_empty() && endpoint.is_none() {
                continue;
            }
            let port = endpoint.map(|e| e.port);
            let gate = if east_west && !self.as_peer(pod).in_mesh {
                Ok(Gate::NoSidecar)
            } else if let Some(AmbientWay {
                service: Some(called),
                waypoint: Some((id, _)),
                ..
            }) = way
            {
                self.waypoint_gate(
                    evidence,
                    (&source, id, called),
                    pod,
                    &route.resolution.sent,
                    port,
                )
            } else {
                self.gate(
                    evidence,
                    &source,
                    (pod, Some((&service, called_on, caller))),
                    &route.resolution.sent,
                    port,
                    east_west,
                )
            };
            match gate {
                Err(e) => return Reach::Unknown(e),
                Ok(gate) => match gates.iter_mut().find(|(g, _)| *g == gate) {
                    Some((_, count)) => *count += 1,
                    None => gates.push((gate, 1)),
                },
            }
        }
        // Not a pod of the Service here: a gateway, or a pod of another cluster
        // in the same network. One that just went away looks the same, so
        // there must be a sign of it.
        let gone = |e: &&&envoy::EndpointEntry| pods.iter().all(|p| p.ip != e.address);
        let remote = endpoints
            .iter()
            .filter(gone)
            .filter(|e| self.is_remote(e).is_some())
            .count();
        if remote > 0 {
            gates.push((Gate::Remote, remote));
        }
        if gates.is_empty() {
            return Reach::Unknown("no current pod is behind this destination".to_string());
        }
        Reach::Pods(gates)
    }

    /// mTLS first, then the policies. The pod comes with the Service it was
    /// called by, on which port of it, and by whom. `port` is the one of the pod.
    fn gate(
        &self,
        evidence: &SimulationEvidence,
        source: &Peer,
        (pod, called): (&WorkloadInfo, Option<Called>),
        request: &Request,
        port: Option<u32>,
        any_caller: bool,
    ) -> Result<Gate, String> {
        let ns = &pod.namespace;
        let target = self.as_peer(pod);
        let policies = match evidence.policies.get(ns) {
            Some(Ok((policies, None))) => policies,
            // Deciding without some policies would be guessing.
            Some(Ok((_, Some(missing)))) => return Err(missing.clone()),
            Some(Err(e)) => return Err(e.clone()),
            None => return Err(format!("policies of {ns} were not read")),
        };
        let root = &self.profile.root_namespace;
        let mut source = source.clone();
        let ambient = self.is_ambient(pod);
        if target.in_mesh && evidence.gateway_name() != Some((ns, &pod.name)) {
            let Some((peer_auth, missing)) = evidence.peer_auth.get(ns) else {
                return Err(format!("PeerAuthentications of {ns} were not read"));
            };
            if let Some(missing) = missing {
                return Err(missing.clone());
            }
            let accepts = mtls::accepts(peer_auth, ns, &pod.labels, root);
            let own = accepts
                .ports
                .iter()
                .find(|(p, _)| Some(p) == port.map(|p| p.to_string()).as_ref());
            match own.map_or(accepts.mode, |(_, mode)| *mode) {
                Mode::Strict if !source.in_mesh => return Ok(Gate::NoMtls),
                // Without mTLS the caller has no identity. Ambient mode has no
                // such thing: HBONE always carries one.
                Mode::Disable if !ambient => source.in_mesh = false,
                _ => {}
            }
        }
        let call = Call {
            method: &request.method,
            host: &request.authority(),
            path: request.bare_path(),
            any_caller,
            port,
            header: &|name| request.header(name),
        };
        if ambient {
            return self.ambient_gate(evidence, &source, (pod, called), &call, policies);
        }
        Ok(Gate::Policies(authz::decide(
            policies, &source, &target, &call, root,
        )))
    }

    /// A pod called through waypoint `id`, which took the request for `called`:
    /// a route can send it on to another service.
    fn waypoint_gate(
        &self,
        evidence: &SimulationEvidence,
        (source, id, called): (&Peer, &Ref, &Ref),
        pod: &WorkloadInfo,
        request: &Request,
        port: Option<u32>,
    ) -> Result<Gate, String> {
        let root = &self.profile.root_namespace;
        let read = |ns: &String| match evidence.policies.get(ns) {
            Some(Ok((policies, None))) => Ok(policies),
            Some(Ok((_, Some(missing)))) => Err(missing.clone()),
            Some(Err(e)) => Err(e.clone()),
            None => Err(format!("policies of {ns} were not read")),
        };
        // Those of the root namespace come with each of the others.
        let mut all: BTreeMap<Ref, &AuthzPolicy> = BTreeMap::new();
        for ns in [&id.0, &called.0] {
            let found = read(ns)?.iter();
            all.extend(found.map(|p| ((p.namespace.clone(), p.name.clone()), p)));
        }
        let call = Call {
            method: &request.method,
            host: &request.authority(),
            path: request.bare_path(),
            any_caller: false,
            port,
            header: &|name| request.header(name),
        };
        // The waypoint gets it on the port of the Service.
        let at_waypoint = Call {
            port: Some(request.port.into()),
            ..call
        };
        let itself = self.waypoint_peer(id);
        let target = self.as_peer(pod);
        let own = read(&pod.namespace)?;
        let (by, decision) = if self.is_ambient(pod) {
            let version = evidence.ztunnels.get(&pod.enrolment.node);
            let reads = Reads::by(version.and_then(Option::as_deref), self.istiod_version());
            let decision = ambient::ztunnel_decides(own, &itself, &target, &call, root, reads);
            (PodProxy::Ztunnel, decision)
        } else {
            let decision = authz::decide(own, &itself, &target, &call, root);
            let by = if target.in_mesh {
                PodProxy::Sidecar
            } else {
                PodProxy::None
            };
            (by, decision)
        };
        Ok(Gate::Waypoint {
            id: id.clone(),
            policies: ambient::waypoint_decides(
                all.into_values(),
                id,
                Some(called),
                source,
                &at_waypoint,
                root,
            ),
            pod: decision,
            by,
        })
    }

    /// A waypoint, as the pods it calls see it.
    fn waypoint_peer(&self, id: &Ref) -> Peer {
        Peer {
            trust_domain: self.trust_domain(),
            ..ambient::waypoint_identity(id)
        }
    }

    /// The same for a pod in ambient mode.
    fn ambient_gate(
        &self,
        evidence: &SimulationEvidence,
        source: &Peer,
        (pod, called): (&WorkloadInfo, Option<Called>),
        call: &Call,
        policies: &[AuthzPolicy],
    ) -> Result<Gate, String> {
        let (root, target) = (&self.profile.root_namespace, self.as_peer(pod));
        let version = evidence.ztunnels.get(&pod.enrolment.node);
        let reads = Reads::by(version.and_then(Option::as_deref), self.istiod_version());
        let ztunnel =
            |source: &Peer| ambient::ztunnel_decides(policies, source, &target, call, root, reads);
        let found = called.and_then(|(id, port, caller)| {
            let ev = evidence.ambient.get(id)?;
            let (_, labels) = ev.services.iter().find(|(service, _)| service == id)?;
            Some((id, port, caller, ev, labels))
        });
        let Some((service, port, caller, ev, labels)) = found else {
            return Ok(Gate::Ztunnel {
                decision: ztunnel(source),
                skipped: None,
            });
        };
        let goes = match caller {
            CallerKind::Ambient => true,
            CallerKind::Gateway => ambient::ingress_uses_waypoint(labels, &ev.namespace_labels),
            CallerKind::Other => false,
        };
        match ambient::choose(ev, labels, &pod.namespace, true) {
            Choice::Ready(id) if goes => {
                let all = policies.iter().chain(&ev.waypoint_policies);
                let itself = self.waypoint_peer(&id);
                // The waypoint gets it on the port of the Service.
                let at_waypoint = Call { port, ..*call };
                Ok(Gate::Waypoint {
                    policies: ambient::waypoint_decides(
                        all,
                        &id,
                        Some(service),
                        source,
                        &at_waypoint,
                        root,
                    ),
                    pod: ztunnel(&itself),
                    by: PodProxy::Ztunnel,
                    id,
                })
            }
            Choice::Unusable(_, Unusable::Unread) if goes => Err(ev.missing.join("; ")),
            choice => Ok(Gate::Ztunnel {
                decision: ztunnel(source),
                skipped: match choice {
                    Choice::Ready(id) => Some(id),
                    _ => None,
                },
            }),
        }
    }
}

impl SimulationEvidence {
    /// Clients reach a gateway from outside: PeerAuthentication is about
    /// calls between workloads, not about them.
    fn gateway_name(&self) -> Option<(&String, &String)> {
        let gateway = self.gateway.as_ref()?.as_ref().ok()?;
        Some((&gateway.namespace, &gateway.name))
    }
}
