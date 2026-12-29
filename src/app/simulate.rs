//! Simulating a request: where it would go and who would let it in. No
//! traffic is sent.

use super::events::AppEvent;
use super::{App, Focus, Prompt, PromptKind};
use crate::k8s::{self, PodInfo, SimulationEvidence};
use crate::mesh::authz::{self, Call, Decision, Peer};
use crate::mesh::envoy::RouteRow;
use crate::mesh::gateway::{self, Scenario, Server};
use crate::mesh::inbound::{self, EastWest, GatewayRoutes, Inbound, Ref};
use crate::mesh::mtls::{self, Mode, Outbound};
use crate::mesh::sidecar::{self, Egress};
use crate::mesh::simulate::{self, Outcome, Proxy, Request, Resolution};
use crate::mesh::{diagnose, envoy};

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
}

impl SimulatedRoute {
    fn new(resolution: Resolution) -> Self {
        Self {
            resolution,
            gateway: None,
            server: None,
            full_host: None,
            east_west: None,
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
        let text = match self.simulation() {
            Some(s) => s.text.clone(),
            None if self.on_routes_tab() => {
                let home = self.pod().map_or("", |w| &w.namespace);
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
            .simulation()
            .map_or(self.show_inbound, |s| s.through_gateway);
        let Some(open) = &mut self.open else {
            return Err("open a workload first (:pods)".to_string());
        };
        open.request = None;
        open.simulation = Some(Simulation {
            id: 0,
            text: text.trim().to_string(),
            request,
            through_gateway,
            route: None,
            evidence: None,
        });
        self.selected_resource = None;
        self.uncover();
        self.detail_scroll = 0;
        self.focus = Focus::Detail;
        self.resolve_simulation();
        Ok(())
    }

    /// Simulate the same request from the other side.
    pub(super) fn switch_simulation(&mut self) {
        if let Some(s) = self.simulation_mut() {
            s.through_gateway = !s.through_gateway;
            self.detail_scroll = 0;
            self.resolve_simulation();
        }
    }

    fn simulation_mut(&mut self) -> Option<&mut Simulation> {
        self.open.as_mut()?.simulation.as_mut()
    }

    #[cfg(test)]
    pub fn request_id(&self) -> u64 {
        self.request_id
    }

    /// Whether the simulation is what the detail view is showing.
    pub fn simulating(&self) -> bool {
        self.simulation().is_some() && !self.covered() && self.selected_resource.is_none()
    }

    pub(super) fn simulating_gateway(&self) -> bool {
        self.simulation().is_some_and(|s| s.through_gateway)
    }

    /// Follow the request with the routes at hand, then ask for what it meets
    /// at the destination. Called again when newer routes arrive.
    pub(super) fn resolve_simulation(&mut self) {
        let Some(s) = self.simulation() else {
            return;
        };
        let own = self.envoy().map_or(&[][..], |e| &e.routes);
        let home = self.pod().map_or(String::new(), |w| w.namespace.clone());
        let route = if s.through_gateway {
            let entrance = self
                .inbound()
                .and_then(|found| self.through_east_west(found, &s.request, &home));
            entrance.or_else(|| {
                self.inbound().map(|found| {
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
        } else {
            self.envoy()
                .map(|e| SimulatedRoute::new(simulate::resolve_outbound(e, &s.request, &home)))
        };
        if let Some(s) = self.simulation_mut() {
            s.route = route;
            s.evidence = None;
        }
        self.spawn_simulation_evidence();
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
        let view = self.envoy()?;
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
        let Some(s) = self.open.as_mut().and_then(|open| open.simulation.as_mut()) else {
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
            Outcome::Connection { dests, .. } if route.east_west.is_some() => dests
                .iter()
                .filter_map(|d| diagnose::kubernetes_service(&d.cluster))
                .collect(),
            _ => Vec::new(),
        };
        services.sort();
        services.dedup();
        let gateway = route.gateway.as_ref().map(|(_, pod)| pod.clone());
        if services.is_empty() && gateway.is_none() {
            s.evidence = Some(SimulationEvidence::default());
            return;
        }
        let mut namespaces: Vec<&str> = services.iter().map(|(ns, _)| ns.as_str()).collect();
        namespaces.extend(gateway.iter().map(|(ns, _)| ns.as_str()));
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
        self.spawn_logged(
            (commands.join("; "), false),
            async move { Ok(k8s::gather_simulation(client, services, gateway, root).await) },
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
        if let Some(s) = self.simulation_mut().filter(|s| s.id == id) {
            s.evidence = Some(evidence);
        }
    }

    /// The `Sidecar` resource in effect for the open workload, among the ones of
    /// its namespace, and what its egress says about the host of a request.
    pub fn egress_of(&self, request: &Request) -> Option<(String, Egress)> {
        let w = self.pod()?;
        let all = self
            .resources()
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
                match self.gate(evidence, &source, pod, &request, port, route.is_mutual()) {
                    Ok(gate) => Reach::Pods(vec![(gate, 1)]),
                    Err(e) => Reach::Unknown(e),
                }
            }
        })
    }

    /// What the pods of a destination do with the request.
    pub fn reach(&self, s: &Simulation, cluster: &str) -> Reach {
        let Some(service) = diagnose::kubernetes_service(cluster) else {
            // A ServiceEntry can also describe workloads of the mesh.
            let tls = self
                .envoy()
                .into_iter()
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
            None => match self.pod() {
                Some(w) => self.as_peer(w),
                None => return Reach::Loading,
            },
        };
        // The addresses Envoy has for the cluster tell which pods of the
        // Service are in it: a subset leaves some out.
        let endpoints: Vec<_> = self
            .envoy()
            .into_iter()
            .flat_map(|e| &e.endpoints)
            .filter(|e| e.cluster == cluster)
            .collect();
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
        let mut gates: Vec<(Gate, usize)> = Vec::new();
        for pod in pods {
            let endpoint = endpoints.iter().find(|e| e.address == pod.ip);
            if !endpoints.is_empty() && endpoint.is_none() {
                continue;
            }
            let port = endpoint.map(|e| e.port);
            let gate = if east_west && !self.as_peer(pod).in_mesh {
                Ok(Gate::NoSidecar)
            } else {
                self.gate(
                    evidence,
                    &source,
                    pod,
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

    /// mTLS first, then the policies.
    fn gate(
        &self,
        evidence: &SimulationEvidence,
        source: &Peer,
        pod: &PodInfo,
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
                // Without mTLS the caller has no identity.
                Mode::Disable => source.in_mesh = false,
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
        Ok(Gate::Policies(authz::decide(
            policies, &source, &target, &call, root,
        )))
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
