//! Why did this request fail? (pure)
//!
//! Combines one access-log entry (what Envoy saw then) with the mesh
//! configuration (what is there now). The response flag says which family of
//! problem it is; the configuration says where. Since the two are from
//! different moments, every conclusion carries a [`Certainty`], and a
//! configuration that looks fine today is reported as such.

use crate::mesh::describe::pairs;
use crate::mesh::envoy::{self, PathAction, PathDest, PathRoute, PathTarget};
use crate::mesh::explain;
use crate::mesh::observability::AccessLog;
use serde_json::{Map, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Certainty {
    /// Follows from the log or the configuration.
    Fact,
    /// The usual cause, not proven by what we read.
    Likely,
    /// The evidence does not explain it (anymore).
    #[default]
    Unsure,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    Ok,
    Bad,
    Unknown,
}

/// One checked item, in the order the request goes through them.
#[derive(Debug, Clone, PartialEq)]
pub struct Step {
    pub mark: Mark,
    pub label: &'static str,
    pub text: String,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Diagnosis {
    pub headline: String,
    pub certainty: Certainty,
    pub steps: Vec<Step>,
    pub advice: Vec<String>,
    /// Manifest of the resource to look at, if one is to blame.
    pub resource: Option<Value>,
}

/// A lookup in the cluster: found, absent, or not readable.
pub type Lookup<T> = Result<Option<T>, String>;

#[derive(Debug, Clone, PartialEq, Default)]
pub struct PodFacts {
    pub name: String,
    pub labels: Map<String, Value>,
    pub ready: bool,
    pub ip: String,
}

/// What was read from the cluster to explain one entry. `None` means the
/// lookup does not apply (e.g. no Service behind an external host).
#[derive(Debug, Clone, Default)]
pub struct Evidence {
    pub subject: Option<Result<Subject, String>>,
    pub service_selector: Option<Lookup<Map<String, Value>>>,
    pub virtual_service: Option<Lookup<Value>>,
    pub destination_rule: Option<Lookup<Value>>,
    pub pods: Option<Result<Vec<PodFacts>, String>>,
    /// The same request in the destination's own access log.
    pub upstream_log: Option<Lookup<AccessLog>>,
}

impl Evidence {
    /// Lookups that failed, for the command log.
    pub fn errors(&self) -> Vec<String> {
        [
            self.subject.as_ref().and_then(|r| r.as_ref().err()),
            self.service_selector
                .as_ref()
                .and_then(|r| r.as_ref().err()),
            self.virtual_service.as_ref().and_then(|r| r.as_ref().err()),
            self.destination_rule
                .as_ref()
                .and_then(|r| r.as_ref().err()),
            self.pods.as_ref().and_then(|r| r.as_ref().err()),
            self.upstream_log.as_ref().and_then(|r| r.as_ref().err()),
        ]
        .into_iter()
        .flatten()
        .cloned()
        .collect()
    }
}

/// Where the request was going, according to the sidecar's configuration.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Subject {
    /// Virtual host for the requested authority.
    pub target: Option<PathTarget>,
    /// Envoy cluster that got (or should have gotten) the request.
    pub cluster: Option<String>,
    /// Routes of `target` leading to `cluster`.
    pub routes: Vec<PathRoute>,
    pub dest: Option<PathDest>,
    /// Clusters the routes mention but Envoy does not have.
    pub missing: Vec<String>,
}

impl Subject {
    /// `(namespace, service)` of a Kubernetes destination.
    pub fn service(&self) -> Option<(String, String)> {
        kubernetes_service(self.cluster.as_deref()?)
    }

    pub fn virtual_service(&self) -> Option<(String, String)> {
        self.routes
            .iter()
            .find_map(|r| r.virtual_service().cloned())
    }
}

/// `(namespace, service)` behind an Istio cluster name.
pub fn kubernetes_service(cluster: &str) -> Option<(String, String)> {
    let fqdn = envoy::parse_cluster_name(cluster)?.fqdn;
    let mut labels = fqdn.split('.');
    match (labels.next(), labels.next(), labels.next()) {
        (Some(name), Some(ns), Some("svc")) => Some((ns.to_string(), name.to_string())),
        _ => None,
    }
}

pub fn is_inbound(entry: &AccessLog) -> bool {
    entry.cluster.starts_with("inbound|")
}

/// Entries the destination's sidecar wrote while receiving. A request denied
/// by a policy never reaches a cluster, so it has none.
pub fn is_inbound_or_denied(entry: &AccessLog) -> bool {
    is_inbound(entry) || (entry.cluster.is_empty() && rbac_policy(&entry.details).is_some())
}

/// The sidecar just relayed an error: only the destination knows more.
pub fn needs_upstream_log(entry: &AccessLog) -> bool {
    entry.status >= 400
        && entry.flags.is_empty()
        && !is_inbound(entry)
        && !entry.upstream_host.is_empty()
        && !entry.request_id.is_empty()
}

/// `host:port` -> `(host, port)`.
fn split_port(address: &str) -> (&str, Option<&str>) {
    match address.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            (host, Some(port))
        }
        _ => (address, None),
    }
}

/// Find in the sidecar's config where `entry` was going.
pub fn resolve(config_dump: &Value, entry: &AccessLog) -> Subject {
    let targets = envoy::path_targets(config_dump);
    let known: Vec<String> = envoy::parse_clusters(config_dump)
        .into_iter()
        .map(|c| c.name)
        .collect();
    let logged = Some(entry.cluster.clone()).filter(|c| !c.is_empty());

    let (host, asked_port) = split_port(&entry.authority);
    let port = split_port(&entry.local_address).1.or(asked_port);
    let answers = |t: &&PathTarget| {
        !host.is_empty()
            && (split_port(&t.vhost).0.eq_ignore_ascii_case(host)
                || t.domains
                    .iter()
                    .any(|d| split_port(d).0.eq_ignore_ascii_case(host)))
    };
    let leads_to = |t: &&PathTarget| {
        logged
            .as_ref()
            .is_some_and(|c| find_dest(&t.routes, c).is_some())
    };
    let candidates: Vec<&PathTarget> = targets.iter().filter(answers).collect();
    let target = candidates
        .iter()
        .copied()
        .find(|t| port.is_some() && split_port(&t.vhost).1 == port)
        .or_else(|| candidates.first().copied())
        .or_else(|| targets.iter().find(leads_to))
        .cloned();

    let mut subject = Subject {
        cluster: logged,
        ..Default::default()
    };
    if let Some(target) = target {
        for route in &target.routes {
            for d in envoy::destinations(route) {
                if !known.contains(&d.cluster) && !subject.missing.contains(&d.cluster) {
                    subject.missing.push(d.cluster.clone());
                }
            }
        }
        if subject.cluster.is_none() && has_flag(entry, "NC") {
            subject.cluster = subject.missing.first().cloned();
        }
        if let Some(cluster) = &subject.cluster {
            subject.dest = find_dest(&target.routes, cluster).cloned();
            subject.routes = target
                .routes
                .iter()
                .filter(|r| envoy::destinations(r).iter().any(|d| d.cluster == *cluster))
                .cloned()
                .collect();
        }
        subject.target = Some(target);
    }
    subject
}

fn find_dest<'a>(routes: &'a [PathRoute], cluster: &str) -> Option<&'a PathDest> {
    routes
        .iter()
        .flat_map(envoy::destinations)
        .find(|d| d.cluster == cluster)
}

fn has_flag(entry: &AccessLog, flag: &str) -> bool {
    entry.flags.split(',').any(|f| f == flag)
}

/// Pick, among `rules`, the DestinationRule for a service. Used when Envoy has
/// no cluster to tell which one applies.
pub fn rule_for_service<'a>(rules: &'a [Value], ns: &str, service: &str) -> Option<&'a Value> {
    let fqdn = format!("{service}.{ns}.svc.cluster.local");
    rules.iter().find(|dr| {
        let host = dr["spec"]["host"].as_str().unwrap_or("");
        if host.contains('.') {
            fqdn == host || fqdn.starts_with(&format!("{host}."))
        } else {
            // Short names resolve in the namespace of the rule.
            host == service && dr["metadata"]["namespace"].as_str() == Some(ns)
        }
    })
}

/// Working state while a diagnosis is being put together.
struct Case<'a> {
    entry: &'a AccessLog,
    ev: &'a Evidence,
    /// Namespace of the pod whose log this is.
    home: &'a str,
    subject: Subject,
    out: Diagnosis,
}

/// Explain one access-log entry of a pod in namespace `home`.
pub fn diagnose(entry: &AccessLog, ev: &Evidence, home: &str) -> Diagnosis {
    let mut case = Case {
        entry,
        ev,
        home,
        subject: match &ev.subject {
            Some(Ok(s)) => s.clone(),
            _ => Subject::default(),
        },
        out: Diagnosis::default(),
    };
    if let Some(Err(e)) = &ev.subject {
        let text = "unable to read the Envoy configuration";
        case.step_with(Mark::Unknown, "configuration", text, vec![e.clone()]);
    }
    case.run();
    case.out
}

impl Case<'_> {
    fn conclude(&mut self, certainty: Certainty, headline: impl Into<String>) {
        self.out.certainty = certainty;
        self.out.headline = headline.into();
    }

    fn step(&mut self, mark: Mark, label: &'static str, text: impl Into<String>) {
        self.step_with(mark, label, text, Vec::new());
    }

    fn step_with(
        &mut self,
        mark: Mark,
        label: &'static str,
        text: impl Into<String>,
        notes: Vec<String>,
    ) {
        self.out.steps.push(Step {
            mark,
            label,
            text: text.into(),
            notes,
        });
    }

    fn advise(&mut self, items: &[&str]) {
        self.out.advice.extend(items.iter().map(|s| s.to_string()));
    }

    /// Destination as shown to the reader: `reviews · v3 :9080`.
    fn dest_name(&self) -> String {
        match &self.subject.cluster {
            Some(c) => envoy::short_cluster(c, self.home),
            None => self.host(),
        }
    }

    fn host(&self) -> String {
        match self.entry.authority.as_str() {
            "" => "destination".to_string(),
            a => a.to_string(),
        }
    }

    fn request(&self) -> String {
        format!("{} {}", self.entry.method, self.entry.path)
    }

    fn run(&mut self) {
        let e = self.entry;
        let flag = |f: &str| has_flag(e, f);
        if let Some(policy) = rbac_policy(&e.details) {
            self.denied_by_policy(&policy, "this pod");
        } else if e.details == "direct_response" {
            self.direct_response();
        } else if flag("NR") {
            self.no_route();
        } else if flag("NC") {
            self.no_cluster();
        } else if flag("UH") {
            self.no_healthy_upstream();
        } else if flag("UO") {
            self.overflow();
        } else if flag("UF") {
            self.connection_failure();
        } else if flag("UC") || flag("UR") || flag("LR") {
            self.connection_closed();
        } else if flag("UT") {
            self.timeout();
        } else if flag("FI") || flag("DI") {
            self.fault();
        } else if flag("DC") {
            self.route_steps();
            self.conclude(
                Certainty::Fact,
                "The client closed the connection before the response was sent.",
            );
            self.advise(&[
                "Check whether the client timeout is shorter than the destination response time.",
            ]);
        } else if !e.flags.is_empty() {
            self.route_steps();
            let first = e.flags.split(',').next().unwrap_or("");
            self.conclude(
                Certainty::Fact,
                format!("Envoy reported {}: {}", e.flags, explain::summary(first)),
            );
        } else if e.status >= 400 {
            self.relayed_error();
        } else {
            self.route_steps();
            self.pod_step();
            self.conclude(
                Certainty::Fact,
                if e.status == 0 {
                    "TCP connection, no error recorded.".to_string()
                } else {
                    format!("Request succeeded: {} in {}ms.", e.status, e.duration_ms)
                },
            );
        }
    }

    /// The part of the way that worked: which route and which destination.
    fn route_steps(&mut self) {
        if is_inbound(self.entry) || !matches!(self.ev.subject, Some(Ok(_))) {
            return;
        }
        if self.subject.routes.is_empty() {
            if self.subject.cluster.is_some() {
                let text = format!(
                    "the current configuration has no route from {} to this destination",
                    self.host()
                );
                self.step(Mark::Unknown, "route", text);
            }
        } else {
            let routes: Vec<String> = self
                .subject
                .routes
                .iter()
                .map(|r| self.route_text(r))
                .collect();
            self.step(Mark::Ok, "route", routes.join("  or  "));
        }
        if self.subject.cluster.is_some() {
            let share = match &self.subject.dest {
                Some(d) if d.weight < 100 => format!("  ({}% of route traffic)", d.weight),
                _ => String::new(),
            };
            self.step(Mark::Ok, "destination", self.dest_name() + &share);
        }
    }

    /// `VS reviews → end-user=jason`
    fn route_text(&self, route: &PathRoute) -> String {
        let matches = match route.match_.as_str() {
            "" | "/*" => "all requests",
            m => m.strip_prefix("/* ").unwrap_or(m),
        };
        match &route.source {
            Some(s) if s.id.0 == self.home => format!("{} {} → {matches}", s.tag(), s.id.1),
            Some(s) => format!("{} {}/{} → {matches}", s.tag(), s.id.0, s.id.1),
            None => format!("default route → {matches}"),
        }
    }

    /// The pod that got the request, by the IP in the log.
    fn pod_step(&mut self) {
        if is_inbound(self.entry) || self.entry.upstream_host.is_empty() {
            return;
        }
        let address = self.entry.upstream_host.clone();
        match self.upstream_pod() {
            Some(p) => {
                let (mark, state) = if p.ready {
                    (Mark::Ok, "")
                } else {
                    (Mark::Bad, ", not ready")
                };
                let text = format!("{} ({address}{state})", p.name);
                self.step(mark, "pod", text);
            }
            None => {
                let text = format!("{address} — no current pod has this IP");
                self.step(Mark::Unknown, "pod", text);
            }
        }
    }

    fn upstream_pod(&self) -> Option<PodFacts> {
        let ip = split_port(&self.entry.upstream_host).0;
        let pods = self.ev.pods.as_ref()?.as_ref().ok()?;
        pods.iter().find(|p| p.ip == ip).cloned()
    }

    fn rule(&self) -> Option<&Value> {
        self.ev.destination_rule.as_ref()?.as_ref().ok()?.as_ref()
    }

    fn rule_name(&self) -> String {
        self.rule()
            .and_then(|dr| dr["metadata"]["name"].as_str())
            .unwrap_or("?")
            .to_string()
    }

    /// Labels of `subset` in the DestinationRule, if it defines the subset.
    fn subset_labels(&self, subset: &str) -> Option<Map<String, Value>> {
        let subset = self.rule()?["spec"]["subsets"]
            .as_array()?
            .iter()
            .find(|s| s["name"].as_str() == Some(subset))?;
        Some(subset["labels"].as_object().cloned().unwrap_or_default())
    }

    fn subset_names(&self) -> Vec<String> {
        self.rule()
            .and_then(|dr| dr["spec"]["subsets"].as_array())
            .into_iter()
            .flatten()
            .filter_map(|s| s["name"].as_str().map(String::from))
            .collect()
    }

    fn no_healthy_upstream(&mut self) {
        self.route_steps();
        let name = self.dest_name();
        let endpoints = self.subject.dest.as_ref().and_then(|d| d.endpoints);
        if let Some((ok, total)) = endpoints.filter(|(ok, _)| *ok > 0) {
            self.step(Mark::Ok, "endpoints", format!("{ok}/{total} healthy now"));
            self.conclude(
                Certainty::Unsure,
                format!("{name} had no healthy endpoints at the time, but has now. The current configuration looks correct."),
            );
            self.advise(&[
                "Check whether the destination pods were restarting or rolling out at the time.",
                "Check the DestinationRule for outlierDetection, which temporarily ejects endpoints after errors.",
            ]);
            return;
        }
        match endpoints {
            Some((ok, total)) => self.step(Mark::Bad, "endpoints", format!("{ok}/{total} healthy")),
            None => self.step(
                Mark::Unknown,
                "endpoints",
                "no data in the Envoy configuration",
            ),
        }
        self.conclude(Certainty::Fact, format!("{name} has no healthy endpoints."));
        self.why_no_endpoint();
    }

    /// Follow Service selector → subset labels → readiness until one breaks.
    fn why_no_endpoint(&mut self) {
        let Some((ns, service)) = self.subject.service() else {
            self.advise(&[
                "External host: verify that the ServiceEntry address is correct and reachable.",
            ]);
            return;
        };
        let selector = match &self.ev.service_selector {
            Some(Ok(Some(s))) => s.clone(),
            Some(Ok(None)) => {
                self.step(Mark::Bad, "service", format!("{service} not found in {ns}"));
                self.conclude(
                    Certainty::Fact,
                    format!("Service {service} does not exist in namespace {ns}."),
                );
                return;
            }
            _ => return,
        };
        let Some(Ok(pods)) = &self.ev.pods else {
            return;
        };
        if selector.is_empty() {
            self.step(
                Mark::Unknown,
                "service",
                format!("{service} has no selector"),
            );
            self.advise(&[
                "This Service relies on manually managed endpoints: verify that they exist.",
            ]);
            return;
        }

        let selected: Vec<&PodFacts> = pods.iter().filter(|p| has_labels(p, &selector)).collect();
        let wanted = pairs(&selector);
        if selected.is_empty() {
            self.step(
                Mark::Bad,
                "service",
                format!("{service} selects {wanted}: no pods"),
            );
            self.conclude(
                Certainty::Fact,
                format!("No pod in {ns} matches the selector of Service {service} ({wanted})."),
            );
            self.advise(&[
                "Verify that the deployment exists and has replicas.",
                "Compare the pod labels with the Service selector.",
            ]);
            return;
        }
        let text = format!("{service} selects {wanted}: {} pods", selected.len());
        self.step(Mark::Ok, "service", text);

        let subset = self
            .subject
            .cluster
            .as_deref()
            .and_then(envoy::parse_cluster_name)
            .and_then(|c| c.subset);
        let mut chosen = selected.clone();
        if let Some(subset) = subset {
            let rule = self.rule_name();
            let Some(labels) = self.subset_labels(&subset) else {
                self.step(
                    Mark::Unknown,
                    "subset",
                    format!("{subset} not found in the DestinationRule"),
                );
                return;
            };
            chosen.retain(|p| has_labels(p, &labels));
            let wanted = pairs(&labels);
            let text = format!("DR {rule}: {subset} = {wanted}");
            if chosen.is_empty() {
                let notes = labels
                    .keys()
                    .map(|key| format!("pods of {service} have {}", values_of(&selected, key)))
                    .collect();
                self.step_with(Mark::Bad, "subset", text, notes);
                self.conclude(
                    Certainty::Fact,
                    format!("Subset {subset} selects no pods: no pod of {service} has {wanted}."),
                );
                self.out.resource = self.rule().cloned();
                self.advise(&[
                    "Verify that the deployment for this version exists and has replicas.",
                    "Compare the subset labels with the pod labels.",
                    "If the version was retired, remove its weight from the VirtualService.",
                ]);
                return;
            }
            self.step(Mark::Ok, "subset", format!("{text}: {} pods", chosen.len()));
        }

        let waiting: Vec<String> = chosen
            .iter()
            .filter(|p| !p.ready)
            .map(|p| p.name.clone())
            .collect();
        if waiting.len() == chosen.len() {
            let text = format!("0/{} ready", chosen.len());
            self.step_with(Mark::Bad, "pods", text, waiting);
            self.conclude(
                Certainty::Fact,
                format!("Pods of {} exist, but none are ready.", self.dest_name()),
            );
            self.advise(&["Run kubectl describe pod to find out why they are not ready (probe, image, crash)."]);
        } else {
            let text = format!("{}/{} ready", chosen.len() - waiting.len(), chosen.len());
            self.step(Mark::Ok, "pods", text);
            self.conclude(
                Certainty::Likely,
                "Pods are ready, but the sidecar does not have their addresses.",
            );
            self.advise(&[
                "Check the proxy sync status in the Workloads panel.",
                "Verify that the pods expose the Service targetPort.",
            ]);
        }
    }

    fn no_cluster(&mut self) {
        self.route_steps();
        for s in &mut self.out.steps {
            if s.label == "destination" {
                s.mark = Mark::Bad;
            }
        }
        let missing = self
            .subject
            .cluster
            .clone()
            .filter(|c| self.subject.missing.contains(c));
        let Some(cluster) = missing else {
            self.conclude(
                Certainty::Unsure,
                "Envoy did not know the route destination at the time. All destinations exist in the current configuration.",
            );
            self.advise(&["Check whether a DestinationRule was created or changed shortly after the VirtualService."]);
            return;
        };
        let name = envoy::short_cluster(&cluster, self.home);
        let subset = envoy::parse_cluster_name(&cluster).and_then(|c| c.subset);
        let Some(subset) = subset else {
            self.conclude(
                Certainty::Fact,
                format!("The route points to {name}, which does not exist in the mesh."),
            );
            self.advise(&[
                "Verify the destination host in the VirtualService, including its namespace.",
            ]);
            self.blame_virtual_service();
            return;
        };
        match &self.ev.destination_rule {
            Some(Ok(Some(_))) if self.subset_labels(&subset).is_some() => {
                let text = format!("DR {} defines {subset}", self.rule_name());
                self.step(Mark::Ok, "subset", text);
                self.conclude(
                    Certainty::Likely,
                    format!("Subset {subset} exists in the DestinationRule but has not reached the sidecar."),
                );
                self.advise(&[
                    "Check the proxy sync status in the Workloads panel.",
                    "Verify that the DestinationRule exportTo includes this namespace.",
                ]);
                self.out.resource = self.rule().cloned();
            }
            Some(Ok(Some(_))) => {
                let defined = match self.subset_names() {
                    names if names.is_empty() => "none".to_string(),
                    names => names.join(", "),
                };
                let text = format!("DR {} does not define {subset}", self.rule_name());
                self.step_with(
                    Mark::Bad,
                    "subset",
                    text,
                    vec![format!("defined subsets: {defined}")],
                );
                self.conclude(
                    Certainty::Fact,
                    format!("The route points to subset {subset}, which the DestinationRule does not define."),
                );
                self.advise(&["Add the subset to the DestinationRule or correct its name in the VirtualService."]);
                self.out.resource = self.rule().cloned();
            }
            Some(Ok(None)) => {
                self.step(Mark::Bad, "subset", "no DestinationRule found for the host");
                self.conclude(
                    Certainty::Fact,
                    format!(
                        "The route points to subset {subset}, but no DestinationRule defines it."
                    ),
                );
                self.advise(&["Create a DestinationRule for the host with this subset."]);
                self.blame_virtual_service();
            }
            _ => self.conclude(
                Certainty::Fact,
                format!("The route points to {name}, which is unknown to Envoy."),
            ),
        }
    }

    fn blame_virtual_service(&mut self) {
        if let Some(Ok(Some(vs))) = &self.ev.virtual_service {
            self.out.resource = Some(vs.clone());
        }
    }

    fn no_route(&mut self) {
        if self.entry.details.contains("filter_chain_not_found") {
            self.conclude(
                Certainty::Likely,
                "The client did not use mTLS, and this workload only accepts mTLS.",
            );
            self.advise(&[
                "Verify that the client has a sidecar.",
                "Check for a STRICT PeerAuthentication; PERMISSIVE accepts both modes during a migration.",
            ]);
            return;
        }
        if is_inbound(self.entry) || !matches!(self.ev.subject, Some(Ok(_))) {
            self.conclude(
                Certainty::Fact,
                format!("No route matched {}.", self.request()),
            );
            return;
        }
        let host = self.host();
        let Some(target) = self.subject.target.clone() else {
            self.step(
                Mark::Bad,
                "host",
                format!("{host} is not in the sidecar configuration"),
            );
            self.conclude(
                Certainty::Fact,
                format!("Host {host} is unknown to the sidecar."),
            );
            self.advise(&[
                "Verify the service name and namespace.",
                "For an external host, check whether a ServiceEntry is missing.",
                "Check whether a Sidecar resource or the Service exportTo is hiding the host.",
            ]);
            return;
        };
        self.step(Mark::Ok, "host", format!("{host} is known"));
        let routes: Vec<String> = target.routes.iter().map(|r| self.route_text(r)).collect();
        if target
            .routes
            .iter()
            .any(|r| matches!(r.match_.as_str(), "" | "/*"))
        {
            self.step_with(Mark::Ok, "routes", "one route accepts all requests", routes);
            self.conclude(
                Certainty::Unsure,
                format!("No route matched {} at the time. The current configuration has a matching route.", self.request()),
            );
            return;
        }
        self.step_with(Mark::Bad, "routes", "none match this request", routes);
        self.conclude(
            Certainty::Fact,
            format!("No route of {host} matches {}.", self.request()),
        );
        self.advise(&[
            "Consider adding a default route (without match) at the end of the VirtualService.",
        ]);
        self.blame_virtual_service();
    }

    fn direct_response(&mut self) {
        let target = self.subject.target.clone();
        let answers = |r: &&PathRoute| matches!(r.action, PathAction::Respond(_));
        let route = target.as_ref().and_then(|t| t.routes.iter().find(answers));
        if let Some(route) = route {
            let text = self.route_text(route);
            self.step(Mark::Ok, "route", text);
        }
        self.conclude(
            Certainty::Fact,
            format!(
                "Response {} is configured on the route: Envoy did not call the destination.",
                self.entry.status
            ),
        );
        self.advise(&["Review directResponse in the VirtualService of the host."]);
    }

    fn connection_failure(&mut self) {
        self.route_steps();
        self.pod_step();
        let e = self.entry;
        let reason = format!("{} {}", e.details, e.transport_failure).to_lowercase();
        if !e.transport_failure.is_empty() {
            self.step(
                Mark::Bad,
                "connection",
                e.transport_failure.replace('_', " "),
            );
        }
        if reason.contains("tls") || reason.contains("ssl") {
            self.conclude(
                Certainty::Likely,
                "TLS settings do not match between the two sides.",
            );
            self.tls_step();
            self.advise(&[
                "Verify that the destination has a sidecar; ISTIO_MUTUAL fails without one.",
                "Compare the DestinationRule tls.mode with the destination PeerAuthentication.",
            ]);
        } else if is_inbound(e) {
            self.conclude(
                Certainty::Fact,
                "The sidecar received the request but could not connect to the application in this pod.",
            );
            self.advise(&[
                "Verify that the application is running and listening on this port.",
                "Verify that the Service targetPort is the port the application listens on.",
            ]);
        } else if reason.contains("refused") {
            self.conclude(
                Certainty::Fact,
                format!("{} refused the connection.", self.dest_name()),
            );
            self.advise(&[
                "Verify that the application listens on the Service targetPort.",
                "Check whether the pod was restarting at the time.",
            ]);
        } else {
            self.conclude(
                Certainty::Fact,
                format!("Unable to connect to {}.", self.dest_name()),
            );
            self.advise(&[
                "Check whether the destination pod was running at the time.",
                "Check whether a NetworkPolicy blocks this path.",
                "Compare the mTLS settings: the connection also fails if only one side requires it.",
            ]);
        }
    }

    fn connection_closed(&mut self) {
        self.route_steps();
        self.pod_step();
        let who = if is_inbound(self.entry) {
            "The application in this pod".to_string()
        } else {
            self.dest_name()
        };
        self.conclude(
            Certainty::Fact,
            format!("{who} closed the connection before completing the response."),
        );
        self.tls_step();
        self.advise(&[
            "Check whether the application crashed or restarted during the request.",
            "Compare keep-alive timeouts: an application timeout shorter than Envoy's causes intermittent failures.",
            "Check the mTLS settings: plaintext sent to an mTLS-only destination shows the same symptom.",
        ]);
    }

    /// Show an explicit client TLS mode, the usual suspect in mTLS conflicts.
    fn tls_step(&mut self) {
        let mode = self
            .rule()
            .and_then(|dr| dr["spec"]["trafficPolicy"]["tls"]["mode"].as_str())
            .map(String::from);
        if let Some(mode) = mode {
            let mark = if mode == "ISTIO_MUTUAL" {
                Mark::Ok
            } else {
                Mark::Unknown
            };
            let text = format!("DR {} sets tls.mode {mode}", self.rule_name());
            self.step(mark, "TLS", text);
            if mode != "ISTIO_MUTUAL" {
                self.out.resource = self.rule().cloned();
            }
        }
    }

    fn overflow(&mut self) {
        self.route_steps();
        self.conclude(
            Certainty::Fact,
            format!(
                "The connection or request limit for {} was reached.",
                self.dest_name()
            ),
        );
        let pool = self
            .rule()
            .map(|dr| dr["spec"]["trafficPolicy"]["connectionPool"].clone())
            .filter(Value::is_object);
        match pool {
            Some(pool) => {
                let text = format!("DR {} sets connectionPool", self.rule_name());
                self.step_with(
                    Mark::Bad,
                    "limit",
                    text,
                    vec![crate::mesh::describe::inline(&pool)],
                );
                self.out.resource = self.rule().cloned();
            }
            None => self.step(
                Mark::Unknown,
                "limit",
                "no top-level connectionPool in the DestinationRule",
            ),
        }
        self.advise(&[
            "Check whether the limit is too low for the traffic, or a slow destination is holding connections.",
        ]);
    }

    fn timeout(&mut self) {
        self.route_steps();
        self.pod_step();
        self.conclude(
            Certainty::Fact,
            format!(
                "{} did not respond in time: the route timed out after {}ms.",
                self.dest_name(),
                self.entry.duration_ms
            ),
        );
        let limits = self.rules_with("timeout");
        if !limits.is_empty() {
            self.step(
                Mark::Bad,
                "limit",
                format!("VirtualService sets timeout {}", limits.join(", ")),
            );
            self.blame_virtual_service();
        }
        self.advise(&[
            "Review the destination logs and metrics to find the source of the latency.",
            "Verify that the route timeout is realistic for this call.",
        ]);
    }

    fn fault(&mut self) {
        self.route_steps();
        let faults = self.rules_with("fault");
        if faults.is_empty() {
            self.conclude(
                Certainty::Unsure,
                "Envoy injected a fault deliberately. The current VirtualService has no fault: it may have been removed since.",
            );
        } else {
            self.step_with(Mark::Bad, "fault", "VirtualService injects faults", faults);
            self.conclude(
                Certainty::Fact,
                "The error was injected deliberately by the VirtualService (fault).",
            );
            self.blame_virtual_service();
        }
        self.advise(&["If no test is in progress, remove the fault from the VirtualService."]);
    }

    /// Values of `field` in the http rules of the VirtualService.
    fn rules_with(&self, field: &str) -> Vec<String> {
        let Some(Ok(Some(vs))) = &self.ev.virtual_service else {
            return Vec::new();
        };
        vs["spec"]["http"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| r.get(field))
            .map(crate::mesh::describe::inline)
            .collect()
    }

    fn relayed_error(&mut self) {
        let status = self.entry.status;
        if is_inbound(self.entry) {
            self.conclude(
                Certainty::Fact,
                format!("The application in this pod returned {status}. Istio only relayed it."),
            );
            self.advise(&["Review the application container logs around that time."]);
            return;
        }
        self.route_steps();
        self.pod_step();
        let pod = self
            .upstream_pod()
            .map_or_else(|| self.dest_name(), |p| p.name);
        let upstream = match &self.ev.upstream_log {
            Some(Ok(Some(log))) => log.clone(),
            other => {
                let why = match other {
                    Some(Err(e)) => vec![e.clone()],
                    _ => Vec::new(),
                };
                self.step_with(
                    Mark::Unknown,
                    "remote log",
                    "request not found in the destination log",
                    why,
                );
                self.conclude(
                    Certainty::Fact,
                    format!(
                        "Response {status} came from the destination. This sidecar only relayed it."
                    ),
                );
                self.advise(&[
                    "It cannot be determined from here whether the application or its sidecar responded.",
                    if status == 403 {
                        "A 403 may come from an AuthorizationPolicy: see the Access tab of the destination."
                    } else {
                        "Review the destination application logs around that time."
                    },
                ]);
                return;
            }
        };
        if let Some(policy) = rbac_policy(&upstream.details) {
            self.denied_by_policy(&policy, &pod);
        } else if !upstream.flags.is_empty() {
            let first = upstream.flags.split(',').next().unwrap_or("");
            let text = format!("{}: {}", upstream.flags, explain::summary(first));
            self.step(Mark::Bad, "remote log", text);
            self.conclude(
                Certainty::Fact,
                format!(
                    "Response {status} came from the sidecar of {pod}, not from the application."
                ),
            );
            self.advise(&["Open the logs of that pod and diagnose the same request there."]);
        } else if upstream.details == "via_upstream" {
            self.step(
                Mark::Bad,
                "remote log",
                format!("the application returned {}", upstream.status),
            );
            self.conclude(
                Certainty::Fact,
                format!("The application in {pod} returned {status}. Istio only relayed it."),
            );
            self.advise(&["Review the application container logs around that time."]);
        } else {
            self.step(
                Mark::Bad,
                "remote log",
                format!("{} {}", upstream.status, upstream.details),
            );
            self.conclude(
                Certainty::Fact,
                format!("Response {status} came from {pod}."),
            );
        }
    }

    fn denied_by_policy(&mut self, policy: &DeniedBy, pod: &str) {
        match policy {
            DeniedBy::NoAllow => {
                self.step(
                    Mark::Bad,
                    "authorization",
                    format!("no ALLOW rule matched on {pod}"),
                );
                self.conclude(
                    Certainty::Fact,
                    "No AuthorizationPolicy on the destination allows this request.",
                );
                self.advise(&[
                    "See the Access tab of the destination for the requirements of each policy.",
                    "Verify that the rule includes the client identity (service account).",
                ]);
            }
            DeniedBy::Policy { id, rule } => {
                self.step(
                    Mark::Bad,
                    "authorization",
                    format!("policy {id}, rule {rule}, on {pod}"),
                );
                self.conclude(
                    Certainty::Fact,
                    format!("AuthorizationPolicy {id} denied the request (rule {rule})."),
                );
                self.advise(&["See the Access tab of the destination for what this rule blocks."]);
            }
        }
    }
}

fn has_labels(pod: &PodFacts, wanted: &Map<String, Value>) -> bool {
    wanted.iter().all(|(k, v)| pod.labels.get(k) == Some(v))
}

/// `version=v1, v2` — the values `key` has among `pods`.
fn values_of(pods: &[&PodFacts], key: &str) -> String {
    let mut values: Vec<&str> = pods
        .iter()
        .filter_map(|p| p.labels.get(key)?.as_str())
        .collect();
    values.sort();
    values.dedup();
    if values.is_empty() {
        format!("no {key} label")
    } else {
        format!("{key}={}", values.join(", "))
    }
}

#[derive(Debug, PartialEq)]
enum DeniedBy {
    /// ALLOW policies exist and none matched.
    NoAllow,
    Policy {
        id: String,
        rule: usize,
    },
}

/// Parse `rbac_access_denied_matched_policy[ns[default]-policy[x]-rule[0]]`.
fn rbac_policy(details: &str) -> Option<DeniedBy> {
    let inner = details
        .strip_prefix("rbac_access_denied_matched_policy[")?
        .strip_suffix(']')?;
    if inner == "none" {
        return Some(DeniedBy::NoAllow);
    }
    let field = |name: &str| {
        let (_, rest) = inner.split_once(&format!("{name}["))?;
        Some(rest.split_once(']')?.0)
    };
    match (field("ns"), field("-policy"), field("-rule")) {
        (Some(ns), Some(policy), Some(rule)) => Some(DeniedBy::Policy {
            id: format!("{ns}/{policy}"),
            rule: rule.parse::<usize>().map_or(0, |r| r + 1),
        }),
        // Policies injected by istiod itself do not follow the pattern.
        _ => Some(DeniedBy::Policy {
            id: inner.to_string(),
            rule: 0,
        }),
    }
}

#[cfg(test)]
#[path = "diagnose_tests.rs"]
mod tests;
