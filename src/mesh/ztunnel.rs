//! What a ztunnel knows and logs about one of the pods of its node (pure).

use super::mtls::{self, Secret};
use super::observability::clock;
use base64::Engine;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};

/// The state of a ztunnel, seen from a pod.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct View {
    pub version: Option<String>,
    pub node: String,
    /// `None` when istiod did not tell it about the pod.
    pub workload: Option<Workload>,
    /// AuthorizationPolicies in force on the pod.
    pub policies: Vec<Received>,
    /// Every service it can send traffic to, by namespace and name.
    pub services: Vec<Service>,
    /// Certificate of the pod and its roots, as a sidecar would have them.
    pub secrets: Vec<Secret>,
    /// Of the certificate; `Available` when it can be used.
    pub certificate: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Workload {
    /// Others reach it by HBONE, and not by plain TCP.
    pub hbone: bool,
    pub healthy: bool,
    /// For traffic sent to its IP.
    pub waypoint: Option<String>,
    pub services: Vec<String>,
}

/// An AuthorizationPolicy, as it got to ztunnel.
#[derive(Debug, Clone, PartialEq)]
pub struct Received {
    pub id: String,
    pub action: String,
    pub scope: String,
    pub rules: usize,
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Service {
    pub namespace: String,
    pub name: String,
    pub hostname: String,
    pub ports: Vec<u64>,
    pub waypoint: Option<String>,
    pub endpoints: Vec<Endpoint>,
}

impl Service {
    /// `(namespace, name)` of its waypoint. `None` without one, or when all
    /// that is known of it is an address.
    pub fn waypoint_ref(&self) -> Option<(String, String)> {
        let (ns, name) = self.waypoint.as_ref()?.split_once('/')?;
        let address = name.parse::<std::net::IpAddr>().is_ok();
        (!address).then(|| (ns.to_string(), name.to_string()))
    }

    pub fn healthy(&self) -> usize {
        self.endpoints.iter().filter(|e| e.healthy).count()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Endpoint {
    pub name: String,
    pub address: String,
    pub healthy: bool,
    pub hbone: bool,
    /// Its own port for each of the service.
    pub ports: BTreeMap<u64, u64>,
}

fn text(v: &Value, key: &str) -> String {
    v[key].as_str().unwrap_or_default().to_string()
}

/// Services by each of their addresses, as `network/ip`.
type Addresses<'a> = HashMap<&'a str, String>;

/// `default/waypoint.default.svc.cluster.local` is `default/waypoint`; one that
/// is given by address, `network/ip`, is the service that has it, and stays as
/// it is when none does.
fn waypoint_name(v: &Value, addresses: &Addresses) -> Option<String> {
    let to = v["waypoint"]["destination"].as_str()?;
    let name = addresses.get(to).cloned().or_else(|| {
        let (ns, host) = to.split_once('/')?;
        let (name, rest) = host.split_once('.')?;
        let domain = rest.strip_prefix(ns)?;
        domain.starts_with(".svc").then(|| format!("{ns}/{name}"))
    });
    Some(name.unwrap_or_else(|| to.trim_start_matches('/').to_string()))
}

impl View {
    /// From `/config_dump`, for the pod `name` that runs as `account`.
    pub fn new(dump: &Value, node: &str, (ns, name): (&str, &str), account: &str) -> Self {
        let list = |key: &str| dump[key].as_array().map_or(&[][..], Vec::as_slice);
        let workloads = list("workloads");
        let by_uid: HashMap<&str, &Value> = workloads
            .iter()
            .filter_map(|w| Some((w["uid"].as_str()?, w)))
            .collect();
        let hbone = |w: &Value| w["protocol"] == "HBONE";
        let own = workloads
            .iter()
            .find(|w| w["name"] == name && w["namespace"] == ns);
        let names = |v: &Value| -> Vec<String> {
            let all = v.as_array().into_iter().flatten();
            all.filter_map(|s| s.as_str().map(String::from)).collect()
        };
        let selected = own.map_or_else(Vec::new, |w| names(&w["authorizationPolicies"]));
        let policies = list("policies").iter().filter_map(|p| {
            let received = Received {
                id: format!("{}/{}", text(p, "namespace"), text(p, "name")),
                action: text(p, "action").to_uppercase(),
                scope: text(p, "scope"),
                rules: p["rules"].as_array().map_or(0, Vec::len),
                dry_run: p["dryRun"] == true,
            };
            let applies = match received.scope.as_str() {
                "Global" => true,
                "Namespace" => p["namespace"] == ns,
                _ => selected.contains(&received.id),
            };
            applies.then_some(received)
        });
        let mut addresses = Addresses::new();
        for s in list("services") {
            for vip in s["vips"].as_array().into_iter().flatten() {
                if let Some(vip) = vip.as_str() {
                    let name = format!("{}/{}", text(s, "namespace"), text(s, "name"));
                    addresses.insert(vip, name);
                }
            }
        }
        let mut services: Vec<Service> = list("services")
            .iter()
            .map(|s| service(s, &by_uid, &addresses))
            .collect();
        services.sort_by(|a, b| (&a.namespace, &a.name).cmp(&(&b.namespace, &b.name)));
        let suffix = format!("/ns/{ns}/sa/{account}");
        let certificate = list("certificates")
            .iter()
            .find(|c| text(c, "identity").ends_with(&suffix));
        Self {
            version: dump["version"]["istioVersion"].as_str().map(String::from),
            node: node.to_string(),
            workload: own.map(|w| Workload {
                hbone: hbone(w),
                healthy: w["status"] == "Healthy",
                waypoint: waypoint_name(w, &addresses),
                services: names(&w["services"]),
            }),
            policies: policies.collect(),
            services,
            secrets: certificate.map_or_else(Vec::new, |c| {
                vec![
                    secret(mtls::IDENTITY, &c["certChain"]),
                    secret(mtls::TRUST, &c["rootCerts"]),
                ]
            }),
            certificate: certificate.map(|c| match &c["state"] {
                Value::String(state) => state.clone(),
                // `{"Unavailable": "why"}`.
                other => other.to_string(),
            }),
        }
    }
}

fn service(s: &Value, by_uid: &HashMap<&str, &Value>, addresses: &Addresses) -> Service {
    let ports = s["ports"].as_object().into_iter().flatten();
    let mut ports: Vec<u64> = ports.filter_map(|(p, _)| p.parse().ok()).collect();
    ports.sort_unstable();
    let endpoints = s["endpoints"].as_object().into_iter().flatten();
    let mut endpoints: Vec<Endpoint> = endpoints
        .map(|(uid, e)| {
            let workload = by_uid.get(e["workloadUid"].as_str().unwrap_or(uid));
            let address = workload.and_then(|w| w["workloadIps"][0].as_str());
            Endpoint {
                name: workload.map_or_else(|| uid.clone(), |w| text(w, "name")),
                address: address.unwrap_or_default().to_string(),
                healthy: e["status"] == "Healthy",
                hbone: workload.is_some_and(|w| w["protocol"] == "HBONE"),
                ports: e["port"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .filter_map(|(port, target)| Some((port.parse().ok()?, target.as_u64()?)))
                    .collect(),
            }
        })
        .collect();
    endpoints.sort_by(|a, b| a.name.cmp(&b.name));
    Service {
        namespace: text(s, "namespace"),
        name: text(s, "name"),
        hostname: text(s, "hostname"),
        ports,
        waypoint: waypoint_name(s, addresses),
        endpoints,
    }
}

/// The PEM of each certificate comes in base64 once more.
fn secret(name: &str, chain: &Value) -> Secret {
    let pem = chain.as_array().into_iter().flatten().filter_map(|c| {
        base64::engine::general_purpose::STANDARD
            .decode(c["pem"].as_str()?)
            .ok()
    });
    Secret {
        name: name.to_string(),
        certs: pem.flat_map(|pem| mtls::parse_chain(&pem)).collect(),
    }
}

/// A connection in the log of a ztunnel.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Connection {
    /// `HH:MM:SS`, as logged (UTC).
    pub time: String,
    /// Reported by the side that receives it.
    pub inbound: bool,
    /// `(namespace, pod)`; empty for an address that is not of a pod.
    pub source: (String, String),
    pub source_address: String,
    /// The caller proved who it is.
    pub identity: Option<String>,
    pub destination: (String, String),
    pub destination_address: String,
    /// Host name of the service that was called, when it was one.
    pub service: Option<String>,
    /// Address inside the tunnel. `None` when there was no HBONE.
    pub tunnel: Option<String>,
    pub sent: String,
    pub received: String,
    pub duration: String,
    pub error: Option<String>,
}

impl Connection {
    /// Port of the application, or of the service.
    pub fn port(&self) -> &str {
        let address = self.tunnel.as_ref().unwrap_or(&self.destination_address);
        address.rsplit_once(':').map_or("", |(_, port)| port)
    }

    /// The pod in the middle that takes the connection for the service, when
    /// that is a waypoint.
    pub fn waypoint(&self) -> Option<&str> {
        // To a pod of the service, the address in the tunnel is its own.
        let ip = |a: &str| a.rsplit_once(':').map(|(ip, _)| ip.to_string());
        let own = ip(self.tunnel.as_deref()?) == ip(&self.destination_address);
        (!self.inbound && self.service.is_some() && !own && !self.destination.1.is_empty())
            .then_some(self.destination.1.as_str())
    }

    /// Whether `pod` is the side that reports it: the other side is in the log
    /// too when it runs on the same node.
    pub fn is_reported_by(&self, pod: &(String, String)) -> bool {
        pod == if self.inbound {
            &self.destination
        } else {
            &self.source
        }
    }
}

/// `None` for anything that is not a connection.
pub fn parse_log(line: &str) -> Option<Connection> {
    let line = line.trim();
    let (time, fields) = if line.starts_with('{') {
        json_fields(line)?
    } else {
        // time, level, scope, message and fields.
        let mut parts = line.splitn(5, '\t');
        let (time, scope) = (parts.next()?, parts.nth(1)?);
        (scope == "access").then_some(())?;
        (time.to_string(), pairs(parts.nth(1)?))
    };
    let get = |key: &str| fields.get(key).cloned();
    let or_empty = |key: &str| get(key).unwrap_or_default();
    Some(Connection {
        time: clock(&time),
        inbound: get("direction")? == "inbound",
        source: (or_empty("src.namespace"), or_empty("src.workload")),
        source_address: or_empty("src.addr"),
        identity: get("src.identity"),
        destination: (or_empty("dst.namespace"), or_empty("dst.workload")),
        destination_address: or_empty("dst.addr"),
        service: get("dst.service"),
        tunnel: get("dst.hbone_addr"),
        sent: or_empty("bytes_sent"),
        received: or_empty("bytes_recv"),
        duration: or_empty("duration"),
        error: get("error"),
    })
}

fn json_fields(line: &str) -> Option<(String, BTreeMap<String, String>)> {
    let v: Value = serde_json::from_str(line).ok()?;
    (v["scope"] == "access").then_some(())?;
    let fields = v.as_object()?.iter().map(|(k, v)| {
        let v = v.as_str().map_or_else(|| v.to_string(), String::from);
        (k.clone(), v)
    });
    Some((text(&v, "time"), fields.collect()))
}

/// `key=value key="other value"`.
fn pairs(mut rest: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    while let Some((key, tail)) = rest.trim_start().split_once('=') {
        let (value, tail) = match tail.strip_prefix('"') {
            Some(quoted) => {
                let end = quoted
                    .char_indices()
                    .find(|(i, c)| *c == '"' && !quoted[..*i].ends_with('\\'));
                let end = end.map_or(quoted.len(), |(i, _)| i);
                let value = quoted[..end].replace("\\\"", "\"");
                (value, quoted.get(end + 1..).unwrap_or(""))
            }
            None => {
                let (value, tail) = tail.split_once(' ').unwrap_or((tail, ""));
                (value.to_string(), tail)
            }
        };
        out.insert(key.to_string(), value);
        rest = tail;
    }
    out
}

/// What an error of the log means, for the ones worth more words.
pub fn explain_error(error: &str) -> Option<&'static str> {
    let has = |text: &str| error.contains(text);
    if has("allow policies exist, but none allowed") {
        Some(
            "an ALLOW policy covers the pod and none of its rules lets this caller in. ztunnel \
             drops the rules about HTTP: Access, 5, tells which ones",
        )
    } else if has("explicitly denied by") {
        Some("a DENY policy refuses this caller. Access, 5, tells which rule")
    } else if has("policy rejection") {
        Some("an AuthorizationPolicy, or a PeerAuthentication in STRICT, refuses this caller")
    } else if has("Connection refused") {
        Some("nothing listens on that port of the pod: check targetPort and the application")
    } else if has("no healthy upstream") {
        Some("the service has no healthy pod to send the connection to")
    } else if has("unknown waypoint") || has("no waypoint") {
        Some("the service asks for a waypoint that ztunnel cannot find")
    } else if has("certificate") || has("CertificateError") {
        Some("the certificate of one of the sides is missing or not valid: see mTLS, 6")
    } else if has("timed out") || has("deadline") {
        Some(
            "the other side did not answer: a NetworkPolicy that does not let port 15008 through \
             is the usual cause",
        )
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;
    use serde_json::json;

    // Taken from ztunnel 1.29.4.
    const REFUSED: &str = "2026-12-29T12:31:04.631789Z\terror\taccess\tconnection complete\tsrc.addr=10.244.0.31:39040 src.workload=\"curl-8b4d9c49b-jffqp\" src.namespace=\"legacy\" src.identity=\"spiffe://cluster.local/ns/legacy/sa/default\" dst.addr=10.244.0.27:15008 dst.hbone_addr=10.244.0.27:9080 dst.service=\"details.default.svc.cluster.local\" dst.workload=\"details-v1-6b47c8674f-ndqcv\" dst.namespace=\"default\" dst.identity=\"spiffe://cluster.local/ns/default/sa/bookinfo-details\" direction=\"inbound\" bytes_sent=0 bytes_recv=0 duration=\"0ms\" error=\"connection closed due to policy rejection: allow policies exist, but none allowed\"";
    const TO_WAYPOINT: &str = "2026-12-29T12:31:03.981589Z\tinfo\taccess\tconnection complete\tsrc.addr=10.244.0.28:39460 src.workload=\"curl-8b4d9c49b-ljb6n\" src.namespace=\"default\" src.identity=\"spiffe://cluster.local/ns/default/sa/default\" dst.addr=10.244.0.30:15008 dst.hbone_addr=10.96.160.35:9080 dst.service=\"reviews.default.svc.cluster.local\" dst.workload=\"waypoint-54b95b6947-5p5df\" dst.namespace=\"default\" dst.identity=\"spiffe://cluster.local/ns/default/sa/waypoint\" direction=\"outbound\" bytes_sent=85 bytes_recv=220 duration=\"36ms\"";
    const PLAIN: &str = "2026-12-29T12:31:05.497093Z\tinfo\taccess\tconnection complete\tsrc.addr=10.244.0.33:58764 src.workload=\"outside-5bd8947576-m9qpd\" src.namespace=\"default\" dst.addr=10.244.0.32:9080 dst.service=\"reviews.default.svc.cluster.local\" dst.workload=\"reviews-v3-7ccf5446b5-njlcb\" dst.namespace=\"default\" direction=\"inbound\" bytes_sent=599 bytes_recv=85 duration=\"277ms\"";

    #[test]
    fn connections_of_the_log() {
        let c = parse_log(REFUSED).unwrap();
        assert_eq!(
            (c.time.as_str(), c.port(), c.inbound),
            ("12:31:04", "9080", true)
        );
        assert_eq!(c.source.0, "legacy");
        assert_eq!(c.waypoint(), None);
        assert!(explain_error(&c.error.unwrap()).unwrap().contains("ALLOW"));
        let c = parse_log(TO_WAYPOINT).unwrap();
        assert_eq!(c.waypoint(), Some("waypoint-54b95b6947-5p5df"));
        assert_eq!((c.port(), c.error.as_deref()), ("9080", None));
        let me = ("default".to_string(), "curl-8b4d9c49b-ljb6n".to_string());
        assert!(c.is_reported_by(&me));
        let c = parse_log(PLAIN).unwrap();
        assert_eq!((c.identity, c.tunnel), (None, None));
    }

    #[rstest]
    #[case("2026-12-29T12:18:09Z\tinfo\tproxy::outbound\tlistener established\taddress=[::]:15001")]
    #[case("")]
    #[case("{\"scope\":\"xds\",\"direction\":\"inbound\"}")]
    fn other_lines_are_no_connections(#[case] line: &str) {
        assert_eq!(parse_log(line), None);
    }

    #[test]
    fn the_log_can_be_in_json() {
        let line = json!({"level": "info", "time": "2026-12-29T12:31:05.4Z", "scope": "access",
            "src.workload": "a", "direction": "outbound", "bytes_sent": 5});
        let c = parse_log(&line.to_string()).unwrap();
        assert_eq!((c.time.as_str(), c.sent.as_str()), ("12:31:05", "5"));
    }

    fn dump() -> Value {
        let workload = |ns: &str, name: &str, protocol: &str, ip: &str| {
            json!({"uid": format!("K//Pod/{ns}/{name}"), "name": name, "namespace": ns,
                "protocol": protocol, "status": "Healthy", "workloadIps": [ip],
                "authorizationPolicies": ["default/only-one"],
                "services": ["default/reviews.default.svc.cluster.local"]})
        };
        let policy = |ns: &str, name: &str, scope: &str| {
            json!({"action": "Allow",
            "namespace": ns, "name": name, "scope": scope, "rules": [], "dryRun": false})
        };
        json!({
            "version": {"istioVersion": "1.29.4"},
            "workloads": [workload("default", "reviews-1", "HBONE", "10.0.0.1"),
                workload("default", "reviews-2", "TCP", "10.0.0.2")],
            "policies": [policy("default", "only-one", "WorkloadSelector"),
                policy("default", "of-another", "WorkloadSelector"),
                policy("other", "there", "Namespace"), policy("istio-system", "all", "Global")],
            "services": [{"name": "reviews", "namespace": "default",
                "hostname": "reviews.default.svc.cluster.local", "ports": {"9080": 9080},
                "waypoint": {"destination": "infra/shared.infra.svc.cluster.local"},
                "endpoints": {
                    "K//Pod/default/reviews-1": {"status": "Healthy", "workloadUid": "K//Pod/default/reviews-1"},
                    "K//Pod/default/reviews-2": {"status": "Unhealthy", "workloadUid": "K//Pod/default/reviews-2"}}}],
            "certificates": [{"identity": "spiffe://cluster.local/ns/default/sa/reviews",
                "state": "Available", "certChain": [], "rootCerts": []}],
        })
    }

    #[rstest]
    #[case("infra/shared.infra.svc.cluster.local", "infra/shared")]
    #[case("infra/shared.infra.svc.mesh.local", "infra/shared")]
    #[case("/10.96.160.35", "10.96.160.35")]
    #[case("net1/10.96.160.35", "net1/10.96.160.35")]
    // The address of a service that is known.
    #[case("/10.96.0.7", "default/reviews")]
    #[case("net1/10.96.0.8", "default/reviews")]
    fn waypoints_go_by_name_or_by_address(#[case] destination: &str, #[case] expected: &str) {
        let mut dump = dump();
        dump["services"][0]["vips"] = json!(["/10.96.0.7", "net1/10.96.0.8"]);
        dump["services"][0]["waypoint"]["destination"] = json!(destination);
        let view = View::new(&dump, "node-1", ("default", "reviews-1"), "reviews");
        assert_eq!(view.services[0].waypoint.as_deref(), Some(expected));
    }

    #[test]
    fn the_dump_is_seen_from_one_pod() {
        let view = View::new(&dump(), "node-1", ("default", "reviews-1"), "reviews");
        let ids: Vec<&str> = view.policies.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["default/only-one", "istio-system/all"]);
        assert!(view.workload.unwrap().hbone);
        assert_eq!(view.certificate.as_deref(), Some("Available"));
        let reviews = &view.services[0];
        assert_eq!(reviews.waypoint.as_deref(), Some("infra/shared"));
        assert_eq!((reviews.healthy(), reviews.endpoints.len()), (1, 2));
        assert_eq!(reviews.endpoints[1].address, "10.0.0.2");
        assert!(!reviews.endpoints[1].hbone);
        // One it was not told about.
        let other = View::new(&dump(), "node-1", ("default", "gone"), "x");
        assert_eq!((other.workload, other.certificate), (None, None));
    }
}
