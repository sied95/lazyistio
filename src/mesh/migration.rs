//! What a namespace has to change to go from sidecars to ambient mode (pure).
//!
//! From the pages of Istio on ambient mode: L7 features, L4 policy, and
//! migrating from sidecars.

use super::ambient::{is_trust_domain, reads_trust_domains, unread};
use super::analyze::{AnalyzeMessage, Severity};
use super::authz::AuthzPolicy;
use super::inbound::gateways_of;
use serde_json::Value;
use std::collections::BTreeMap;

const WAYPOINT: &str = "WAYPOINT";
const ATTACH: &str = "ATTACH";
const UNSUPPORTED: &str = "UNSUPPORTED";
const IGNORED: &str = "IGNORED";
const ENROLL: &str = "ENROLL";

/// What to do about each code.
pub fn advice(code: &str) -> Option<&'static str> {
    Some(match code {
        WAYPOINT => {
            "Only a waypoint does it: istioctl waypoint apply -n <namespace> --enroll-namespace"
        }
        ATTACH => {
            "Give it targetRefs, to a Service or to the Gateway of a waypoint: with a selector, ztunnel reads it, or nobody does"
        }
        UNSUPPORTED => {
            "Look for another way before the move, such as HTTPRoute, a WasmPlugin on the waypoint, or a gateway"
        }
        IGNORED => "It can be deleted once no pod has a sidecar",
        ENROLL => {
            "Change the labels first, and then restart the pods, so that they start without a sidecar"
        }
        _ => return None,
    })
}

/// The pods and labels of the namespace.
#[derive(Debug, Clone, Default)]
pub struct Place {
    pub namespace: String,
    pub injected: bool,
    pub ambient: bool,
    pub with_sidecar: usize,
    /// On the network of their node.
    pub host_network: Vec<String>,
    /// Labels of the pods of gateways: they keep their Envoy.
    pub gateways: Vec<BTreeMap<String, String>>,
    /// Labels of the pods that are no gateway.
    pub apps: Vec<BTreeMap<String, String>>,
    /// Whether istiod sends trust domains to ztunnel, when its version tells.
    pub trust_domain: Option<bool>,
}

impl Place {
    /// Whether a resource picks pods of gateways and no others: their Envoy goes
    /// on doing what it says.
    fn is_only_of_gateways(&self, kind: &str, manifest: &Value) -> bool {
        let spec = &manifest["spec"];
        let selector = match kind {
            "AuthorizationPolicy" | "RequestAuthentication" | "WasmPlugin" | "Telemetry" => {
                &spec["selector"]["matchLabels"]
            }
            "EnvoyFilter" => &spec["workloadSelector"]["labels"],
            _ => return false,
        };
        let Some(wanted) = selector.as_object().filter(|s| !s.is_empty()) else {
            return false;
        };
        let picks = |labels: &BTreeMap<String, String>| {
            let mut all = wanted.iter();
            all.all(|(k, v)| labels.get(k).map(String::as_str) == v.as_str())
        };
        self.gateways.iter().any(picks) && !self.apps.iter().any(picks)
    }
}

/// Findings about the resources of a namespace, each `(kind, manifest)`.
pub fn check<'a>(
    place: &Place,
    resources: impl Iterator<Item = (&'a str, &'a Value)>,
) -> Vec<AnalyzeMessage> {
    let mut out = Vec::new();
    let mut add = |severity, code: &str, about: String, message: &str| {
        out.push(AnalyzeMessage {
            code: code.to_string(),
            severity,
            message: message.to_string(),
            resource: Some(about),
        });
    };
    let ns = &place.namespace;
    if place.injected && place.ambient {
        add(
            Severity::Error,
            ENROLL,
            format!("Namespace {ns}"),
            "it asks for sidecars and for ambient mode at once: only one of them must be set",
        );
    }
    if place.with_sidecar > 0 {
        let pods = match place.with_sidecar {
            1 => "1 pod has a sidecar, and keeps it".to_string(),
            n => format!("{n} pods have a sidecar, and keep it"),
        };
        add(
            Severity::Info,
            ENROLL,
            format!("Namespace {ns}"),
            &format!("{pods} until restarted; meanwhile their calls go around the waypoints"),
        );
    }
    for pod in &place.host_network {
        add(
            Severity::Warning,
            UNSUPPORTED,
            format!("Pod {ns}/{pod}"),
            "it uses the network of its node, which ambient mode does not cover",
        );
    }
    for (kind, manifest) in resources {
        if place.is_only_of_gateways(kind, manifest) {
            continue;
        }
        let text = |key: &str| manifest["metadata"][key].as_str().unwrap_or_default();
        let about = format!("{kind} {}/{}", text("namespace"), text("name"));
        if place.trust_domain == Some(false) && kind == "AuthorizationPolicy" {
            let policy = AuthzPolicy::from_manifest(manifest);
            if !policy.is_attached() && reads_trust_domains(&policy) {
                let message = "it is about trust domains (source.trustDomain, or trustDomains of a source), which this version of istiod does not send to ztunnel: an ALLOW rule is dropped or may let others in, and a DENY one may have no effect or refuse more";
                add(Severity::Error, ATTACH, about, message);
                continue;
            }
        }
        if let Some((severity, code, message)) = finding(kind, manifest) {
            add(severity, code, about, message);
        }
    }
    super::analyze::sort_by_severity(&mut out);
    out
}

fn finding(kind: &str, manifest: &Value) -> Option<(Severity, &'static str, &'static str)> {
    use Severity::{Error, Info, Warning};
    let spec = &manifest["spec"];
    // Attaching is written the same way in every kind.
    let policy = AuthzPolicy::from_manifest(manifest);
    let attached = policy.is_attached();
    let filled = |v: &Value| v.as_array().is_some_and(|a| !a.is_empty());
    let unread = unread(&policy);
    let domains = unread.iter().any(|a| is_trust_domain(a));
    let http = unread.iter().any(|a| !is_trust_domain(a));
    Some(match kind {
        "AuthorizationPolicy" if attached => return None,
        "AuthorizationPolicy" => match policy.action() {
            "ALLOW" if http => (
                Error,
                ATTACH,
                "it is about HTTP, which ztunnel does not read: its rules are dropped, and what they allow is refused",
            ),
            "DENY" if http => (
                Error,
                ATTACH,
                "it is about HTTP, which ztunnel does not read: depending on its version, and on the rest of the rule, what it denies may get in, or it may refuse everything",
            ),
            "ALLOW" | "DENY" if domains => (
                Error,
                ATTACH,
                "ztunnel cannot enforce its trust domains as written: a wildcard has to be the end of one, and the principals next to them have to be whole. An ALLOW rule is dropped, and a DENY one refuses more",
            ),
            "ALLOW" if filled(&spec["rules"]) => (
                Info,
                WAYPOINT,
                "ztunnel enforces it. With a waypoint, the caller it sees is the waypoint, which has to be allowed too",
            ),
            "ALLOW" | "DENY" => return None,
            _ => (
                Error,
                ATTACH,
                "ztunnel does not support its action: only a waypoint does",
            ),
        },
        "RequestAuthentication" if !attached => (
            Error,
            ATTACH,
            "ztunnel does not look at tokens: nobody checks them until it is attached to a waypoint",
        ),
        "WasmPlugin" if !attached => (
            Error,
            ATTACH,
            "ztunnel runs no plugins: it does nothing until it is attached to a waypoint",
        ),
        "Telemetry" if !attached => (
            Info,
            WAYPOINT,
            "without a waypoint there are only TCP metrics and the log of ztunnel, and no traces",
        ),
        "EnvoyFilter" => {
            let patches = spec["configPatches"].as_array().into_iter().flatten();
            let mut contexts = patches.map(|p| p["match"]["context"].as_str());
            if contexts.clone().next().is_some() && contexts.all(|c| c == Some("GATEWAY")) {
                return None;
            }
            (
                Error,
                UNSUPPORTED,
                "EnvoyFilter works neither in ztunnel nor in waypoints: what it does is lost",
            )
        }
        "PeerAuthentication" => {
            let off = |v: &Value| v["mode"] == "DISABLE";
            let ports = spec["portLevelMtls"].as_object().into_iter().flatten();
            if !off(&spec["mtls"]) && !ports.into_iter().any(|(_, p)| off(p)) {
                return None;
            }
            (
                Warning,
                IGNORED,
                "DISABLE is not supported: calls inside the mesh always have mTLS",
            )
        }
        "VirtualService" => {
            if !gateways_of(manifest).0 {
                return None;
            }
            (
                Warning,
                WAYPOINT,
                "calls in the mesh are routed only by the waypoint of the service. VirtualService is alpha there, and must not be mixed with HTTPRoute, which is preferred",
            )
        }
        "DestinationRule" => (
            Warning,
            WAYPOINT,
            "ztunnel has no subsets, load balancing or outlier detection: for calls in the mesh, a waypoint has to do it",
        ),
        "Sidecar" => (
            Info,
            IGNORED,
            "it configures sidecars, and there are none in ambient mode",
        ),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;
    use serde_json::json;

    #[rstest]
    #[case("AuthorizationPolicy", json!({"rules": [{"to": [{"operation": {"methods": ["GET"]}}]}]}), Some(ATTACH))]
    #[case("AuthorizationPolicy", json!({"action": "DENY", "rules": [{"to": [{"operation": {"paths": ["/a"]}}]}]}), Some(ATTACH))]
    #[case("AuthorizationPolicy", json!({"targetRefs": [{"kind": "Service", "name": "a"}], "rules": [{"to": [{"operation": {"methods": ["GET"]}}]}]}), None)]
    #[case("AuthorizationPolicy", json!({"rules": [{"from": [{"source": {"namespaces": ["a"]}}]}]}), Some(WAYPOINT))]
    #[case("AuthorizationPolicy", json!({"action": "DENY", "rules": [{"to": [{"operation": {"ports": ["80"]}}]}]}), None)]
    #[case("AuthorizationPolicy", json!({"action": "CUSTOM", "rules": [{}]}), Some(ATTACH))]
    #[case("AuthorizationPolicy", json!({}), None)]
    #[case("RequestAuthentication", json!({}), Some(ATTACH))]
    #[case("RequestAuthentication", json!({"targetRefs": [{"kind": "Gateway", "name": "w"}]}), None)]
    #[case("EnvoyFilter", json!({"configPatches": [{"match": {"context": "GATEWAY"}}]}), None)]
    #[case("EnvoyFilter", json!({"configPatches": [{"match": {"context": "SIDECAR_INBOUND"}}]}), Some(UNSUPPORTED))]
    #[case("EnvoyFilter", json!({}), Some(UNSUPPORTED))]
    #[case("PeerAuthentication", json!({"mtls": {"mode": "STRICT"}}), None)]
    #[case("PeerAuthentication", json!({"portLevelMtls": {"80": {"mode": "DISABLE"}}}), Some(IGNORED))]
    #[case("VirtualService", json!({"gateways": ["edge"]}), None)]
    #[case("VirtualService", json!({"gateways": ["edge", "mesh"]}), Some(WAYPOINT))]
    #[case("VirtualService", json!({"hosts": ["reviews"]}), Some(WAYPOINT))]
    #[case("VirtualService", json!({"http": []}), None)]
    #[case("ServiceEntry", json!({}), None)]
    fn what_each_resource_needs(
        #[case] kind: &str,
        #[case] spec: Value,
        #[case] code: Option<&str>,
    ) {
        let manifest = json!({"metadata": {"namespace": "a", "name": "b"}, "spec": spec});
        let found = check(&Place::default(), [(kind, &manifest)].into_iter());
        assert_eq!(found.first().map(|m| m.code.as_str()), code);
        assert!(found.iter().all(|m| advice(&m.code).is_some()));
    }

    #[test]
    fn labels_and_pods_count_too() {
        let place = Place {
            namespace: "a".into(),
            injected: true,
            ambient: true,
            with_sidecar: 2,
            host_network: vec!["agent".into()],
            ..Place::default()
        };
        let found = check(&place, std::iter::empty());
        let severities: Vec<Severity> = found.iter().map(|m| m.severity).collect();
        assert_eq!(
            severities,
            [Severity::Error, Severity::Warning, Severity::Info]
        );
        assert_eq!(found[1].about(), Some(("Pod", "a", "agent")));
    }

    #[test]
    fn a_deny_about_http_may_refuse_more() {
        let manifest = json!({"metadata": {"namespace": "a", "name": "b"}, "spec":
            {"action": "DENY", "rules": [{"to": [{"operation": {"paths": ["/a"]}}]}]}});
        let policy = [("AuthorizationPolicy", &manifest)];
        let found = check(&Place::default(), policy.into_iter());
        let message = &found[0].message;
        assert!(message.contains("may refuse everything"), "{message}");
        assert!(message.contains("may get in"), "{message}");
    }

    #[rstest]
    #[case(Some(false), "x", "may let others in")]
    #[case(Some(true), "x", "ztunnel enforces it")]
    #[case(Some(true), "*.x", "cannot enforce its trust domains as written")]
    fn trust_domains_of_a_source_are_checked_too(
        #[case] sent: Option<bool>,
        #[case] domain: &str,
        #[case] expected: &str,
    ) {
        let place = Place {
            trust_domain: sent,
            ..Place::default()
        };
        let manifest = json!({"metadata": {"namespace": "a", "name": "b"}, "spec": {"rules": [
            {"from": [{"source": {"namespaces": ["a"], "trustDomains": [domain]}}]}]}});
        let found = check(&place, [("AuthorizationPolicy", &manifest)].into_iter());
        assert_eq!(found.len(), 1);
        assert!(found[0].message.contains(expected), "{found:?}");
    }

    #[rstest]
    #[case(Some(false), "source.trustDomain")]
    #[case(Some(true), "ztunnel enforces it")]
    #[case(None, "ztunnel enforces it")]
    fn trust_domains_need_a_recent_istiod(#[case] sent: Option<bool>, #[case] expected: &str) {
        let place = Place {
            trust_domain: sent,
            ..Place::default()
        };
        let manifest = json!({"metadata": {"namespace": "a", "name": "b"}, "spec": {"rules": [
            {"when": [{"key": "source.trustDomain", "values": ["cluster.local"]}]}]}});
        let policy = [("AuthorizationPolicy", &manifest)];
        let found = check(&place, policy.into_iter());
        assert_eq!(found.len(), 1);
        assert!(found[0].message.contains(expected), "{found:?}");
    }

    #[rstest]
    #[case("AuthorizationPolicy", json!({"selector": {"matchLabels": {"istio": "edge"}}, "rules": [{"to": [{"operation": {"paths": ["/a"]}}]}]}), 0)]
    #[case("RequestAuthentication", json!({"selector": {"matchLabels": {"istio": "edge"}}}), 0)]
    #[case("WasmPlugin", json!({"selector": {"matchLabels": {"istio": "edge"}}}), 0)]
    #[case("Telemetry", json!({"selector": {"matchLabels": {"istio": "edge"}}}), 0)]
    #[case("EnvoyFilter", json!({"workloadSelector": {"labels": {"istio": "edge"}}}), 0)]
    // It is about an app too.
    #[case("RequestAuthentication", json!({"selector": {"matchLabels": {"team": "web"}}}), 1)]
    #[case("RequestAuthentication", json!({"selector": {"matchLabels": {"app": "shop"}}}), 1)]
    // No pod has them now, and without a selector it is about all.
    #[case("RequestAuthentication", json!({"selector": {"matchLabels": {"app": "gone"}}}), 1)]
    #[case("RequestAuthentication", json!({}), 1)]
    fn gateways_keep_what_is_only_theirs(
        #[case] kind: &str,
        #[case] spec: Value,
        #[case] expected: usize,
    ) {
        let labels = |all: &[(&str, &str)]| {
            let all = all.iter().map(|(k, v)| (k.to_string(), v.to_string()));
            all.collect::<BTreeMap<_, _>>()
        };
        let place = Place {
            gateways: vec![labels(&[("istio", "edge"), ("team", "web")])],
            apps: vec![labels(&[("app", "shop"), ("team", "web")])],
            ..Place::default()
        };
        let manifest = json!({"metadata": {"namespace": "a", "name": "b"}, "spec": spec});
        let found = check(&place, [(kind, &manifest)].into_iter());
        assert_eq!(found.len(), expected);
    }
}
