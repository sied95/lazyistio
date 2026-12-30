//! What a workload's mTLS looks like (pure): its certificates, what it
//! accepts from callers, and how it reaches its destinations.

use base64::Engine;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use x509_parser::pem::Pem;
use x509_parser::prelude::*;

/// Secret with the workload's own certificate.
pub const IDENTITY: &str = "default";
/// Secret with the CAs the workload trusts.
pub const TRUST: &str = "ROOTCA";

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Cert {
    pub subject: String,
    pub issuer: String,
    /// SPIFFE ids and host names the certificate is for.
    pub names: Vec<String>,
    /// Validity, in unix seconds.
    pub not_before: i64,
    pub not_after: i64,
}

impl Cert {
    pub fn spiffe_id(&self) -> Option<&str> {
        self.names
            .iter()
            .map(String::as_str)
            .find(|n| n.starts_with("spiffe://"))
    }

    pub fn trust_domain(&self) -> Option<&str> {
        self.spiffe_id()?
            .strip_prefix("spiffe://")?
            .split('/')
            .next()
    }
}

/// A TLS secret Envoy uses. Private keys never leave the proxy: Envoy redacts
/// them.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Secret {
    pub name: String,
    /// The chain, leaf first; or the trusted CAs. Empty when Envoy is still
    /// waiting for it.
    pub certs: Vec<Cert>,
}

/// Secrets in a config dump. Envoy repeats them; each is returned once.
pub fn parse_secrets(config_dump: &Value) -> Vec<Secret> {
    let configs = config_dump["configs"].as_array();
    let entries = configs.into_iter().flatten().flat_map(|c| {
        [
            "static_secrets",
            "dynamic_active_secrets",
            "dynamic_warming_secrets",
        ]
        .into_iter()
        .filter_map(|key| c.get(key)?.as_array())
        .flatten()
    });
    let mut out: Vec<Secret> = Vec::new();
    for entry in entries {
        let name = entry["name"]
            .as_str()
            .or(entry["secret"]["name"].as_str())
            .unwrap_or("");
        let secret = &entry["secret"];
        let data = [
            &secret["tls_certificate"]["certificate_chain"],
            &secret["validation_context"]["trusted_ca"],
        ];
        let certs = data
            .iter()
            .find_map(|d| inline(d))
            .map(|pem| parse_chain(&pem));
        let secret = Secret {
            name: name.to_string(),
            certs: certs.unwrap_or_default(),
        };
        match out.iter_mut().find(|s| s.name == secret.name) {
            // An old version may still be in use while the new one warms up.
            Some(known) if known.certs.is_empty() => *known = secret,
            Some(_) => {}
            None => out.push(secret),
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn inline(data: &Value) -> Option<Vec<u8>> {
    match data["inline_bytes"].as_str() {
        Some(text) => base64::engine::general_purpose::STANDARD.decode(text).ok(),
        None => Some(data["inline_string"].as_str()?.as_bytes().to_vec()),
    }
}

/// Every readable certificate of a PEM file.
pub(super) fn parse_chain(pem: &[u8]) -> Vec<Cert> {
    Pem::iter_from_buffer(pem)
        .filter_map(Result::ok)
        .filter_map(|pem| {
            let cert = pem.parse_x509().ok()?;
            let names = match cert.subject_alternative_name() {
                Ok(Some(san)) => san
                    .value
                    .general_names
                    .iter()
                    .filter_map(|n| match n {
                        GeneralName::URI(name) | GeneralName::DNSName(name) => {
                            Some(name.to_string())
                        }
                        _ => None,
                    })
                    .collect(),
                _ => Vec::new(),
            };
            Some(Cert {
                subject: cert.subject().to_string(),
                issuer: cert.issuer().to_string(),
                names,
                not_before: cert.validity().not_before.timestamp(),
                not_after: cert.validity().not_after.timestamp(),
            })
        })
        .collect()
}

/// `(namespace, service account)` of a SPIFFE id as Istio writes it.
pub fn identity(spiffe_id: &str) -> Option<(&str, &str)> {
    let mut parts = spiffe_id.strip_prefix("spiffe://")?.split('/');
    match (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) {
        (Some(_), Some("ns"), Some(ns), Some("sa"), Some(sa), None) => Some((ns, sa)),
        _ => None,
    }
}

/// Whether the issuer of a chain is one of the trusted CAs. By name only:
/// signatures are not checked.
pub fn issuer_is_trusted(chain: &[Cert], trusted: &[Cert]) -> bool {
    chain
        .last()
        .is_some_and(|top| trusted.iter().any(|ca| ca.subject == top.issuer))
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Validity {
    NotYet,
    Ok,
    /// Close to the end, when it should have been renewed by now.
    Ending,
    Expired,
}

/// Validity at `now`. Istio renews workload certificates (`renewed`) halfway
/// through, so one near its end was not renewed; the others are renewed by
/// people, who need more notice.
pub fn validity(cert: &Cert, now: i64, renewed: bool) -> Validity {
    const DAY: i64 = 86_400;
    let left = cert.not_after - now;
    let notice = if renewed {
        (cert.not_after - cert.not_before) / 4
    } else {
        30 * DAY
    };
    if left <= 0 {
        Validity::Expired
    } else if now < cert.not_before {
        Validity::NotYet
    } else if left < notice {
        Validity::Ending
    } else {
        Validity::Ok
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Mode {
    Strict,
    Permissive,
    Disable,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Mode::Strict => "STRICT",
            Mode::Permissive => "PERMISSIVE",
            Mode::Disable => "DISABLE",
        }
    }

    /// `None` when the parent decides.
    fn of(mtls: &Value) -> Option<Mode> {
        match mtls["mode"].as_str() {
            Some("STRICT") => Some(Mode::Strict),
            Some("PERMISSIVE") => Some(Mode::Permissive),
            Some("DISABLE") => Some(Mode::Disable),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Accepts {
    pub mode: Mode,
    /// `namespace/name` of the policy that sets the mode; `None` for Istio's
    /// default.
    pub policy: Option<String>,
    /// Ports with a mode of their own.
    pub ports: Vec<(String, Mode)>,
}

/// Mode in effect for a workload. The most specific policy wins: workload,
/// namespace, then mesh (the root namespace); `UNSET` defers to the next. Of
/// two at the same level, Istio takes the oldest. Policies with a selector
/// are ignored in the root namespace.
pub fn accepts(
    policies: &[Value],
    ns: &str,
    labels: &BTreeMap<String, String>,
    root: &str,
) -> Accepts {
    let selector = |p: &Value| -> Map<String, Value> {
        p["spec"]["selector"]["matchLabels"]
            .as_object()
            .cloned()
            .unwrap_or_default()
    };
    let oldest = |applies: &dyn Fn(&Value) -> bool| {
        policies.iter().filter(|p| applies(p)).min_by_key(|p| {
            let meta = |key: &str| p["metadata"][key].as_str().unwrap_or("").to_string();
            (meta("creationTimestamp"), meta("name"))
        })
    };
    let in_ns = |p: &Value, ns: &str| p["metadata"]["namespace"].as_str() == Some(ns);
    let mesh = oldest(&|p| in_ns(p, root) && selector(p).is_empty());
    let namespace = oldest(&|p| ns != root && in_ns(p, ns) && selector(p).is_empty());
    let workload = oldest(&|p| {
        let wanted = selector(p);
        ns != root
            && in_ns(p, ns)
            && !wanted.is_empty()
            && wanted
                .iter()
                .all(|(k, v)| labels.get(k).map(String::as_str) == v.as_str())
    });

    let decided = [workload, namespace, mesh]
        .into_iter()
        .flatten()
        .find_map(|p| Some((Mode::of(&p["spec"]["mtls"])?, p)));
    let mode = decided.map_or(Mode::Permissive, |(mode, _)| mode);
    let id = |p: &Value| {
        let meta = |key: &str| p["metadata"][key].as_str().unwrap_or("");
        format!("{}/{}", meta("namespace"), meta("name"))
    };
    // Only the policy that selects the workload can tell ports apart.
    let ports = workload.and_then(|p| p["spec"]["portLevelMtls"].as_object());
    Accepts {
        mode,
        policy: decided.map(|(_, p)| id(p)),
        ports: ports
            .into_iter()
            .flatten()
            .map(|(port, mtls)| (port.clone(), Mode::of(mtls).unwrap_or(mode)))
            .filter(|(_, m)| *m != mode)
            .collect(),
    }
}

/// TLS towards a cluster. Counts are `(endpoints with a sidecar, all)`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Outbound {
    /// Auto mTLS: used with the endpoints that have a sidecar.
    Auto(usize, usize),
    /// Auto mTLS, but this proxy does not tell which endpoints have a sidecar.
    AutoUnknown,
    /// mTLS required by a DestinationRule, whatever the endpoints are.
    Required(usize, usize),
    /// TLS of its own (`SIMPLE`, `MUTUAL`): not the mesh identity.
    Tls,
    Plaintext,
}

/// `(cluster, TLS)` for the outbound clusters, by name.
pub fn parse_outbound(config_dump: &Value) -> Vec<(String, Outbound)> {
    let configs = || config_dump["configs"].as_array().into_iter().flatten();
    let list = |keys: [&'static str; 2]| {
        configs()
            .flat_map(move |c| keys.into_iter().filter_map(|k| c.get(k)?.as_array()))
            .flatten()
    };
    let mut endpoints: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for entry in list(["dynamic_endpoint_configs", "static_endpoint_configs"]) {
        let config = &entry["endpoint_config"];
        let count = endpoints
            .entry(config["cluster_name"].as_str().unwrap_or(""))
            .or_default();
        for lb in config["endpoints"].as_array().into_iter().flatten() {
            for e in lb["lb_endpoints"].as_array().into_iter().flatten() {
                let tls = &e["metadata"]["filter_metadata"]["envoy.transport_socket_match"];
                // By HBONE it is always mTLS.
                let meshed = tls["tlsMode"] == "istio" || tls["tunnel"] == "http";
                count.0 += usize::from(meshed);
                count.1 += 1;
            }
        }
    }
    // Istio describes every endpoint it sends. None described means that the
    // dump leaves it out, not that nobody has a sidecar.
    let described = list(["dynamic_endpoint_configs", "static_endpoint_configs"]).any(|entry| {
        let localities = entry["endpoint_config"]["endpoints"]
            .as_array()
            .into_iter()
            .flatten();
        let mut all = localities
            .filter_map(|l| l["lb_endpoints"].as_array())
            .flatten();
        all.any(|e| e["metadata"]["filter_metadata"].is_object())
    });
    let mut out: Vec<(String, Outbound)> = list(["dynamic_active_clusters", "static_clusters"])
        .filter_map(|entry| {
            let cluster = &entry["cluster"];
            let name = cluster["name"]
                .as_str()
                .filter(|n| n.starts_with("outbound|"))?;
            let (meshed, total) = endpoints.get(name).copied().unwrap_or_default();
            let mut matches = cluster["transport_socket_matches"]
                .as_array()
                .into_iter()
                .flatten();
            let auto = matches.any(|m| m["match"]["tlsMode"].as_str() == Some("istio"));
            let socket = &cluster["transport_socket"];
            let tls = if auto && total > 0 && !described {
                Outbound::AutoUnknown
            } else if auto {
                Outbound::Auto(meshed, total)
            } else if uses_identity(socket) {
                Outbound::Required(if described { meshed } else { total }, total)
            } else if socket["name"].as_str() == Some("envoy.transport_sockets.tls") {
                Outbound::Tls
            } else {
                Outbound::Plaintext
            };
            Some((name.to_string(), tls))
        })
        .collect();
    out.sort_by(|(a, _), (b, _)| a.cmp(b));
    out.dedup_by(|(a, _), (b, _)| a == b);
    out
}

/// Whether a transport socket presents the workload certificate.
fn uses_identity(socket: &Value) -> bool {
    let context = &socket["typed_config"]["common_tls_context"];
    context["tls_certificate_sds_secret_configs"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|s| s["name"].as_str() == Some(IDENTITY))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;
    use serde_json::json;

    // Made with openssl: a root (`O=cluster.local`, 10 years) and a one-day
    // workload certificate signed by it.
    const WORKLOAD: &str = include_str!("testdata/workload.pem");
    const ROOT: &str = include_str!("testdata/root.pem");
    const WORKLOAD_END: i64 = 1_798_231_065;

    fn b64(text: &str) -> String {
        base64::engine::general_purpose::STANDARD.encode(text)
    }

    #[test]
    fn secrets_of_a_sidecar() {
        let chain = json!({"name": "default", "secret": {"name": "default", "tls_certificate": {
            "certificate_chain": {"inline_bytes": b64(&(WORKLOAD.to_string() + ROOT))},
            "private_key": {"inline_bytes": "W3JlZGFjdGVkXQ=="}}}});
        let dump = json!({"configs": [{"dynamic_active_secrets": [
            chain.clone(), chain,
            {"name": "ROOTCA", "secret": {"validation_context": {"trusted_ca": {"inline_string": ROOT}}}},
        ], "dynamic_warming_secrets": [{"name": "kubernetes://edge-cert", "secret": {}}]}]});
        let secrets = parse_secrets(&dump);
        let names: Vec<_> = secrets
            .iter()
            .map(|s| (s.name.as_str(), s.certs.len()))
            .collect();
        assert_eq!(
            names,
            [("ROOTCA", 1), ("default", 2), ("kubernetes://edge-cert", 0)]
        );
        let (roots, chain) = (&secrets[0].certs, &secrets[1].certs);
        let id = chain[0].spiffe_id().unwrap();
        assert_eq!(id, "spiffe://cluster.local/ns/default/sa/relay");
        assert_eq!(identity(id), Some(("default", "relay")));
        assert_eq!(
            (chain[0].issuer.as_str(), chain[0].not_after),
            ("O=cluster.local", WORKLOAD_END)
        );
        assert!(issuer_is_trusted(chain, roots) && issuer_is_trusted(&chain[..1], roots));
        assert!(!issuer_is_trusted(chain, &chain[..1]) && !issuer_is_trusted(&[], roots));
    }

    #[rstest]
    #[case("")]
    #[case("not a certificate")]
    #[case("-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----")]
    fn garbage_is_not_a_certificate(#[case] text: &str) {
        assert_eq!(parse_chain(text.as_bytes()), []);
    }

    #[rstest]
    #[case("spiffe://td/ns/a/sa/b", Some(("a", "b")))]
    #[case("spiffe://td/ns/a", None)]
    #[case("spiffe://td/ns/a/sa/b/c", None)]
    #[case("https://td/ns/a/sa/b", None)]
    fn identities(#[case] id: &str, #[case] expected: Option<(&str, &str)>) {
        assert_eq!(identity(id), expected);
    }

    #[rstest]
    #[case(0, true, Validity::NotYet)]
    #[case(150, true, Validity::Ok)]
    #[case(176, true, Validity::Ending)]
    // 30 days of notice is more than this one lasts.
    #[case(150, false, Validity::Ending)]
    #[case(200, true, Validity::Expired)]
    fn validity_over_time(#[case] now: i64, #[case] renewed: bool, #[case] expected: Validity) {
        let cert = Cert {
            not_before: 100,
            not_after: 200,
            ..Default::default()
        };
        assert_eq!(validity(&cert, now, renewed), expected);
    }

    fn policy(ns: &str, name: &str, created: &str, spec: Value) -> Value {
        json!({"metadata": {"namespace": ns, "name": name, "creationTimestamp": created}, "spec": spec})
    }

    fn accepted(policies: &[Value]) -> (Mode, Option<String>, Vec<(String, Mode)>) {
        let labels = BTreeMap::from([("app".to_string(), "relay".to_string())]);
        let a = accepts(policies, "shop", &labels, "istio-system");
        (a.mode, a.policy, a.ports)
    }

    #[test]
    fn the_most_specific_peer_authentication_wins() {
        let mode = |m: &str| json!({"mtls": {"mode": m}});
        let selecting = |app: &str, mut spec: Value| {
            spec["selector"] = json!({"matchLabels": {"app": app}});
            spec
        };
        assert_eq!(accepted(&[]), (Mode::Permissive, None, vec![]));
        let mesh = policy("istio-system", "default", "1", mode("STRICT"));
        // A selector in the root namespace has no effect.
        let ignored = policy(
            "istio-system",
            "x",
            "0",
            selecting("relay", mode("DISABLE")),
        );
        let mut all = vec![
            mesh,
            ignored,
            policy("other", "default", "0", mode("DISABLE")),
        ];
        assert_eq!(
            accepted(&all),
            (Mode::Strict, Some("istio-system/default".into()), vec![])
        );
        all.push(policy("shop", "newer", "3", mode("DISABLE")));
        all.push(policy("shop", "older", "2", mode("PERMISSIVE")));
        assert_eq!(accepted(&all).1.as_deref(), Some("shop/older"));
        all.push(policy(
            "shop",
            "elsewhere",
            "1",
            selecting("web", mode("STRICT")),
        ));
        assert_eq!(accepted(&all).0, Mode::Permissive);
        // UNSET defers to the namespace, but its ports still count.
        let ports = json!({"mtls": {"mode": "UNSET"},
            "portLevelMtls": {"8080": {"mode": "STRICT"}, "9090": {}}});
        all.push(policy("shop", "relay", "1", selecting("relay", ports)));
        let expected = vec![("8080".to_string(), Mode::Strict)];
        assert_eq!(
            accepted(&all),
            (Mode::Permissive, Some("shop/older".into()), expected)
        );
    }

    #[test]
    fn outbound_tls_by_cluster() {
        let identity = json!({"name": "envoy.transport_sockets.tls", "typed_config": {
            "common_tls_context": {"tls_certificate_sds_secret_configs": [{"name": "default"}]}}});
        let cluster = |name: &str, mut extra: Value| {
            extra["name"] = json!(format!("outbound|80||{name}"));
            json!({"cluster": extra})
        };
        let auto = json!({"transport_socket_matches": [
            {"name": "tlsMode-istio", "match": {"tlsMode": "istio"}, "transport_socket": identity.clone()},
            {"name": "tlsMode-disabled", "match": {}}]});
        let endpoints = |name: &str, meshed: &[bool]| {
            let list: Vec<Value> = meshed.iter().map(|m| json!({"metadata": {"filter_metadata":
                {"envoy.transport_socket_match": if *m { json!({"tlsMode": "istio"}) } else { json!({}) }}}})).collect();
            json!({"endpoint_config": {"cluster_name": format!("outbound|80||{name}"),
                "endpoints": [{"lb_endpoints": list}]}})
        };
        let dump = json!({"configs": [
            {"dynamic_active_clusters": [
                cluster("d", json!({})), cluster("a", auto),
                cluster("b", json!({"transport_socket": identity})),
                cluster("c", json!({"transport_socket": {"name": "envoy.transport_sockets.tls"}})),
                {"cluster": {"name": "xds-grpc"}}]},
            {"dynamic_endpoint_configs": [endpoints("a", &[true, false]), endpoints("b", &[false])]}]});
        let found: Vec<Outbound> = parse_outbound(&dump).into_iter().map(|(_, t)| t).collect();
        assert_eq!(
            found,
            [
                Outbound::Auto(1, 2),
                Outbound::Required(0, 1),
                Outbound::Tls,
                Outbound::Plaintext
            ]
        );
        // A dump without endpoint metadata proves nothing about sidecars.
        let mut bare = dump.clone();
        for config in bare["configs"][1]["dynamic_endpoint_configs"]
            .as_array_mut()
            .unwrap()
        {
            for e in config["endpoint_config"]["endpoints"][0]["lb_endpoints"]
                .as_array_mut()
                .unwrap()
            {
                e.as_object_mut().unwrap().remove("metadata");
            }
        }
        let found: Vec<Outbound> = parse_outbound(&bare).into_iter().map(|(_, t)| t).collect();
        assert_eq!(
            found[..2],
            [Outbound::AutoUnknown, Outbound::Required(1, 1)]
        );
    }

    #[test]
    fn pods_in_ambient_mode_are_called_with_mtls() {
        let name = "outbound|80||a.default.svc.cluster.local";
        let endpoint = json!({"metadata": {"filter_metadata": {
            "envoy.transport_socket_match": {"tunnel": "http"}}}});
        let dump = json!({"configs": [
            {"dynamic_active_clusters": [{"cluster": {"name": name,
                "transport_socket_matches": [{"match": {"tunnel": "http"}}, {"match": {"tlsMode": "istio"}}]}}]},
            {"dynamic_endpoint_configs": [{"endpoint_config": {"cluster_name": name,
                "endpoints": [{"lb_endpoints": [endpoint]}]}}]}]});
        assert_eq!(
            parse_outbound(&dump),
            [(name.to_string(), Outbound::Auto(1, 1))]
        );
    }
}
