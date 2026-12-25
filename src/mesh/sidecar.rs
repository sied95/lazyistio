//! The Istio `Sidecar` resource (pure): which one applies to a workload, and
//! what its `egress` lets the proxy know about.

use serde_json::Value;
use std::collections::BTreeMap;

/// `Sidecar` in effect for a workload among the ones of its namespace: the one
/// that selects it, else the one for the whole namespace.
pub fn in_effect<'a>(
    sidecars: impl IntoIterator<Item = &'a Value>,
    labels: &BTreeMap<String, String>,
) -> Option<&'a Value> {
    let mut default = None;
    for s in sidecars {
        match s["spec"]["workloadSelector"]["labels"]
            .as_object()
            .filter(|l| !l.is_empty())
        {
            Some(wanted) => {
                if wanted
                    .iter()
                    .all(|(k, v)| labels.get(k).map(String::as_str) == v.as_str())
                {
                    return Some(s);
                }
            }
            None => default = default.or(Some(s)),
        }
    }
    default
}

/// What the `egress` of a `Sidecar` says about a host.
#[derive(Debug, Clone, PartialEq)]
pub enum Egress {
    Listed,
    /// Listed, but only on these ports.
    OtherPorts(Vec<u64>),
    NotListed,
    /// The resource does not define `egress`: nothing is left out.
    Unlimited,
}

/// Look `host` up, as a workload of `home` would call it.
pub fn egress(sidecar: &Value, host: &str, port: u16, home: &str) -> Egress {
    let Some(listeners) = sidecar["spec"]["egress"]
        .as_array()
        .filter(|l| !l.is_empty())
    else {
        return Egress::Unlimited;
    };
    let mut others = Vec::new();
    for listener in listeners {
        let hosts = listener["hosts"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str);
        if !hosts.into_iter().any(|entry| lists(entry, host, home)) {
            continue;
        }
        let proxy = listener["port"]["protocol"].as_str() == Some("HTTP_PROXY");
        match listener["port"]["number"].as_u64() {
            // Without a port, it is about all of them; through an HTTP proxy too.
            None | Some(0) => return Egress::Listed,
            Some(p) if p == u64::from(port) || proxy => return Egress::Listed,
            Some(p) => others.push(p),
        }
    }
    if others.is_empty() {
        Egress::NotListed
    } else {
        Egress::OtherPorts(others)
    }
}

/// Whether `namespace/dnsName` covers a host.
fn lists(entry: &str, host: &str, home: &str) -> bool {
    let (ns, dns) = entry.split_once('/').unwrap_or(("*", entry));
    if ns == "~" {
        return false;
    }
    let ns = if ns == "." { home } else { ns };
    full_names(host, home).iter().any(|(service_ns, name)| {
        let in_namespace = ns == "*"
            || match service_ns {
                Some(service_ns) => service_ns == ns,
                // The namespace of its ServiceEntry is not known here: only an
                // entry that names the host is taken to be about it.
                None => dns != "*",
            };
        let named = match dns.strip_prefix('*') {
            Some(suffix) => name.ends_with(suffix),
            None => dns == name,
        };
        in_namespace && named
    })
}

/// What a host may stand for, with the namespace when it is a Service. `a.b`
/// can be Service `a` of `b` as well as an external name.
fn full_names(host: &str, home: &str) -> Vec<(Option<String>, String)> {
    let host = host.trim_end_matches('.');
    let service = |name: &str, ns: &str| {
        (
            Some(ns.to_string()),
            format!("{name}.{ns}.svc.cluster.local"),
        )
    };
    match host.split('.').collect::<Vec<_>>()[..] {
        [name] => vec![service(name, home)],
        [name, ns] => vec![service(name, ns), (None, host.to_string())],
        [name, ns, "svc"] => vec![service(name, ns)],
        [_, ns, "svc", ..] => vec![(Some(ns.to_string()), host.to_string())],
        _ => vec![(None, host.to_string())],
    }
}

/// Whether `host`, as called from `home`, is the service or `ServiceEntry`
/// host `fqdn` (which may start with a wildcard).
pub fn is_same_host(host: &str, fqdn: &str, home: &str) -> bool {
    let host = host.trim_end_matches('.');
    if let Some(suffix) = fqdn.strip_prefix('*') {
        return host.len() > suffix.len() && host.ends_with(suffix);
    }
    if host == fqdn {
        return true;
    }
    match fqdn.split('.').collect::<Vec<_>>()[..] {
        [name, ns, "svc", ..] => {
            host == format!("{name}.{ns}.svc")
                || host == format!("{name}.{ns}")
                || (host == name && ns == home)
        }
        _ => false,
    }
}

/// Hosts that may be what someone meant by one that was not found.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Similar {
    /// The same service name, in other namespaces.
    pub elsewhere: Vec<String>,
    /// Names that contain it, or the other way around.
    pub alike: Vec<String>,
}

pub fn similar<'a>(host: &str, known: impl IntoIterator<Item = &'a str>) -> Similar {
    fn first(h: &str) -> &str {
        h.split('.').next().unwrap_or(h)
    }
    let name = host.split('.').next().unwrap_or(host).to_string();
    let mut known: Vec<&str> = known
        .into_iter()
        .filter(|h| *h != host && !h.starts_with('*'))
        .collect();
    known.sort();
    known.dedup();
    let owned = |hosts: Vec<&str>| hosts.into_iter().map(String::from).collect();
    let is_service = |h: &str| h.split('.').nth(2) == Some("svc");
    let (same, others): (Vec<&str>, Vec<&str>) = known
        .into_iter()
        .partition(|h| is_service(h) && first(h) == name);
    // Short names are part of too many others to mean something.
    let alike = |h: &&str| {
        let other = first(h);
        name.len().min(other.len()) >= 4 && (other.contains(&name) || name.contains(other))
    };
    Similar {
        elsewhere: owned(same),
        alike: owned(others.into_iter().filter(alike).collect()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;
    use serde_json::json;

    #[test]
    fn the_most_specific_applies() {
        let all = json!({"metadata": {"name": "default"}, "spec": {}});
        let one = json!({"metadata": {"name": "one"}, "spec": {"workloadSelector": {"labels": {"app": "a"}}}});
        let labels = |app: &str| BTreeMap::from([("app".to_string(), app.to_string())]);
        assert_eq!(in_effect([&all, &one], &labels("a")), Some(&one));
        assert_eq!(in_effect([&all, &one], &labels("b")), Some(&all));
        assert_eq!(in_effect([&one], &labels("b")), None);
    }

    #[rstest]
    #[case("reviews", 80, Egress::Listed)]
    #[case("reviews.shop", 80, Egress::Listed)]
    #[case("reviews.shop.svc.cluster.local", 80, Egress::Listed)]
    #[case("istiod.istio-system.svc", 80, Egress::Listed)]
    #[case("reviews.other", 80, Egress::NotListed)]
    #[case("db.data", 5432, Egress::Listed)]
    #[case("db.data", 80, Egress::OtherPorts(vec![5432]))]
    #[case("api.example.com", 443, Egress::Listed)]
    #[case("example.org", 443, Egress::NotListed)]
    #[case("via.proxy.com", 443, Egress::Listed)]
    fn egress_hosts(#[case] host: &str, #[case] port: u16, #[case] expected: Egress) {
        let sidecar = json!({"spec": {"egress": [
            {"hosts": ["./*", "istio-system/*", "*/*.example.com", "~/other.org"]},
            {"port": {"number": 5432, "protocol": "TCP"}, "hosts": ["data/db.data.svc.cluster.local"]},
            {"port": {"number": 15080, "protocol": "HTTP_PROXY"}, "hosts": ["*/via.proxy.com"]},
        ]}});
        assert_eq!(egress(&sidecar, host, port, "shop"), expected);
        assert_eq!(
            egress(&json!({"spec": {}}), host, port, "shop"),
            Egress::Unlimited
        );
    }

    #[rstest]
    #[case("reviews", true)]
    #[case("reviews.shop.svc.", true)]
    #[case("reviews.other", false)]
    fn hosts_by_their_short_names(#[case] host: &str, #[case] expected: bool) {
        assert_eq!(
            is_same_host(host, "reviews.shop.svc.cluster.local", "shop"),
            expected
        );
        assert!(!is_same_host(
            "reviews",
            "reviews.shop.svc.cluster.local",
            "other"
        ));
        assert!(is_same_host("a.example.com", "*.example.com", "shop"));
        assert!(!is_same_host("shop", "shop.example.com", "example"));
    }

    #[test]
    fn hosts_that_someone_may_have_meant() {
        let known = [
            "broker.audit.svc.cluster.local",
            "broker-canary.shop.svc.cluster.local",
            "web.shop.svc.cluster.local",
            "broker.example.com",
            "*.example.com",
        ];
        let found = similar("broker", known);
        assert_eq!(found.elsewhere, ["broker.audit.svc.cluster.local"]);
        assert_eq!(
            found.alike,
            ["broker-canary.shop.svc.cluster.local", "broker.example.com"]
        );
        assert_eq!(similar("payments", known), Similar::default());
    }
}
