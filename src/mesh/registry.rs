//! Where each service of the mesh runs (pure), as istiod knows it: it watches
//! the Services and the endpoints of every cluster.
//!
//! The answers of istiod have everything about everything, tens of megabytes
//! in a big mesh. Only what tells where a service runs is kept.

use super::sidecar;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// `/debug/registryz`, as far as it matters here.
#[derive(Deserialize)]
struct RawService {
    #[serde(default)]
    hostname: String,
    #[serde(default, rename = "clusterVIPs")]
    vips: RawVips,
}

#[derive(Deserialize, Default)]
struct RawVips {
    #[serde(default, rename = "Addresses")]
    addresses: Option<HashMap<String, serde::de::IgnoredAny>>,
}

/// `/debug/endpointShardz`: host, namespace, shard.
#[derive(Deserialize)]
struct RawShards {
    #[serde(default, rename = "Shards")]
    shards: Option<HashMap<String, Option<Vec<RawEndpoint>>>>,
}

#[derive(Deserialize)]
struct RawEndpoint {
    #[serde(default, rename = "Addresses")]
    addresses: Option<Vec<String>>,
    #[serde(default, rename = "HealthStatus")]
    health: i32,
}

/// What a cluster has of a service.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Presence {
    /// The Service exists there.
    pub service: bool,
    /// Pods that can take requests, and pods that are there but cannot.
    pub ready: usize,
    pub not_ready: usize,
    /// Comes from a ServiceEntry, not from the pods of a Service.
    pub external: bool,
}

/// Every service of the mesh, by host, and the clusters it is in.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Registry {
    services: HashMap<String, BTreeMap<String, Presence>>,
    /// Clusters by a name that fits, see [`short_names`].
    pub short_names: HashMap<String, String>,
}

impl Registry {
    pub fn parse(registryz: &[u8], shardz: &[u8]) -> Result<Self, String> {
        let services: Option<Vec<RawService>> = serde_json::from_slice(registryz)
            .map_err(|e| format!("unexpected answer from /debug/registryz: {e}"))?;
        let shards: Option<HashMap<String, HashMap<String, RawShards>>> =
            serde_json::from_slice(shardz)
                .map_err(|e| format!("unexpected answer from /debug/endpointShardz: {e}"))?;
        let mut out = Self::default();
        for s in services.into_iter().flatten() {
            let clusters = out.services.entry(s.hostname).or_default();
            for cluster in s
                .vips
                .addresses
                .into_iter()
                .flatten()
                .map(|(cluster, _)| cluster)
            {
                clusters.entry(cluster).or_default().service = true;
            }
        }
        for (host, namespaces) in shards.into_iter().flatten() {
            let clusters = out.services.entry(host).or_default();
            for (shard, endpoints) in namespaces.into_values().filter_map(|n| n.shards).flatten() {
                // `Kubernetes/<cluster>` or `External/<cluster>`.
                let (provider, cluster) = shard.split_once('/').unwrap_or(("", &shard));
                // A pod is there once for each port.
                let (mut ready, mut others) = (BTreeSet::new(), BTreeSet::new());
                for e in endpoints.into_iter().flatten() {
                    let address = e.addresses.into_iter().flatten().next().unwrap_or_default();
                    match e.health {
                        1 => ready.insert(address),
                        // Shutting down: neither.
                        4 => continue,
                        _ => others.insert(address),
                    };
                }
                if ready.is_empty() && others.is_empty() {
                    continue;
                }
                let place = clusters.entry(cluster.to_string()).or_default();
                place.not_ready += others.difference(&ready).count();
                place.ready += ready.len();
                place.external |= provider == "External";
            }
        }
        let clusters: BTreeSet<&str> = out
            .services
            .values()
            .flat_map(|p| p.keys())
            .map(String::as_str)
            .collect();
        out.short_names = short_names(clusters);
        Ok(out)
    }

    pub fn len(&self) -> usize {
        self.services.len()
    }

    /// The service that `host` stands for, as called from `home`.
    pub fn find(&self, host: &str, home: &str) -> Option<(&str, &BTreeMap<String, Presence>)> {
        let exact = self.services.get_key_value(host.trim_end_matches('.'));
        // A wildcard covers it too, but only when nothing else does.
        let by_name = || {
            self.services
                .iter()
                .find(|(name, _)| !name.starts_with('*') && sidecar::is_same_host(host, name, home))
        };
        let wide = || {
            self.services
                .iter()
                .find(|(name, _)| sidecar::is_same_host(host, name, home))
        };
        let (name, places) = exact.or_else(by_name).or_else(wide)?;
        Some((name.as_str(), places))
    }

    pub fn similar(&self, host: &str) -> sidecar::Similar {
        sidecar::similar(host, self.services.keys().map(String::as_str))
    }
}

/// Names of clusters without the ending they all share, cut at a separator:
/// `prod-east--acme--cloud` and `prod-west--acme--cloud` become `prod-east` and
/// `prod-west`.
pub fn short_names<'a>(clusters: impl IntoIterator<Item = &'a str>) -> HashMap<String, String> {
    let all: BTreeSet<&str> = clusters.into_iter().collect();
    let mut shared = match all.first() {
        Some(first) if all.len() > 1 => *first,
        _ => "",
    };
    while !all.iter().all(|c| c.ends_with(shared)) {
        let mut chars = shared.chars();
        chars.next();
        shared = chars.as_str();
    }
    // Whole words only, and something must be left of every name.
    let at = shared
        .find(['-', '_', '.', '/', ':'])
        .map_or("", |at| &shared[at..]);
    let whole = |c: &&str| c.len() > at.len();
    let cut = if all.iter().all(whole) { at } else { "" };
    all.into_iter()
        .map(|c| (c.to_string(), c[..c.len() - cut.len()].to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn registry() -> Registry {
        let services = json!([
            {"hostname": "broker.shop.svc.cluster.local", "ports": [{"x": 1}], "clusterVIPs": {"Addresses": {"west": ["10.96.10.150"]}}},
            {"hostname": "relay.shop.svc.cluster.local", "clusterVIPs": {"Addresses": {"east": ["1"], "west": ["2"]}}},
            {"hostname": "*.example.com", "clusterVIPs": {}},
        ]);
        let pod = |ip: &str, port: u32, health: i32| json!({"Addresses": [ip], "EndpointPort": port, "HealthStatus": health});
        let shards = json!({
            "broker.shop.svc.cluster.local": {"shop": {"Shards": {}, "ServiceAccounts": {}}},
            "relay.shop.svc.cluster.local": {"shop": {"Shards": {
                "Kubernetes/east": [pod("10.0.0.1", 80, 1), pod("10.0.0.1", 9090, 1), pod("10.0.0.2", 80, 2), pod("10.0.0.3", 80, 4)],
                "Kubernetes/north": null}}},
            "db.example.org": {"shop": {"Shards": {"External/east": [pod("db", 443, 1)]}}},
        });
        Registry::parse(
            services.to_string().as_bytes(),
            shards.to_string().as_bytes(),
        )
        .unwrap()
    }

    #[test]
    fn where_services_run() {
        let r = registry();
        // It exists, without pods: the cluster is known all the same.
        let (name, places) = r.find("broker", "shop").unwrap();
        assert_eq!(name, "broker.shop.svc.cluster.local");
        assert_eq!(
            places["west"],
            Presence {
                service: true,
                ..Default::default()
            }
        );
        let (_, places) = r.find("relay.shop", "other").unwrap();
        assert_eq!(
            places["east"],
            Presence {
                service: true,
                ready: 1,
                not_ready: 1,
                external: false
            }
        );
        assert_eq!((places.len(), places["west"].ready), (2, 0));
        assert!(r.find("db.example.org", "shop").unwrap().1["east"].external);
        assert_eq!(r.find("a.example.com", "shop").unwrap().0, "*.example.com");
        assert_eq!(r.find("broker", "other"), None);
        assert_eq!(
            r.similar("broker").elsewhere,
            ["broker.shop.svc.cluster.local"]
        );
        assert!(
            Registry::parse(b"nope", b"{}")
                .unwrap_err()
                .contains("registryz")
        );
        assert_eq!(Registry::parse(b"null", b"null").unwrap().len(), 0);
    }

    #[test]
    fn cluster_names_lose_what_they_share() {
        let short = short_names([
            "region-01--payments-prod--acme--cloud",
            "region-02--billing-prod--acme--cloud",
        ]);
        assert_eq!(
            short["region-01--payments-prod--acme--cloud"],
            "region-01--payments"
        );
        assert_eq!(
            short["region-02--billing-prod--acme--cloud"],
            "region-02--billing"
        );
        assert_eq!(short_names(["east", "west"])["east"], "east");
        assert_eq!(short_names(["only-one"])["only-one"], "only-one");
        assert_eq!(short_names(["a-b", "-b"])["a-b"], "a-b");
        assert!(short_names([]).is_empty());
    }
}
