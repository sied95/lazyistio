//! What istiod says about itself, the services and the proxies.

use super::pods::{
    pod_facts, pods_anywhere, pods_in_reach, proxy_container_image, proxy_version_from_image,
};
use super::proxy::http_get;
use crate::app::RegistryReading;
use crate::mesh::istiod::{Metrics, Reading, Replica};
use crate::mesh::nodes::{Agent, NodeAgents, Nodes};
use crate::mesh::registry::Registry;
use crate::mesh::xds::{ProxyStatus, parse_syncz};
use anyhow::{Context, Result, bail};
use k8s_openapi::api::core::v1::{Node, Pod, PodStatus};
use kube::Client;
use kube::api::{Api, ListParams};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

async fn istiod_pods(client: &Client, namespace: &str) -> Result<Vec<Pod>> {
    let api: Api<Pod> = Api::namespaced(client.clone(), namespace);
    let query = ListParams::default().labels("app=istiod");
    let pods = api.list(&query).await.context("listing istiod pods")?;
    Ok(pods.items)
}

/// Read every istiod of `namespace`, all revisions included. A replica that
/// does not answer is reported as such, without hiding the others.
pub async fn fetch_control_plane(client: Client, namespace: &str, port: u16) -> Result<Reading> {
    let pods = istiod_pods(&client, namespace).await?;
    if pods.is_empty() {
        bail!("no pod labeled app=istiod in {namespace} (istiodNamespace, in :config)");
    }
    let read = pods
        .into_iter()
        .map(|pod| read_replica(client.clone(), namespace, port, pod));
    let mut replicas = futures::future::join_all(read).await;
    replicas.sort_by(|a, b| a.name.cmp(&b.name));
    let at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    Ok(Reading { at, replicas })
}

/// Of ztunnel; it cannot be changed.
const ZTUNNEL_METRICS: u16 = 15020;

/// Big clusters have a ztunnel on each of thousands of nodes: only these many
/// are asked for their metrics, all at once.
const ASKED: usize = 16;

/// The ztunnel and the istio-cni of each node. `None` when there is no ztunnel,
/// and so no ambient mode. `near` is the namespace of istiod.
pub async fn fetch_nodes(client: Client, near: &str) -> Option<Nodes> {
    let client = &client;
    let every: Api<Node> = Api::all(client.clone());
    let query = ListParams::default().match_any();
    let (ztunnels, cnis, listed) = tokio::join!(
        pods_anywhere(client, "app=ztunnel", near),
        pods_in_reach(client, "k8s-app=istio-cni-node", near),
        every.list_metadata(&query),
    );
    let ztunnels = ztunnels.ok().filter(|z| !z.is_empty())?;
    // They all are in one namespace: finding any is finding all.
    let (cnis, cni_unread) = match cnis {
        Ok((pods, why)) => {
            let why = why.filter(|_| pods.is_empty());
            (pods, why)
        }
        Err(e) => (Vec::new(), Some(e)),
    };
    let mut out: BTreeMap<String, NodeAgents> = BTreeMap::new();
    let mut unlisted = None;
    match listed {
        Ok(list) => {
            for name in list.items.into_iter().filter_map(|n| n.metadata.name) {
                out.entry(name).or_default();
            }
        }
        Err(e) => unlisted = Some(e.to_string()),
    }
    let mut agents: Vec<_> = ztunnels.iter().map(|p| (p, agent_of(p))).collect();
    // One that is not ready is told already.
    agents.sort_by_key(|(p, agent)| (!agent.ready, node_of(p)));
    let ask = agents.iter().take(ASKED).filter(|(_, agent)| agent.ready);
    let ask = ask.map(|(p, agent)| {
        let ns = p.metadata.namespace.clone();
        carried(
            client.clone(),
            ns.unwrap_or_else(|| near.into()),
            agent.pod.clone(),
        )
    });
    let mut answers = futures::future::join_all(ask).await.into_iter();
    for (pod, agent) in agents {
        let pods = answers.next();
        let node = out.entry(node_of(pod)).or_default();
        // While one replaces another, the one that works counts.
        if node.ztunnel.as_ref().is_none_or(|known| !known.ready) {
            (node.ztunnel, node.pods) = (Some(agent), pods);
        }
    }
    for pod in &cnis {
        let agent = agent_of(pod);
        let node = out.entry(node_of(pod)).or_default();
        if node.cni.as_ref().is_none_or(|known| !known.ready) {
            node.cni = Some(agent);
        }
    }
    // One that is not scheduled has no node.
    let nodes = out.into_iter().filter(|(name, _)| !name.is_empty());
    let nodes = nodes.map(|(node, agents)| NodeAgents { node, ..agents });
    Some(Nodes {
        nodes: nodes.collect(),
        unlisted,
        cni_unread,
    })
}

/// Pods whose traffic a ztunnel carries, and the ones it is waiting for.
async fn carried(client: Client, ns: String, name: String) -> Result<(u32, u32), String> {
    let m = read_metrics(client, &ns, &name, ZTUNNEL_METRICS).await?;
    let count = |state: &str| m.sum(&format!("workload_manager_{state}_proxy_count"));
    Ok((count("active") as u32, count("pending") as u32))
}

async fn read_metrics(client: Client, ns: &str, pod: &str, port: u16) -> Result<Metrics, String> {
    let get = http_get(client, ns, pod, port, "/metrics");
    match tokio::time::timeout(Duration::from_secs(10), get).await {
        Ok(Ok(body)) => Ok(Metrics::parse(&String::from_utf8_lossy(&body))),
        Ok(Err(e)) => Err(format!("{e:#}")),
        Err(_) => Err("no answer in 10s".to_string()),
    }
}

fn restarts_of(status: &PodStatus) -> i32 {
    let containers = status.container_statuses.iter().flatten();
    containers.map(|c| c.restart_count).sum()
}

fn node_of(pod: &Pod) -> String {
    let node = pod.spec.as_ref().and_then(|s| s.node_name.clone());
    node.unwrap_or_default()
}

fn agent_of(pod: &Pod) -> Agent {
    let image = pod.spec.as_ref().and_then(proxy_container_image);
    Agent {
        pod: pod.metadata.name.clone().unwrap_or_default(),
        restarts: pod.status.as_ref().map_or(0, restarts_of),
        version: proxy_version_from_image(image),
        ready: pod_facts(pod.clone()).is_some_and(|f| f.ready),
    }
}

async fn read_replica(client: Client, namespace: &str, port: u16, pod: Pod) -> Replica {
    let name = pod.metadata.name.unwrap_or_default();
    let status = pod.status.unwrap_or_default();
    let ready = status
        .conditions
        .iter()
        .flatten()
        .any(|c| c.type_ == "Ready" && c.status == "True");
    let restarts = restarts_of(&status);
    let phase = status.phase.unwrap_or_default();
    let metrics = if phase == "Running" {
        match read_metrics(client, namespace, &name, port).await {
            Ok(m) if m.is_empty() => Err("no istiod metrics in the answer".to_string()),
            read => read,
        }
    } else {
        Err(format!(
            "pod is {}",
            if phase.is_empty() {
                "not running"
            } else {
                &phase
            }
        ))
    };
    Replica {
        name,
        ready,
        restarts,
        metrics,
    }
}

/// Whether the proxies of `namespace` are up to date, and the replicas that did
/// not say. Each proxy is connected to one replica, so all of them are asked.
pub async fn fetch_sync(
    client: Client,
    istiod: &str,
    port: u16,
    namespace: &str,
) -> Result<(Vec<ProxyStatus>, Vec<String>)> {
    let pods = istiod_pods(&client, istiod).await?;
    let running = pods
        .into_iter()
        .filter(|p| p.status.as_ref().and_then(|s| s.phase.as_deref()) == Some("Running"))
        .filter_map(|p| p.metadata.name);
    let path = format!("/debug/syncz?namespace={namespace}");
    let read = running.map(|name| {
        let (client, path) = (client.clone(), &path);
        async move {
            let get = http_get(client, istiod, &name, port, path);
            match tokio::time::timeout(Duration::from_secs(10), get).await {
                Ok(Ok(body)) => parse_syncz(&body).map_err(|e| format!("{name}: {e}")),
                Ok(Err(e)) => Err(format!("{name}: {e:#}")),
                Err(_) => Err(format!("{name}: no answer in 10s")),
            }
        }
    });
    let answers = futures::future::join_all(read).await;
    let all = answers.len();
    let (proxies, silent): (Vec<_>, Vec<_>) = answers.into_iter().partition(Result::is_ok);
    let silent: Vec<String> = silent.into_iter().filter_map(Result::err).collect();
    if all == 0 {
        bail!("no running pod labeled app=istiod in {istiod}");
    }
    if silent.len() == all {
        bail!("{}", silent.join("; "));
    }
    Ok((proxies.into_iter().flatten().flatten().collect(), silent))
}

/// Every service of the mesh and where it runs, from the debug interface of one
/// ready istiod: all of them know the same.
pub async fn fetch_registry(client: Client, namespace: &str, port: u16) -> Result<RegistryReading> {
    let pods = istiod_pods(&client, namespace).await?;
    let ready = pods.into_iter().filter_map(pod_facts).find(|p| p.ready);
    let istiod = ready
        .with_context(|| format!("no ready pod labeled app=istiod in {namespace}"))?
        .name;
    let get = |path: &'static str| {
        let (client, istiod) = (client.clone(), istiod.clone());
        async move {
            let answer = http_get(client, namespace, &istiod, port, path);
            // Tens of megabytes in a big mesh.
            tokio::time::timeout(Duration::from_secs(120), answer)
                .await
                .with_context(|| format!("{path} did not finish within 120s"))?
                .with_context(|| format!("{path} of {istiod}"))
        }
    };
    let (services, shards) =
        tokio::try_join!(get("/debug/registryz"), get("/debug/endpointShardz"))?;
    let registry = tokio::task::spawn_blocking(move || Registry::parse(&services, &shards)).await?;
    let at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    Ok(RegistryReading {
        registry: Arc::new(registry.map_err(anyhow::Error::msg)?),
        at,
        istiod,
    })
}
