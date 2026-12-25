//! The metrics of istiod.

use super::pods::pod_facts;
use super::proxy::http_get;
use crate::app::RegistryReading;
use crate::mesh::istiod::{Metrics, Reading, Replica};
use crate::mesh::registry::Registry;
use anyhow::{Context, Result, bail};
use k8s_openapi::api::core::v1::Pod;
use kube::Client;
use kube::api::{Api, ListParams};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MONITORING_PORT: u16 = 15014;

async fn istiod_pods(client: &Client, namespace: &str) -> Result<Vec<Pod>> {
    let api: Api<Pod> = Api::namespaced(client.clone(), namespace);
    let query = ListParams::default().labels("app=istiod");
    let pods = api.list(&query).await.context("listing istiod pods")?;
    Ok(pods.items)
}

/// Read every istiod of `namespace`, all revisions included. A replica that
/// does not answer is reported as such, without hiding the others.
pub async fn fetch_control_plane(client: Client, namespace: &str) -> Result<Reading> {
    let pods = istiod_pods(&client, namespace).await?;
    if pods.is_empty() {
        bail!("no pod labeled app=istiod in {namespace} (istiodNamespace, in :config)");
    }
    let read = pods
        .into_iter()
        .map(|pod| read_replica(client.clone(), namespace, pod));
    let mut replicas = futures::future::join_all(read).await;
    replicas.sort_by(|a, b| a.name.cmp(&b.name));
    let at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    Ok(Reading { at, replicas })
}

async fn read_replica(client: Client, namespace: &str, pod: Pod) -> Replica {
    let name = pod.metadata.name.unwrap_or_default();
    let status = pod.status.unwrap_or_default();
    let ready = status
        .conditions
        .iter()
        .flatten()
        .any(|c| c.type_ == "Ready" && c.status == "True");
    let restarts = status
        .container_statuses
        .iter()
        .flatten()
        .map(|c| c.restart_count)
        .sum();
    let phase = status.phase.unwrap_or_default();
    let metrics = if phase == "Running" {
        let get = http_get(client, namespace, &name, MONITORING_PORT, "/metrics");
        match tokio::time::timeout(Duration::from_secs(10), get).await {
            Ok(Ok(body)) => {
                let metrics = Metrics::parse(&String::from_utf8_lossy(&body));
                if metrics.is_empty() {
                    Err("no istiod metrics in the answer".to_string())
                } else {
                    Ok(metrics)
                }
            }
            Ok(Err(e)) => Err(format!("{e:#}")),
            Err(_) => Err("no answer in 10s".to_string()),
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

/// Every service of the mesh and where it runs, from the debug interface of one
/// ready istiod: all of them know the same.
pub async fn fetch_registry(client: Client, namespace: &str) -> Result<RegistryReading> {
    let pods = istiod_pods(&client, namespace).await?;
    let ready = pods.into_iter().filter_map(pod_facts).find(|p| p.ready);
    let istiod = ready
        .with_context(|| format!("no ready pod labeled app=istiod in {namespace}"))?
        .name;
    let get = |path: &'static str| {
        let (client, istiod) = (client.clone(), istiod.clone());
        async move {
            let answer = http_get(client, namespace, &istiod, MONITORING_PORT, path);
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
