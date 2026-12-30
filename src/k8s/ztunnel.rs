//! The ztunnel of the node of a pod: its state and its log.

use super::pods::{ISTIO_PROXY_CONTAINER, WorkloadInfo, pod_facts, ztunnels_on};
use super::proxy::envoy_admin;
use crate::mesh::ztunnel::{self, View};
use anyhow::{Context, Result, anyhow};
use kube::Client;
use kube::api::{Api, LogParams};
use std::time::Duration;

/// Of ztunnel; it cannot be changed, unlike the one of Envoy.
const ADMIN_PORT: u16 = 15000;

/// The log is shared by the pods of the node: more of it has to be read.
const SHARED: i64 = 20;
const MAX_TAIL: i64 = 20_000;

/// `(namespace, name)` of the one that carries the traffic of a pod.
async fn ztunnel_of(client: &Client, w: &WorkloadInfo, near: &str) -> Result<(String, String)> {
    let node = w.enrolment.node.as_str();
    let pods = ztunnels_on(client, node, near).await;
    pods.map_err(|e| anyhow!(e))?
        .into_iter()
        .find_map(|p| Some((p.metadata.namespace.clone()?, pod_facts(p)?.name)))
        .with_context(|| format!("no ztunnel is running on node {node}"))
}

pub async fn fetch_ztunnel(client: Client, w: WorkloadInfo, near: String) -> Result<View> {
    let (ns, pod) = ztunnel_of(&client, &w, &near).await?;
    let get = envoy_admin(client, &ns, &pod, ADMIN_PORT, "/config_dump");
    let dump = tokio::time::timeout(Duration::from_secs(30), get)
        .await
        .with_context(|| format!("{pod} did not respond within 30s"))?
        .with_context(|| format!("reading {pod}"))?;
    let id = (w.namespace.as_str(), w.name.as_str());
    let (node, account) = (&w.enrolment.node, &w.service_account);
    Ok(View::new(&dump, node, id, account))
}

/// The connections of a pod, and whatever else its ztunnel says of it.
pub async fn fetch_ztunnel_logs(
    client: Client,
    w: WorkloadInfo,
    near: String,
    lines: i64,
) -> Result<String> {
    let (ns, pod) = ztunnel_of(&client, &w, &near).await?;
    let params = LogParams {
        container: Some(ISTIO_PROXY_CONTAINER.to_string()),
        tail_lines: Some(shared_tail(lines)),
        ..Default::default()
    };
    let api: Api<k8s_openapi::api::core::v1::Pod> = Api::namespaced(client, &ns);
    let log = api
        .logs(&pod, &params)
        .await
        .with_context(|| format!("fetching the log of {pod}"))?;
    Ok(about(&log, &w, lines as usize))
}

pub fn shared_tail(lines: i64) -> i64 {
    lines.saturating_mul(SHARED).min(MAX_TAIL).max(lines)
}

/// The last lines about a pod.
pub(super) fn about(log: &str, w: &WorkloadInfo, lines: usize) -> String {
    let id = (w.namespace.clone(), w.name.clone());
    let quoted = format!("\"{}\"", w.name);
    let mut kept: Vec<&str> = log
        .lines()
        .rev()
        .filter(|l| l.contains(&quoted))
        .filter(|l| ztunnel::parse_log(l).is_none_or(|c| c.is_reported_by(&id)))
        .take(lines)
        .collect();
    kept.reverse();
    kept.join("\n")
}
