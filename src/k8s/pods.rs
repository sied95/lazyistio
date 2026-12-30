//! Pods, listed and watched.

use super::namespaces::{DATAPLANE_AMBIENT, Injection, LABEL_DATAPLANE_MODE, is_injected};
use super::resources::to_map;
use crate::mesh::diagnose::PodFacts;
use anyhow::Result;
use k8s_openapi::api::core::v1::{Container, Pod, PodSpec};
use kube::Client;
use kube::api::{Api, ListParams};
use kube::runtime::{WatchStreamExt, watcher};
use std::collections::BTreeMap;
use std::time::Duration;

/// The sidecar. Its image tag carries the version of the proxy.
pub(super) const ISTIO_PROXY_CONTAINER: &str = "istio-proxy";

/// Written by istio-cni on the pods whose traffic goes through ztunnel.
const REDIRECTION: &str = "ambient.istio.io/redirection";
/// Tells apart what Istio deploys for a Gateway.
const MANAGED: &str = "gateway.istio.io/managed";
/// Istio labels the pods it deploys for a Gateway with its name.
pub(super) const GATEWAY_NAME: &str = "gateway.networking.k8s.io/gateway-name";
const MANAGED_WAYPOINT: &str = "istio.io-mesh-controller";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Redirection {
    #[default]
    No,
    /// Set up in the pod, and not known to ztunnel yet.
    Pending,
    Enabled,
}

/// How a pod takes part in ambient mode, as read from it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Enrolment {
    pub redirection: Redirection,
    pub host_network: bool,
    /// It ran to its end: it takes no traffic.
    pub finished: bool,
    /// It waits for a node, or for its network.
    pub starting: bool,
    pub node: String,
}

/// What carries the traffic of a pod.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataPlane {
    Sidecar,
    /// The ztunnel of its node.
    Ambient,
    /// On its way to be ambient.
    Pending,
    /// Asked to be ambient, and it has no network yet.
    Starting,
    /// Asked to be ambient, and it is not.
    NotEnrolled,
    /// Asked to be ambient, which pods on the network of the node cannot be.
    HostNetwork,
    Outside,
}

#[derive(Debug, Clone, PartialEq)]
pub struct WorkloadInfo {
    pub namespace: String,
    pub name: String,
    pub has_sidecar: bool,
    /// Its proxy is a gateway or a waypoint, and not the sidecar of an app.
    pub is_gateway: bool,
    pub proxy_version: Option<String>,
    /// Identity of the workload in Istio.
    pub service_account: String,
    pub labels: BTreeMap<String, String>,
    /// Pod IP, empty until it is assigned.
    pub ip: String,
    pub enrolment: Enrolment,
}

/// Labels a controller adds to tell the pods of one workload apart.
pub const ROLLOUT_LABELS: [&str; 5] = [
    "pod-template-hash",
    // Argo Rollouts has its own.
    "rollouts-pod-template-hash",
    "controller-revision-hash",
    "statefulset.kubernetes.io/pod-name",
    "apps.kubernetes.io/pod-index",
];

impl WorkloadInfo {
    /// Name of the workload behind the pod: `productpage-v1-54bb874995-r4t6h`
    /// is `productpage-v1`. The pod name when that cannot be told.
    pub fn owner(&self) -> &str {
        ROLLOUT_LABELS[..3]
            .iter()
            .filter_map(|key| self.labels.get(*key))
            .find_map(|hash| Some(self.name.split_once(&format!("-{hash}-"))?.0))
            .unwrap_or(&self.name)
    }

    /// The annotation tells what is in effect; labels, of the pod and then of
    /// the namespace (`ns_ambient`), only what was asked for.
    pub fn data_plane(&self, ns_ambient: bool) -> DataPlane {
        if self.has_sidecar {
            return DataPlane::Sidecar;
        }
        match self.enrolment.redirection {
            Redirection::Enabled => return DataPlane::Ambient,
            Redirection::Pending => return DataPlane::Pending,
            Redirection::No => {}
        }
        let asked = self
            .labels
            .get(LABEL_DATAPLANE_MODE)
            .map_or(ns_ambient, |mode| mode == DATAPLANE_AMBIENT);
        if !asked || self.enrolment.finished {
            DataPlane::Outside
        } else if self.enrolment.host_network {
            DataPlane::HostNetwork
        } else if self.enrolment.starting {
            DataPlane::Starting
        } else {
            DataPlane::NotEnrolled
        }
    }

    /// Name of the Gateway this pod was deployed for.
    pub fn gateway_name(&self) -> Option<&str> {
        let name = self.labels.get(GATEWAY_NAME);
        name.map(String::as_str)
    }

    pub fn is_waypoint(&self) -> bool {
        self.labels.get(MANAGED).map(String::as_str) == Some(MANAGED_WAYPOINT)
    }
}

/// The container of the proxy, if there is one. Since Istio 1.28 a sidecar is
/// injected as an init container with `restartPolicy: Always`; gateways still
/// have a regular one.
fn proxy_container(spec: &PodSpec) -> Option<&Container> {
    let init = spec.init_containers.iter().flatten();
    let mut all = spec.containers.iter().chain(init);
    all.find(|c| c.name == ISTIO_PROXY_CONTAINER && c.image.is_some())
}

pub(super) fn proxy_container_image(spec: &PodSpec) -> Option<&str> {
    proxy_container(spec)?.image.as_deref()
}

/// Istio starts the proxy as `proxy sidecar`, `proxy router` or
/// `proxy waypoint`.
fn is_gateway(spec: &PodSpec) -> bool {
    let args = proxy_container(spec).and_then(|c| c.args.as_deref());
    matches!(args, Some([proxy, role, ..]) if proxy == "proxy" && (role == "router" || role == "waypoint"))
}

pub fn workload_from_pod(pod: &Pod) -> WorkloadInfo {
    let name = pod.metadata.name.clone().unwrap_or_default();
    let namespace = pod.metadata.namespace.clone().unwrap_or_default();
    let service_account = pod
        .spec
        .as_ref()
        .and_then(|s| s.service_account_name.clone())
        .unwrap_or_else(|| "default".to_string());
    let proxy_image = pod.spec.as_ref().and_then(proxy_container_image);
    let has_sidecar = proxy_image.is_some();
    let proxy_version = proxy_version_from_image(proxy_image);
    WorkloadInfo {
        namespace,
        name,
        has_sidecar,
        is_gateway: pod.spec.as_ref().is_some_and(is_gateway),
        proxy_version,
        service_account,
        labels: pod.metadata.labels.clone().unwrap_or_default(),
        ip: pod
            .status
            .as_ref()
            .and_then(|s| s.pod_ip.clone())
            .unwrap_or_default(),
        enrolment: enrolment(pod),
    }
}

fn enrolment(pod: &Pod) -> Enrolment {
    let annotation = pod
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(REDIRECTION));
    let phase = pod.status.as_ref().and_then(|s| s.phase.as_deref());
    let spec = pod.spec.as_ref();
    Enrolment {
        redirection: match annotation.map(String::as_str) {
            Some("enabled") => Redirection::Enabled,
            Some("pending") => Redirection::Pending,
            _ => Redirection::No,
        },
        host_network: spec.and_then(|s| s.host_network).unwrap_or(false),
        finished: matches!(phase, Some("Succeeded" | "Failed")),
        starting: phase == Some("Pending")
            && pod.status.as_ref().is_none_or(|s| s.pod_ip.is_none()),
        node: spec.and_then(|s| s.node_name.clone()).unwrap_or_default(),
    }
}

/// `docker.io/istio/proxyv2:1.29.2@sha256:...` is `1.29.2`; without a tag there
/// is no version.
pub fn proxy_version_from_image(image: Option<&str>) -> Option<String> {
    let image = image?;
    let without_digest = image.split('@').next().unwrap_or(image);
    without_digest
        .rsplit_once(':')
        .map(|(_, tag)| tag.to_string())
        .filter(|tag| !tag.is_empty())
}

/// A pod without a sidecar where one should have been injected. In ambient mode
/// ztunnel runs on the node, so none is expected.
pub fn highlight_missing_sidecar(injection: &Injection, has_sidecar: bool, ambient: bool) -> bool {
    !ambient && is_injected(injection) && !has_sidecar
}

/// The same as [`pods_in_reach`], when it does not matter what is out of it.
pub(super) async fn pods_anywhere(
    client: &Client,
    labels: &str,
    near: &str,
) -> Result<Vec<Pod>, String> {
    let found = pods_in_reach(client, labels, near).await;
    found.map(|(pods, _)| pods)
}

/// Pods with these labels, wherever they are. Without access to the whole
/// cluster, only the ones in `near`, and why: gateways usually run next to their Gateway.
pub(super) async fn pods_in_reach(
    client: &Client,
    labels: &str,
    near: &str,
) -> Result<(Vec<Pod>, Option<String>), String> {
    list_pods(client, ListParams::default().labels(labels), near).await
}

/// The ztunnel of a node, or more while one replaces another. A big cluster has
/// thousands of nodes: the others are not asked for.
pub(super) async fn ztunnels_on(
    client: &Client,
    node: &str,
    near: &str,
) -> Result<Vec<Pod>, String> {
    let on_node = format!("spec.nodeName={node}");
    let query = ListParams::default().labels("app=ztunnel").fields(&on_node);
    let found = list_pods(client, query, near).await;
    found.map(|(pods, _)| pods)
}

async fn list_pods(
    client: &Client,
    query: ListParams,
    near: &str,
) -> Result<(Vec<Pod>, Option<String>), String> {
    let labels = query.label_selector.clone().unwrap_or_default();
    // Answering from the API server's cache keeps this cheap on big clusters.
    let query = query.match_any();
    let everywhere: Api<Pod> = Api::all(client.clone());
    let why = |e: kube::Error| format!("unable to list pods with {labels}: {e}");
    match everywhere.list(&query).await {
        Ok(list) => Ok((list.items, None)),
        Err(e) => {
            let near: Api<Pod> = Api::namespaced(client.clone(), near);
            let list = near.list(&query).await.map_err(why)?;
            Ok((list.items, Some(why(e))))
        }
    }
}

/// Pods of one namespace, as sent by [`watch_pods`].
#[derive(Debug, Clone, PartialEq)]
pub struct PodSnapshot {
    /// Sorted by name.
    pub workloads: Vec<WorkloadInfo>,
    /// False while the first listing is still arriving, page by page.
    pub complete: bool,
}

/// List, then watch, the pods of one namespace until aborted. Watching the
/// whole cluster would download every pod before the first one could be shown.
pub async fn watch_pods(client: Client, namespace: String, send: impl Fn(Result<PodSnapshot>)) {
    loop {
        watch_pods_stream(client.clone(), &namespace, &send).await;
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

pub(super) async fn watch_pods_stream(
    client: Client,
    namespace: &str,
    send: &impl Fn(Result<PodSnapshot>),
) {
    let pods: Api<Pod> = Api::namespaced(client, namespace);
    let stream = watcher::watcher(pods, watcher::Config::default()).default_backoff();
    futures::pin_mut!(stream);

    // `listing` collects a list in progress and replaces `current` when
    // complete.
    let mut current: BTreeMap<String, WorkloadInfo> = BTreeMap::new();
    let mut listing: BTreeMap<String, WorkloadInfo> = BTreeMap::new();
    let mut complete = false;

    // A busy namespace would otherwise send a full copy for each pod event.
    const TICK: Duration = Duration::from_millis(250);
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut dirty = false;

    loop {
        tokio::select! {
            item = futures::StreamExt::next(&mut stream) => {
                let first_listing = !complete;
                let row = |pod: &Pod| {
                    let w = workload_from_pod(pod);
                    (w.name.clone(), w)
                };
                match item {
                    Some(Ok(watcher::Event::Init)) => listing.clear(),
                    Some(Ok(watcher::Event::InitApply(pod))) => {
                        listing.extend([row(&pod)]);
                        // Show the first listing as it arrives; a later one
                        // must not hide pods that are already on screen.
                        dirty |= first_listing;
                    }
                    Some(Ok(watcher::Event::InitDone)) => {
                        current = std::mem::take(&mut listing);
                        complete = true;
                        dirty = false;
                        // Do not wait for the tick: this is what the user is
                        // waiting for.
                        send(Ok(PodSnapshot {
                            workloads: current.values().cloned().collect(),
                            complete: true,
                        }));
                    }
                    Some(Ok(watcher::Event::Apply(pod))) => {
                        let (name, w) = row(&pod);
                        // Most updates (probes, status) change nothing shown.
                        dirty |= current.get(&name) != Some(&w);
                        current.insert(name, w);
                    }
                    Some(Ok(watcher::Event::Delete(pod))) => {
                        dirty |= current.remove(&row(&pod).0).is_some();
                    }
                    Some(Err(e)) => send(Err(anyhow::anyhow!(e).context("pod watch"))),
                    None => return,
                }
            }
            _ = tick.tick(), if dirty => {
                dirty = false;
                let rows = if complete { &current } else { &listing };
                send(Ok(PodSnapshot { workloads: rows.values().cloned().collect(), complete }));
            }
        }
    }
}

pub(super) async fn fetch_pod_facts(
    client: Client,
    namespace: &str,
) -> Result<Vec<PodFacts>, String> {
    let api: Api<Pod> = Api::namespaced(client, namespace);
    let list = api
        .list(&ListParams::default())
        .await
        .map_err(|e| format!("pods in {namespace}: {e}"))?;
    Ok(list.items.into_iter().filter_map(pod_facts).collect())
}

/// `None` for pods that already finished: they never serve traffic.
pub(super) fn pod_facts(pod: Pod) -> Option<PodFacts> {
    let status = pod.status.unwrap_or_default();
    if matches!(status.phase.as_deref(), Some("Succeeded" | "Failed")) {
        return None;
    }
    let ready = status
        .conditions
        .iter()
        .flatten()
        .any(|c| c.type_ == "Ready" && c.status == "True");
    Some(PodFacts {
        name: pod.metadata.name.unwrap_or_default(),
        labels: to_map(pod.metadata.labels),
        ready,
        ip: status.pod_ip.unwrap_or_default(),
    })
}
