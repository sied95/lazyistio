//! Gathers what a simulated request meets on its way: the pods behind its
//! destinations and the policies on them.

use super::ambient::{gather_ambient, ztunnel_versions};
use super::evidence::fetch_selector;
use super::inbound::pod_labels;
use super::pods::{DataPlane, WorkloadInfo, workload_from_pod};
use super::resources::{fetch_authorization_policies, fetch_peer_authentications};
use crate::mesh::ambient;
use crate::mesh::authz::AuthzPolicy;
use crate::mesh::inbound::Ref;
use k8s_openapi::api::core::v1::Pod;
use kube::Client;
use kube::api::{Api, ListParams};
use std::collections::{BTreeMap, BTreeSet};

/// Policies, and why some of them could not be read.
type Policies = (Vec<AuthzPolicy>, Option<String>);

#[derive(Debug, Clone, Default)]
pub struct SimulationEvidence {
    /// Pods of each `(namespace, service)`.
    pub pods: BTreeMap<Ref, Result<Vec<WorkloadInfo>, String>>,
    /// AuthorizationPolicies that affect each namespace, and why some are
    /// missing.
    pub policies: BTreeMap<String, Result<Policies, String>>,
    /// PeerAuthentications, likewise.
    pub peer_auth: BTreeMap<String, (Vec<serde_json::Value>, Option<String>)>,
    /// The gateway pod the request comes through, if any.
    pub gateway: Option<Result<WorkloadInfo, String>>,
    /// What else decides for each Service with pods in ambient mode.
    pub ambient: BTreeMap<Ref, ambient::Evidence>,
    /// Version of the ztunnel of each node with some of the pods in ambient mode.
    pub ztunnels: BTreeMap<String, Option<String>>,
}

impl SimulationEvidence {
    /// What could not be read.
    pub fn errors(&self) -> Vec<String> {
        let pods = self.pods.values().filter_map(|p| p.as_ref().err().cloned());
        let policies = self.policies.values().filter_map(|p| match p {
            Ok((_, missing)) => missing.clone(),
            Err(e) => Some(e.clone()),
        });
        let peer_auth = self
            .peer_auth
            .values()
            .filter_map(|(_, missing)| missing.clone());
        let gateway = self
            .gateway
            .iter()
            .filter_map(|g| g.as_ref().err().cloned());
        let mut out: Vec<String> = pods
            .chain(policies)
            .chain(peer_auth)
            .chain(gateway)
            .chain(self.ambient.values().flat_map(|e| e.missing.clone()))
            .collect();
        out.dedup();
        out
    }
}

pub async fn gather_simulation(
    client: Client,
    services: Vec<Ref>,
    gateway: Option<Ref>,
    root_namespace: String,
    istiod_namespace: String,
    // Whose policies count too, besides the ones of the services.
    others: Vec<String>,
) -> SimulationEvidence {
    let mut namespaces: BTreeSet<&String> = services.iter().map(|(ns, _)| ns).collect();
    namespaces.extend(&others);
    namespaces.extend(gateway.iter().map(|(ns, _)| ns));
    let root = root_namespace.as_str();
    let (pods, policies, peer_auth, gateway) = tokio::join!(
        futures::future::join_all(services.iter().map(|s| pods_of(&client, s))),
        futures::future::join_all(namespaces.iter().map(|ns| fetch_authorization_policies(
            client.clone(),
            ns,
            root
        ))),
        futures::future::join_all(namespaces.iter().map(|ns| fetch_peer_authentications(
            client.clone(),
            ns,
            root
        ))),
        async {
            let (ns, name) = gateway.as_ref()?;
            let api: Api<Pod> = Api::namespaced(client.clone(), ns);
            let pod = api
                .get(name)
                .await
                .map_err(|e| format!("pod {ns}/{name}: {e}"));
            Some(pod.map(|p| workload_from_pod(&p)))
        },
    );
    // The pods of a Service share its waypoint: one of them tells.
    let is_ambient =
        |w: &&WorkloadInfo| matches!(w.data_plane(false), DataPlane::Ambient | DataPlane::Pending);
    let enrolled: Vec<(&Ref, &WorkloadInfo)> = services
        .iter()
        .zip(&pods)
        .filter_map(|(id, pods)| Some((id, pods.as_ref().ok()?.iter().find(is_ambient)?)))
        .collect();
    let gather = enrolled.iter().map(|(_, pod)| {
        let (istiod, root) = (istiod_namespace.clone(), root_namespace.clone());
        gather_ambient(client.clone(), (*pod).clone(), istiod, root)
    });
    let versions = async {
        if enrolled.is_empty() {
            return BTreeMap::new();
        }
        // Why it failed is already told by the ones above.
        let all = pods.iter().flatten().flatten().filter(is_ambient);
        let nodes = all.map(|w| w.enrolment.node.as_str()).collect();
        let versions = ztunnel_versions(&client, &nodes, &istiod_namespace).await;
        versions.unwrap_or_default()
    };
    let (found, ztunnels) = tokio::join!(futures::future::join_all(gather), versions);
    let ambient = enrolled
        .iter()
        .map(|(id, _)| (*id).clone())
        .zip(found)
        .collect();
    let names = || namespaces.iter().map(|ns| ns.to_string());
    let policies = policies
        .into_iter()
        .map(|p| p.map_err(|e| format!("{e:#}")));
    SimulationEvidence {
        pods: services.iter().cloned().zip(pods).collect(),
        policies: names().zip(policies).collect(),
        peer_auth: names().zip(peer_auth).collect(),
        gateway,
        ambient,
        ztunnels,
    }
}

/// Pods the Service selects. Asked for by label, so a big namespace is not
/// listed whole.
async fn pods_of(client: &Client, (ns, service): &Ref) -> Result<Vec<WorkloadInfo>, String> {
    let selector = fetch_selector(client.clone(), ns, service).await?;
    let selector = selector.ok_or_else(|| format!("Service {ns}/{service} not found"))?;
    if selector.is_empty() {
        return Err(format!("Service {ns}/{service} has no selector"));
    }
    let api: Api<Pod> = Api::namespaced(client.clone(), ns);
    let query = ListParams::default().labels(&pod_labels(&selector));
    let list = api
        .list(&query)
        .await
        .map_err(|e| format!("pods of {ns}/{service}: {e}"))?;
    Ok(list.items.iter().map(workload_from_pod).collect())
}
