//! Everything that is asked of the cluster: the Kubernetes API, the Envoy admin
//! interface of the pods, and `istioctl`.

mod ambient;
mod cluster;
mod connect;
mod discover;
mod evidence;
mod gateways;
mod inbound;
mod istioctl;
mod istiod;
mod namespaces;
mod pods;
mod proxy;
mod resources;
mod simulation;
mod ztunnel;

pub use ambient::{gather_ambient, gather_waypoint};
pub use cluster::{ClusterInfo, context_name_from, fetch};
pub use connect::{Connection, connect};
pub use discover::discover;
pub use evidence::gather_evidence;
pub use gateways::{fetch_gateway_routes, fetch_gateways};
pub use inbound::{fetch_inbound, fetch_waypoint};
pub use istioctl::{
    NO_ISTIOCTL, analyze_args, fetch_analyze, fetch_proxy_status, has_istioctl, proxy_status_args,
};
pub use istiod::{fetch_control_plane, fetch_nodes, fetch_registry, fetch_sync};
pub use namespaces::{Injection, NamespaceInfo, NamespaceLabels, is_injected};
pub use pods::{DataPlane, PodSnapshot, WorkloadInfo, highlight_missing_sidecar, watch_pods};
pub use proxy::{fetch_config_dump, fetch_recent_logs};
pub use resources::{
    IstioResource, Skipped, fetch_authorization_policies, fetch_istio_resources,
    fetch_peer_authentications,
};
pub use simulation::{SimulationEvidence, gather_simulation};
pub use ztunnel::{fetch_ztunnel, fetch_ztunnel_logs, shared_tail};

#[cfg(test)]
pub use cluster::IstiodProbe;
#[cfg(test)]
pub use pods::{Enrolment, Redirection};
#[cfg(test)]
mod tests;
