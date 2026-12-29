//! Everything that is asked of the cluster: the Kubernetes API, the Envoy admin
//! interface of the pods, and `istioctl`.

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

pub use cluster::{ClusterInfo, context_name_from, fetch};
pub use connect::{Connection, connect};
pub use discover::discover;
pub use evidence::gather_evidence;
pub use gateways::{fetch_gateway_routes, fetch_gateways};
pub use inbound::fetch_inbound;
pub use istioctl::{
    NO_ISTIOCTL, analyze_args, fetch_analyze, fetch_proxy_status, has_istioctl, proxy_status_args,
};
pub use istiod::{fetch_control_plane, fetch_registry, fetch_sync};
pub use namespaces::{Injection, NamespaceInfo, NamespaceLabels};
pub use pods::{PodSnapshot, WorkloadInfo, highlight_missing_sidecar, watch_pods};
pub use proxy::{fetch_config_dump, fetch_log_level, fetch_recent_logs};
pub use resources::{
    IstioResource, Skipped, fetch_authorization_policies, fetch_istio_resources,
    fetch_peer_authentications,
};
pub use simulation::{SimulationEvidence, gather_simulation};

#[cfg(test)]
pub use cluster::IstiodProbe;
#[cfg(test)]
mod tests;
