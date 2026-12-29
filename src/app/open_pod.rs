//! What is known of the pod in the detail view, and where the reader is in it.

use super::loaded::Loaded;
use super::{App, OpenPushed, OpenRequest, Simulation};
use crate::k8s::PodInfo;
use crate::mesh::envoy::EnvoyView;
use crate::mesh::inbound::Inbound;
use crate::mesh::proxy_log::Level;
use crate::mesh::pushed::Kind;

/// Opening another pod starts over from [`OpenPod::new`], so nothing of the one
/// before can be left on screen.
pub struct OpenPod {
    pub pod: PodInfo,
    /// The config of its sidecar.
    pub envoy: Loaded<EnvoyView>,
    /// How traffic reaches it.
    pub inbound: Loaded<Inbound>,
    /// Recent log lines of the sidecar.
    pub logs: Loaded<String>,
    /// How much that sidecar writes in it.
    pub log_level: Loaded<Level>,
    /// Selected row of the Routes tab, among the visible ones.
    pub routes_cursor: usize,
    /// Same, on the Inbound side.
    pub inbound_cursor: usize,
    /// Selected log line; `None` follows the newest one.
    pub logs_cursor: Option<usize>,
    /// Selected row of the Access tab, among the visible ones.
    pub access_cursor: usize,
    /// Selected row of the xDS tab, among the visible ones.
    pub pushed_cursor: usize,
    /// Type shown in the xDS tab; `None` for all.
    pub pushed_kind: Option<Kind>,
    /// The resource open on top of the xDS tab.
    pub pushed: Option<OpenPushed>,
    /// The log line open on top of the Logs tab.
    pub request: Option<OpenRequest>,
    /// Active tab of the request view: 0 Diagnosis, 1 Full line.
    pub request_tab: usize,
    pub simulation: Option<Simulation>,
}

impl OpenPod {
    pub fn new(pod: PodInfo) -> Self {
        Self {
            pod,
            envoy: Loaded::default(),
            inbound: Loaded::default(),
            logs: Loaded::default(),
            log_level: Loaded::default(),
            routes_cursor: 0,
            inbound_cursor: 0,
            logs_cursor: None,
            access_cursor: 0,
            pushed_cursor: 0,
            pushed_kind: None,
            pushed: None,
            request: None,
            request_tab: 0,
            simulation: None,
        }
    }

    /// `namespace/name`.
    pub(super) fn key(&self) -> String {
        format!("{}/{}", self.pod.namespace, self.pod.name)
    }

    /// Close what is on top of the tabs.
    pub(super) fn back_to_tabs(&mut self) {
        self.pushed = None;
        self.request = None;
        self.simulation = None;
    }
}

/// The same, for who does not care whether a pod is open.
impl App {
    pub fn pod(&self) -> Option<&PodInfo> {
        self.open.as_ref().map(|open| &open.pod)
    }

    pub fn envoy(&self) -> Option<&EnvoyView> {
        self.open.as_ref()?.envoy.value()
    }

    /// Why there is no config, or why it is an old one.
    pub fn envoy_error(&self) -> Option<&str> {
        self.open.as_ref()?.envoy.error()
    }

    pub fn inbound(&self) -> Option<&Inbound> {
        self.open.as_ref()?.inbound.value()
    }

    pub fn request(&self) -> Option<&OpenRequest> {
        self.open.as_ref()?.request.as_ref()
    }

    pub fn simulation(&self) -> Option<&Simulation> {
        self.open.as_ref()?.simulation.as_ref()
    }

    #[cfg(test)]
    pub fn opened(&mut self) -> &mut OpenPod {
        self.open.as_mut().expect("an open pod")
    }
}
