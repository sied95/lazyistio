//! The state of the app. Everything on screen comes from here.

mod access;
mod control;
mod events;
mod explain;
mod fetch;
mod gateways;
mod help;
mod keys;
mod open;
mod settings;
mod simulate;
mod view;
mod whereis;

pub use access::{Analysis, OpenedFrom};
pub use control::{ControlPlane, OpenPushed};
pub use events::AppEvent;
pub use explain::Explain;
pub use gateways::{GatewayRouteList, Gateways};
pub use help::Help;
pub use help::page_of;
#[cfg(test)]
pub use help::{PAGES, Page};
pub use simulate::{Gate, Reach, Simulation};
pub use view::{Place, Remote};
pub use whereis::{RegistryReading, WhereIs};

use crate::commands::CommandLog;
use crate::config::{Custom, Detected, MeshProfile, Setting};
use crate::k8s::{self, ClusterInfo, IstioResource, NamespaceInfo, WorkloadInfo};
use crate::mesh::analyze::AnalyzeMessage;
use crate::mesh::authz::AuthzPolicy;
use crate::mesh::diagnose::Diagnosis;
use crate::mesh::envoy::EnvoyView;
use crate::mesh::inbound::Inbound;
use crate::mesh::observability::AccessLog;
use crate::mesh::pushed::Kind;
use crate::mesh::xds::ProxyStatus;
use anyhow::Result;
use ratatui::widgets::ListState;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Instant;
use tokio::sync::mpsc;
use tokio::task::AbortHandle;

pub const ROUTES_TAB: usize = 0;
pub const LOGS_TAB: usize = 3;
pub const ACCESS_TAB: usize = 4;
pub const MTLS_TAB: usize = 5;
pub const XDS_TAB: usize = 6;

/// Text filters set with `/`, one per list. Empty means no filter.
#[derive(Debug, Default)]
pub struct Filters {
    pub namespaces: String,
    pub workloads: String,
    pub resources: String,
    pub logs: String,
    pub routes: String,
    pub pushed: String,
    pub gateways: String,
    pub gateway_routes: String,
    pub explain: String,
    pub access: String,
    pub analysis: String,
}

/// The bottom line while the user is typing in it.
pub struct Prompt {
    pub kind: PromptKind,
    pub text: String,
    /// Suggestion picked with ↑/↓; `None` until then.
    pub picked: Option<usize>,
    pub error: Option<String>,
}

pub enum PromptKind {
    /// `:` — go somewhere.
    Command,
    /// `/` — filter the list in focus. Keeps the filter to restore on Esc.
    Filter {
        before: String,
    },
    Request,
    Setting(Setting),
}

/// A log line opened from the Logs tab.
pub struct OpenRequest {
    id: u64,
    pub line: String,
    /// The parsed request; `None` for lines that are not access logs.
    pub entry: Option<AccessLog>,
    /// `None` while the evidence is being gathered.
    pub diagnosis: Option<Diagnosis>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Focus {
    Cluster,
    Namespaces,
    Workloads,
    Resources,
    Commands,
    Detail,
}

/// Tells "still loading" from "failed".
pub enum ClusterState {
    Idle,
    Loading,
    Loaded(ClusterInfo),
    Error(String),
}

pub struct App {
    pub client: kube::Client,
    /// The one the client was built from: the displayed context comes from it.
    pub config: kube::Config,
    /// Kube context the client is connected to, passed on to `istioctl`.
    /// `None` when running in-cluster.
    pub kube_context: Option<String>,
    /// Whether `istioctl` is installed: without it, it is not even tried.
    pub istioctl: bool,
    pub rx: mpsc::UnboundedReceiver<AppEvent>,
    pub tx: mpsc::UnboundedSender<AppEvent>,
    pub cluster: ClusterState,
    /// Tells a late response from the latest one, see [`AppEvent::Data`].
    pub fetch_gen: u64,
    pub profile: MeshProfile,
    /// Custom values of the current context.
    pub custom: Custom,
    pub detected: Detected,
    /// Where `custom` is stored; `None` when there is no home directory.
    pub config_path: Option<PathBuf>,
    /// The config file could not be read. It is left alone until fixed.
    pub config_err: Option<String>,
    /// Selected row of the settings view; `None` while it is closed.
    pub config_cursor: Option<usize>,
    discover_gen: u64,
    pub discover_status: String,
    /// Frame counter of the splash animation.
    pub tick: u64,
    pub namespaces: Vec<NamespaceInfo>,
    pub focus: Focus,
    pub namespaces_list: ListState,
    pub workloads: Vec<WorkloadInfo>,
    /// False while `workloads` is empty, partial or left from an earlier visit
    /// because the listing has not finished.
    pub workloads_loaded: bool,
    /// Last known pods of the namespaces already visited, shown right away
    /// when coming back to one.
    visited: HashMap<String, Vec<WorkloadInfo>>,
    /// Namespace whose data is being fetched. Trails the selection by
    /// [`fetch::SETTLE`], so scrolling the list does not load every namespace on the
    /// way.
    scope: Option<String>,
    /// Selected namespace and since when.
    selected_since: Option<(String, Instant)>,
    /// Work that only makes sense for `scope`, cancelled when it changes.
    scope_tasks: Vec<(u64, AbortHandle)>,
    pub workloads_list: ListState,
    pub resources: Vec<IstioResource>,
    pub resources_list: ListState,
    /// Namespace that `resources` belong to.
    pub resources_ns: Option<String>,
    pub resources_gen: u64,
    pub selected_workload: Option<WorkloadInfo>,
    /// The Istio resource open in the detail view. Takes precedence over
    /// `selected_workload`, which stays selected underneath.
    pub selected_resource: Option<IstioResource>,
    /// Active tab of the resource view: 0 Details, 1 YAML.
    pub resource_tab: usize,
    /// Active detail tab: 0 Routes, 1 Clusters, 2 Endpoints, 3 Logs,
    /// 4 Access, 5 mTLS, 6 xDS.
    pub detail_tab: usize,
    pub filters: Filters,
    /// Kind shown in the Resources panel; `None` for all.
    pub resource_kind: Option<&'static str>,
    /// Whether `resources` is what the selected namespace has (and not still
    /// loading).
    pub resources_loaded: bool,
    /// Selected row of the xDS tab, among the visible ones.
    pub pushed_cursor: usize,
    /// Type shown in the xDS tab; `None` for all.
    pub pushed_kind: Option<Kind>,
    pub open_pushed: Option<OpenPushed>,
    pub istiod: ControlPlane,
    pub gateways: Gateways,
    pub whereis: WhereIs,
    /// The `:explain` view, on top of anything else.
    pub explain: Explain,
    /// Help about the screen, on top of everything.
    pub help: Option<Help>,
    /// Why some or all resources of the namespace could not be read.
    pub resources_err: Option<String>,
    pub prompt: Option<Prompt>,
    pub detail_scroll: u16,
    pub envoy: Option<EnvoyView>,
    pub envoy_err: Option<String>,
    /// Selected row of the Routes tab, among the visible ones.
    pub routes_cursor: usize,
    /// Same, on the Inbound side.
    pub inbound_cursor: usize,
    /// Routes shows what comes in instead of what goes out.
    pub show_inbound: bool,
    /// How traffic reaches the selected workload. `None` while loading.
    pub inbound: Option<Inbound>,
    pub inbound_for: Option<String>,
    pub analysis: Analysis,
    /// `istioctl analyze` messages for the selected namespace. `None` until it
    /// is asked for and done.
    pub analyze: Option<Vec<AnalyzeMessage>>,
    pub analyze_ns: Option<String>,
    pub analyze_err: Option<String>,
    pub logs: Option<String>,
    pub logs_for: Option<String>,
    pub logs_err: Option<String>,
    /// Selected log line; `None` follows the newest one.
    pub logs_cursor: Option<usize>,
    /// The log line open in the detail view, on top of the Logs tab.
    pub request: Option<OpenRequest>,
    pub simulation: Option<Simulation>,
    /// Active tab of the request view: 0 Diagnosis, 1 Full line.
    pub request_tab: usize,
    request_id: u64,
    /// AuthorizationPolicies affecting the open workload (Access).
    /// `None` until they are loaded.
    pub authz_policies: Option<Vec<AuthzPolicy>>,
    /// Why `authz_policies` is incomplete, if it is.
    pub authz_missing: Option<String>,
    /// PeerAuthentications affecting the selected workload (mTLS), and why
    /// some are missing. `None` until they are loaded.
    pub peer_auth: Option<(Vec<serde_json::Value>, Option<String>)>,
    pub peer_auth_ns: Option<String>,
    /// Selected row of the Access tab, among the visible ones.
    pub access_cursor: usize,
    /// Where `selected_resource` was opened from, if not from its panel.
    pub opened_from: Option<OpenedFrom>,
    pub authz_ns: Option<String>,
    pub authz_err: Option<String>,
    pub proxy_status: Vec<ProxyStatus>,
    pub proxy_status_ns: Option<String>,
    pub proxy_status_err: Option<String>,
    /// Why the pod watch failed, apart from the fetches.
    pub err: Option<String>,
    pub commands: CommandLog,
    watch_id: u64,
    /// `y` was pressed; the event loop does the copying.
    pub copy_requested: bool,
    /// Outcome of the last copy, on screen until the next key. `Err` for
    /// failures.
    pub notice: Option<Result<String, String>>,
}

impl App {
    pub fn new(client: kube::Client, config: kube::Config) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self {
            client,
            config,
            kube_context: None,
            istioctl: true,
            rx,
            tx,
            cluster: ClusterState::Idle,
            fetch_gen: 0,
            profile: MeshProfile::default(),
            custom: Custom::default(),
            detected: Detected::new(),
            config_path: None,
            config_err: None,
            config_cursor: None,
            discover_gen: 0,
            discover_status: String::new(),
            tick: 0,
            namespaces: Vec::new(),
            focus: Focus::Cluster,
            namespaces_list: ListState::default(),
            workloads: Vec::new(),
            workloads_loaded: false,
            visited: HashMap::new(),
            scope: None,
            selected_since: None,
            scope_tasks: Vec::new(),
            workloads_list: ListState::default(),
            resources: Vec::new(),
            resources_list: ListState::default(),
            resources_ns: None,
            resources_gen: 0,
            selected_workload: None,
            selected_resource: None,
            resource_tab: 0,
            detail_tab: 0,
            filters: Filters::default(),
            resource_kind: None,
            resources_loaded: false,
            resources_err: None,
            pushed_cursor: 0,
            pushed_kind: None,
            open_pushed: None,
            istiod: ControlPlane::default(),
            gateways: Gateways::default(),
            whereis: WhereIs::default(),
            explain: Explain::default(),
            help: None,
            prompt: None,
            detail_scroll: 0,
            envoy: None,
            envoy_err: None,
            routes_cursor: 0,
            inbound_cursor: 0,
            show_inbound: false,
            inbound: None,
            inbound_for: None,
            analyze: None,
            analyze_ns: None,
            analyze_err: None,
            logs: None,
            logs_for: None,
            logs_err: None,
            logs_cursor: None,
            request: None,
            simulation: None,
            request_tab: 0,
            request_id: 0,
            authz_policies: None,
            authz_missing: None,
            peer_auth: None,
            peer_auth_ns: None,
            access_cursor: 0,
            opened_from: None,
            analysis: Analysis::default(),
            authz_ns: None,
            authz_err: None,
            proxy_status: Vec::new(),
            proxy_status_ns: None,
            proxy_status_err: None,
            err: None,
            commands: CommandLog::default(),
            watch_id: 0,
            copy_requested: false,
            notice: None,
        }
    }

    /// Name of the current context in the config file.
    pub fn context_name(&self) -> String {
        k8s::context_name_from(&self.config, self.kube_context.as_deref())
    }

    /// Whether the first load is still going on: there is nothing to show.
    pub fn starting(&self) -> bool {
        matches!(self.cluster, ClusterState::Idle | ClusterState::Loading)
            && self.namespaces.is_empty()
    }
}
