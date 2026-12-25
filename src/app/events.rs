//! Takes in what the background tasks send.

use super::{App, ClusterState, RegistryReading};
use crate::commands::Outcome;
use crate::config::Detected;
use crate::k8s::{self, ClusterInfo, IstioResource, NamespaceInfo};
use crate::mesh::analyze::AnalyzeMessage;
use crate::mesh::authz::AuthzPolicy;
use crate::mesh::diagnose::Diagnosis;
use crate::mesh::envoy::{EnvoyView, RouteRow, destinations};
use crate::mesh::gateway::Gateway;
use crate::mesh::inbound::{Inbound, Ref};
use crate::mesh::istiod::Reading;
use crate::mesh::xds::ProxyStatus;
use ratatui::widgets::ListState;
use std::time::Duration;

pub enum AppEvent {
    /// Mesh conventions, detected before the first fetch.
    Discovered {
        generation: u64,
        result: anyhow::Result<(Detected, Option<Vec<k8s::NamespaceLabels>>)>,
    },
    /// `generation` tells a late response from the latest one.
    Data {
        generation: u64,
        result: anyhow::Result<(ClusterInfo, Vec<NamespaceInfo>)>,
    },
    /// Pods of namespace `ns`, from its watch.
    Workloads {
        ns: String,
        result: anyhow::Result<k8s::PodSnapshot>,
    },
    Command {
        id: u64,
        outcome: Outcome,
    },
    Resources {
        generation: u64,
        /// The resources, plus the kinds that could not be read.
        result: anyhow::Result<(Vec<IstioResource>, Vec<k8s::Skipped>)>,
    },
    /// Envoy `/config_dump` for the pod named in `pod`. Applied only if that
    /// pod is still the selected workload.
    ConfigDump {
        pod: String,
        result: anyhow::Result<EnvoyView>,
    },
    /// `istioctl analyze` output for namespace `ns`. Like the events below, it
    /// is applied only if that is still what the app is waiting for.
    Analyze {
        ns: String,
        result: anyhow::Result<Vec<AnalyzeMessage>>,
    },
    /// Recent istio-proxy (Envoy) log lines of a pod (`namespace/name`).
    Logs {
        pod: String,
        result: anyhow::Result<String>,
    },
    /// AuthorizationPolicies affecting namespace `ns` (Access), and why
    /// some could not be read, if so.
    Authz {
        ns: String,
        result: anyhow::Result<(Vec<AuthzPolicy>, Option<String>)>,
    },
    ProxyStatus {
        ns: String,
        result: anyhow::Result<Vec<ProxyStatus>>,
    },
    /// How traffic reaches a pod (`namespace/name`).
    Inbound {
        pod: String,
        result: anyhow::Result<Inbound>,
    },
    /// PeerAuthentications affecting namespace `ns`, and why some could not be
    /// read, if so.
    PeerAuth {
        ns: String,
        result: anyhow::Result<(Vec<serde_json::Value>, Option<String>)>,
    },
    /// What the simulated request meets, matched by `id`.
    Simulated {
        id: u64,
        evidence: k8s::SimulationEvidence,
    },
    /// Gateways of the cluster, and what could not be read.
    Gateways(anyhow::Result<(Vec<Gateway>, Vec<String>)>),
    GatewayRoutes {
        id: Ref,
        result: anyhow::Result<Vec<RouteRow>>,
    },
    Registry(anyhow::Result<RegistryReading>),
    ControlPlane(anyhow::Result<Reading>),
    /// Diagnosis of the open request, matched by `id`.
    Diagnosed {
        id: u64,
        diagnosis: Diagnosis,
    },
}

impl App {
    pub fn set_detected(&mut self, detected: Detected) {
        self.detected = detected;
        self.apply_settings();
    }

    /// Take in pods of the selected namespace, keeping the cursor on its pod.
    pub fn set_workloads(&mut self, ns: String, snapshot: k8s::PodSnapshot) {
        // A partial list must not replace a full one from an earlier visit.
        if !snapshot.complete && self.visited.contains_key(&ns) {
            return;
        }
        // Remembered even while the selection is passing by another namespace.
        if snapshot.complete {
            self.visited.insert(ns.clone(), snapshot.workloads.clone());
        }
        if self.selected_namespace() != Some(ns.as_str()) {
            return;
        }
        let highlighted = self
            .workloads_list
            .selected()
            .and_then(|i| self.selected_ns_workloads().get(i).map(|w| w.name.clone()));
        self.workloads_loaded = snapshot.complete;
        self.workloads = snapshot.workloads;

        let visible = self.selected_ns_workloads();
        let position = highlighted.and_then(|name| visible.iter().position(|w| w.name == name));
        let last = visible.len().checked_sub(1);
        let clamped = self
            .workloads_list
            .selected()
            .zip(last)
            .map(|(i, last)| i.min(last));
        self.workloads_list.select(position.or(clamped));
    }

    /// Replace the resource list, keeping the cursor and the open resource
    /// pointed at the same objects.
    ///
    /// `skipped` are the kinds that could not be read: not knowing about a
    /// resource is not the same as it being gone.
    pub fn set_resources(&mut self, resources: Vec<IstioResource>, skipped: &[k8s::Skipped]) {
        let missing: Vec<&str> = skipped
            .iter()
            .filter(|s| !s.absent)
            .map(|s| s.kind)
            .collect();
        self.resources_err =
            (!missing.is_empty()).then(|| format!("unable to read {}", missing.join(", ")));
        let highlighted = self
            .resources_list
            .selected()
            .and_then(|i| self.visible_resources().get(i).copied().cloned());
        if let Some(open) = &self.selected_resource {
            match resources.iter().find(|r| r.is_same(open)) {
                Some(fresh) => self.selected_resource = Some(fresh.clone()),
                // Gone from the namespace it lives in: deleted. When another
                // namespace was loaded, it is simply out of sight.
                None if self.resources_ns.as_ref() == Some(&open.namespace)
                    && !missing.contains(&open.kind.as_str()) =>
                {
                    self.close_resource();
                }
                None => {}
            }
        }
        self.resources = resources;
        self.resources_loaded = true;
        let position =
            highlighted.and_then(|h| self.visible_resources().iter().position(|r| r.is_same(&h)));
        self.resources_list = ListState::default().with_selected(position);
    }

    /// Take in a fresh Envoy config, keeping the cursor on its route.
    pub fn set_envoy(&mut self, view: EnvoyView) {
        let same = |a: &RouteRow, b: &RouteRow| {
            (&a.config, &a.vhost, &a.route.match_) == (&b.config, &b.vhost, &b.route.match_)
        };
        let chosen = self
            .visible_routes()
            .get(self.routes_cursor)
            .copied()
            .cloned();
        let pushed = self
            .visible_pushed()
            .get(self.pushed_cursor)
            .map(|p| (p.kind, p.name.clone()));
        self.envoy = Some(view);
        self.envoy_err = None;
        let rows = self.visible_routes();
        // Start on the first route someone configured: the rest are defaults.
        self.routes_cursor = match chosen {
            Some(chosen) => rows.iter().position(|r| same(r, &chosen)),
            None => {
                let configured = |r: &&&RouteRow| r.route.virtual_service.is_some();
                // Istio repeats VirtualServices on port 80, where the service
                // may not exist: prefer one that leads somewhere.
                let has = |cluster: &str| {
                    self.envoy
                        .as_ref()
                        .is_some_and(|e| e.missing(cluster).is_none())
                };
                let leads = |r: &&RouteRow| destinations(&r.route).iter().any(|d| has(&d.cluster));
                rows.iter()
                    .position(|r| configured(&r) && leads(r))
                    .or_else(|| rows.iter().position(|r| configured(&r)))
            }
        }
        .unwrap_or(0);
        self.follow_pushed(pushed);
        // Its health comes from here, whatever the side.
        self.resolve_simulation();
    }

    /// Re-clamp the selection after a refresh: a shrunk list must not leave
    /// the cursor beyond the end (and the first non-empty load selects the
    /// first item).
    pub(super) fn reclamp_namespaces(&mut self) {
        if self.namespaces.is_empty() {
            self.namespaces_list.select(None);
        } else {
            let sel = self.namespaces_list.selected().unwrap_or(0);
            let max = self.namespaces.len() - 1;
            self.namespaces_list.select(Some(sel.min(max)));
        }
    }

    pub fn next_event(&mut self) -> Option<AppEvent> {
        self.rx.try_recv().ok()
    }

    pub fn apply(&mut self, event: AppEvent) {
        match event {
            AppEvent::Discovered { generation, result } => {
                if generation != self.discover_gen {
                    return;
                }
                let namespaces = match result {
                    Ok((detected, namespaces)) => {
                        self.set_detected(detected);
                        namespaces
                    }
                    Err(e) => {
                        self.cluster = ClusterState::Error(format!("{e:#}"));
                        return;
                    }
                };
                self.discover_status = format!(
                    "mesh detected — istiod: {} · labels: {}",
                    self.profile.istiod_name,
                    self.profile.injection_label_keys.join(", ")
                );
                self.spawn_fetch(namespaces);
                // What is open was read with the previous settings.
                self.refresh_detail();
            }
            AppEvent::Data { generation, result } => {
                // A late response must not overwrite a newer one.
                if generation != self.fetch_gen {
                    return;
                }
                match result {
                    Ok((cluster, namespaces)) => {
                        self.cluster = ClusterState::Loaded(cluster);
                        self.namespaces = namespaces;
                        self.discover_status = "ready".to_string();
                        self.reclamp_namespaces();
                    }
                    Err(e) => self.cluster = ClusterState::Error(format!("{e:#}")),
                }
            }
            AppEvent::Command { id, outcome } => self.commands.finish(id, outcome),
            AppEvent::Workloads { ns, result } => {
                if self.scope.as_ref() != Some(&ns) {
                    return;
                }
                match result {
                    Ok(snapshot) => {
                        // Data is flowing: a past watch error is over.
                        self.err = None;
                        if snapshot.complete {
                            self.commands.finish(self.watch_id, Outcome::Live);
                        }
                        self.set_workloads(ns, snapshot);
                    }
                    Err(e) => {
                        self.err = Some(format!("{e:#}"));
                        let failed = Outcome::Failed(Duration::ZERO, format!("{e:#}"));
                        self.commands.finish(self.watch_id, failed);
                    }
                }
            }
            AppEvent::Resources { generation, result } => {
                if generation == self.resources_gen {
                    match result {
                        Ok((resources, skipped)) => self.set_resources(resources, &skipped),
                        Err(e) => {
                            self.resources_err = Some(format!("unable to refresh: {e:#}"));
                            self.resources_loaded = true;
                        }
                    }
                }
            }
            AppEvent::ConfigDump { pod, result } => {
                let still_selected =
                    self.selected_workload.as_ref().map(|w| w.name.as_str()) == Some(pod.as_str());
                if still_selected {
                    match result {
                        Ok(view) => self.set_envoy(view),
                        Err(e) => self.envoy_err = Some(format!("{e:#}")),
                    }
                }
            }
            AppEvent::Analyze { ns, result } => {
                if self.analyze_ns.as_ref() != Some(&ns) {
                    return;
                }
                match result {
                    Ok(mut messages) => {
                        crate::mesh::analyze::sort_by_severity(&mut messages);
                        self.analyze = Some(messages);
                        self.analyze_err = None;
                    }
                    Err(e) => {
                        self.analyze = None;
                        self.analyze_err = Some(format!("{e:#}"));
                    }
                }
            }
            AppEvent::Logs { pod, result } => {
                if self.logs_for.as_ref() != Some(&pod) {
                    return;
                }
                match result {
                    Ok(logs) => {
                        self.logs = Some(logs);
                        self.logs_err = None;
                        self.logs_cursor = None;
                    }
                    Err(e) => self.logs_err = Some(format!("{e:#}")),
                }
            }
            AppEvent::Inbound { pod, result } => {
                if self.inbound_for.as_ref() == Some(&pod)
                    && let Ok(found) = result
                {
                    self.inbound = Some(found);
                    if self.simulating_gateway() {
                        self.resolve_simulation();
                    }
                }
            }
            AppEvent::Simulated { id, evidence } => self.set_simulation_evidence(id, evidence),
            AppEvent::Gateways(result) => self.set_gateways(result),
            AppEvent::GatewayRoutes { id, result } => self.set_gateway_routes(id, result),
            AppEvent::Registry(result) => self.set_registry(result),
            AppEvent::ControlPlane(result) => self.set_control_plane(result),
            AppEvent::Diagnosed { id, diagnosis } => {
                if let Some(request) = self.request.as_mut().filter(|r| r.id == id) {
                    request.diagnosis = Some(diagnosis);
                }
            }
            AppEvent::Authz { ns, result } => {
                if self.authz_ns.as_ref() != Some(&ns) {
                    return;
                }
                match result {
                    Ok((policies, missing)) => {
                        self.authz_policies = Some(policies);
                        self.authz_missing = missing;
                    }
                    Err(e) => self.authz_err = Some(format!("{e:#}")),
                }
            }
            AppEvent::PeerAuth { ns, result } => {
                if self.peer_auth_ns.as_ref() == Some(&ns)
                    && let Ok(found) = result
                {
                    self.peer_auth = Some(found);
                }
            }
            AppEvent::ProxyStatus { ns, result } => {
                if self.proxy_status_ns.as_ref() != Some(&ns) {
                    return;
                }
                match result {
                    Ok(status) => {
                        self.proxy_status = status;
                        self.proxy_status_err = None;
                    }
                    Err(e) => {
                        // Best-effort: proxy-status may be unavailable if
                        // istioctl is missing or the context is off.
                        self.proxy_status = Vec::new();
                        self.proxy_status_err = Some(format!("{e:#}"));
                    }
                }
            }
        }
    }
}
