//! Takes in what the background tasks send.

use super::loaded::Ticket;
use super::{App, ClusterState, OpenPod, RegistryReading, Resources, Stage};
use crate::commands::Outcome;
use crate::config::Detected;
use crate::k8s::{self, ClusterInfo, IstioResource, NamespaceInfo};
use crate::mesh::analyze::AnalyzeMessage;
use crate::mesh::authz::AuthzPolicy;
use crate::mesh::diagnose::Diagnosis;
use crate::mesh::envoy::{EnvoyView, RouteRow, destinations};
use crate::mesh::gateway::Gateway;
use crate::mesh::inbound::Inbound;
use crate::mesh::istiod::Reading;
use crate::mesh::proxy_log::Level;
use crate::mesh::xds::ProxyStatus;
use crate::update::Version;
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
    Resources(
        Ticket,
        anyhow::Result<(Vec<IstioResource>, Vec<k8s::Skipped>)>,
    ),
    // The answers with a ticket are for the `Loaded` of the same name.
    /// For `envoy`.
    ConfigDump(Ticket, anyhow::Result<EnvoyView>),
    Analyze(Ticket, anyhow::Result<Vec<AnalyzeMessage>>),
    Logs(Ticket, anyhow::Result<String>),
    LogLevel(Ticket, anyhow::Result<Level>),
    Authz(Ticket, anyhow::Result<(Vec<AuthzPolicy>, Option<String>)>),
    /// What istiod says about the proxies, and the replicas that did not answer.
    Sync(Ticket, anyhow::Result<(Vec<ProxyStatus>, Vec<String>)>),
    /// Same, from `istioctl`.
    ProxyStatus(Ticket, anyhow::Result<Vec<ProxyStatus>>),
    Inbound(Ticket, anyhow::Result<Inbound>),
    PeerAuth(
        Ticket,
        anyhow::Result<(Vec<serde_json::Value>, Option<String>)>,
    ),
    /// What the simulated request meets, matched by `id`.
    Simulated {
        id: u64,
        evidence: k8s::SimulationEvidence,
    },
    /// Gateways of the cluster, and what could not be read.
    Gateways(anyhow::Result<(Vec<Gateway>, Vec<String>)>),
    /// For the `rows` of the open gateway.
    GatewayRoutes(Ticket, anyhow::Result<Vec<RouteRow>>),
    Registry(anyhow::Result<RegistryReading>),
    ControlPlane(anyhow::Result<Reading>),
    /// Diagnosis of the open request, matched by `id`.
    Diagnosed {
        id: u64,
        diagnosis: Diagnosis,
    },
    NewVersion(Version),
    /// For the `:update` window.
    Update(Ticket, Stage),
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

    #[cfg(test)]
    pub fn read_resources(&mut self, list: Vec<IstioResource>, skipped: Vec<k8s::Skipped>) {
        let namespace = self.resources.of().unwrap_or("default").to_string();
        self.resources.expire();
        let ticket = self.resources.start(&namespace).unwrap();
        self.receive_resources(ticket, Ok((list, skipped)));
    }

    /// Take in a fresh list, keeping the cursor and the open resource pointed at
    /// the same objects.
    fn receive_resources(
        &mut self,
        ticket: Ticket,
        answer: anyhow::Result<(Vec<IstioResource>, Vec<k8s::Skipped>)>,
    ) {
        let highlighted = self
            .resources_list
            .selected()
            .and_then(|i| self.visible_resources().get(i).copied().cloned());
        let answer = answer.map(|(list, skipped)| Resources {
            list,
            unreadable: skipped
                .iter()
                .filter(|s| !s.absent)
                .map(|s| s.kind)
                .collect(),
        });
        let failed = answer.is_err();
        if !self.resources.receive_or_keep(ticket, answer) || failed {
            return;
        }
        if let (Some(open), Some(now)) = (&self.selected_resource, self.resources.value()) {
            match now.list.iter().find(|r| r.is_same(open)) {
                Some(fresh) => self.selected_resource = Some(fresh.clone()),
                // Gone from the namespace it lives in: deleted. When another
                // namespace was loaded, it is simply out of sight.
                None if self.resources.of() == Some(&open.namespace)
                    && !now.unreadable.contains(&open.kind.as_str()) =>
                {
                    self.close_resource();
                }
                None => {}
            }
        }
        let position =
            highlighted.and_then(|h| self.visible_resources().iter().position(|r| r.is_same(&h)));
        self.resources_list = ListState::default().with_selected(position);
    }

    #[cfg(test)]
    pub fn read_envoy(&mut self, answer: anyhow::Result<EnvoyView>) {
        let envoy = &mut self.opened().envoy;
        envoy.expire();
        let ticket = envoy.start("test").unwrap();
        self.receive_envoy(ticket, answer);
    }

    /// Take in a fresh Envoy config, keeping the cursor on its route.
    fn receive_envoy(&mut self, ticket: Ticket, answer: anyhow::Result<EnvoyView>) {
        let same = |a: &RouteRow, b: &RouteRow| {
            (&a.config, &a.vhost, &a.route.match_) == (&b.config, &b.vhost, &b.route.match_)
        };
        let at = |cursor: fn(&OpenPod) -> usize| self.open.as_ref().map_or(0, cursor);
        let chosen = self
            .visible_routes()
            .get(at(|open| open.routes_cursor))
            .copied()
            .cloned();
        let pushed = self
            .visible_pushed()
            .get(at(|open| open.pushed_cursor))
            .map(|p| (p.kind, p.name.clone()));
        let failed = answer.is_err();
        let Some(open) = &mut self.open else {
            return;
        };
        if !open.envoy.receive_or_keep(ticket, answer) || failed {
            return;
        }
        let rows = self.visible_routes();
        // Start on the first route someone configured: the rest are defaults.
        let start = match chosen {
            Some(chosen) => rows.iter().position(|r| same(r, &chosen)),
            None => {
                let configured = |r: &&&RouteRow| r.route.virtual_service.is_some();
                // Istio repeats VirtualServices on port 80, where the service
                // may not exist: prefer one that leads somewhere.
                let has =
                    |cluster: &str| self.envoy().is_some_and(|e| e.missing(cluster).is_none());
                let leads = |r: &&RouteRow| destinations(&r.route).iter().any(|d| has(&d.cluster));
                rows.iter()
                    .position(|r| configured(&r) && leads(r))
                    .or_else(|| rows.iter().position(|r| configured(&r)))
            }
        }
        .unwrap_or(0);
        if let Some(open) = &mut self.open {
            open.routes_cursor = start;
        }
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
            AppEvent::Resources(ticket, result) => self.receive_resources(ticket, result),
            AppEvent::ConfigDump(ticket, result) => self.receive_envoy(ticket, result),
            AppEvent::Analyze(ticket, result) => {
                let sorted = result.map(|mut messages| {
                    crate::mesh::analyze::sort_by_severity(&mut messages);
                    messages
                });
                self.analyze.receive(ticket, sorted);
            }
            AppEvent::LogLevel(ticket, result) => {
                if let Some(open) = &mut self.open {
                    open.log_level.receive(ticket, result);
                }
            }
            AppEvent::Logs(ticket, result) => {
                if let Some(open) = &mut self.open
                    && open.logs.receive(ticket, result)
                {
                    open.logs_cursor = None;
                }
            }
            AppEvent::Inbound(ticket, result) => {
                if let Some(open) = &mut self.open
                    && open.inbound.receive(ticket, result)
                    && self.simulating_gateway()
                {
                    self.resolve_simulation();
                }
            }
            AppEvent::Simulated { id, evidence } => self.set_simulation_evidence(id, evidence),
            AppEvent::Gateways(result) => self.set_gateways(result),
            AppEvent::GatewayRoutes(ticket, result) => self.set_gateway_routes(ticket, result),
            AppEvent::Registry(result) => self.set_registry(result),
            AppEvent::ControlPlane(result) => self.set_control_plane(result),
            AppEvent::Diagnosed { id, diagnosis } => {
                if let Some(request) = self
                    .open
                    .as_mut()
                    .and_then(|open| open.request.as_mut())
                    .filter(|r| r.id == id)
                {
                    request.diagnosis = Some(diagnosis);
                }
            }
            AppEvent::Authz(ticket, result) => {
                self.authz.receive(ticket, result);
            }
            AppEvent::PeerAuth(ticket, result) => {
                self.peer_auth.receive(ticket, result);
            }
            AppEvent::Sync(ticket, result) => {
                if result.is_err() && self.istioctl && self.sync.is_waiting_for(ticket) {
                    self.sync_from_istioctl = true;
                    self.spawn_istioctl_sync_fetch(ticket);
                    return;
                }
                self.sync
                    .receive(ticket, result.map(|(proxies, _)| proxies));
            }
            AppEvent::NewVersion(version) => self.update.available = Some(version),
            AppEvent::Update(ticket, stage) => self.receive_update(ticket, stage),
            AppEvent::ProxyStatus(ticket, result) => {
                self.sync.receive(ticket, result);
            }
        }
    }
}
