//! Who can call the open workload (Access), and what `istioctl analyze` found
//! (`:analyze`). Both lead to a resource, and come back from it.

use super::view::has_text;
use super::{ACCESS_TAB, App, Focus};
use crate::k8s::{IstioResource, is_injected};
use crate::mesh::access::{self, Report};
use crate::mesh::ambient::{self, AmbientReport};
use crate::mesh::analyze::{AnalyzeMessage, Severity};
use crate::mesh::migration::{self, Place};
use crate::mesh::mtls::{self, Accepts, Mode};
use serde_json::json;
use std::collections::HashMap;

#[derive(Default)]
pub struct Analysis {
    pub open: bool,
    /// It shows what a move to ambient mode needs, and not `istioctl analyze`.
    pub migration: bool,
    /// For the migration. `None` until the resources are read.
    pub findings: Option<Vec<AnalyzeMessage>>,
    pub cursor: usize,
    /// To be run again: the resources were read again.
    pub(super) due: bool,
}

/// Where a resource was opened from, to go back there.
#[derive(Clone, Copy, PartialEq)]
pub enum OpenedFrom {
    Access,
    Analysis,
}

impl App {
    pub fn on_access_tab(&self) -> bool {
        self.showing_tab(ACCESS_TAB)
    }

    /// Who can call the open workload, with the rows that pass the filter, and
    /// what it accepts. `None` until it is all loaded.
    pub fn access_report(&self) -> Option<(Report, Accepts)> {
        let w = self.selected_workload.as_ref()?;
        let ((policies, _), (peer_auth, _)) = (self.authz.value()?, self.peer_auth.value()?);
        let root = &self.profile.root_namespace;
        let accepts = mtls::accepts(peer_auth, &w.namespace, &w.labels, root);
        let mut report = access::who_can_call(
            policies,
            &self.as_peer(w),
            root,
            accepts.mode != Mode::Disable,
        );
        report.rows.retain(|r| self.passes_filter(r));
        Some((report, accepts))
    }

    fn passes_filter(&self, r: &access::Row) -> bool {
        let policy = r.rule.as_ref().map_or("", |(id, _)| id);
        [&r.from, policy, r.what.as_deref().unwrap_or("")]
            .iter()
            .any(|t| has_text(t, &self.filters.access))
    }

    /// The same for a pod in ambient mode.
    pub fn ambient_report(&self) -> Option<(AmbientReport, Accepts)> {
        let w = self.selected_workload.as_ref()?;
        let ((policies, _), (peer_auth, _)) = (self.authz.value()?, self.peer_auth.value()?);
        let root = &self.profile.root_namespace;
        let accepts = mtls::accepts(peer_auth, &w.namespace, &w.labels, root);
        let ev = self.ambient.value()?;
        let mut report = match w.gateway_name().filter(|_| w.is_waypoint()) {
            Some(name) => {
                let id = (w.namespace.clone(), name.to_string());
                ambient::waypoint_report(policies, &id, ev, root)
            }
            None => ambient::report(policies, &self.as_peer(w), ev, root, self.istiod_version()),
        };
        for section in &mut report.sections {
            section.applied.rows.retain(|r| self.passes_filter(&r.row));
        }
        Some((report, accepts))
    }

    /// Rows of the Access tab. The cursor counts through all the sections.
    fn access_rows(&self) -> Vec<access::Row> {
        let ambient = self
            .selected_workload
            .as_ref()
            .is_some_and(|w| self.has_ways(w));
        if ambient {
            let sections = self
                .ambient_report()
                .map_or_else(Vec::new, |(r, _)| r.sections);
            let rows = sections.into_iter().flat_map(|s| s.applied.rows);
            rows.map(|r| r.row).collect()
        } else {
            self.access_report().map_or_else(Vec::new, |(r, _)| r.rows)
        }
    }

    pub(super) fn move_access_cursor(&mut self, delta: i32) {
        let last = self.access_rows().len().saturating_sub(1) as i64;
        self.access_cursor = (self.access_cursor as i64 + delta as i64).clamp(0, last) as usize;
    }

    pub(super) fn open_policy(&mut self) {
        let rows = self.access_rows();
        let rule = rows
            .get(self.access_cursor.min(rows.len().saturating_sub(1)))
            .and_then(|r| r.rule.clone());
        let Some((id, _)) = rule else {
            return;
        };
        let of_waypoints = self
            .ambient
            .value()
            .into_iter()
            .flat_map(|ev| &ev.waypoint_policies);
        let policies = self
            .authz
            .value()
            .into_iter()
            .flat_map(|(all, _)| all)
            .chain(of_waypoints);
        let Some(p) = policies
            .into_iter()
            .find(|p| format!("{}/{}", p.namespace, p.name) == id)
        else {
            return;
        };
        // One of the root namespace is not in the list on the left.
        let resource = self
            .listed("AuthorizationPolicy", &p.namespace, &p.name)
            .unwrap_or_else(|| {
                IstioResource::from_manifest(json!({
                    "apiVersion": "security.istio.io/v1", "kind": "AuthorizationPolicy",
                    "metadata": {"namespace": p.namespace, "name": p.name}, "spec": p.spec,
                }))
            });
        self.show_resource(resource, OpenedFrom::Access);
    }

    fn listed(&self, kind: &str, namespace: &str, name: &str) -> Option<IstioResource> {
        let same =
            |r: &&IstioResource| r.api_kind() == kind && r.namespace == namespace && r.name == name;
        self.resources.iter().find(same).cloned()
    }

    fn show_resource(&mut self, resource: IstioResource, from: OpenedFrom) {
        self.selected_resource = Some(resource);
        self.opened_from = Some(from);
        self.resource_tab = 0;
        self.detail_scroll = 0;
        self.focus = Focus::Detail;
    }

    /// Check again what is on screen about a migration: it is cheap, and the
    /// resources and pods change.
    pub(super) fn check_migration(&mut self) {
        if !(self.analysis.open && self.analysis.migration) {
            return;
        }
        let place = self.selected_namespace().map(|ns| {
            let info = self.namespaces.iter().find(|n| n.name == ns);
            let pods = self.ns_workloads();
            let on_host = pods.iter().filter(|w| w.enrolment.host_network);
            let sidecars = pods.iter().filter(|w| w.has_sidecar && !w.is_gateway);
            // A waypoint takes only what is attached to it.
            let gateways = pods.iter().filter(|w| w.is_gateway && !w.is_waypoint());
            let apps = pods.iter().filter(|w| !w.is_gateway);
            Place {
                namespace: ns.to_string(),
                injected: info.is_some_and(|n| is_injected(&n.injection)),
                ambient: info.is_some_and(|n| n.ambient),
                with_sidecar: sidecars.count(),
                host_network: on_host.map(|w| w.name.clone()).collect(),
                gateways: gateways.map(|w| w.labels.clone()).collect(),
                apps: apps.map(|w| w.labels.clone()).collect(),
                trust_domain: ambient::sends_trust_domains(self.istiod_version()),
            }
        });
        self.analysis.findings = place
            .filter(|p| self.resources_loaded && self.resources_ns.as_ref() == Some(&p.namespace))
            .map(|place| {
                let all = self
                    .resources
                    .iter()
                    .map(|r| (r.kind.as_str(), &r.manifest));
                migration::check(&place, all)
            });
    }

    pub(super) fn open_analysis(&mut self, migration: bool) {
        self.uncover();
        self.filters.analysis.clear();
        self.analysis.open = true;
        self.analysis.migration = migration;
        self.check_migration();
        self.analysis.cursor = 0;
        self.detail_scroll = 0;
        self.focus = Focus::Detail;
    }

    /// Messages that pass the filter.
    pub fn visible_messages(&self) -> Vec<&AnalyzeMessage> {
        let filter = &self.filters.analysis;
        let all = if self.analysis.migration {
            self.analysis.findings.as_ref()
        } else {
            self.analyze.value()
        };
        let all = all.into_iter().flatten();
        all.filter(|m| {
            [&m.code, &m.message, m.resource.as_deref().unwrap_or("")]
                .iter()
                .any(|t| has_text(t, filter))
        })
        .collect()
    }

    pub(super) fn open_analyzed(&mut self) {
        let about = self.visible_messages().get(self.analysis.cursor).map(|m| {
            m.about()
                .map(|(k, ns, n)| (k.to_string(), ns.to_string(), n.to_string()))
        });
        let Some(about) = about else {
            return;
        };
        match about.and_then(|(kind, ns, name)| self.listed(&kind, &ns, &name)) {
            Some(resource) => {
                self.show_resource(resource, OpenedFrom::Analysis);
                self.analysis.open = false;
            }
            None => {
                self.notice = Some(Err(
                    "it is not one of the Istio resources of this namespace".to_string(),
                ))
            }
        }
    }

    /// What was found about a resource, once `:analyze` ran.
    pub fn findings(&self, r: &IstioResource) -> Vec<&AnalyzeMessage> {
        let about = (r.api_kind(), r.namespace.as_str(), r.name.as_str());
        self.analyze
            .value()
            .into_iter()
            .flatten()
            .filter(|m| m.about() == Some(about))
            .collect()
    }

    /// The worst of each resource with problems, by `(kind, namespace, name)`.
    pub fn problems(&self) -> HashMap<(&str, &str, &str), Severity> {
        let mut out = HashMap::new();
        for m in self
            .analyze
            .value()
            .into_iter()
            .flatten()
            .filter(|m| m.severity != Severity::Info)
        {
            if let Some(about) = m.about() {
                let worst = out.entry(about).or_insert(m.severity);
                *worst = m.severity.min(*worst);
            }
        }
        out
    }
}
