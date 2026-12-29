//! Who can call the open workload (Access), and what `istioctl analyze` found
//! (`:analyze`). Both lead to a resource, and come back from it.

use super::view::has_text;
use super::{ACCESS_TAB, App, Focus};
use crate::k8s::IstioResource;
use crate::mesh::access::{self, Report};
use crate::mesh::analyze::{AnalyzeMessage, Severity};
use crate::mesh::mtls::{self, Accepts, Mode};
use serde_json::json;
use std::collections::HashMap;

#[derive(Default)]
pub struct Analysis {
    pub open: bool,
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
        let w = self.pod()?;
        let ((policies, _), (peer_auth, _)) = (self.authz.value()?, self.peer_auth.value()?);
        let root = &self.profile.root_namespace;
        let accepts = mtls::accepts(peer_auth, &w.namespace, &w.labels, root);
        let mut report = access::who_can_call(
            policies,
            &self.as_peer(w),
            root,
            accepts.mode != Mode::Disable,
        );
        let filter = &self.filters.access;
        report.rows.retain(|r| {
            let policy = r.rule.as_ref().map_or("", |(id, _)| id);
            [&r.from, policy, r.what.as_deref().unwrap_or("")]
                .iter()
                .any(|t| has_text(t, filter))
        });
        Some((report, accepts))
    }

    pub(super) fn open_policy(&mut self) {
        let rule = self.access_report().and_then(|(report, _)| {
            let at = self.open.as_ref()?.access_cursor;
            report
                .rows
                .get(at.min(report.rows.len().saturating_sub(1)))?
                .rule
                .clone()
        });
        let Some((id, _)) = rule else {
            return;
        };
        let policies = self.authz.value().into_iter().flat_map(|(all, _)| all);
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
            |r: &&IstioResource| r.kind == kind && r.namespace == namespace && r.name == name;
        self.resources().iter().find(same).cloned()
    }

    fn show_resource(&mut self, resource: IstioResource, from: OpenedFrom) {
        self.selected_resource = Some(resource);
        self.opened_from = Some(from);
        self.resource_tab = 0;
        self.detail_scroll = 0;
        self.focus = Focus::Detail;
    }

    pub(super) fn open_analysis(&mut self) {
        self.uncover();
        self.filters.analysis.clear();
        self.analysis.open = true;
        self.analysis.cursor = 0;
        self.detail_scroll = 0;
        self.focus = Focus::Detail;
    }

    /// Messages that pass the filter.
    pub fn visible_messages(&self) -> Vec<&AnalyzeMessage> {
        let filter = &self.filters.analysis;
        let all = self.analyze.value().into_iter().flatten();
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
        let about = (r.kind.as_str(), r.namespace.as_str(), r.name.as_str());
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
