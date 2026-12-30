//! What istiod pushed (xDS tab), and istiod itself (`:istiod`).

use super::events::AppEvent;
use super::view::has_text;
use super::{App, Focus, XDS_TAB};
use crate::k8s;
use crate::mesh::describe;
use crate::mesh::istiod::Reading;
use crate::mesh::nodes::Nodes;
use crate::mesh::pushed::{Kind, Pushed, State};

/// A pushed resource opened from the xDS tab.
pub struct OpenPushed {
    pub kind: Kind,
    pub name: String,
    pub yaml: Result<String, String>,
    /// Why the last update was refused, if it was.
    pub rejected: Option<String>,
    /// Whether `yaml` is what was refused, for lack of an older version.
    pub never_applied: bool,
}

impl OpenPushed {
    fn new(p: &Pushed) -> Self {
        let yaml = serde_json::from_str(&p.body)
            .map_err(|e| e.to_string())
            .and_then(|body| {
                describe::to_yaml(&body)
                    .map(|(yaml, _)| yaml)
                    .map_err(|e| e.to_string())
            });
        let rejected = match &p.state {
            State::Rejected { details, .. } => Some(details.clone()),
            _ => None,
        };
        Self {
            kind: p.kind,
            name: p.name.clone(),
            yaml,
            rejected,
            never_applied: p.applied.is_none(),
        }
    }
}

#[derive(Default)]
pub struct ControlPlane {
    pub open: bool,
    pub loading: bool,
    pub now: Option<Reading>,
    /// The reading before `now`, to tell what is happening from what happened.
    pub before: Option<Reading>,
    pub error: Option<String>,
    /// Read apart: there can be many, and some may not answer. `None` when
    /// there is no ambient mode.
    pub nodes: Option<Nodes>,
    pub loading_nodes: bool,
}

impl App {
    /// Whether a view that is not about a workload or resource is on top.
    pub fn covered(&self) -> bool {
        self.help.is_some()
            || self.config_cursor.is_some()
            || self.istiod.open
            || self.gateways.open
            || self.whereis.open
            || self.analysis.open
            || self.explain.open
    }

    /// Close what [`App::covered`] is about.
    pub(super) fn uncover(&mut self) {
        self.close_help();
        self.config_cursor = None;
        self.istiod.open = false;
        self.gateways.open = false;
        self.whereis.open = false;
        self.analysis.open = false;
        self.explain = super::Explain::default();
    }

    pub fn on_xds_tab(&self) -> bool {
        self.showing_tab(XDS_TAB) && self.open_pushed.is_none()
    }

    /// Resources of the xDS tab that pass the kind and the text filter.
    pub fn visible_pushed(&self) -> Vec<&Pushed> {
        let all = self.envoy.iter().flat_map(|e| &e.pushed);
        all.filter(|p| self.pushed_kind.is_none_or(|k| k == p.kind))
            .filter(|p| {
                has_text(&p.name, &self.filters.pushed)
                    || has_text(&p.version, &self.filters.pushed)
            })
            .collect()
    }

    /// `(kind, count)` of the kinds the proxy received.
    pub fn pushed_counts(&self) -> Vec<(Kind, usize)> {
        let all = self.envoy.as_ref().map_or(&[][..], |e| &e.pushed);
        Kind::ALL
            .into_iter()
            .map(|kind| (kind, all.iter().filter(|p| p.kind == kind).count()))
            .filter(|(_, n)| *n > 0)
            .collect()
    }

    /// Next/previous kind among the ones present, with "all" in between.
    pub(super) fn cycle_pushed_kind(&mut self, delta: isize) {
        let mut options = vec![None];
        options.extend(self.pushed_counts().iter().map(|(kind, _)| Some(*kind)));
        let current = options
            .iter()
            .position(|k| *k == self.pushed_kind)
            .unwrap_or(0);
        let next = (current as isize + delta).rem_euclid(options.len() as isize);
        self.pushed_kind = options[next as usize];
        self.pushed_cursor = 0;
    }

    pub(super) fn open_pushed(&mut self) {
        let open = self
            .visible_pushed()
            .get(self.pushed_cursor)
            .map(|p| OpenPushed::new(p));
        if open.is_some() {
            self.open_pushed = open;
            self.detail_scroll = 0;
        }
    }

    /// Point the cursor and the open resource at the same things in a newer
    /// configuration. At the top, the cursor stays there: that is where news
    /// and rejections show up.
    pub(super) fn follow_pushed(&mut self, chosen: Option<(Kind, String)>) {
        let same = |p: &Pushed, kind: Kind, name: &str| p.kind == kind && p.name == name;
        let found = chosen
            .filter(|_| self.pushed_cursor > 0)
            .and_then(|(kind, name)| {
                self.visible_pushed()
                    .iter()
                    .position(|p| same(p, kind, &name))
            });
        self.pushed_cursor = found.unwrap_or(0);
        let Some(open) = &self.open_pushed else {
            return;
        };
        let all = self.envoy.iter().flat_map(|e| &e.pushed);
        // Gone: what was open stays there to be read.
        if let Some(fresh) = all.into_iter().find(|p| same(p, open.kind, &open.name)) {
            self.open_pushed = Some(OpenPushed::new(fresh));
        }
    }

    pub(super) fn open_istiod(&mut self) {
        self.uncover();
        self.istiod.open = true;
        self.detail_scroll = 0;
        self.focus = Focus::Detail;
        self.spawn_istiod_fetch();
    }

    /// Read the metrics of istiod. Only on request: nothing here is polled.
    pub(super) fn spawn_istiod_fetch(&mut self) {
        self.spawn_nodes_fetch();
        if self.istiod.loading {
            return;
        }
        self.istiod.loading = true;
        let client = self.client.clone();
        let ns = self.profile.istiod_namespace.clone();
        let port = self.profile.istiod_metrics_port;
        let command = format!(
            "kubectl get pods -n {ns} -l app=istiod; kubectl get --raw /api/v1/namespaces/{ns}/pods/<istiod pod>:{port}/proxy/metrics"
        );
        self.spawn_logged(
            (command, false),
            async move { k8s::fetch_control_plane(client, &ns, port).await },
            |reading| {
                let failed: Vec<String> = reading
                    .replicas
                    .iter()
                    .filter_map(|r| Some(format!("{}: {}", r.name, r.metrics.as_ref().err()?)))
                    .collect();
                (!failed.is_empty()).then(|| failed.join("; "))
            },
            AppEvent::ControlPlane,
        );
    }

    fn spawn_nodes_fetch(&mut self) {
        if self.istiod.loading_nodes {
            return;
        }
        self.istiod.loading_nodes = true;
        let client = self.client.clone();
        let ns = self.profile.istiod_namespace.clone();
        let command = "kubectl get nodes; kubectl get pods -A -l app=ztunnel -o wide; \
                       kubectl get pods -A -l k8s-app=istio-cni-node -o wide";
        self.spawn_logged(
            (command.to_string(), false),
            async move { Ok(k8s::fetch_nodes(client, &ns).await) },
            |_| None,
            |result| AppEvent::Nodes(result.unwrap_or_default()),
        );
    }

    pub(super) fn set_nodes(&mut self, nodes: Option<Nodes>) {
        self.istiod.loading_nodes = false;
        self.istiod.nodes = nodes;
    }

    pub(super) fn set_control_plane(&mut self, result: anyhow::Result<Reading>) {
        self.istiod.loading = false;
        match result {
            Ok(reading) => {
                self.istiod.before = self.istiod.now.replace(reading);
                self.istiod.error = None;
            }
            Err(e) => self.istiod.error = Some(format!("{e:#}")),
        }
    }
}
