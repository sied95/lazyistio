//! Opening and closing what the detail view shows.

use super::{App, Focus, OpenRequest, OpenedFrom, XDS_TAB};
use crate::k8s::IstioResource;
use crate::mesh::observability;

impl App {
    pub fn select_highlighted_workload(&mut self) {
        let filtered = self.selected_ns_workloads();
        let Some(idx) = self.workloads_list.selected() else {
            return;
        };
        let Some(w) = filtered.get(idx) else {
            return;
        };
        self.selected_workload = Some((*w).clone());
        self.selected_resource = None;
        self.uncover();
        self.envoy = None;
        self.envoy_err = None;
        self.routes_cursor = 0;
        self.inbound_cursor = 0;
        self.inbound = None;
        self.inbound_for = None;
        self.filters.routes.clear();
        self.filters.pushed.clear();
        self.pushed_cursor = 0;
        self.pushed_kind = None;
        self.open_pushed = None;
        self.logs = None;
        self.logs_err = None;
        self.logs_for = None;
        self.logs_cursor = None;
        self.request = None;
        self.simulation = None;
        self.filters.logs.clear();
        self.access_cursor = 0;
        self.filters.access.clear();
        self.detail_scroll = 0;
        self.focus = Focus::Detail;
        self.spawn_config_dump_fetch();
    }

    /// Open the highlighted Istio resource in the detail view (the first one
    /// when nothing is highlighted yet).
    pub fn open_highlighted_resource(&mut self) {
        let index = self.resources_list.selected().unwrap_or(0);
        if let Some(r) = self.visible_resources().get(index).copied().cloned() {
            self.resources_list.select(Some(index));
            self.selected_resource = Some(r);
            self.opened_from = None;
            self.uncover();
            self.detail_scroll = 0;
        }
    }

    /// Close the resource view, back to the workload underneath. False when
    /// there was nothing to close.
    pub fn close_resource(&mut self) -> bool {
        self.detail_scroll = 0;
        let from = self.opened_from.take();
        if self.selected_resource.is_some() && self.focus == Focus::Detail {
            match from {
                Some(OpenedFrom::Analysis) => self.analysis.open = true,
                Some(OpenedFrom::Access) => {}
                // Opened from a request: that is where to go back to.
                None if self.request.is_some() => {}
                None => self.focus = Focus::Resources,
            }
        }
        self.selected_resource.take().is_some()
    }

    pub fn open_request(&mut self) {
        let Some(line) = self
            .log_cursor()
            .and_then(|i| self.log_lines().get(i).map(|l| l.to_string()))
        else {
            return;
        };
        let entry = observability::parse_access_log(&line);
        self.request_tab = if entry.is_some() { 0 } else { 1 };
        self.detail_scroll = 0;
        self.request = Some(OpenRequest {
            id: 0,
            line,
            entry,
            diagnosis: None,
        });
        self.spawn_diagnosis();
    }

    pub fn open_blamed_resource(&mut self) {
        let blamed = self
            .request
            .as_ref()
            .and_then(|r| r.diagnosis.as_ref()?.resource.clone());
        if let Some(manifest) = blamed {
            self.selected_resource = Some(IstioResource::from_manifest(manifest));
            self.opened_from = None;
            self.resource_tab = 0;
            self.detail_scroll = 0;
        }
    }

    /// Esc: close what is on top of the detail view, then drop the filters of
    /// the focused list. False when there was nothing left to undo.
    pub fn close_top(&mut self) -> bool {
        if self.close_help() {
            return true;
        }
        if self.explain.open {
            self.close_explain();
            return true;
        }
        if self.gateways.open && self.close_gateway_routes() {
            return true;
        }
        if self.gateways.open && !self.filters.gateways.is_empty() {
            self.filters.gateways.clear();
            return true;
        }
        if self.analysis.open && !self.filters.analysis.is_empty() {
            self.filters.analysis.clear();
            self.analysis.cursor = 0;
            return true;
        }
        if self.covered() {
            self.uncover();
            self.detail_scroll = 0;
            return true;
        }
        if self.close_resource()
            || self.request.take().is_some()
            || self.simulation.take().is_some()
        {
            return true;
        }
        if self.detail_tab == XDS_TAB && self.open_pushed.take().is_some() {
            self.detail_scroll = 0;
            return true;
        }
        if self.filter_mut().is_some_and(|f| !f.is_empty()) {
            self.set_filter(String::new());
            return true;
        }
        if self.focus == Focus::Detail && self.on_xds_tab() && self.pushed_kind.take().is_some() {
            self.pushed_cursor = 0;
            return true;
        }
        self.focus == Focus::Resources && self.show_kind(None)
    }
}
