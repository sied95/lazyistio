//! In which clusters a service runs (`:where`).

use super::events::AppEvent;
use super::{App, Focus};
use crate::k8s;
use crate::mesh::envoy;
use crate::mesh::registry::Registry;
use std::sync::Arc;

#[derive(Default)]
pub struct WhereIs {
    pub open: bool,
    /// Host that was asked for, as typed.
    pub host: String,
    pub loading: bool,
    /// Every service of the mesh: asking for another one costs nothing.
    pub found: Option<RegistryReading>,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RegistryReading {
    pub registry: Arc<Registry>,
    /// Unix seconds.
    pub at: i64,
    pub istiod: String,
}

impl App {
    /// Show where a service runs; by default, the one of the selected route or
    /// of the simulation.
    pub(super) fn open_where(&mut self, host: Option<String>) -> Result<(), String> {
        let host = host.or_else(|| self.host_in_sight());
        let host = host.ok_or("select a route, or name a service: :where reviews")?;
        self.uncover();
        self.whereis.open = true;
        self.whereis.host = host;
        self.detail_scroll = 0;
        self.focus = Focus::Detail;
        if self.whereis.found.is_none() {
            self.spawn_where_fetch();
        }
        Ok(())
    }

    fn host_in_sight(&self) -> Option<String> {
        if self.simulating() {
            return self.simulation().map(|s| s.request.host.clone());
        }
        if !self.on_routes_tab() {
            return None;
        }
        // The service behind the route, not the name it is called by.
        let (rows, at) = self.table_rows();
        let route = &rows.get(at)?.route;
        let mut dests = envoy::destinations(&route.route).iter();
        dests
            .find_map(|d| envoy::parse_cluster_name(&d.cluster))
            .map(|c| c.fqdn)
            .or_else(|| {
                let host = route
                    .vhost
                    .rsplit_once(':')
                    .map_or(route.vhost.as_str(), |(h, _)| h);
                (!envoy::is_catch_all(host)).then(|| host.to_string())
            })
    }

    /// Ask istiod about every service. Big in a big mesh: only on request.
    pub(super) fn spawn_where_fetch(&mut self) {
        if self.whereis.loading {
            return;
        }
        self.whereis.loading = true;
        let client = self.client.clone();
        let ns = self.profile.istiod_namespace.clone();
        let istiod = &self.profile.istiod_name;
        let port = self.profile.istiod_metrics_port;
        let get = format!("kubectl exec -n {ns} deploy/{istiod} -- pilot-discovery request GET");
        let command = format!("{get} /debug/registryz; {get} /debug/endpointShardz");
        self.spawn_logged(
            (command, false),
            async move { k8s::fetch_registry(client, &ns, port).await },
            |_| None,
            AppEvent::Registry,
        );
    }

    pub(super) fn set_registry(&mut self, result: anyhow::Result<RegistryReading>) {
        self.whereis.loading = false;
        match result {
            Ok(reading) => {
                self.whereis.found = Some(reading);
                self.whereis.error = None;
            }
            Err(e) => self.whereis.error = Some(format!("{e:#}")),
        }
    }
}
