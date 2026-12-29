//! The gateways of the cluster (`:gws`).

use super::events::AppEvent;
use super::loaded::{Loaded, Ticket};
use super::view::{has_text, route_has_text};
use super::{App, Focus};
use crate::k8s;
use crate::mesh::envoy::RouteRow;
use crate::mesh::gateway::Gateway;
use crate::mesh::inbound::Ref;

#[derive(Default)]
pub struct Gateways {
    pub open: bool,
    pub loading: bool,
    /// The gateways, and what could not be read.
    pub list: Option<(Vec<Gateway>, Vec<String>)>,
    pub error: Option<String>,
    pub cursor: usize,
    pub routes: Option<GatewayRouteList>,
}

pub struct GatewayRouteList {
    pub gateway: Gateway,
    /// Pod they are read from; `None` when there is nothing to read.
    pub pod: Option<Ref>,
    pub rows: Loaded<Vec<RouteRow>>,
    pub cursor: usize,
}

impl App {
    /// Gateways that pass the filter: by name, port or host.
    pub fn visible_gateways(&self) -> Vec<&Gateway> {
        let all = self.gateways.list.iter().flat_map(|(all, _)| all);
        let filter = &self.filters.gateways;
        all.filter(|g| {
            has_text(&format!("{}/{}", g.id.0, g.id.1), filter)
                || g.servers.iter().any(|s| {
                    has_text(&s.listens(), filter) || s.hosts.iter().any(|h| has_text(h, filter))
                })
        })
        .collect()
    }

    pub fn visible_gateway_routes(&self) -> Vec<&RouteRow> {
        let rows = self
            .gateways
            .routes
            .iter()
            .filter_map(|r| r.rows.value())
            .flatten();
        let filter = &self.filters.gateway_routes;
        rows.filter(|r| route_has_text(r, filter, self.home_namespace()))
            .collect()
    }

    pub(super) fn open_gateways(&mut self) {
        self.uncover();
        self.gateways.open = true;
        self.gateways.routes = None;
        self.detail_scroll = 0;
        self.focus = Focus::Detail;
        self.spawn_gateways_fetch();
    }

    /// Back from the routes to the list. False when the list is what shows.
    pub(super) fn close_gateway_routes(&mut self) -> bool {
        self.filters.gateway_routes.clear();
        self.detail_scroll = 0;
        self.gateways.routes.take().is_some()
    }

    pub(super) fn move_gateway_cursor(&mut self, delta: i32) {
        let moved = |cursor: usize, len: usize| {
            (cursor as i64 + i64::from(delta)).clamp(0, len.saturating_sub(1) as i64) as usize
        };
        let (all, routes) = (
            self.visible_gateways().len(),
            self.visible_gateway_routes().len(),
        );
        match &mut self.gateways.routes {
            Some(open) => open.cursor = moved(open.cursor, routes),
            None => self.gateways.cursor = moved(self.gateways.cursor, all),
        }
    }

    /// Read what the selected gateway routes, from one of its ready pods.
    pub(super) fn open_gateway_routes(&mut self) {
        if self.gateways.routes.is_some() {
            return;
        }
        let Some(gateway) = self
            .visible_gateways()
            .get(self.gateways.cursor)
            .copied()
            .cloned()
        else {
            return;
        };
        let ready = gateway.pods.iter().flatten().find(|(_, ready)| *ready);
        let pod = ready
            .map(|(pod, _)| pod.clone())
            .filter(|_| gateway.has_routes());
        self.detail_scroll = 0;
        self.filters.gateway_routes.clear();
        self.gateways.routes = Some(GatewayRouteList {
            gateway,
            pod,
            rows: Loaded::default(),
            cursor: 0,
        });
        self.spawn_gateway_routes_fetch();
    }

    pub(super) fn refresh_gateways(&mut self) {
        if let Some(open) = &mut self.gateways.routes {
            open.rows.expire();
            self.spawn_gateway_routes_fetch();
        } else {
            self.spawn_gateways_fetch();
        }
    }

    fn spawn_gateways_fetch(&mut self) {
        if self.gateways.loading {
            return;
        }
        self.gateways.loading = true;
        let client = self.client.clone();
        let places = self
            .profile
            .route_namespaces(self.selected_namespace().unwrap_or_default());
        let command = "kubectl get gateways.networking.istio.io,gateways.gateway.networking.k8s.io -A -o yaml; \
                       kubectl get pods -A -l <selector of each>";
        self.spawn_logged(
            (command.to_string(), false),
            k8s::fetch_gateways(client, places),
            |(_, problems)| (!problems.is_empty()).then(|| problems.join("; ")),
            AppEvent::Gateways,
        );
    }

    fn spawn_gateway_routes_fetch(&mut self) {
        let Some(open) = &mut self.gateways.routes else {
            return;
        };
        let Some(pod) = open.pod.clone() else {
            return;
        };
        let Some(ticket) = open.rows.start(&format!("{}/{}", pod.0, pod.1)) else {
            return;
        };
        let (client, gateway) = (self.client.clone(), open.gateway.clone());
        let command = self.proxy_config_command("routes", &pod.0, &pod.1);
        self.spawn_logged(
            (command, false),
            k8s::fetch_gateway_routes(client, pod, gateway, self.profile.envoy_admin_port),
            |_| None,
            move |result| AppEvent::GatewayRoutes(ticket, result),
        );
    }

    pub(super) fn set_gateways(&mut self, result: anyhow::Result<(Vec<Gateway>, Vec<String>)>) {
        self.gateways.loading = false;
        match result {
            Ok(list) => {
                let chosen = self
                    .visible_gateways()
                    .get(self.gateways.cursor)
                    .map(|g| g.id.clone());
                self.gateways.list = Some(list);
                self.gateways.error = None;
                let at = self
                    .visible_gateways()
                    .iter()
                    .position(|g| Some(&g.id) == chosen.as_ref());
                self.gateways.cursor = at.unwrap_or(0);
            }
            Err(e) => self.gateways.error = Some(format!("{e:#}")),
        }
    }

    pub(super) fn set_gateway_routes(
        &mut self,
        ticket: Ticket,
        result: anyhow::Result<Vec<RouteRow>>,
    ) {
        if let Some(open) = &mut self.gateways.routes {
            open.rows.receive(ticket, result);
        }
        let last = self.visible_gateway_routes().len().saturating_sub(1);
        if let Some(open) = &mut self.gateways.routes {
            open.cursor = open.cursor.min(last);
        }
    }
}
