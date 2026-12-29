//! What the codes of Envoy mean (`:explain`, `x`). Nothing is asked of the
//! cluster: the texts come with the app, the examples from the log on screen.

use super::view::has_text;
use super::{App, Focus, Gate, Reach};
use crate::mesh::authz::Decision;
use crate::mesh::envoy::{self, PathAction, PathDest, PathRoute};
use crate::mesh::explain::{self, TOPICS, Topic};
use crate::mesh::observability::parse_access_log;
use crate::mesh::simulate::Outcome;

/// The `:explain` view.
#[derive(Default)]
pub struct Explain {
    pub open: bool,
    /// What is being read; empty for the list of everything.
    pub topics: Vec<&'static Topic>,
    pub cursor: usize,
    /// Whether the list is under what is being read.
    listed: bool,
}

impl App {
    /// Explain a code, or the ones in sight, or list them all.
    pub(super) fn open_explain(&mut self, code: Option<&str>) {
        let topics = match code {
            Some(code) => explain::find(code).into_iter().collect(),
            None => self.codes_in_sight(),
        };
        self.filters.explain.clear();
        // Seen first in the list: that is what the question is about.
        self.explain = Explain {
            open: true,
            listed: topics.is_empty(),
            topics,
            cursor: 0,
        };
        self.detail_scroll = 0;
        self.focus = Focus::Detail;
    }

    pub(super) fn open_listed_topic(&mut self) {
        if self.listing_topics()
            && let Some((topic, _)) = self.listed_topics().get(self.explain.cursor)
        {
            self.explain.topics = vec![topic];
            self.detail_scroll = 0;
        }
    }

    /// Go back one step: to the list, or to what was open before.
    pub(super) fn close_explain(&mut self) {
        self.detail_scroll = 0;
        if self.listing_topics() && !self.filters.explain.is_empty() {
            self.filters.explain.clear();
            self.explain.cursor = 0;
        } else if self.explain.listed && !self.explain.topics.is_empty() {
            self.explain.topics.clear();
        } else {
            self.explain = Explain::default();
        }
    }

    pub fn listing_topics(&self) -> bool {
        self.explain.open && self.explain.topics.is_empty()
    }

    /// Entries that pass the filter and how many requests of the log have each,
    /// the ones that showed up first.
    pub fn listed_topics(&self) -> Vec<(&'static Topic, usize)> {
        let seen: Vec<_> = self
            .requests()
            .iter()
            .flat_map(explain::topics)
            .map(|t| t.code)
            .collect();
        let filter = &self.filters.explain;
        let mut out: Vec<_> = TOPICS
            .iter()
            .filter(|t| {
                [t.code, t.name, t.summary, t.status]
                    .iter()
                    .any(|text| has_text(text, filter))
            })
            .map(|t| (t, seen.iter().filter(|code| **code == t.code).count()))
            .collect();
        // An answer that is only passed on is not news.
        out.sort_by_key(|(t, n)| *n == 0 || t.code == "via_upstream");
        out
    }

    /// Requests in the log of the open workload, if it was read.
    pub fn requests(&self) -> Vec<crate::mesh::observability::AccessLog> {
        let logs = self.open.as_ref().and_then(|open| open.logs.value());
        logs.into_iter()
            .flat_map(|l| l.lines())
            .filter_map(parse_access_log)
            .collect()
    }

    /// Codes that what is on screen would show, or shows.
    pub(super) fn codes_in_sight(&self) -> Vec<&'static Topic> {
        if self.covered() || self.selected_resource.is_some() {
            return Vec::new();
        }
        if let Some(s) = self.simulation() {
            let codes = match s.route.as_ref().map(|r| &r.resolution.outcome) {
                Some(Outcome::NoRoute) => vec!["NR"],
                Some(Outcome::UnknownHost) if s.through_gateway => vec!["NR"],
                Some(Outcome::Route(row)) => self.codes_of(&row.route, s.through_gateway, |d| {
                    match self.reach(s, &d.cluster) {
                        Reach::Pods(gates) => gates.iter().find_map(|(gate, _)| match gate {
                            Gate::NoMtls => Some("filter_chain_not_found"),
                            Gate::Policies(Decision::Denied(_)) => Some("rbac_access_denied"),
                            _ => None,
                        }),
                        _ => None,
                    }
                }),
                _ => Vec::new(),
            };
            return codes.into_iter().filter_map(explain::find).collect();
        }
        if let Some(request) = self.request() {
            return request
                .entry
                .as_ref()
                .map(explain::topics)
                .unwrap_or_default();
        }
        if self.showing_logs() {
            let line = self
                .log_cursor()
                .and_then(|at| self.log_lines().get(at).copied());
            return line
                .and_then(parse_access_log)
                .map(|e| explain::topics(&e))
                .unwrap_or_default();
        }
        if self.on_routes_tab() {
            let (rows, at) = self.table_rows();
            let codes = rows
                .get(at)
                .map(|r| self.codes_of(&r.route.route, self.show_inbound, |_| None));
            return codes
                .unwrap_or_default()
                .into_iter()
                .filter_map(explain::find)
                .collect();
        }
        Vec::new()
    }

    /// What a request on this route would get. `foreign` when the route is not
    /// one of the open workload.
    fn codes_of(
        &self,
        route: &PathRoute,
        foreign: bool,
        further: impl Fn(&PathDest) -> Option<&'static str>,
    ) -> Vec<&'static str> {
        if let PathAction::Respond(_) = route.action {
            return vec!["direct_response"];
        }
        let missing = |d: &PathDest| {
            !foreign
                && d.endpoints.is_none()
                && self
                    .envoy()
                    .is_some_and(|e| e.missing(&d.cluster).is_some())
        };
        let mut out: Vec<&'static str> = Vec::new();
        for d in envoy::destinations(route).iter().filter(|d| d.weight > 0) {
            let code = match d.endpoints {
                Some((0, _)) => Some("UH"),
                _ if missing(d) => Some("NC"),
                _ if d.cluster == "PassthroughCluster" => Some("PassthroughCluster"),
                _ => further(d),
            };
            out.extend(code.filter(|c| !out.contains(c)));
        }
        out
    }
}
