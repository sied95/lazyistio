//! The xDS configuration a proxy holds (pure): what istiod pushed to it, when
//! it was applied, and what it refused.

use super::time;
use serde_json::Value;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Listener,
    Route,
    Cluster,
    Endpoint,
    Secret,
    Extension,
}

impl Kind {
    /// In the order a request meets them.
    pub const ALL: [Kind; 6] = [
        Kind::Listener,
        Kind::Route,
        Kind::Cluster,
        Kind::Endpoint,
        Kind::Secret,
        Kind::Extension,
    ];

    pub fn tag(self) -> &'static str {
        match self {
            Kind::Listener => "LDS",
            Kind::Route => "RDS",
            Kind::Cluster => "CDS",
            Kind::Endpoint => "EDS",
            Kind::Secret => "SDS",
            Kind::Extension => "ECDS",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::Listener => "listener",
            Kind::Route => "route",
            Kind::Cluster => "cluster",
            Kind::Endpoint => "endpoints",
            Kind::Secret => "secret",
            Kind::Extension => "extension",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum State {
    Active,
    /// Received, but waiting for something else (its secret, its endpoints).
    Warming,
    /// Being replaced; still serves open connections.
    Draining,
    /// The last update was refused. The previous one, if any, stays in use.
    Rejected {
        at: Option<i64>,
        details: String,
    },
}

/// One resource pushed to the proxy.
#[derive(Debug, Clone, PartialEq)]
pub struct Pushed {
    pub kind: Kind,
    pub name: String,
    /// Push that brought the resource as it is; Istio writes `time/number`.
    pub version: String,
    /// When the proxy applied it, in unix seconds.
    pub applied: Option<i64>,
    pub state: State,
    /// The resource, as JSON: kept as text because big sidecars have tens of
    /// megabytes of it.
    pub body: Arc<str>,
}

/// Number of an Istio push, out of `2026-12-24T17:41:02Z/42`.
pub fn push_number(version: &str) -> Option<&str> {
    version
        .rsplit_once('/')
        .map(|(_, n)| n)
        .filter(|n| !n.is_empty())
}

/// When istiod computed a push.
pub fn push_time(version: &str) -> Option<i64> {
    time::parse(version.rsplit_once('/')?.0)
}

/// Everything dynamic in a config dump: refused first, then waiting, then the
/// most recent. What comes from the bootstrap was not pushed.
pub fn parse(config_dump: &Value) -> Vec<Pushed> {
    let mut out = Vec::new();
    for section in config_dump["configs"].as_array().into_iter().flatten() {
        let list = |key: &str| section[key].as_array().into_iter().flatten();
        for entry in list("dynamic_listeners") {
            // The newest state wins; the older ones are on their way out.
            let states = [
                ("warming_state", State::Warming),
                ("active_state", State::Active),
                ("draining_state", State::Draining),
            ];
            let found = states.into_iter().find(|(key, _)| entry[*key].is_object());
            let (at, state) = match found {
                Some((key, state)) => (&entry[key], state),
                None => (&Value::Null, State::Active),
            };
            out.push(resource(
                Kind::Listener,
                &entry["name"],
                at,
                &at["listener"],
                entry,
                state,
            ));
        }
        let plain = [
            (
                "dynamic_active_clusters",
                Kind::Cluster,
                "cluster",
                "name",
                State::Active,
            ),
            (
                "dynamic_warming_clusters",
                Kind::Cluster,
                "cluster",
                "name",
                State::Warming,
            ),
            (
                "dynamic_route_configs",
                Kind::Route,
                "route_config",
                "name",
                State::Active,
            ),
            (
                "dynamic_endpoint_configs",
                Kind::Endpoint,
                "endpoint_config",
                "cluster_name",
                State::Active,
            ),
            (
                "dynamic_active_secrets",
                Kind::Secret,
                "secret",
                "name",
                State::Active,
            ),
            (
                "dynamic_warming_secrets",
                Kind::Secret,
                "secret",
                "name",
                State::Warming,
            ),
            (
                "ecds_filters",
                Kind::Extension,
                "ecds_filter",
                "name",
                State::Active,
            ),
        ];
        for (key, kind, body, name, state) in plain {
            for entry in list(key) {
                let body = &entry[body];
                let name = if entry["name"].is_string() {
                    &entry["name"]
                } else {
                    &body[name]
                };
                out.push(resource(kind, name, entry, body, entry, state.clone()));
            }
        }
    }
    let rank = |p: &Pushed| match p.state {
        State::Rejected { .. } => 0,
        State::Warming => 1,
        _ => 2,
    };
    out.sort_by(|a, b| {
        (rank(a), std::cmp::Reverse(a.applied), a.kind, &a.name).cmp(&(
            rank(b),
            std::cmp::Reverse(b.applied),
            b.kind,
            &b.name,
        ))
    });
    // Envoy lists a secret once per use.
    out.dedup_by(|a, b| a.kind == Kind::Secret && a == b);
    out
}

fn resource(
    kind: Kind,
    name: &Value,
    at: &Value,
    body: &Value,
    entry: &Value,
    state: State,
) -> Pushed {
    let error = &entry["error_state"];
    let failed = &error["failed_configuration"];
    let state = if error.is_object() {
        State::Rejected {
            at: error["last_update_attempt"].as_str().and_then(time::parse),
            details: error["details"]
                .as_str()
                .unwrap_or("no details")
                .to_string(),
        }
    } else {
        state
    };
    // Refused from the start: only what was tried is there to show.
    let body = if body.is_null() { failed } else { body };
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let name = [name, &body["name"], &body["cluster_name"]]
        .into_iter()
        .find(|n| n.is_string());
    Pushed {
        kind,
        name: name.map_or_else(|| "(unnamed)".to_string(), text),
        version: text(&at["version_info"]),
        applied: at["last_updated"].as_str().and_then(time::parse),
        state,
        body: body.to_string().into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn what_was_pushed_and_what_was_refused() {
        let at = |s: u32| format!("2026-12-24T17:41:{s:02}.113Z");
        let dump = json!({"configs": [
            {"bootstrap": {}},
            {"version_info": "x", "static_listeners": [{"listener": {"name": "static"}}], "dynamic_listeners": [
                {"name": "0.0.0.0_80", "active_state": {"version_info": "2026-12-24T17:41:02Z/42",
                    "listener": {"name": "0.0.0.0_80"}, "last_updated": at(3)},
                 "error_state": {"details": "duplicate filter", "last_update_attempt": at(9)}},
                {"name": "new", "error_state": {"details": "bad", "failed_configuration": {"name": "new", "x": 1}}},
                {"name": "wait", "active_state": {"listener": {"v": 1}},
                 "warming_state": {"listener": {"v": 2}, "last_updated": at(5)}}]},
            {"dynamic_active_clusters": [
                {"cluster": {"name": "old"}, "last_updated": at(1)},
                {"cluster": {"name": "recent"}, "last_updated": at(8), "version_info": "v"}]},
            {"dynamic_route_configs": [{"route_config": {"name": "80"}, "last_updated": at(2)}]},
            {"dynamic_endpoint_configs": [{"endpoint_config": {"cluster_name": "eds"}}]},
            {"dynamic_active_secrets": [{"name": "default", "secret": {}}, {"name": "default", "secret": {}}]},
        ]});
        let found = parse(&dump);
        let names: Vec<_> = found
            .iter()
            .map(|p| (p.kind.tag(), p.name.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                ("LDS", "0.0.0.0_80"),
                ("LDS", "new"),
                ("LDS", "wait"),
                ("CDS", "recent"),
                ("RDS", "80"),
                ("CDS", "old"),
                ("EDS", "eds"),
                ("SDS", "default"),
            ]
        );
        let State::Rejected { at, details } = &found[0].state else {
            panic!("{:?}", found[0])
        };
        assert_eq!(
            (at.map(|a| a % 60), details.as_str()),
            (Some(9), "duplicate filter")
        );
        // The configuration in use is the one before the refused one.
        assert_eq!(found[0].applied.map(|a| a % 60), Some(3));
        assert_eq!(&*found[1].body, r#"{"name":"new","x":1}"#);
        assert_eq!(
            (&found[2].state, &*found[2].body),
            (&State::Warming, r#"{"v":2}"#)
        );
    }

    #[test]
    fn istio_versions() {
        let version = "2026-12-24T17:41:02Z/42";
        assert_eq!(push_number(version), Some("42"));
        assert_eq!(
            push_time(version).map(time::date).as_deref(),
            Some("2026-12-24 17:41")
        );
        assert_eq!(
            (push_number("abc"), push_time("abc"), push_time("")),
            (None, None, None)
        );
    }
}
