//! AuthorizationPolicy evaluation (pure).
//!
//! Answers "can workload A call workload B?" from the policies in the cluster.
//! What A is (identity, namespace) is decided here; anything that depends on
//! the request itself (method, path, headers, IP, JWT) is reported as a
//! condition instead of being guessed.
//!
//! Istio semantics:
//! - Policies apply in their own namespace; those in the root namespace apply
//!   everywhere. `selector` narrows them to some workloads.
//! - A matching DENY always wins. With no ALLOW policy on the workload the
//!   request goes through; with at least one, some ALLOW rule must match.
//! - A missing `action` means ALLOW; a rule with no `from` matches any source.
//! - CUSTOM policies delegate to an external service, so their outcome is
//!   unknown; AUDIT never affects the decision.

use crate::mesh::ambient::TRUST_DOMAIN;
use crate::mesh::describe::{conditions, inline, objects, when_text};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub struct AuthzPolicy {
    pub namespace: String,
    pub name: String,
    pub spec: Map<String, Value>,
    /// Only logs what it would do.
    pub dry_run: bool,
}

impl AuthzPolicy {
    pub fn from_manifest(manifest: &Value) -> Self {
        let meta = |key: &str| manifest["metadata"][key].as_str().unwrap_or("").to_string();
        Self {
            namespace: meta("namespace"),
            name: meta("name"),
            spec: manifest["spec"].as_object().cloned().unwrap_or_default(),
            dry_run: manifest["metadata"]["annotations"]["istio.io/dry-run"].as_str()
                == Some("true"),
        }
    }

    pub fn action(&self) -> &str {
        self.spec
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("ALLOW")
    }

    /// Whether Envoy only logs what it would do. A CUSTOM one asks its external
    /// authorizer even in a dry run.
    pub(super) fn only_logs(&self) -> bool {
        self.action() == "AUDIT" || (self.dry_run && self.action() != "CUSTOM")
    }

    /// Attached to a gateway or waypoint.
    pub(super) fn is_attached(&self) -> bool {
        self.spec.contains_key("targetRef") || self.spec.contains_key("targetRefs")
    }

    /// Whether the policy covers a sidecar workload. `targetRef` policies are
    /// attached to gateways/waypoints and never reach a sidecar.
    pub(super) fn covers(&self, target: &Peer, root: &str) -> bool {
        if self.namespace != target.namespace && self.namespace != root {
            return false;
        }
        if self.is_attached() {
            return false;
        }
        let selector = self.spec.get("selector").and_then(|s| s.get("matchLabels"));
        selector.and_then(Value::as_object).is_none_or(|labels| {
            labels
                .iter()
                .all(|(k, v)| target.labels.get(k).map(String::as_str) == v.as_str())
        })
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Peer {
    pub namespace: String,
    pub service_account: String,
    pub labels: BTreeMap<String, String>,
    /// Has a sidecar or runs in ambient mode. Outside the mesh a source has no
    /// identity and a target enforces nothing.
    pub in_mesh: bool,
    /// Of its identity, when known.
    pub trust_domain: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allowed,
    /// Depends on the request, or on an external authorizer.
    Conditional,
    Denied,
    /// The target is outside the mesh: no policy is enforced there.
    NotEnforced,
}

/// A policy rule that matches the source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    pub policy: String,
    /// 1-based position of the rule in the policy.
    pub rule: usize,
    /// What the request must satisfy; `None` for any request.
    pub conditions: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    pub verdict: Verdict,
    pub allows: Vec<Match>,
    pub denies: Vec<Match>,
    /// `(action, namespace/name)` of every policy on the target.
    pub policies: Vec<(String, String)>,
}

/// Can `source` call `target`? Assumes mTLS between meshed peers and a single
/// trust domain. `root` is the namespace whose policies apply everywhere.
#[cfg(test)]
pub fn access(policies: &[AuthzPolicy], source: &Peer, target: &Peer, root: &str) -> Access {
    if !target.in_mesh {
        return Access {
            verdict: Verdict::NotEnforced,
            allows: Vec::new(),
            denies: Vec::new(),
            policies: Vec::new(),
        };
    }
    let covering: Vec<_> = policies.iter().filter(|p| p.covers(target, root)).collect();
    access_by(&covering, source)
}

/// The same, by policies known to apply to the target.
pub(super) fn access_by(policies: &[&AuthzPolicy], source: &Peer) -> Access {
    let mut out = Access {
        verdict: Verdict::NotEnforced,
        allows: Vec::new(),
        denies: Vec::new(),
        policies: Vec::new(),
    };
    let (mut has_allow, mut has_custom) = (false, false);
    for p in policies {
        let id = format!("{}/{}", p.namespace, p.name);
        out.policies.push((p.action().to_string(), id.clone()));
        let list = match p.action() {
            _ if p.only_logs() => continue,
            "ALLOW" => {
                has_allow = true;
                &mut out.allows
            }
            "DENY" => &mut out.denies,
            _ => {
                has_custom = true;
                continue;
            }
        };
        for (i, rule) in objects(p.spec.get("rules")).into_iter().enumerate() {
            if let Some(conditions) = match_rule(rule, source, &p.namespace) {
                list.push(Match {
                    policy: id.clone(),
                    rule: i + 1,
                    conditions,
                });
            }
        }
    }
    let unconditional = |list: &[Match]| list.iter().any(|m| m.conditions.is_none());
    out.verdict = if unconditional(&out.denies) || (has_allow && out.allows.is_empty()) {
        Verdict::Denied
    } else if has_custom || !out.denies.is_empty() || (has_allow && !unconditional(&out.allows)) {
        Verdict::Conditional
    } else {
        Verdict::Allowed
    };
    out
}

/// `None` when the rule cannot match the source; otherwise what is left for
/// the request to satisfy (`Some(None)`: nothing).
fn match_rule(rule: &Map<String, Value>, source: &Peer, policy_ns: &str) -> Option<Option<String>> {
    let mut parts = Vec::new();

    // `from` entries are alternatives; fields inside one must all hold.
    let from = objects(rule.get("from"));
    if !from.is_empty() {
        let options: Vec<String> = from
            .iter()
            .filter_map(|f| match_source(f.get("source")?.as_object()?, source, policy_ns))
            .collect();
        if options.is_empty() {
            return None;
        }
        if options.iter().all(|o| !o.is_empty()) {
            parts.push(options.join("  or  "));
        }
    }

    let to: Vec<String> = objects(rule.get("to"))
        .iter()
        .map(|t| {
            t.get("operation")
                .and_then(Value::as_object)
                .map_or_else(String::new, conditions)
        })
        .collect();
    if !to.is_empty() && to.iter().all(|t| !t.is_empty()) {
        parts.push(to.join("  or  "));
    }
    parts.extend(objects(rule.get("when")).into_iter().map(when_text));
    Some((!parts.is_empty()).then(|| parts.join("  and  ")))
}

/// `None` when the source is ruled out; otherwise the fields that depend on
/// the request (empty: none).
fn match_source(fields: &Map<String, Value>, source: &Peer, policy_ns: &str) -> Option<String> {
    let (ns, sa) = (&source.namespace, &source.service_account);
    let principal = |p: &str| {
        // Trust domains are aliases of each other here: compare what follows.
        let path = format!("ns/{ns}/sa/{sa}");
        string_match(p, &format!("cluster.local/{path}"))
            || p.split_once("/ns/")
                .is_some_and(|(_, rest)| string_match(&format!("ns/{rest}"), &path))
    };
    let namespace = |p: &str| string_match(p, ns);
    let account = |p: &str| match p.split_once('/') {
        Some((n, a)) => n == ns && a == sa,
        None => policy_ns == ns && p == sa,
    };
    let any = |v: &Value, test: &dyn Fn(&str) -> bool| {
        // Without mTLS identity no positive match is possible.
        let values = v.as_array().into_iter().flatten().filter_map(Value::as_str);
        source.in_mesh && values.into_iter().any(test)
    };

    let mut rest = Vec::new();
    for (key, value) in fields {
        let ok = match key.as_str() {
            "principals" => any(value, &principal),
            "notPrincipals" => !any(value, &principal),
            "namespaces" => any(value, &namespace),
            "notNamespaces" => !any(value, &namespace),
            "serviceAccounts" => any(value, &account),
            "notServiceAccounts" => !any(value, &account),
            "trustDomains" | "notTrustDomains" => {
                let domain = source.trust_domain.as_deref();
                let hit = any(value, &|p| domain.is_some_and(|d| string_match(p, d)));
                // One that does not match can still be an alias of one that does.
                if source.in_mesh && !hit {
                    rest.push(format!("{key} {}", inline(value)));
                }
                match key.as_str() {
                    "trustDomains" => source.in_mesh,
                    _ => !hit,
                }
            }
            _ => {
                rest.push(format!("{key} {}", inline(value)));
                true
            }
        };
        if !ok {
            return None;
        }
    }
    Some(rest.join(" + "))
}

pub struct Call<'a> {
    pub method: &'a str,
    /// `Host`, with the port when the client sends one.
    pub host: &'a str,
    /// Without the query.
    pub path: &'a str,
    /// The caller is some workload of the mesh, with an identity nobody told.
    pub any_caller: bool,
    /// Port of the workload, when known.
    pub port: Option<u32>,
    pub header: &'a dyn Fn(&str) -> Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    /// By `(policy, rule)`; `None` when no ALLOW policy applies.
    Allowed(Option<(String, usize)>),
    /// By `(policy, rule)`; `None` when no ALLOW rule matches.
    Denied(Option<(String, usize)>),
    /// Conditions that cannot be told from the request.
    Depends(Vec<String>),
    /// The target is outside the mesh.
    NotEnforced,
}

/// Whether a condition holds; `Maybe` with what it depends on.
#[derive(Debug, Clone, PartialEq)]
enum Holds {
    Yes,
    No,
    Maybe(String),
}

impl Holds {
    fn when(condition: bool) -> Self {
        if condition { Holds::Yes } else { Holds::No }
    }

    fn all(items: impl IntoIterator<Item = Holds>) -> Self {
        let mut doubts = Vec::new();
        for item in items {
            match item {
                Holds::Yes => {}
                Holds::No => return Holds::No,
                Holds::Maybe(why) => doubts.push(why),
            }
        }
        if doubts.is_empty() {
            Holds::Yes
        } else {
            Holds::Maybe(doubts.join(" + "))
        }
    }

    fn any(items: impl IntoIterator<Item = Holds>) -> Self {
        let mut doubts = Vec::new();
        for item in items {
            match item {
                Holds::Yes => return Holds::Yes,
                Holds::No => {}
                Holds::Maybe(why) => doubts.push(why),
            }
        }
        if doubts.is_empty() {
            Holds::No
        } else {
            Holds::Maybe(doubts.join(" or "))
        }
    }
}

/// Decide a request. Istio looks at CUSTOM policies, then DENY, then ALLOW.
pub fn decide(
    policies: &[AuthzPolicy],
    source: &Peer,
    target: &Peer,
    call: &Call,
    root: &str,
) -> Decision {
    if !target.in_mesh {
        return Decision::NotEnforced;
    }
    let covering = policies
        .iter()
        .filter(|p| p.covers(target, root) && !p.only_logs());
    decide_by(covering.map(Enforced::whole), source, call)
}

/// A policy known to apply to the target, with the rules in force and their
/// place in it.
pub(super) struct Enforced<'a> {
    pub policy: &'a AuthzPolicy,
    pub rules: Vec<(usize, &'a Map<String, Value>)>,
}

impl<'a> Enforced<'a> {
    pub fn whole(policy: &'a AuthzPolicy) -> Self {
        let rules = objects(policy.spec.get("rules"));
        Self {
            policy,
            rules: rules
                .into_iter()
                .enumerate()
                .map(|(i, rule)| (i + 1, rule))
                .collect(),
        }
    }
}

pub(super) fn decide_by<'a>(
    policies: impl Iterator<Item = Enforced<'a>>,
    source: &Peer,
    call: &Call,
) -> Decision {
    let mut doubts = Vec::new();
    let mut has_allow = false;
    let (mut allowed, mut denied, mut maybe_allowed) = (None, None, Vec::new());
    for Enforced { policy: p, rules } in policies {
        let id = format!("{}/{}", p.namespace, p.name);
        has_allow |= p.action() == "ALLOW";
        for (n, rule) in rules {
            let at = (id.clone(), n);
            match (p.action(), rule_holds(rule, source, call, &p.namespace)) {
                ("AUDIT", _) | (_, Holds::No) => {}
                ("ALLOW", Holds::Yes) => allowed = allowed.or(Some(at)),
                ("ALLOW", Holds::Maybe(why)) => {
                    maybe_allowed.push(format!("{id} rule {n} allows it only with {why}"));
                }
                ("DENY", Holds::Yes) => denied = denied.or(Some(at)),
                ("DENY", Holds::Maybe(why)) => {
                    doubts.push(format!("{id} rule {n} denies it with {why}"));
                }
                (_, _) => doubts.push(format!("the external authorizer of {id} decides")),
            }
        }
    }
    if denied.is_some() {
        return Decision::Denied(denied);
    }
    if has_allow && allowed.is_none() {
        if maybe_allowed.is_empty() {
            return Decision::Denied(None);
        }
        doubts.extend(maybe_allowed);
    }
    if doubts.is_empty() {
        Decision::Allowed(allowed)
    } else {
        Decision::Depends(doubts)
    }
}

fn strings(v: &Value) -> impl Iterator<Item = &str> {
    v.as_array().into_iter().flatten().filter_map(Value::as_str)
}

fn rule_holds(rule: &Map<String, Value>, source: &Peer, call: &Call, policy_ns: &str) -> Holds {
    // An empty list is the same as none: anything goes.
    let some_of = |key: &str, inner: &str, test: &dyn Fn(&Map<String, Value>) -> Holds| {
        let entries = objects(rule.get(key));
        if entries.is_empty() {
            return Holds::Yes;
        }
        let empty = Map::new();
        let fields = |e: &Map<String, Value>| {
            test(e.get(inner).and_then(Value::as_object).unwrap_or(&empty))
        };
        Holds::any(entries.into_iter().map(fields))
    };
    let from = some_of("from", "source", &|f| {
        source_holds(f, source, call, policy_ns)
    });
    let to = some_of("to", "operation", &|f| operation_holds(f, call));
    let when = objects(rule.get("when"))
        .into_iter()
        .map(|w| when_holds(w, source, call));
    Holds::all([from, to].into_iter().chain(when))
}

/// Without a token there is no request identity. With one, what it says is
/// not known here.
fn token_holds(call: &Call, negative: bool, what: String) -> Holds {
    match (call.header)("authorization") {
        None => Holds::when(negative),
        Some(_) => Holds::Maybe(what),
    }
}

fn source_holds(fields: &Map<String, Value>, source: &Peer, call: &Call, policy_ns: &str) -> Holds {
    let (token, others): (Map<_, _>, Map<_, _>) = fields
        .clone()
        .into_iter()
        .partition(|(k, _)| matches!(k.as_str(), "requestPrincipals" | "notRequestPrincipals"));
    if call.any_caller {
        // `*` takes whoever has an identity, and this caller has one.
        let known = |k: &str, v: &Value| {
            matches!(k, "principals" | "namespaces") && strings(v).any(|p| p == "*")
        };
        let unknown = others.iter().filter(|(k, v)| !known(k, v));
        let unknown = unknown.map(|(k, v)| Holds::Maybe(format!("{k} {}", inline(v))));
        let token = token
            .iter()
            .map(|(k, v)| token_holds(call, k.starts_with("not"), format!("{k} {}", inline(v))));
        return Holds::all(unknown.chain(token));
    }
    let peer = match match_source(&others, source, policy_ns) {
        None => Holds::No,
        Some(rest) if rest.is_empty() => Holds::Yes,
        Some(rest) => Holds::Maybe(rest),
    };
    let token = token
        .iter()
        .map(|(k, v)| token_holds(call, k.starts_with("not"), format!("{k} {}", inline(v))));
    Holds::all(std::iter::once(peer).chain(token))
}

fn operation_holds(fields: &Map<String, Value>, call: &Call) -> Holds {
    let bare_host = call.host.split(':').next().unwrap_or(call.host);
    Holds::all(fields.iter().map(|(key, value)| {
        let shown = || Holds::Maybe(format!("{key} {}", inline(value)));
        let hit = match key.as_str() {
            "methods" | "notMethods" => strings(value).any(|p| string_match(p, call.method)),
            "hosts" | "notHosts" => strings(value).any(|p| {
                let p = p.to_lowercase();
                string_match(&p, call.host) || string_match(&p, bare_host)
            }),
            // `{*}` and `{**}` are path templates.
            "paths" | "notPaths" if strings(value).any(|p| p.contains('{')) => return shown(),
            "paths" | "notPaths" => strings(value).any(|p| string_match(p, call.path)),
            "ports" | "notPorts" => match call.port {
                Some(port) => strings(value).any(|p| p == port.to_string()),
                None => return shown(),
            },
            _ => return shown(),
        };
        Holds::when(hit != key.starts_with("not"))
    }))
}

fn when_holds(when: &Map<String, Value>, source: &Peer, call: &Call) -> Holds {
    let key = when.get("key").and_then(Value::as_str).unwrap_or("");
    let lists = ["values", "notValues"]
        .into_iter()
        .filter_map(|k| Some((k, when.get(k)?)));
    if key == TRUST_DOMAIN && !call.any_caller {
        return Holds::all(lists.map(|(list, values)| {
            let negative = list == "notValues";
            if !source.in_mesh {
                return Holds::when(negative);
            }
            let domain = source.trust_domain.as_deref();
            // One that does not match can still be an alias of one that does.
            match domain.is_some_and(|d| strings(values).any(|p| string_match(p, d))) {
                true => Holds::when(!negative),
                false => Holds::Maybe(when_text(when)),
            }
        }));
    }
    let name = key
        .strip_prefix("request.headers[")
        .and_then(|k| k.strip_suffix(']'));
    Holds::all(lists.map(|(list, values)| {
        let negative = list == "notValues";
        let value = match (name, key) {
            (Some(name), _) => (call.header)(&name.to_lowercase()),
            (None, "destination.port") if call.port.is_some() => call.port.map(|p| p.to_string()),
            (None, k) if k.starts_with("request.auth.") => {
                return token_holds(call, negative, when_text(when));
            }
            _ => return Holds::Maybe(when_text(when)),
        };
        let hit = value.is_some_and(|v| strings(values).any(|p| string_match(p, &v)));
        Holds::when(hit != negative)
    }))
}

/// Istio string match: exact, `prefix*`, `*suffix`, or `*` for any non-empty
/// value. A `*` anywhere else is literal.
fn string_match(pattern: &str, value: &str) -> bool {
    if pattern == "*" {
        !value.is_empty()
    } else if let Some(suffix) = pattern.strip_prefix('*') {
        value.ends_with(suffix)
    } else if let Some(prefix) = pattern.strip_suffix('*') {
        value.starts_with(prefix)
    } else {
        pattern == value
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;
    use serde_json::json;

    fn peer(ns: &str, sa: &str, app: &str) -> Peer {
        Peer {
            namespace: ns.into(),
            service_account: sa.into(),
            labels: BTreeMap::from([("app".to_string(), app.to_string())]),
            in_mesh: true,
            trust_domain: None,
        }
    }

    fn policy(ns: &str, spec: Value) -> AuthzPolicy {
        AuthzPolicy::from_manifest(&json!({
            "metadata": {"namespace": ns, "name": "p"}, "spec": spec,
        }))
    }

    #[test]
    fn a_dry_run_decides_nothing() {
        for action in ["DENY", "ALLOW"] {
            let mut dry = policy("default", json!({"action": action, "rules": [{}]}));
            if action == "ALLOW" {
                // Enforced, it would leave everyone out.
                dry.spec.remove("rules");
            }
            assert!(matches!(decision(&[dry.clone()], &[]), Decision::Denied(_)));
            dry.dry_run = true;
            assert_eq!(decision(&[dry.clone()], &[]), Decision::Allowed(None));
            let (a, b) = (peer("default", "a", "a"), peer("default", "b", "b"));
            let found = access(&[dry], &a, &b, "istio-system");
            assert_eq!(found.verdict, Verdict::Allowed);
        }
    }

    /// Envoy asks the external authorizer all the same.
    #[test]
    fn a_dry_run_of_custom_still_asks() {
        let mut custom = policy("default", json!({"action": "CUSTOM", "rules": [{}]}));
        custom.dry_run = true;
        assert!(matches!(decision(&[custom], &[]), Decision::Depends(_)));
    }

    /// `GET /ratings/1` from productpage to port 9080 of ratings.
    fn decision(policies: &[AuthzPolicy], headers: &[(&str, &str)]) -> Decision {
        let header = |name: &str| {
            headers
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, v)| v.to_string())
        };
        let call = Call {
            method: "GET",
            host: "ratings:9080",
            path: "/ratings/1",
            any_caller: false,
            port: Some(9080),
            header: &header,
        };
        let source = peer("default", "productpage", "productpage");
        decide(
            policies,
            &source,
            &peer("default", "ratings", "ratings"),
            &call,
            "istio-system",
        )
    }

    #[rstest]
    #[case(json!({"to": [{"operation": {"methods": ["GET"], "paths": ["/ratings/*"]}}]}), "yes")]
    #[case(json!({"to": [{"operation": {"methods": ["POST"]}}]}), "no")]
    #[case(json!({"to": [{"operation": {"methods": ["POST"]}}, {"operation": {"hosts": ["RATINGS"]}}]}), "yes")]
    #[case(json!({"to": [{"operation": {"notPaths": ["/ratings*"]}}]}), "no")]
    #[case(json!({"to": [{"operation": {"ports": ["9080"], "notMethods": ["PUT"]}}]}), "yes")]
    #[case(json!({"to": [{"operation": {"paths": ["/ratings/{*}"]}}]}), "maybe")]
    #[case(json!({"from": [{"source": {"namespaces": ["default"]}}]}), "yes")]
    #[case(json!({"from": [{"source": {"namespaces": ["other"]}}]}), "no")]
    #[case(json!({"from": [{"source": {"ipBlocks": ["10.0.0.0/8"]}}]}), "maybe")]
    // The method already rules it out, whatever the address is.
    #[case(json!({"from": [{"source": {"ipBlocks": ["10.0.0.0/8"]}}], "to": [{"operation": {"methods": ["PUT"]}}]}), "no")]
    #[case(json!({"from": [{"source": {"requestPrincipals": ["*"]}}]}), "no")]
    #[case(json!({"from": [{"source": {"notRequestPrincipals": ["*"]}}]}), "yes")]
    #[case(json!({"when": [{"key": "request.headers[X-User]", "values": ["an*"]}]}), "yes")]
    #[case(json!({"when": [{"key": "request.headers[x-other]", "values": ["*"]}]}), "no")]
    #[case(json!({"when": [{"key": "request.headers[x-other]", "notValues": ["a"]}]}), "yes")]
    #[case(json!({"when": [{"key": "source.ip", "values": ["10.0.0.1"]}]}), "maybe")]
    #[case(json!({"when": [{"key": "request.auth.claims[iss]", "values": ["x"]}]}), "no")]
    #[case(json!({}), "yes")]
    fn rules_against_a_request(#[case] rule: Value, #[case] expected: &str) {
        let user = [("x-user", "ana")];
        let allow = policy("default", json!({"rules": [rule.clone()]}));
        let at = Some(("default/p".to_string(), 1));
        let found = match decision(&[allow], &user) {
            Decision::Allowed(by) if by == at => "yes",
            Decision::Denied(None) => "no",
            Decision::Depends(_) => "maybe",
            other => panic!("{other:?}"),
        };
        assert_eq!(found, expected);
        // The same rule in a DENY policy, where not matching lets it pass.
        let deny = policy("default", json!({"action": "DENY", "rules": [rule]}));
        let found = match decision(&[deny], &user) {
            Decision::Denied(by) if by == at => "yes",
            Decision::Allowed(None) => "no",
            Decision::Depends(_) => "maybe",
            other => panic!("{other:?}"),
        };
        assert_eq!(found, expected);
    }

    #[test]
    fn policies_together() {
        let any = |action: &str| policy("default", json!({"action": action, "rules": [{}]}));
        let ip = |action: &str| {
            let from = json!([{"source": {"ipBlocks": ["10.0.0.0/8"]}}]);
            policy(
                "default",
                json!({"action": action, "rules": [{"from": from}]}),
            )
        };
        assert_eq!(decision(&[], &[]), Decision::Allowed(None));
        // An ALLOW policy without rules lets nothing in.
        assert_eq!(
            decision(&[policy("default", json!({}))], &[]),
            Decision::Denied(None)
        );
        let first = Some(("default/p".to_string(), 1));
        assert_eq!(
            decision(&[any("ALLOW"), any("DENY"), any("CUSTOM")], &[]),
            Decision::Denied(first.clone())
        );
        assert_eq!(
            decision(&[any("ALLOW"), any("AUDIT")], &[]),
            Decision::Allowed(first.clone())
        );
        // One certain ALLOW is enough, but a possible DENY still counts.
        assert_eq!(
            decision(&[ip("ALLOW"), any("ALLOW")], &[]),
            Decision::Allowed(first)
        );
        assert!(
            matches!(decision(&[any("ALLOW"), ip("DENY")], &[]), Decision::Depends(d) if d.len() == 1)
        );
        assert!(matches!(
            decision(&[any("CUSTOM")], &[]),
            Decision::Depends(_)
        ));
        // With a token, what it says is unknown.
        let token = policy(
            "default",
            json!({"rules": [{"from": [{"source": {"requestPrincipals": ["*"]}}]}]}),
        );
        assert!(matches!(
            decision(&[token], &[("authorization", "Bearer x")]),
            Decision::Depends(_)
        ));
    }

    /// productpage calling ratings, both in `default`.
    fn check(policies: &[AuthzPolicy]) -> Access {
        access(
            policies,
            &peer("default", "productpage", "productpage"),
            &peer("default", "ratings", "ratings"),
            "istio-system",
        )
    }

    fn verdict(spec: Value) -> Verdict {
        check(&[policy("default", spec)]).verdict
    }

    #[rstest]
    // No ALLOW policy on the workload: requests go through.
    #[case(json!({"action": "AUDIT", "rules": [{}]}), Verdict::Allowed)]
    #[case(json!({"action": "DENY"}), Verdict::Allowed)]
    #[case(json!({"action": "DENY", "rules": [{"from": [{"source": {"namespaces": ["x"]}}]}]}), Verdict::Allowed)]
    // An ALLOW policy denies whatever it does not match.
    #[case(json!({}), Verdict::Denied)]
    #[case(json!({"rules": [{}]}), Verdict::Allowed)]
    #[case(json!({"action": "ALLOW", "rules": [{"from": [{"source": {"namespaces": ["x"]}}]}]}), Verdict::Denied)]
    // Request-dependent rules are conditions, not guesses.
    #[case(json!({"rules": [{"to": [{"operation": {"methods": ["GET"]}}]}]}), Verdict::Conditional)]
    #[case(json!({"action": "DENY", "rules": [{"to": [{"operation": {"notPaths": ["/ok"]}}]}]}), Verdict::Conditional)]
    #[case(json!({"rules": [{"when": [{"key": "request.headers[x]", "values": ["y"]}]}]}), Verdict::Conditional)]
    #[case(json!({"action": "DENY", "rules": [{}]}), Verdict::Denied)]
    #[case(json!({"action": "CUSTOM", "rules": [{}]}), Verdict::Conditional)]
    // Policies for something else.
    #[case(json!({"action": "DENY", "rules": [{}], "selector": {"matchLabels": {"app": "details"}}}), Verdict::Allowed)]
    #[case(json!({"action": "DENY", "rules": [{}], "selector": {"matchLabels": {"app": "ratings"}}}), Verdict::Denied)]
    #[case(json!({"action": "DENY", "rules": [{}], "targetRefs": [{"kind": "Gateway", "name": "g"}]}), Verdict::Allowed)]
    fn single_policy(#[case] spec: Value, #[case] expected: Verdict) {
        assert_eq!(verdict(spec), expected);
    }

    #[test]
    fn no_policy_allows() {
        assert_eq!(check(&[]).verdict, Verdict::Allowed);
    }

    #[test]
    fn scope_by_namespace() {
        let deny = json!({"action": "DENY", "rules": [{}]});
        assert_eq!(
            check(&[policy("payments", deny.clone())]).verdict,
            Verdict::Allowed
        );
        assert_eq!(
            check(&[policy("istio-system", deny)]).verdict,
            Verdict::Denied
        );
    }

    #[test]
    fn deny_beats_allow_in_any_order() {
        let allow = policy("default", json!({"rules": [{}]}));
        let deny = policy("default", json!({"action": "DENY", "rules": [{}]}));
        assert_eq!(
            check(&[allow.clone(), deny.clone()]).verdict,
            Verdict::Denied
        );
        assert_eq!(check(&[deny, allow]).verdict, Verdict::Denied);
    }

    #[rstest]
    #[case(json!({"principals": ["cluster.local/ns/default/sa/productpage"]}), true)]
    #[case(json!({"principals": ["other.domain/ns/default/sa/productpage"]}), true)]
    #[case(json!({"principals": ["*/ns/default/sa/productpage"]}), true)]
    #[case(json!({"principals": ["*/sa/productpage"]}), true)]
    #[case(json!({"principals": ["cluster.local/ns/default/*"]}), true)]
    #[case(json!({"principals": ["*"]}), true)]
    #[case(json!({"principals": ["cluster.local/ns/default/sa/reviews"]}), false)]
    #[case(json!({"principals": ["cluster.local/*/sa/productpage"]}), false)] // inner `*` is literal
    #[case(json!({"notPrincipals": ["cluster.local/ns/default/sa/productpage"]}), false)]
    #[case(json!({"namespaces": ["def*"]}), true)]
    #[case(json!({"notNamespaces": ["default"]}), false)]
    #[case(json!({"namespaces": ["default"], "principals": ["x"]}), false)]
    #[case(json!({"serviceAccounts": ["productpage"]}), true)]
    #[case(json!({"serviceAccounts": ["default/productpage"]}), true)]
    #[case(json!({"serviceAccounts": ["other/productpage"]}), false)]
    fn source_fields(#[case] source: Value, #[case] matches: bool) {
        let spec = json!({"rules": [{"from": [{"source": source}]}]});
        let expected = if matches {
            Verdict::Allowed
        } else {
            Verdict::Denied
        };
        assert_eq!(verdict(spec), expected);
    }

    #[test]
    fn from_entries_are_alternatives() {
        let spec = json!({"rules": [{"from": [
            {"source": {"principals": ["nobody"]}}, {"source": {"namespaces": ["default"]}},
        ]}]});
        assert_eq!(verdict(spec), Verdict::Allowed);
        // One option depends on the request, the other does not.
        let spec = json!({"rules": [{"from": [
            {"source": {"ipBlocks": ["10.0.0.0/8"]}}, {"source": {"namespaces": ["default"]}},
        ]}]});
        assert_eq!(verdict(spec), Verdict::Allowed);
    }

    #[test]
    fn conditions_are_spelled_out() {
        let access = check(&[policy(
            "default",
            json!({"rules": [
                {"from": [{"source": {"namespaces": ["nope"]}}]},
                {"from": [{"source": {"namespaces": ["default"], "ipBlocks": ["10.0.0.0/8"]}}],
                 "to": [{"operation": {"methods": ["GET"], "paths": ["/a", "/b"]}}, {"operation": {"ports": ["80"]}}],
                 "when": [{"key": "k", "notValues": ["v"]}]},
            ]}),
        )]);
        assert_eq!(
            access.allows,
            [Match {
                policy: "default/p".into(),
                rule: 2,
                conditions: Some(
                    "ipBlocks 10.0.0.0/8  and  methods GET + paths /a, /b  or  ports 80  and  k ≠ v".into()
                ),
            }]
        );
    }

    #[test]
    fn peers_outside_the_mesh() {
        let (mut a, mut b) = (peer("default", "a", "a"), peer("default", "b", "b"));
        let by_ns = policy(
            "default",
            json!({"rules": [{"from": [{"source": {"namespaces": ["default"]}}]}]}),
        );
        a.in_mesh = false;
        assert_eq!(
            access(std::slice::from_ref(&by_ns), &a, &b, "istio-system").verdict,
            Verdict::Denied
        );
        b.in_mesh = false;
        assert_eq!(
            access(&[by_ns], &a, &b, "istio-system").verdict,
            Verdict::NotEnforced
        );
    }

    #[test]
    fn an_unknown_caller_leaves_identities_open() {
        let rule = |from: Value| policy("shop", json!({"rules": [{"from": [{"source": from}]}]}));
        let target = peer("shop", "relay", "relay");
        let decide = |p: AuthzPolicy| {
            let none = |_: &str| None;
            let call = Call {
                method: "GET",
                host: "relay",
                path: "/",
                any_caller: true,
                port: None,
                header: &none,
            };
            super::decide(&[p], &Peer::default(), &target, &call, "istio-system")
        };
        assert!(matches!(
            decide(rule(json!({"principals": ["*/sa/web"]}))),
            Decision::Depends(_)
        ));
        assert!(matches!(
            decide(rule(json!({"principals": ["*"]}))),
            Decision::Allowed(Some(_))
        ));
        let post = policy(
            "shop",
            json!({"rules": [{"to": [{"operation": {"methods": ["POST"]}}]}]}),
        );
        assert_eq!(decide(post), Decision::Denied(None));
    }

    /// One that does not match can still be an alias of one that does.
    #[rstest]
    #[case(json!({"trustDomains": ["cluster.local"]}), Some("cluster.local"), Some(""))]
    #[case(json!({"notTrustDomains": ["cluster.*"]}), Some("cluster.local"), None)]
    #[case(json!({"trustDomains": ["other"]}), Some("cluster.local"), Some("trustDomains other"))]
    #[case(json!({"notTrustDomains": ["x"]}), None, Some("notTrustDomains x"))]
    fn a_source_can_be_about_trust_domains(
        #[case] fields: Value,
        #[case] domain: Option<&str>,
        #[case] expected: Option<&str>,
    ) {
        let mut source = Peer {
            in_mesh: true,
            trust_domain: domain.map(String::from),
            ..Peer::default()
        };
        let fields = fields.as_object().unwrap();
        let left = match_source(fields, &source, "default");
        assert_eq!(left.as_deref(), expected);
        // Without mTLS there is none.
        source.in_mesh = false;
        let positive = fields.contains_key("trustDomains");
        assert_eq!(match_source(fields, &source, "default").is_none(), positive);
    }
}
