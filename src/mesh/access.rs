//! Who can call a workload (pure): the AuthorizationPolicies on it, read from
//! the side of the callers. It starts from what the policies name, not from
//! the pods at hand: a caller can be in another namespace or cluster.

use super::authz::{self, AuthzPolicy, Peer};
use super::describe::{conditions, inline, objects, when_text};
use serde_json::{Map, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Deny,
    /// An external authorizer decides (CUSTOM).
    Ask,
    Allow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Caller {
    Anyone,
    /// Any workload with an identity in the mesh.
    AnyIdentity,
    Namespace(String),
    Workload {
        namespace: String,
        account: String,
    },
    /// Something else, such as a pattern or an IP range.
    Other,
}

/// Why an ALLOW row lets nobody in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Blocked {
    /// The rule asks for an identity, and without mTLS there is none.
    NoIdentity,
    /// By this DENY policy, which always wins.
    By(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub effect: Effect,
    pub caller: Caller,
    /// Not all of them: the rule asks for more, such as an IP or a JWT.
    pub narrowed: bool,
    /// The caller in a few words.
    pub from: String,
    /// The same as the policy has it.
    pub source: String,
    /// What the request must be; `None` for any.
    pub what: Option<String>,
    /// `(namespace/name, rule)`; `None` for what happens when no rule matches.
    pub rule: Option<(String, usize)>,
    pub blocked: Option<Blocked>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Report {
    /// In the order Istio decides: DENY, CUSTOM, ALLOW, and what is left.
    pub rows: Vec<Row>,
    /// ALLOW policies on the workload.
    pub allow: Vec<String>,
    /// Policies that only log.
    pub audit: Vec<String>,
    /// Policies attached to gateways or waypoints, not considered here.
    pub attached: usize,
}

/// `identity`: whether the workload takes mTLS, without which callers have no
/// identity. `root` is the namespace whose policies apply everywhere.
pub fn who_can_call(policies: &[AuthzPolicy], target: &Peer, root: &str, identity: bool) -> Report {
    let covering: Vec<_> = policies.iter().filter(|p| p.covers(target, root)).collect();
    Report {
        attached: policies.iter().filter(|p| p.is_attached()).count(),
        ..callers_of(&covering, target.in_mesh, identity)
    }
}

/// The same, by policies known to apply to the workload. `enforced`: whether
/// it is in the mesh.
pub(super) fn callers_of(policies: &[&AuthzPolicy], enforced: bool, identity: bool) -> Report {
    let mut out = Report::default();
    for p in policies {
        let id = format!("{}/{}", p.namespace, p.name);
        let effect = match p.action() {
            _ if p.only_logs() => {
                out.audit.push(id);
                continue;
            }
            "ALLOW" => {
                out.allow.push(id.clone());
                Effect::Allow
            }
            "DENY" => Effect::Deny,
            _ => Effect::Ask,
        };
        for (i, rule) in objects(p.spec.get("rules")).into_iter().enumerate() {
            let what = request(rule);
            for (caller, from, source, needs_identity, narrowed) in callers(rule, &p.namespace) {
                out.rows.push(Row {
                    effect,
                    caller,
                    narrowed,
                    from,
                    source,
                    what: what.clone(),
                    rule: Some((id.clone(), i + 1)),
                    blocked: (needs_identity && !identity).then_some(Blocked::NoIdentity),
                });
            }
        }
    }
    let denied: Vec<Option<String>> = out
        .rows
        .iter()
        .map(|row| denied_by(row, &out.rows, policies, enforced))
        .collect();
    for (row, by) in out.rows.iter_mut().zip(denied) {
        row.blocked = row.blocked.take().or(by.map(Blocked::By));
    }
    out.rows.sort_by_key(|r| r.effect as u8);

    let everyone = |r: &Row| r.caller == Caller::Anyone && r.what.is_none();
    if !out
        .rows
        .iter()
        .any(|r| everyone(r) && r.effect != Effect::Ask)
    {
        out.rows.push(Row {
            effect: if out.allow.is_empty() {
                Effect::Allow
            } else {
                Effect::Deny
            },
            caller: Caller::Anyone,
            narrowed: false,
            from: if out.rows.is_empty() {
                "anyone"
            } else {
                "anyone else"
            }
            .to_string(),
            source: String::new(),
            what: None,
            rule: None,
            blocked: None,
        });
    }
    out
}

/// The DENY policy that refuses whatever this ALLOW row lets in, if one does
/// for sure.
fn denied_by(row: &Row, rows: &[Row], policies: &[&AuthzPolicy], enforced: bool) -> Option<String> {
    if row.effect != Effect::Allow {
        return None;
    }
    if let Caller::Workload { namespace, account } = &row.caller {
        if !enforced {
            return None;
        }
        let source = Peer {
            namespace: namespace.clone(),
            service_account: account.clone(),
            in_mesh: true,
            ..Default::default()
        };
        let denies = authz::access_by(policies, &source).denies;
        return denies
            .into_iter()
            .find(|m| m.conditions.is_none())
            .map(|m| m.policy);
    }
    let covers = |deny: &Row| match &deny.caller {
        Caller::Anyone => true,
        Caller::AnyIdentity => matches!(row.caller, Caller::AnyIdentity | Caller::Namespace(_)),
        Caller::Other => false,
        same => *same == row.caller,
    };
    rows.iter()
        .find(|r| {
            r.effect == Effect::Deny
                && r.what.is_none()
                && !r.narrowed
                && r.blocked.is_none()
                && covers(r)
        })
        .and_then(|r| r.rule.as_ref().map(|(id, _)| id.clone()))
}

/// `(caller, in a few words, as in the policy, whether it takes an identity,
/// narrowed)` of everyone a rule is about.
fn callers(
    rule: &Map<String, Value>,
    policy_ns: &str,
) -> Vec<(Caller, String, String, bool, bool)> {
    let anyone = || {
        (
            Caller::Anyone,
            "anyone".to_string(),
            "no \"from\" in the rule".to_string(),
            false,
            false,
        )
    };
    let from = objects(rule.get("from"));
    if from.is_empty() {
        return vec![anyone()];
    }
    let mut out = Vec::new();
    for entry in from {
        // An empty list is the same as none.
        let mut fields: Map<String, Value> = entry
            .get("source")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        fields.retain(|_, v| v.as_array().is_some_and(|a| !a.is_empty()));
        if fields.is_empty() {
            out.push(anyone());
            continue;
        }
        let source = conditions(&fields);
        // One row for each name; the other fields narrow all of them.
        let names = ["principals", "serviceAccounts", "namespaces"]
            .into_iter()
            .find_map(|key| Some((key, fields.remove(key)?)));
        let rest: Vec<String> = fields.iter().map(|(k, v)| source_text(k, v)).collect();
        let needs_identity = names.is_some()
            || [
                "principals",
                "serviceAccounts",
                "namespaces",
                "trustDomains",
            ]
            .iter()
            .any(|k| fields.contains_key(*k));
        let Some((key, values)) = names else {
            let all_negative = fields.keys().all(|k| k.starts_with("not"));
            let text = if all_negative {
                format!("anyone, {}", rest.join(", "))
            } else {
                rest.join(", ")
            };
            out.push((Caller::Other, text, source, needs_identity, false));
            continue;
        };
        for value in values
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            let (caller, mut text) = named(key, value, policy_ns);
            for r in &rest {
                text += &format!(", {r}");
            }
            out.push((
                caller,
                text,
                source.clone(),
                needs_identity,
                !rest.is_empty(),
            ));
        }
    }
    out
}

/// A name in a policy: a principal, a service account or a namespace.
fn named(key: &str, value: &str, policy_ns: &str) -> (Caller, String) {
    let exact = |s: &str| !s.is_empty() && !s.contains('*');
    let workload = |namespace: &str, account: &str| {
        let caller = Caller::Workload {
            namespace: namespace.to_string(),
            account: account.to_string(),
        };
        (caller, format!("{namespace}/{account}"))
    };
    let namespace = |ns: &str| (Caller::Namespace(ns.to_string()), format!("namespace {ns}"));
    match key {
        _ if value == "*" => (Caller::AnyIdentity, "any workload of the mesh".to_string()),
        "namespaces" if exact(value) => namespace(value),
        "namespaces" => (Caller::Other, format!("namespaces {value}")),
        "serviceAccounts" => match value.split_once('/') {
            Some((ns, account)) => workload(ns, account),
            None => workload(policy_ns, value),
        },
        _ => {
            // <trust domain>/ns/<namespace>/sa/<service account>
            let rest = value.split_once("/ns/").map(|(_, rest)| rest);
            match rest.map(|r| {
                r.split_once("/sa/")
                    .or_else(|| r.strip_suffix("/*").map(|ns| (ns, "*")))
            }) {
                Some(Some((ns, "*"))) if exact(ns) => namespace(ns),
                Some(Some((ns, account))) if exact(ns) && exact(account) => workload(ns, account),
                _ => (Caller::Other, value.to_string()),
            }
        }
    }
}

/// The fields of `source` that do not name a caller.
fn source_text(key: &str, value: &Value) -> String {
    let short = |key: &str| {
        let names = value
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str);
        names
            .map(|v| named(key, v, "").1.trim_start_matches('/').to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    match key {
        "notPrincipals" => format!("except {}", short("principals")),
        "notServiceAccounts" => format!("except {}", short("serviceAccounts")),
        "notNamespaces" => format!("except {}", short("namespaces")),
        "namespaces" | "serviceAccounts" => format!("only {}", short(key)),
        "trustDomains" => format!("trust domain {}", inline(value)),
        "notTrustDomains" => format!("except trust domain {}", inline(value)),
        "ipBlocks" => format!("IP {}", inline(value)),
        "notIpBlocks" => format!("except IP {}", inline(value)),
        "remoteIpBlocks" => format!("client IP {}", inline(value)),
        "notRemoteIpBlocks" => format!("except client IP {}", inline(value)),
        "requestPrincipals" => format!("JWT {}", inline(value)),
        "notRequestPrincipals" => format!("except JWT {}", inline(value)),
        _ => format!("{key} {}", inline(value)),
    }
}

/// What a rule asks of the request; `None` for nothing.
fn request(rule: &Map<String, Value>) -> Option<String> {
    let mut parts = Vec::new();
    let to: Vec<String> = objects(rule.get("to"))
        .iter()
        .map(|t| {
            t.get("operation")
                .and_then(Value::as_object)
                .map_or_else(String::new, operation)
        })
        .collect();
    // An alternative without conditions takes any request.
    if !to.is_empty() && to.iter().all(|t| !t.is_empty()) {
        parts.push(to.join(" or "));
    }
    parts.extend(objects(rule.get("when")).into_iter().map(when_text));
    (!parts.is_empty()).then(|| parts.join(" and "))
}

fn operation(fields: &Map<String, Value>) -> String {
    // The usual order: GET example.com:80 /path.
    const ORDER: [(&str, &str); 8] = [
        ("methods", ""),
        ("notMethods", "not "),
        ("hosts", "host "),
        ("notHosts", "not host "),
        ("ports", "port "),
        ("notPorts", "not port "),
        ("paths", ""),
        ("notPaths", "not "),
    ];
    let shown = ORDER.iter().filter_map(|(key, label)| {
        let value = fields
            .get(*key)
            .filter(|v| v.as_array().is_some_and(|a| !a.is_empty()))?;
        Some(format!("{label}{}", inline(value)))
    });
    shown.collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;
    use serde_json::json;

    fn policy(name: &str, spec: Value) -> AuthzPolicy {
        AuthzPolicy::from_manifest(
            &json!({"metadata": {"namespace": "shop", "name": name}, "spec": spec}),
        )
    }

    fn report(policies: &[AuthzPolicy], identity: bool) -> Report {
        let target = Peer {
            namespace: "shop".into(),
            in_mesh: true,
            ..Default::default()
        };
        who_can_call(policies, &target, "istio-system", identity)
    }

    /// `effect from | what | blocked` of each row.
    fn rows(policies: &[AuthzPolicy]) -> Vec<String> {
        let line = |r: &Row| {
            let blocked = match &r.blocked {
                None => "",
                Some(Blocked::NoIdentity) => " | no identity",
                Some(Blocked::By(_)) => " | denied",
            };
            format!(
                "{:?} {} | {}{blocked}",
                r.effect,
                r.from,
                r.what.as_deref().unwrap_or("any")
            )
        };
        report(policies, true).rows.iter().map(line).collect()
    }

    #[rstest]
    #[case(json!({}), &["Deny anyone | any"])]
    #[case(json!({"rules": [{}]}), &["Allow anyone | any"])]
    #[case(json!({"action": "DENY", "rules": [{}]}), &["Deny anyone | any"])]
    #[case(json!({"action": "DENY"}), &["Allow anyone | any"])]
    #[case(json!({"action": "AUDIT", "rules": [{}]}), &["Allow anyone | any"])]
    #[case(json!({"action": "CUSTOM", "rules": [{}]}), &["Ask anyone | any", "Allow anyone else | any"])]
    // One row for each name.
    #[case(json!({"rules": [{
        "from": [{"source": {"principals": ["cluster.local/ns/web/sa/front", "*/ns/ops/sa/cron"]}}, {"source": {"namespaces": ["qa", "dev-*"]}}],
        "to": [{"operation": {"paths": ["/a", "/b*"], "methods": ["GET"]}}]}]}),
      &["Allow web/front | GET /a, /b*", "Allow ops/cron | GET /a, /b*", "Allow namespace qa | GET /a, /b*",
        "Allow namespaces dev-* | GET /a, /b*", "Deny anyone else | any"])]
    #[case(json!({"rules": [{"to": [{"operation": {"ports": ["80"]}}, {"operation": {"hosts": ["a.b"], "notMethods": ["PUT"]}}],
        "when": [{"key": "request.headers[x]", "values": ["1"]}]}]}),
      &["Allow anyone | port 80 or not PUT host a.b and request.headers[x] = 1", "Deny anyone else | any"])]
    // An alternative without conditions makes the others moot.
    #[case(json!({"rules": [{"to": [{"operation": {"ports": ["80"]}}, {"operation": {}}]}]}), &["Allow anyone | any"])]
    fn a_policy(#[case] spec: Value, #[case] expected: &[&str]) {
        assert_eq!(rows(&[policy("p", spec)]), expected);
    }

    #[rstest]
    #[case(json!({"principals": ["*"]}), "any workload of the mesh", Caller::AnyIdentity)]
    #[case(json!({"principals": ["td/ns/web/*"]}), "namespace web", Caller::Namespace("web".into()))]
    #[case(json!({"principals": ["td/ns/web/sa/*"]}), "namespace web", Caller::Namespace("web".into()))]
    #[case(json!({"principals": ["*/sa/front"]}), "*/sa/front", Caller::Other)]
    #[case(json!({"serviceAccounts": ["front"]}), "shop/front", Caller::Workload { namespace: "shop".into(), account: "front".into() })]
    #[case(json!({"serviceAccounts": ["web/front"]}), "web/front", Caller::Workload { namespace: "web".into(), account: "front".into() })]
    #[case(json!({"notPrincipals": ["td/ns/web/sa/front"]}), "anyone, except web/front", Caller::Other)]
    #[case(json!({"notNamespaces": ["web"]}), "anyone, except namespace web", Caller::Other)]
    #[case(json!({"ipBlocks": ["10.0.0.0/8"]}), "IP 10.0.0.0/8", Caller::Other)]
    #[case(json!({"namespaces": ["web"], "requestPrincipals": ["*"]}), "namespace web, JWT *", Caller::Namespace("web".into()))]
    #[case(json!({"principals": []}), "anyone", Caller::Anyone)]
    fn callers_are_named(#[case] source: Value, #[case] text: &str, #[case] caller: Caller) {
        let row = &report(
            &[policy(
                "p",
                json!({"rules": [{"from": [{"source": source}]}]}),
            )],
            true,
        )
        .rows[0];
        assert_eq!((row.from.as_str(), &row.caller), (text, &caller));
    }

    #[test]
    fn deny_wins() {
        let from = |action: &str, source: Value| {
            policy(
                action,
                json!({"action": action, "rules": [{"from": [{"source": source}]}]}),
            )
        };
        let front = json!({"principals": ["td/ns/web/sa/front"]});
        // By name, by its namespace, or for not being an exception.
        for deny in [
            front.clone(),
            json!({"namespaces": ["web"]}),
            json!({"notNamespaces": ["ops"]}),
        ] {
            let got = rows(&[from("ALLOW", front.clone()), from("DENY", deny)]);
            assert_eq!(got[1], "Allow web/front | any | denied");
        }
        assert_eq!(
            rows(&[
                from("ALLOW", front.clone()),
                from("DENY", json!({"namespaces": ["ops"]}))
            ])[1],
            "Allow web/front | any"
        );
        let web = json!({"namespaces": ["web"]});
        assert_eq!(
            rows(&[from("ALLOW", web.clone()), from("DENY", web.clone())])[1],
            "Allow namespace web | any | denied"
        );
        // Part of a namespace is not all of it.
        assert_eq!(
            rows(&[from("ALLOW", web), from("DENY", front.clone())])[1],
            "Allow namespace web | any"
        );
        let some = json!({"namespaces": ["web"], "ipBlocks": ["10.0.0.1"]});
        assert_eq!(
            rows(&[
                from("ALLOW", json!({"namespaces": ["web"]})),
                from("DENY", some)
            ])[1],
            "Allow namespace web | any"
        );
        // Some requests are not all of them.
        let puts = policy(
            "puts",
            json!({"action": "DENY", "rules": [{"to": [{"operation": {"methods": ["PUT"]}}]}]}),
        );
        assert_eq!(
            rows(&[from("ALLOW", front), puts]),
            [
                "Deny anyone | PUT",
                "Allow web/front | any",
                "Deny anyone else | any"
            ]
        );
    }

    #[test]
    fn without_mtls_names_match_nobody() {
        let spec = json!({"rules": [{"from": [{"source": {"namespaces": ["web"]}}, {"source": {"ipBlocks": ["10.0.0.1"]}}]}]});
        let rows = report(&[policy("p", spec)], false).rows;
        assert_eq!(rows[0].blocked, Some(Blocked::NoIdentity));
        assert_eq!(rows[1].blocked, None);
    }

    #[test]
    fn a_dry_run_only_logs() {
        let web = json!({"rules": [{"from": [{"source": {"principals": ["cluster.local/ns/web/sa/front"]}}]}]});
        let mut deny = policy("dry", json!({"action": "DENY", "rules": [{}]}));
        deny.dry_run = true;
        let r = report(&[policy("p", web), deny], true);
        assert_eq!(r.audit, ["shop/dry"]);
        assert_eq!(r.rows[0].effect, Effect::Allow);
        assert_eq!(r.rows[0].blocked, None);
    }

    #[test]
    fn policies_that_do_not_count_are_told() {
        let attached = policy(
            "w",
            json!({"targetRefs": [{"kind": "Gateway", "name": "waypoint"}], "rules": [{}]}),
        );
        let other = policy("o", json!({"selector": {"matchLabels": {"app": "x"}}}));
        let audit = policy("a", json!({"action": "AUDIT", "rules": [{}]}));
        let r = report(&[attached, other, audit], true);
        assert_eq!((r.attached, r.audit.len(), r.allow.len()), (1, 1, 0));
        assert_eq!(r.rows.len(), 1);
    }
}
