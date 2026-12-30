//! Readable breakdown of an Istio resource (pure): what the spec says, with
//! the defaults that YAML leaves implicit spelled out.
//!
//! Fields with a dedicated rendering are listed per kind; every other field
//! goes through [`generic`], so nothing in the spec is silently left out.

use serde_json::{Map, Value};

/// A labelled value, optionally with nested nodes.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Node {
    pub label: String,
    pub value: String,
    pub children: Vec<Node>,
}

fn leaf(label: impl Into<String>, value: impl Into<String>) -> Node {
    Node {
        label: label.into(),
        value: value.into(),
        children: Vec::new(),
    }
}

fn branch(label: impl Into<String>, children: Vec<Node>) -> Node {
    Node {
        label: label.into(),
        value: String::new(),
        children,
    }
}

pub fn describe(kind: &str, manifest: &Value) -> Vec<Node> {
    let empty = Map::new();
    let spec = manifest["spec"].as_object().unwrap_or(&empty);
    let mut out = Vec::new();
    if let Some(created) = manifest["metadata"]["creationTimestamp"].as_str() {
        out.push(leaf(
            "created",
            created.replace('T', " ").replace('Z', " UTC"),
        ));
    }
    if let Some(labels) = manifest["metadata"]["labels"].as_object() {
        out.push(leaf("labels", pairs(labels)));
    }

    // Each kind returns its nodes plus the spec fields they already cover.
    let (nodes, covered): (Vec<Node>, &[&str]) = match kind {
        "VirtualService" => (
            virtual_service(spec),
            &["hosts", "gateways", "exportTo", "http", "tls", "tcp"],
        ),
        "DestinationRule" => (destination_rule(spec), &["host", "exportTo", "subsets"]),
        "Gateway" => (gateway(spec), &["selector", "servers"]),
        "ServiceEntry" => (
            service_entry(spec),
            &["hosts", "exportTo", "ports", "location", "resolution"],
        ),
        "AuthorizationPolicy" => (
            authorization_policy(spec),
            &["action", "selector", "targetRef", "targetRefs", "rules"],
        ),
        "PeerAuthentication" => (peer_authentication(spec), &["selector", "mtls"]),
        "Sidecar" | "EnvoyFilter" | "RequestAuthentication" | "Telemetry" | "WasmPlugin" => (
            vec![scope(spec)],
            &["selector", "workloadSelector", "targetRefs"],
        ),
        _ => (Vec::new(), &[]),
    };
    out.extend(nodes);
    out.extend(rest(spec, covered));
    if let Some(status) = manifest["status"].as_object().filter(|s| !s.is_empty()) {
        out.push(branch("status", rest(status, &[])));
    }
    out
}

/// YAML of a resource without the bookkeeping kubectl also hides. The flag
/// tells whether anything was removed.
pub fn to_yaml(manifest: &Value) -> Result<(String, bool), String> {
    const LAST_APPLIED: &str = "kubectl.kubernetes.io/last-applied-configuration";
    let mut clean = manifest.clone();
    let mut trimmed = false;
    if let Some(meta) = clean.get_mut("metadata").and_then(Value::as_object_mut) {
        trimmed |= meta.remove("managedFields").is_some();
        if let Some(notes) = meta.get_mut("annotations").and_then(Value::as_object_mut) {
            trimmed |= notes.remove(LAST_APPLIED).is_some();
            if notes.is_empty() {
                meta.remove("annotations");
            }
        }
    }
    serde_saphyr::to_string(&clean)
        .map(|yaml| (yaml, trimmed))
        .map_err(|e| e.to_string())
}

fn virtual_service(spec: &Map<String, Value>) -> Vec<Node> {
    let mut out = vec![
        leaf("hosts", list_or(spec.get("hosts"), "-")),
        leaf(
            "gateways",
            list_or(spec.get("gateways"), "mesh (sidecars only)"),
        ),
        export_to(spec),
    ];
    for (key, title) in [
        ("http", "HTTP routes"),
        ("tls", "TLS routes"),
        ("tcp", "TCP routes"),
    ] {
        let rules = objects(spec.get(key));
        if !rules.is_empty() {
            out.push(branch(title, rules.into_iter().map(route_rule).collect()));
        }
    }
    out
}

fn route_rule(rule: &Map<String, Value>) -> Node {
    let matches: Vec<String> = objects(rule.get("match"))
        .into_iter()
        .map(match_text)
        .collect();
    let label = if matches.is_empty() {
        "all requests".to_string()
    } else {
        matches.join("  or  ")
    };
    let destinations = objects(rule.get("route"));
    let single = destinations.len() == 1;
    let mut children: Vec<Node> = destinations
        .into_iter()
        .map(|d| {
            let weight = match d.get("weight").and_then(Value::as_u64) {
                Some(w) => format!("{w}%"),
                None if single => "100%".to_string(),
                None => "no weight".to_string(),
            };
            Node {
                label: destination(d.get("destination")),
                value: weight,
                children: rest(d, &["destination", "weight"]),
            }
        })
        .collect();
    children.extend(rest(rule, &["match", "route", "name"]));
    Node {
        label,
        value: text(rule.get("name")).unwrap_or_default(),
        children,
    }
}

/// `reviews · v1 :9080`
fn destination(d: Option<&Value>) -> String {
    let field = |key: &str| d.and_then(|d| d.get(key));
    let mut out = text(field("host")).unwrap_or_else(|| "?".to_string());
    if let Some(subset) = text(field("subset")) {
        out += &format!(" · {subset}");
    }
    if let Some(port) = text(field("port").and_then(|p| p.get("number"))) {
        out += &format!(" :{port}");
    }
    out
}

/// One `match` entry; its conditions must all hold.
fn match_text(m: &Map<String, Value>) -> String {
    let mut parts = Vec::new();
    for (key, value) in m {
        match (key.as_str(), value) {
            ("name" | "ignoreUriCase", _) => {}
            ("uri", v) => parts.push(string_match(v)),
            ("headers", Value::Object(h)) => {
                parts.extend(h.iter().map(|(k, v)| format!("{k}={}", string_match(v))));
            }
            ("withoutHeaders", Value::Object(h)) => {
                parts.extend(
                    h.iter()
                        .map(|(k, v)| format!("except {k}={}", string_match(v))),
                );
            }
            ("queryParams", Value::Object(q)) => {
                parts.extend(q.iter().map(|(k, v)| format!("?{k}={}", string_match(v))));
            }
            ("method" | "scheme" | "authority", v) => {
                parts.push(format!("{key} {}", string_match(v)));
            }
            (_, v) => parts.push(format!("{key} {}", inline(v))),
        }
    }
    if m.get("ignoreUriCase") == Some(&Value::Bool(true)) {
        parts.push("(case-insensitive)".to_string());
    }
    if parts.is_empty() {
        "all requests".to_string()
    } else {
        parts.join(" + ")
    }
}

/// Istio StringMatch: exact as is, `prefix*`, `~regex`; `{}` is presence.
fn string_match(v: &Value) -> String {
    if let Some(s) = text(v.get("exact")) {
        s
    } else if let Some(s) = text(v.get("prefix")) {
        format!("{s}*")
    } else if let Some(s) = text(v.get("regex")) {
        format!("~{s}")
    } else if v.as_object().is_some_and(Map::is_empty) {
        "(presente)".to_string()
    } else {
        inline(v)
    }
}

fn destination_rule(spec: &Map<String, Value>) -> Vec<Node> {
    let mut out = vec![
        leaf("host", list_or(spec.get("host"), "-")),
        export_to(spec),
    ];
    let subsets: Vec<Node> = objects(spec.get("subsets"))
        .into_iter()
        .map(|s| Node {
            label: text(s.get("name")).unwrap_or_else(|| "?".to_string()),
            value: s
                .get("labels")
                .and_then(Value::as_object)
                .map_or_else(|| "no labels".to_string(), pairs),
            children: rest(s, &["name", "labels"]),
        })
        .collect();
    if subsets.is_empty() {
        out.push(leaf("subsets", "none"));
    } else {
        out.push(branch("subsets", subsets));
    }
    out
}

fn gateway(spec: &Map<String, Value>) -> Vec<Node> {
    let servers = objects(spec.get("servers"))
        .into_iter()
        .map(|s| {
            let mut children = vec![leaf("hosts", list_or(s.get("hosts"), "-"))];
            children.extend(rest(s, &["port", "hosts"]));
            branch(port(s.get("port")), children)
        })
        .collect();
    vec![scope(spec), branch("servers", servers)]
}

/// `80 HTTP (http)`
fn port(p: Option<&Value>) -> String {
    let field = |key: &str| text(p.and_then(|p| p.get(key)));
    let mut out = field("number").unwrap_or_else(|| "?".to_string());
    if let Some(protocol) = field("protocol") {
        out += &format!(" {protocol}");
    }
    if let Some(name) = field("name") {
        out += &format!(" ({name})");
    }
    if let Some(target) = field("targetPort") {
        out += &format!(" → {target}");
    }
    out
}

fn service_entry(spec: &Map<String, Value>) -> Vec<Node> {
    let ports: Vec<String> = spec
        .get("ports")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|p| port(Some(p)))
        .collect();
    let ports = if ports.is_empty() {
        "-".to_string()
    } else {
        ports.join(", ")
    };
    vec![
        leaf("hosts", list_or(spec.get("hosts"), "-")),
        leaf("ports", ports),
        leaf(
            "location",
            list_or(spec.get("location"), "MESH_EXTERNAL (default)"),
        ),
        leaf(
            "resolution",
            list_or(spec.get("resolution"), "NONE (default)"),
        ),
        export_to(spec),
    ]
}

fn authorization_policy(spec: &Map<String, Value>) -> Vec<Node> {
    let action = text(spec.get("action"));
    let allow = action.as_deref().unwrap_or("ALLOW") == "ALLOW";
    let mut out = vec![
        leaf(
            "action",
            action.unwrap_or_else(|| "ALLOW (default)".to_string()),
        ),
        scope(spec),
    ];
    let rules: Vec<Node> = objects(spec.get("rules"))
        .into_iter()
        .enumerate()
        .map(|(i, r)| authorization_rule(i, r))
        .collect();
    out.push(if !rules.is_empty() {
        branch("rules (any match applies)", rules)
    } else if allow {
        leaf("rules", "none: this policy allows no requests")
    } else {
        leaf("rules", "none: this policy never applies")
    });
    out
}

fn authorization_rule(index: usize, rule: &Map<String, Value>) -> Node {
    let mut children = Vec::new();
    for (key, inner, label) in [("from", "source", "from"), ("to", "operation", "to")] {
        for entry in objects(rule.get(key)) {
            let fields = entry.get(inner).and_then(Value::as_object);
            children.push(leaf(
                label,
                fields.map_or_else(|| "-".to_string(), conditions),
            ));
        }
    }
    for when in objects(rule.get("when")) {
        children.push(leaf("when", when_text(when)));
    }
    children.extend(rest(rule, &["from", "to", "when"]));
    let value = if children.is_empty() {
        "all requests"
    } else {
        ""
    };
    Node {
        label: format!("rule {}", index + 1),
        value: value.to_string(),
        children,
    }
}

/// One `when` entry: `key = values`, `key ≠ notValues`.
pub fn when_text(when: &Map<String, Value>) -> String {
    let key = text(when.get("key")).unwrap_or_else(|| "?".to_string());
    let mut parts = Vec::new();
    if let Some(v) = when.get("values") {
        parts.push(format!("{key} = {}", inline(v)));
    }
    if let Some(v) = when.get("notValues") {
        parts.push(format!("{key} ≠ {}", inline(v)));
    }
    parts.join(" + ")
}

/// Fields that must all hold: `methods GET, POST + paths /x`.
pub fn conditions(fields: &Map<String, Value>) -> String {
    let parts: Vec<String> = fields
        .iter()
        .map(|(k, v)| format!("{k} {}", inline(v)))
        .collect();
    parts.join(" + ")
}

fn peer_authentication(spec: &Map<String, Value>) -> Vec<Node> {
    let mode = text(spec.get("mtls").and_then(|m| m.get("mode")));
    let mode = match mode.as_deref() {
        None | Some("UNSET") => "UNSET (inherited from namespace or mesh)",
        Some("STRICT") => "STRICT (mTLS only)",
        Some("PERMISSIVE") => "PERMISSIVE (mTLS and plaintext)",
        Some("DISABLE") => "DISABLE (no mTLS)",
        Some(other) => other,
    };
    vec![leaf("mTLS", mode), scope(spec)]
}

/// Which workloads the resource applies to.
fn scope(spec: &Map<String, Value>) -> Node {
    let targets: Vec<&Value> = spec
        .get("targetRefs")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .chain(spec.get("targetRef"))
        .collect();
    if !targets.is_empty() {
        let names: Vec<String> = targets
            .iter()
            .map(|t| {
                let field = |k: &str| text(t.get(k)).unwrap_or_else(|| "?".to_string());
                format!("{} {}", field("kind"), field("name"))
            })
            .collect();
        return leaf("applies to", names.join(", "));
    }
    let selector = spec
        .get("selector")
        .or_else(|| spec.get("workloadSelector"));
    // `matchLabels` (security), `labels` (Sidecar/EnvoyFilter) or the labels
    // themselves (Gateway).
    let labels = selector
        .and_then(|s| s.get("matchLabels").or_else(|| s.get("labels")).or(Some(s)))
        .and_then(Value::as_object)
        .filter(|l| !l.is_empty());
    leaf(
        "applies to",
        labels.map_or_else(|| "all workloads in scope".to_string(), pairs),
    )
}

fn export_to(spec: &Map<String, Value>) -> Node {
    leaf(
        "visible in",
        match spec.get("exportTo").map(inline).as_deref() {
            // The mesh config can change this default.
            None | Some("") => "all namespaces (default)".to_string(),
            Some("*") => "all namespaces".to_string(),
            Some(".") => "this namespace only".to_string(),
            Some(other) => other.to_string(),
        },
    )
}

/// Every field not in `covered`, rendered generically.
fn rest(fields: &Map<String, Value>, covered: &[&str]) -> Vec<Node> {
    fields
        .iter()
        .filter(|(k, _)| !covered.contains(&k.as_str()))
        .map(|(k, v)| generic(k, v))
        .collect()
}

fn generic(label: &str, v: &Value) -> Node {
    match v {
        Value::Object(o) if !o.is_empty() => branch(label, rest(o, &[])),
        Value::Array(a) if a.iter().any(|i| i.is_object() || i.is_array()) => branch(
            label,
            a.iter()
                .enumerate()
                .map(|(i, item)| generic(&(i + 1).to_string(), item))
                .collect(),
        ),
        _ => leaf(label, inline(v)),
    }
}

/// Compact one-line form: scalars as is, lists comma-separated.
pub fn inline(v: &Value) -> String {
    match v {
        Value::Array(a) => a.iter().map(inline).collect::<Vec<_>>().join(", "),
        Value::Object(o) if o.is_empty() => "{}".to_string(),
        Value::Object(o) => pairs(o),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

pub fn pairs(o: &Map<String, Value>) -> String {
    let parts: Vec<String> = o
        .iter()
        .map(|(k, v)| format!("{k}={}", inline(v)))
        .collect();
    parts.join(", ")
}

fn text(v: Option<&Value>) -> Option<String> {
    v.filter(|v| !v.is_null())
        .map(inline)
        .filter(|s| !s.is_empty())
}

fn list_or(v: Option<&Value>, default: &str) -> String {
    text(v).unwrap_or_else(|| default.to_string())
}

pub fn objects(v: Option<&Value>) -> Vec<&Map<String, Value>> {
    v.and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_object)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;
    use serde_json::json;

    /// `label: value` lines, indented by depth.
    fn outline(kind: &str, spec: Value) -> String {
        fn walk(nodes: &[Node], depth: usize, out: &mut String) {
            for n in nodes {
                *out += &format!("{}{}: {}\n", "  ".repeat(depth), n.label, n.value);
                walk(&n.children, depth + 1, out);
            }
        }
        let mut out = String::new();
        walk(&describe(kind, &json!({"spec": spec})), 0, &mut out);
        out
    }

    #[test]
    fn virtual_service_routes_and_defaults() {
        let out = outline(
            "VirtualService",
            json!({"hosts": ["reviews"], "http": [
                {"match": [{"headers": {"end-user": {"exact": "jason"}}, "uri": {"prefix": "/r"}},
                           {"method": {"exact": "POST"}}],
                 "route": [{"destination": {"host": "reviews", "subset": "v2"}}]},
                {"timeout": "2s", "retries": {"attempts": 3},
                 "route": [{"destination": {"host": "reviews", "subset": "v1"}, "weight": 80},
                           {"destination": {"host": "reviews", "port": {"number": 9080}}, "weight": 20}]},
            ]}),
        );
        assert_eq!(
            out,
            "hosts: reviews\n\
             gateways: mesh (sidecars only)\n\
             visible in: all namespaces (default)\n\
             HTTP routes: \n\
             \x20 end-user=jason + /r*  or  method POST: \n\
             \x20   reviews · v2: 100%\n\
             \x20 all requests: \n\
             \x20   reviews · v1: 80%\n\
             \x20   reviews :9080: 20%\n\
             \x20   retries: \n\
             \x20     attempts: 3\n\
             \x20   timeout: 2s\n"
        );
    }

    #[test]
    fn authorization_policy_rules() {
        let out = outline(
            "AuthorizationPolicy",
            json!({"selector": {"matchLabels": {"app": "ratings"}}, "rules": [
                {"from": [{"source": {"principals": ["a"]}}, {"source": {"namespaces": ["b"]}}],
                 "to": [{"operation": {"methods": ["GET"], "notPaths": ["/admin*"]}}],
                 "when": [{"key": "request.headers[x]", "values": ["1"]}]},
                {},
            ]}),
        );
        for expected in [
            "action: ALLOW (default)",
            "applies to: app=ratings",
            "    from: principals a\n    from: namespaces b\n",
            "    to: methods GET + notPaths /admin*",
            "    when: request.headers[x] = 1",
            "  rule 2: all requests",
        ] {
            assert!(out.contains(expected), "missing {expected:?} in:\n{out}");
        }
    }

    #[rstest]
    #[case(json!({}), "allows no requests")]
    #[case(json!({"action": "DENY"}), "never applies")]
    fn authorization_policy_without_rules(#[case] spec: Value, #[case] expected: &str) {
        assert!(outline("AuthorizationPolicy", spec).contains(expected));
    }

    /// Every scalar of the spec must show up, whatever the kind.
    #[rstest]
    #[case("VirtualService", json!({"hosts": ["h0"], "gateways": ["g0"], "exportTo": ["ns0"],
        "http": [{"name": "n0", "match": [{"port": 81, "sourceLabels": {"k0": "s0"}}],
                  "fault": {"abort": {"httpStatus": 555}}, "redirect": {"uri": "u0"},
                  "route": [{"destination": {"host": "d0"}, "headers": {"request": {"add": {"x0": "y0"}}}}]}],
        "tcp": [{"route": [{"destination": {"host": "t0"}}]}]}))]
    #[case("DestinationRule", json!({"host": "h0", "trafficPolicy": {"tls": {"mode": "m0"}},
        "subsets": [{"name": "s0", "labels": {"l0": "v0"}, "trafficPolicy": {"loadBalancer": {"simple": "lb0"}}}]}))]
    #[case("Gateway", json!({"selector": {"istio": "i0"}, "servers": [
        {"port": {"number": 443, "protocol": "p0", "name": "n0"}, "hosts": ["h0"], "tls": {"credentialName": "c0"}}]}))]
    #[case("ServiceEntry", json!({"hosts": ["h0"], "ports": [{"number": 444, "protocol": "p0", "targetPort": 445}],
        "location": "l0", "resolution": "r0", "endpoints": [{"address": "a0"}]}))]
    #[case("AuthorizationPolicy", json!({"action": "CUSTOM", "provider": {"name": "p0"}, "targetRefs": [{"kind": "k0", "name": "n0"}],
        "rules": [{"when": [{"key": "w0", "notValues": ["nv0"]}]}]}))]
    #[case("PeerAuthentication", json!({"mtls": {"mode": "m0"}, "portLevelMtls": {"8080": {"mode": "m1"}}}))]
    #[case("Sidecar", json!({"workloadSelector": {"labels": {"l0": "v0"}}, "egress": [{"hosts": ["h0", "h1"]}]}))]
    #[case("EnvoyFilter", json!({"priority": 7, "configPatches": [{"patch": {"value": {"deep": [[1, 2]]}}}]}))]
    #[case("Unknown", json!({"a": {"b": [{"c": "c0"}]}}))]
    fn no_field_is_dropped(#[case] kind: &str, #[case] spec: Value) {
        fn scalars(v: &Value, out: &mut Vec<String>) {
            match v {
                Value::Object(o) => o.values().for_each(|v| scalars(v, out)),
                Value::Array(a) => a.iter().for_each(|v| scalars(v, out)),
                v => out.push(inline(v)),
            }
        }
        let mut expected = Vec::new();
        scalars(&spec, &mut expected);
        let out = outline(kind, spec);
        for scalar in expected {
            assert!(out.contains(&scalar), "{scalar:?} missing in:\n{out}");
        }
    }

    #[test]
    fn yaml_round_trips_and_hides_bookkeeping() {
        let mut manifest = json!({
            "apiVersion": "networking.istio.io/v1", "kind": "Gateway",
            "metadata": {"name": "g", "labels": {"version": "1.20", "on": "yes"}},
            "spec": {"hosts": ["*", "~regex", "*.example.com", "a: b", "", "null", "0x1F", "# x"],
                     "n": 80, "f": 0.5, "b": true, "empty": {}, "none": [],
                     "code": "function f()\n  return 1\nend\n", "long": "word ".repeat(40)},
        });
        let (yaml, trimmed) = to_yaml(&manifest).unwrap();
        assert!(!trimmed);
        let back: Value = serde_saphyr::from_str(&yaml).unwrap();
        assert_eq!(back, manifest, "{yaml}");

        manifest["metadata"]["managedFields"] = json!([{"manager": "kubectl"}]);
        manifest["metadata"]["annotations"] =
            json!({"kubectl.kubernetes.io/last-applied-configuration": "{}"});
        assert_eq!(to_yaml(&manifest).unwrap(), (yaml, true));
    }
}
