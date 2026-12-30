//! One-line summaries of Istio resources (pure).

use serde_json::Value;

fn items(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

/// The name of the resource, or what else identifies it.
fn name_or<'a>(resource: &'a Value, other: &'a Value) -> &'a str {
    let text = |v: &'a Value| v.as_str().filter(|s| !s.is_empty());
    text(&resource["metadata"]["name"])
        .or(text(other))
        .unwrap_or("<unnamed>")
}

fn name(resource: &Value) -> &str {
    name_or(resource, &Value::Null)
}

/// The subset or, without one, the first label of the host.
fn destination(d: &Value) -> &str {
    let subset = d["subset"].as_str().filter(|s| !s.is_empty());
    let host = d["host"].as_str().map(|h| h.split('.').next().unwrap_or(h));
    subset.or(host).unwrap_or("?")
}

/// `reviews → v1 80% · v3 20%`
fn virtual_service(vs: &Value) -> String {
    let spec = &vs["spec"];
    let routes: Vec<String> = ["http", "tcp", "tls"]
        .iter()
        .flat_map(|protocol| items(&spec[*protocol]))
        .flat_map(|rule| items(&rule["route"]))
        .map(|route| {
            let to = destination(&route["destination"]);
            match route["weight"].as_u64() {
                Some(weight) => format!("{to} {weight}%"),
                None => to.to_string(),
            }
        })
        .collect();
    let name = name_or(vs, &spec["hosts"][0]);
    if routes.is_empty() {
        name.to_string()
    } else {
        format!("{name} → {}", routes.join(" · "))
    }
}

/// `reviews → v1 80% · v3 20%`, by name of the Services.
fn api_route(route: &Value) -> String {
    let rules = items(&route["spec"]["rules"]);
    let to: Vec<String> = rules
        .flat_map(|r| items(&r["backendRefs"]))
        .map(|b| {
            let name = b["name"].as_str().unwrap_or("?");
            match b["weight"].as_u64() {
                Some(weight) => format!("{name} {weight}"),
                None => name.to_string(),
            }
        })
        .collect();
    if to.is_empty() {
        name(route).to_string()
    } else {
        format!("{} → {}", name(route), to.join(" · "))
    }
}

/// `reviews  subsets v1 v2 v3`
fn destination_rule(dr: &Value) -> String {
    let name = name_or(dr, &dr["spec"]["host"]);
    let subsets: Vec<&str> = items(&dr["spec"]["subsets"])
        .filter_map(|s| s["name"].as_str())
        .collect();
    if subsets.is_empty() {
        name.to_string()
    } else {
        format!("{name}  subsets {}", subsets.join(" "))
    }
}

/// `bookinfo-gateway *:80`
fn gateway(gw: &Value) -> String {
    let server = &gw["spec"]["servers"][0];
    let host = server["hosts"][0].as_str().unwrap_or("*");
    let port = server["port"]["number"].as_u64();
    let port = port.map_or(String::new(), |p| format!(":{p}"));
    format!("{} {host}{port}", name(gw))
}

/// What the Resources panel says about a resource, starting with its name.
pub fn summarize_resource(kind: &str, resource: &Value) -> String {
    let spec = &resource["spec"];
    let name = name(resource);
    let with = |detail: Option<&str>| match detail {
        Some(detail) => format!("{name} {detail}"),
        None => name.to_string(),
    };
    match kind {
        "VirtualService" => virtual_service(resource),
        "DestinationRule" => destination_rule(resource),
        "Gateway" => gateway(resource),
        "KubernetesGateway" => {
            let listener = &spec["listeners"][0];
            let host = listener["hostname"].as_str().unwrap_or("*");
            let port = listener["port"].as_u64();
            let port = port.map_or(String::new(), |p| format!(" {host}:{p}"));
            let class = spec["gatewayClassName"].as_str().unwrap_or("?");
            format!("{name} {class}{port}")
        }
        "HTTPRoute" | "GRPCRoute" => api_route(resource),
        "RequestAuthentication" => with(spec["jwtRules"][0]["issuer"].as_str()),
        "WasmPlugin" => with(spec["url"].as_str()),
        "Telemetry" => {
            let set = ["accessLogging", "metrics", "tracing"].into_iter();
            let set: Vec<&str> = set.filter(|k| spec[*k].is_array()).collect();
            with(Some(set.join(" ").as_str()).filter(|s| !s.is_empty()))
        }
        "AuthorizationPolicy" => with(spec["action"].as_str().or(Some("ALLOW"))),
        "PeerAuthentication" => {
            let mode = spec["mtls"]["mode"].as_str().unwrap_or("UNSET");
            format!("{name} mTLS {mode}")
        }
        "EnvoyFilter" => match items(&spec["configPatches"]).count() {
            0 => name.to_string(),
            patches => format!("{name} {patches} patches"),
        },
        "ServiceEntry" => with(spec["hosts"][0].as_str()),
        "Sidecar" => with(spec["egress"][0]["hosts"][0].as_str()),
        _ => name.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn summarize_vs_two_weighted_routes() {
        let vs = json!({
            "metadata": {"name": "reviews"},
            "spec": {
                "hosts": ["reviews.bookinfo.svc.cluster.local"],
                "http": [{
                    "route": [
                        {"destination": {"host": "reviews.bookinfo.svc.cluster.local", "subset": "v1"}, "weight": 80},
                        {"destination": {"host": "reviews.bookinfo.svc.cluster.local", "subset": "v3"}, "weight": 20}
                    ]
                }]
            }
        });
        assert_eq!(
            summarize_resource("VirtualService", &vs),
            "reviews → v1 80% · v3 20%"
        );
    }

    #[test]
    fn summarize_vs_destination_without_subset_uses_short_host() {
        let vs = json!({
            "metadata": {"name": "ratings"},
            "spec": {
                "http": [{
                    "route": [
                        {"destination": {"host": "ratings.bookinfo.svc.cluster.local"}}
                    ]
                }]
            }
        });
        assert_eq!(
            summarize_resource("VirtualService", &vs),
            "ratings → ratings"
        );
    }

    #[test]
    fn summarize_vs_missing_name_falls_back_to_hosts() {
        let vs = json!({
            "spec": {"hosts": ["reviews.default.svc.cluster.local"], "http": []}
        });
        assert_eq!(
            summarize_resource("VirtualService", &vs),
            "reviews.default.svc.cluster.local"
        );
    }

    #[test]
    fn summarize_vs_no_routes_returns_name_only() {
        let vs = json!({"metadata": {"name": "reviews"}, "spec": {"hosts": ["reviews"]}});
        assert_eq!(summarize_resource("VirtualService", &vs), "reviews");
    }

    #[test]
    fn summarize_dr_three_subsets() {
        let dr = json!({
            "metadata": {"name": "reviews"},
            "spec": {
                "host": "reviews.bookinfo.svc.cluster.local",
                "subsets": [
                    {"name": "v1", "labels": {"version": "v1"}},
                    {"name": "v2", "labels": {"version": "v2"}},
                    {"name": "v3", "labels": {"version": "v3"}}
                ]
            }
        });
        assert_eq!(
            summarize_resource("DestinationRule", &dr),
            "reviews  subsets v1 v2 v3"
        );
    }

    #[test]
    fn summarize_dr_no_subsets_returns_name_only() {
        let dr = json!({"metadata": {"name": "reviews"}, "spec": {"host": "reviews"}});
        assert_eq!(summarize_resource("DestinationRule", &dr), "reviews");
    }

    #[test]
    fn summarize_envoy_filter_counts_patches() {
        let ef = json!({
            "metadata": {"name": "custom-filter"},
            "spec": {"configPatches": [{"applyTo": "NETWORK_FILTER"}, {"applyTo": "HTTP_FILTER"}]}
        });
        assert_eq!(
            summarize_resource("EnvoyFilter", &ef),
            "custom-filter 2 patches"
        );

        let ef_empty = json!({"metadata": {"name": "noop"}, "spec": {}});
        assert_eq!(summarize_resource("EnvoyFilter", &ef_empty), "noop");
    }

    #[test]
    fn summarize_service_entry_shows_first_host() {
        let se = json!({
            "metadata": {"name": "external-svc"},
            "spec": {"hosts": ["api.example.com", "api2.example.com"]}
        });
        assert_eq!(
            summarize_resource("ServiceEntry", &se),
            "external-svc api.example.com"
        );
    }

    #[test]
    fn summarize_sidecar_shows_first_egress_host() {
        let sc = json!({
            "metadata": {"name": "default"},
            "spec": {"egress": [{"hosts": ["*.bookinfo.svc.cluster.local", "istio-system/*"]}]}
        });
        assert_eq!(
            summarize_resource("Sidecar", &sc),
            "default *.bookinfo.svc.cluster.local"
        );

        let sc_none = json!({"metadata": {"name": "empty"}, "spec": {}});
        assert_eq!(summarize_resource("Sidecar", &sc_none), "empty");
    }

    #[test]
    fn summarize_the_gateway_api_and_the_rest() {
        let named = |spec: Value| json!({"metadata": {"name": "a"}, "spec": spec});
        let route = named(
            json!({"rules": [{"backendRefs": [{"name": "v1", "weight": 9}, {"name": "v2"}]}]}),
        );
        assert_eq!(summarize_resource("HTTPRoute", &route), "a → v1 9 · v2");
        let gateway = named(json!({"gatewayClassName": "istio", "listeners": [{"port": 80}]}));
        assert_eq!(
            summarize_resource("KubernetesGateway", &gateway),
            "a istio *:80"
        );
        let telemetry = named(json!({"tracing": [{}], "accessLogging": [{}]}));
        assert_eq!(
            summarize_resource("Telemetry", &telemetry),
            "a accessLogging tracing"
        );
        assert_eq!(summarize_resource("Telemetry", &named(json!({}))), "a");
    }
}
