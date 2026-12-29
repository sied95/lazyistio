//! Offline tests against a minimal API server, and live smoke tests (ignored).

use super::cluster::context_name_from;
use super::cluster::fetch;
use super::discover::discover;
use super::gateways::fetch_gateways;
use super::inbound::fetch_inbound;
use super::istioctl::{analyze_args, proxy_status_args};
use super::istiod::fetch_control_plane;
use super::namespaces::{
    INJECTION_ENABLED, Injection, LABEL_DATAPLANE_MODE, LABEL_INJECTION, injection_from_labels,
    is_ambient,
};
use super::pods::{
    highlight_missing_sidecar, pod_facts, proxy_version_from_image, watch_pods, workload_from_pod,
};
use super::proxy::http_over;
use super::resources::{fetch_authorization_policies, fetch_istio_resources};
use super::simulation::gather_simulation;
use crate::config::{Custom, Detected, ISTIO_SYSTEM, MeshProfile, Setting};
use k8s_openapi::api::core::v1::{Container, Pod, PodSpec};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::Client;
use rstest::rstest;
use std::collections::BTreeMap;
use std::time::Duration;

fn container(name: &str, image: Option<&str>) -> Container {
    Container {
        name: name.to_string(),
        image: image.map(String::from),
        ..Default::default()
    }
}

fn pod(ns: &str, name: &str, sa: &str, containers: Vec<Container>) -> Pod {
    Pod {
        metadata: ObjectMeta {
            name: Some(name.to_string()),
            namespace: Some(ns.to_string()),
            ..Default::default()
        },
        spec: Some(PodSpec {
            containers,
            service_account_name: Some(sa.to_string()),
            ..Default::default()
        }),
        ..Default::default()
    }
}

#[test]
fn owner_drops_the_replica_suffix() {
    let mut w = workload_from_pod(&pod("shop", "relay-6c9-x2z4p", "sa", vec![]));
    w.labels.clear();
    assert_eq!(w.owner(), "relay-6c9-x2z4p");
    w.labels
        .insert("rollouts-pod-template-hash".into(), "6c9".into());
    assert_eq!(w.owner(), "relay");
}

#[test]
fn workload_from_pod_with_sidecar() {
    let pod = pod(
        "default",
        "reviews-v1-7f4f6d9c8-abc12",
        "bookinfo-reviews",
        vec![
            container(
                "reviews",
                Some("docker.io/istio/examples-bookinfo-reviews-v1:1.20.0"),
            ),
            container("istio-proxy", Some("docker.io/istio/proxyv2:1.29.2")),
        ],
    );
    let w = workload_from_pod(&pod);
    assert_eq!(w.namespace, "default");
    assert_eq!(w.name, "reviews-v1-7f4f6d9c8-abc12");
    assert!(w.has_sidecar);
    assert_eq!(w.proxy_version.as_deref(), Some("1.29.2"));
    assert_eq!(w.service_account, "bookinfo-reviews");
}

#[rstest]
#[case(&["proxy", "router", "--domain"], true)]
#[case(&["proxy", "waypoint"], true)]
#[case(&["proxy", "sidecar"], false)]
#[case(&["router"], false)]
#[case(&[], false)]
fn a_gateway_is_known_by_what_its_proxy_runs(#[case] args: &[&str], #[case] expected: bool) {
    let mut proxy = container("istio-proxy", Some("docker.io/istio/proxyv2:1.29.2"));
    proxy.args = Some(args.iter().map(|a| a.to_string()).collect());
    let pod = pod("shop", "payment-gateway-6c9-x2z4p", "sa", vec![proxy]);
    assert_eq!(workload_from_pod(&pod).is_gateway, expected);
}

#[test]
fn workload_from_pod_without_sidecar() {
    let pod = pod(
        "default",
        "legacy-app-xyz",
        "legacy",
        vec![container("legacy", Some("legacy:1.0"))],
    );
    let w = workload_from_pod(&pod);
    assert!(!w.has_sidecar);
    assert_eq!(w.proxy_version, None);
    assert_eq!(w.service_account, "legacy");
}

#[test]
fn workload_from_pod_without_sa_defaults_to_default() {
    let pod = Pod {
        metadata: ObjectMeta {
            name: Some("plain".to_string()),
            namespace: Some("ns".to_string()),
            ..Default::default()
        },
        spec: Some(PodSpec {
            containers: vec![container("app", None)],
            ..Default::default()
        }),
        ..Default::default()
    };
    let w = workload_from_pod(&pod);
    assert_eq!(w.service_account, "default");
    assert!(!w.has_sidecar);
}

#[test]
fn workload_from_pod_with_native_sidecar() {
    // Istio 1.28+ injects the proxy as a native sidecar.
    let pod = Pod {
        metadata: ObjectMeta {
            name: Some("reviews-v2-abc".to_string()),
            namespace: Some("default".to_string()),
            ..Default::default()
        },
        spec: Some(PodSpec {
            containers: vec![container(
                "reviews",
                Some("docker.io/istio/examples-bookinfo-reviews-v2:1.20.0"),
            )],
            init_containers: Some(vec![Container {
                name: "istio-proxy".to_string(),
                image: Some("docker.io/istio/proxyv2:1.29.2".to_string()),
                restart_policy: Some("Always".to_string()),
                ..Default::default()
            }]),
            ..Default::default()
        }),
        ..Default::default()
    };
    let w = workload_from_pod(&pod);
    assert!(w.has_sidecar);
    assert_eq!(w.proxy_version.as_deref(), Some("1.29.2"));
}

#[test]
fn proxy_version_from_image_variants() {
    let cases: Vec<(Option<&str>, Option<&str>)> = vec![
        (None, None),
        (Some("istio/proxyv2"), None),
        (Some("docker.io/istio/proxyv2:1.29.2"), Some("1.29.2")),
        (
            Some("docker.io/istio/proxyv2:1.29.2@sha256:deadbeef"),
            Some("1.29.2"),
        ),
        (Some("gcr.io/istio-testing/proxyv2@sha256:deadbeef"), None),
    ];
    for (input, expected) in cases {
        assert_eq!(
            proxy_version_from_image(input).as_deref(),
            expected,
            "input: {input:?}"
        );
    }
}

#[test]
fn highlight_rule_only_for_injected_namespaces() {
    let injected = [
        Injection::Enabled,
        Injection::Revision("canary".to_string()),
    ];
    for inj in &injected {
        assert!(
            highlight_missing_sidecar(inj, false, false),
            "injected + no sidecar must highlight"
        );
        assert!(!highlight_missing_sidecar(inj, true, false));
    }
    assert!(!highlight_missing_sidecar(
        &Injection::Disabled,
        false,
        false
    ));
    assert!(!highlight_missing_sidecar(
        &Injection::Disabled,
        true,
        false
    ));
}

#[test]
fn highlight_rule_exempts_ambient_namespaces() {
    // ztunnel runs on the node: no sidecar is expected.
    for inj in [
        Injection::Enabled,
        Injection::Revision("canary".to_string()),
        Injection::Disabled,
    ] {
        assert!(
            !highlight_missing_sidecar(&inj, false, true),
            "ambient + no sidecar must not highlight (injection={inj:?})"
        );
    }
}

#[test]
fn ambient_detection_from_namespace_labels() {
    let ambient = BTreeMap::from([(LABEL_DATAPLANE_MODE.to_string(), "ambient".to_string())]);
    assert!(is_ambient(&ambient));

    let wrong = BTreeMap::from([(LABEL_DATAPLANE_MODE.to_string(), "sidecar".to_string())]);
    assert!(!is_ambient(&wrong));
    assert!(!is_ambient(&BTreeMap::new()));
}

#[rstest::rstest]
#[case(&[("istio.io/rev", "canary")], Injection::Revision("canary".into()))]
#[case(&[("istio.io/rev", "canary"), ("istio-injection", "enabled")], Injection::Enabled)]
#[case(&[("istio.io/rev", "canary"), ("istio-injection", "disabled")], Injection::Disabled)]
fn istio_injection_wins_over_the_revision(
    #[case] labels: &[(&str, &str)],
    #[case] expected: Injection,
) {
    let labels = labels
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let keys = MeshProfile::default().injection_label_keys;
    assert_eq!(injection_from_labels(&labels, &keys), expected);
}

#[test]
fn injection_from_labels_enabled() {
    let labels = BTreeMap::from([(LABEL_INJECTION.to_string(), INJECTION_ENABLED.to_string())]);
    assert_eq!(
        injection_from_labels(&labels, &MeshProfile::default().injection_label_keys),
        Injection::Enabled
    );
}

#[test]
fn injection_from_labels_disabled() {
    let labels = BTreeMap::from([(LABEL_INJECTION.to_string(), "disabled".to_string())]);
    assert_eq!(
        injection_from_labels(&labels, &MeshProfile::default().injection_label_keys),
        Injection::Disabled
    );
}

#[test]
fn injection_from_labels_empty() {
    assert_eq!(
        injection_from_labels(
            &BTreeMap::new(),
            &MeshProfile::default().injection_label_keys
        ),
        Injection::Disabled
    );
}

/// A minimal API server on a local port: answers each request path (with
/// its query) with what `respond` returns (`None` is a 404). Watches stay
/// open and silent.
fn fake_api(respond: fn(&str) -> Option<serde_json::Value>) -> Client {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            std::thread::spawn(move || {
                let mut stream = stream.unwrap();
                let mut request = Vec::new();
                let mut buf = [0; 1024];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf) {
                        Ok(n) if n > 0 => request.extend_from_slice(&buf[..n]),
                        _ => break,
                    }
                }
                let request = String::from_utf8_lossy(&request).to_string();
                let path = request.split(' ').nth(1).unwrap_or("");
                if path.contains("watch=") {
                    std::thread::sleep(Duration::from_secs(60));
                    return;
                }
                let (status, body) = match respond(path) {
                    Some(body) => ("200 OK", body),
                    None => (
                        "404 Not Found",
                        serde_json::json!({"kind": "Status", "apiVersion": "v1", "metadata": {},
                            "status": "Failure", "message": "not found", "reason": "NotFound", "code": 404}),
                    ),
                };
                let body = body.to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    Client::try_from(kube::Config::new(url.parse().unwrap())).unwrap()
}

fn list_with(name: &str) -> serde_json::Value {
    serde_json::json!({"apiVersion": "v1", "kind": "List", "metadata": {}, "items": [
        {"metadata": {"name": name, "namespace": "default"}, "spec": {}},
    ]})
}

/// The pods of a big namespace are tens of megabytes otherwise.
#[tokio::test]
async fn answers_are_asked_for_compressed() {
    use std::io::Read;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let request = std::thread::spawn(move || {
        let mut request = Vec::new();
        let (mut stream, _) = listener.accept().unwrap();
        while !request.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            stream.read_exact(&mut byte).unwrap();
            request.extend(byte);
        }
        String::from_utf8(request).unwrap().to_lowercase()
    });
    let client = Client::try_from(kube::Config::new(url.parse().unwrap())).unwrap();
    let _ = client.apiserver_version().await;
    let request = request.join().unwrap();
    assert!(request.contains("accept-encoding: gzip"), "{request}");
}

#[tokio::test]
async fn resources_are_read_from_the_version_the_cluster_serves() {
    // Like a real mesh: `v1` for everything but EnvoyFilter, and one kind
    // that is not installed.
    let client = fake_api(|path| {
        let (api, plural) = path.split_once("/namespaces/default/")?;
        match (api.rsplit('/').next()?, plural.split('?').next()?) {
            (_, "sidecars") => None,
            ("v1alpha3", "envoyfilters") => Some(list_with("filter")),
            ("v1", p) if p != "envoyfilters" => Some(list_with("x")),
            _ => None,
        }
    });
    let (resources, skipped) = fetch_istio_resources(client, "default").await.unwrap();
    let filter = resources.iter().find(|r| r.kind == "EnvoyFilter").unwrap();
    assert_eq!(
        filter.manifest["apiVersion"],
        "networking.istio.io/v1alpha3"
    );
    assert_eq!(resources.len(), 7);
    assert_eq!(skipped.len(), 1, "{skipped:?}");
    assert_eq!(
        (skipped[0].kind, skipped[0].absent),
        ("Sidecar", true),
        "{skipped:?}"
    );
}

#[tokio::test]
async fn pods_are_watched_per_namespace_and_shown_page_by_page() {
    let client = fake_api(|path| {
        // Anything cluster-wide would be the slow path this avoids.
        let query = path.strip_prefix("/api/v1/namespaces/shop/pods?")?;
        let page = |name: &str, next: &str| {
            serde_json::json!({"apiVersion": "v1", "kind": "PodList",
                "metadata": {"resourceVersion": "1", "continue": next},
                "items": [{"metadata": {"name": name, "namespace": "shop"}}]})
        };
        if query.contains("continue=") {
            std::thread::sleep(Duration::from_millis(700));
            Some(page("b", ""))
        } else {
            Some(page("a", "next"))
        }
    });
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let task = tokio::spawn(watch_pods(client, "shop".to_string(), move |r| {
        tx.send(r).unwrap()
    }));
    // How many partial snapshots come in between depends on timing.
    let mut seen: Vec<(String, bool)> = Vec::new();
    while !seen.last().is_some_and(|(_, complete)| *complete) {
        let snapshot = rx.recv().await.expect("a snapshot").expect("no error");
        let names: Vec<String> = snapshot.workloads.into_iter().map(|w| w.name).collect();
        seen.push((names.join(","), snapshot.complete));
    }
    task.abort();
    assert_eq!(seen[0], ("a".to_string(), false));
    assert_eq!(seen[seen.len() - 1], ("a,b".to_string(), true));
}

#[tokio::test]
async fn inbound_joins_services_virtual_services_and_gateways() {
    let client = fake_api(|path| {
        let list = |items: serde_json::Value| {
            Some(
                serde_json::json!({"apiVersion": "v1", "kind": "List", "metadata": {}, "items": items}),
            )
        };
        let vs = |name: &str, host: &str, gateways: serde_json::Value| {
            serde_json::json!({"metadata": {"name": name, "namespace": "shop"}, "spec": {
                "hosts": ["relay.example.com"], "gateways": gateways,
                "http": [{"route": [{"destination": {"host": host}}]}]}})
        };
        match path.split('?').next()? {
            "/api/v1/namespaces/shop/services" => list(serde_json::json!([
                {"metadata": {"name": "relay"}, "spec": {"selector": {"app": "relay"}}},
                {"metadata": {"name": "other"}, "spec": {"selector": {"app": "other"}}},
            ])),
            "/apis/networking.istio.io/v1/namespaces/shop/virtualservices" => {
                list(serde_json::json!([
                    vs(
                        "relay",
                        "relay",
                        serde_json::json!([
                            "mesh",
                            "edge/public",
                            "edge/gone",
                            "istio-system/cross"
                        ])
                    ),
                    vs("other", "other", serde_json::json!(["edge/public"])),
                ]))
            }
            "/apis/networking.istio.io/v1/namespaces/edge/gateways/public" => Some(
                serde_json::json!({"apiVersion": "networking.istio.io/v1", "kind": "Gateway",
                    "metadata": {"name": "public", "namespace": "edge"},
                    "spec": {"selector": {"istio": "ingress"}}}),
            ),
            "/apis/networking.istio.io/v1/namespaces/istio-system/gateways"
            | "/apis/networking.istio.io/v1/namespaces/istio-system/gateways/cross" => {
                let cross = serde_json::json!({"apiVersion": "networking.istio.io/v1", "kind": "Gateway",
                    "metadata": {"name": "cross", "namespace": "istio-system"}, "spec": {
                        "selector": {"istio": "eastwestgateway"},
                        "servers": [{"port": {"protocol": "TLS"}, "tls": {"mode": "AUTO_PASSTHROUGH"}, "hosts": ["*.local"]}]}});
                if path.contains("/cross") {
                    Some(cross)
                } else {
                    list(serde_json::json!([cross]))
                }
            }
            "/api/v1/pods" => list(serde_json::json!([])),
            _ => None,
        }
    });
    let relay = pod("shop", "relay-1", "sa", vec![]);
    let mut relay = workload_from_pod(&relay);
    relay.labels.insert("app".to_string(), "relay".to_string());
    let found = fetch_inbound(
        client,
        relay,
        vec!["shop".into(), "istio-system".into()],
        15000,
    )
    .await;
    assert_eq!(found.services, ["relay"]);
    assert_eq!(found.entries.len(), 1);
    let entry = &found.entries[0];
    assert!(entry.mesh);
    let states: Vec<(&str, &str)> = entry
        .gateways
        .iter()
        .map(|g| {
            (
                g.gateway.1.as_str(),
                g.routes.as_ref().unwrap_err().as_str(),
            )
        })
        .collect();
    assert_eq!(
        states,
        [
            ("public", "no ready pod with istio=ingress"),
            ("gone", "Gateway not found"),
            ("cross", "east-west gateway"),
        ]
    );
    assert_eq!(found.east_west.len(), 1);
    assert!(found.east_west[0].exposes("relay.shop.svc.cluster.local"));
    // The root namespace has no VirtualServices API here: said, not hidden.
    assert_eq!(found.problems.len(), 1, "{:?}", found.problems);
}

#[tokio::test]
async fn discovery_finds_an_unusual_install() {
    let client = fake_api(|path| {
        let list = |items: serde_json::Value| {
            Some(
                serde_json::json!({"apiVersion": "v1", "kind": "List", "metadata": {}, "items": items}),
            )
        };
        let istiod =
            |ns: &str, name: &str| serde_json::json!({"metadata": {"name": name, "namespace": ns}});
        match path.split('?').next()? {
            "/apis/apps/v1/namespaces/istio-system/deployments" => list(serde_json::json!([])),
            "/apis/apps/v1/deployments" => list(serde_json::json!([
                istiod("mesh", "webhook"),
                istiod("mesh", "istiod-1-29"),
                istiod("mesh", "istiod-1-28"),
            ])),
            "/api/v1/namespaces/mesh/configmaps/istio-1-28" => Some(serde_json::json!({
                "apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "istio-1-28"},
                "data": {"mesh": "enableTracing: true\nrootNamespace: mesh-root\ndefaultConfig:\n  proxyAdminPort: 15099\n"}})),
            _ => None,
        }
    });
    let (detected, namespaces) = discover(client.clone(), &Custom::default()).await.unwrap();
    assert_eq!(namespaces, None);
    let value = |d: &Detected, s: Setting| d[&s].value.clone().map(|v| v.join(","));
    assert_eq!(
        value(&detected, Setting::IstiodNamespace),
        Some("mesh".into())
    );
    assert_eq!(
        value(&detected, Setting::IstiodDeployment),
        Some("istiod-1-28".into())
    );
    assert_eq!(
        value(&detected, Setting::RootNamespace),
        Some("mesh-root".into())
    );
    assert_eq!(
        value(&detected, Setting::EnvoyAdminPort),
        Some("15099".into())
    );
    let note = detected[&Setting::IstiodDeployment].note.clone().unwrap();
    assert_eq!(note, "also found: mesh/istiod-1-29, mesh/webhook");
    // The namespaces cannot be listed here: said, not hidden.
    assert!(detected[&Setting::InjectionLabels].failed);

    // A custom deployment points to its own mesh config.
    let mut custom = Custom::default();
    custom.set(Setting::IstiodDeployment, Some(vec!["istiod-1-29".into()]));
    let (detected, _) = discover(client, &custom).await.unwrap();
    let root = &detected[&Setting::RootNamespace];
    assert_eq!((root.value.clone(), root.failed), (None, false));
    assert_eq!(
        root.note.as_deref(),
        Some("no ConfigMap istio-1-29 in mesh")
    );
}

#[tokio::test]
async fn known_namespaces_are_not_listed_again() {
    // This API server has no namespaces to give.
    let client = fake_api(|_| None);
    let labels = BTreeMap::from([("istio-injection".to_string(), "enabled".to_string())]);
    let known = Some(vec![
        ("b".to_string(), BTreeMap::new()),
        ("shop".to_string(), labels),
    ]);
    let profile = MeshProfile::default();
    let (cluster, found) = fetch(client.clone(), "x".into(), &profile, known)
        .await
        .unwrap();
    assert!(!cluster.istiod.found);
    let names: Vec<&str> = found.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names, ["shop", "b"]);
    assert!(fetch(client, "x".into(), &profile, None).await.is_err());
}

#[tokio::test]
async fn simulation_asks_only_for_the_pods_of_the_service() {
    let client = fake_api(|path| {
        let list = |items: serde_json::Value| {
            Some(
                serde_json::json!({"apiVersion": "v1", "kind": "List", "metadata": {}, "items": items}),
            )
        };
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        match path {
            "/api/v1/namespaces/shop/services/relay" => Some(serde_json::json!({
                "metadata": {"name": "relay"}, "spec": {"selector": {"app": "relay"}}})),
            "/api/v1/namespaces/shop/pods" if query.contains("app%3Drelay") => {
                list(serde_json::json!([{"metadata": {"name": "relay-1", "namespace": "shop"}}]))
            }
            "/apis/security.istio.io/v1/namespaces/shop/authorizationpolicies" => list(
                serde_json::json!([{"metadata": {"name": "p", "namespace": "shop"}, "spec": {}}]),
            ),
            _ => None,
        }
    });
    let of = |name: &str| ("shop".to_string(), name.to_string());
    let gateway = Some(("edge".to_string(), "gone".to_string()));
    let services = vec![of("relay"), of("missing")];
    let found = gather_simulation(client, services, gateway, "istio-system".into()).await;
    let relay = found.pods[&of("relay")].as_ref().unwrap();
    assert_eq!(
        relay.iter().map(|w| w.name.as_str()).collect::<Vec<_>>(),
        ["relay-1"]
    );
    assert_eq!(
        found.pods[&of("missing")],
        Err("Service shop/missing not found".to_string())
    );
    // The root namespace is not readable here: told, not hidden.
    let (policies, missing) = found.policies["shop"].as_ref().unwrap();
    assert_eq!((policies.len(), missing.is_some()), (1, true));
    assert!(found.gateway.unwrap().is_err());
    assert_eq!(found.policies.keys().collect::<Vec<_>>(), ["edge", "shop"]);
}

#[tokio::test]
async fn older_istio_without_v1_still_works() {
    let client = fake_api(|path| path.contains("/v1beta1/").then(|| list_with("old")));
    let (resources, skipped) = fetch_istio_resources(client.clone(), "default")
        .await
        .unwrap();
    assert_eq!(resources.len(), 7);
    assert_eq!(skipped.len(), 1);
    let (policies, missing) = fetch_authorization_policies(client, "default", ISTIO_SYSTEM)
        .await
        .unwrap();
    assert_eq!((policies.len(), missing), (2, None));
}

#[test]
fn istioctl_is_pinned_to_the_connected_context() {
    assert_eq!(
        analyze_args("default", Some("kind-lab"), "mesh").join(" "),
        "analyze -n default -o json --context kind-lab --istioNamespace mesh"
    );
    assert_eq!(
        proxy_status_args("default", None, ISTIO_SYSTEM).join(" "),
        "proxy-status -n default -v 1"
    );
}

#[test]
fn pod_facts_readiness() {
    use k8s_openapi::api::core::v1::{PodCondition, PodStatus};
    let with = |phase: &str, ready: &str| {
        let mut p = pod("default", "p", "sa", vec![]);
        p.status = Some(PodStatus {
            phase: Some(phase.to_string()),
            pod_ip: Some("10.0.0.1".to_string()),
            conditions: Some(vec![PodCondition {
                type_: "Ready".to_string(),
                status: ready.to_string(),
                ..Default::default()
            }]),
            ..Default::default()
        });
        pod_facts(p)
    };
    assert!(with("Running", "True").unwrap().ready);
    assert!(!with("Running", "False").unwrap().ready);
    assert_eq!(with("Succeeded", "False"), None);
}

#[test]
fn context_name_prefers_current_context_and_falls_back_to_cluster_url() {
    let config = kube::Config::new("https://10.0.0.1:6443".parse().unwrap());
    // No named context (in-cluster style): fall back to the API URL.
    assert_eq!(context_name_from(&config, None), "https://10.0.0.1:6443/");
    assert_eq!(
        context_name_from(&config, Some("kind-lazyistio-lab")),
        "kind-lazyistio-lab"
    );
}

#[tokio::test]
async fn istiod_replicas_fail_one_by_one() {
    let client = fake_api(|path| {
        let query = path.strip_prefix("/api/v1/namespaces/istio-system/pods?")?;
        assert!(query.contains("labelSelector=app%3Distiod"), "{query}");
        let pod = |name: &str, phase: &str| serde_json::json!({"metadata": {"name": name}, "status": {"phase": phase}});
        Some(
            serde_json::json!({"apiVersion": "v1", "kind": "PodList", "metadata": {},
            "items": [pod("istiod-b", "Running"), pod("istiod-a", "Pending")]}),
        )
    });
    let reading = fetch_control_plane(client, "istio-system", 15014)
        .await
        .unwrap();
    let errors: Vec<(&str, &str)> = reading
        .replicas
        .iter()
        .map(|r| (r.name.as_str(), r.metrics.as_ref().unwrap_err().as_str()))
        .collect();
    assert_eq!(errors[0], ("istiod-a", "pod is Pending"));
    // This server has no port-forward.
    assert!(
        errors[1].0 == "istiod-b" && errors[1].1.contains("port-forward to 15014"),
        "{errors:?}"
    );

    let empty = fake_api(|_| {
        Some(
            serde_json::json!({"apiVersion": "v1", "kind": "PodList", "metadata": {}, "items": []}),
        )
    });
    let error = fetch_control_plane(empty, "mesh", 15014)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("no pod labeled app=istiod in mesh"),
        "{error}"
    );
}

/// The server keeps the connection open, as a port-forward does for a while.
#[rstest]
#[case::chunked(
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
    Ok("abc")
)]
#[case::with_a_length("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc", Ok("abc"))]
#[case::an_error(
    "HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\nnope",
    Err("answered 404 Not Found")
)]
#[tokio::test]
async fn answers_end_before_the_connection(
    #[case] answer: &str,
    #[case] expected: Result<&str, &str>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (ours, mut theirs) = tokio::io::duplex(1024);
    let serve = async {
        let mut request = [0; 1024];
        let n = theirs.read(&mut request).await.unwrap();
        assert!(request[..n].starts_with(b"GET /stats HTTP/1.1"));
        theirs.write_all(answer.as_bytes()).await.unwrap();
        std::future::pending().await
    };
    let got = tokio::select! {
        got = http_over(ours, http::Method::GET, "/stats") => got,
        () = serve => unreachable!(),
        () = tokio::time::sleep(Duration::from_secs(5)) => {
            panic!("waited for the connection to close")
        }
    };
    let got = got.map(|body| String::from_utf8(body).unwrap());
    let got = got.map_err(|e| e.to_string());
    assert_eq!(got.as_deref().map_err(String::as_str), expected);
}

#[tokio::test]
async fn a_connection_that_closes_is_not_an_empty_answer() {
    let (ours, theirs) = tokio::io::duplex(1024);
    drop(theirs);
    let error = http_over(ours, http::Method::GET, "/stats")
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "no answer");
}

#[tokio::test]
async fn gateways_of_both_apis_with_their_pods() {
    let client = fake_api(|path| {
        let list = |items: serde_json::Value| {
            Some(
                serde_json::json!({"apiVersion": "v1", "kind": "List", "metadata": {}, "items": items}),
            )
        };
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let pod = |name: &str| {
            serde_json::json!({"metadata": {"name": name, "namespace": "edge"}, "status": {
            "phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]}})
        };
        match path {
            "/apis/networking.istio.io/v1/gateways" => list(serde_json::json!([
                {"metadata": {"name": "public", "namespace": "shop"}, "spec": {"selector": {"istio": "ingress"},
                    "servers": [{"port": {"number": 80, "protocol": "HTTP"}, "hosts": ["*"]}]}}])),
            "/apis/gateway.networking.k8s.io/v1/gateways" => list(serde_json::json!([
                {"metadata": {"name": "waypoint", "namespace": "shop"}, "spec": {"gatewayClassName": "istio-waypoint",
                    "listeners": [{"name": "mesh", "port": 15008, "protocol": "HBONE"}]}}])),
            "/api/v1/pods" if query.contains("istio%3Dingress") => {
                list(serde_json::json!([pod("ingress-1")]))
            }
            "/api/v1/namespaces/shop/pods" if query.contains("gateway-name%3Dwaypoint") => {
                list(serde_json::json!([]))
            }
            _ => None,
        }
    });
    let (found, problems) = fetch_gateways(client, vec!["shop".into()]).await.unwrap();
    assert_eq!(problems, Vec::<String>::new());
    let summary: Vec<_> = found
        .iter()
        .map(|g| (g.id.1.as_str(), g.ready(), g.clients()))
        .collect();
    assert_eq!(summary, [("public", 1, "outside"), ("waypoint", 0, "mesh")]);
    assert_eq!(found[1].class.as_deref(), Some("istio-waypoint"));
}
