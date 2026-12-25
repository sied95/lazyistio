//! Offline tests against a minimal API server, and live smoke tests (ignored).

use super::cluster::context_name_from;
use super::cluster::fetch;
use super::discover::discover;
use super::gateways::fetch_gateways;
use super::inbound::fetch_inbound;
use super::istioctl::{analyze_args, fetch_analyze, fetch_proxy_status, proxy_status_args};
use super::istiod::fetch_control_plane;
use super::namespaces::{
    INJECTION_ENABLED, Injection, LABEL_DATAPLANE_MODE, LABEL_INJECTION, injection_from_labels,
    is_ambient,
};
use super::pods::{
    highlight_missing_sidecar, pod_facts, proxy_version_from_image, watch_pods, workload_from_pod,
};
use super::proxy::{fetch_config_dump, fetch_recent_logs, parse_response};
use super::resources::{fetch_authorization_policies, fetch_istio_resources};
use super::simulation::gather_simulation;
use crate::config::{Custom, Detected, ISTIO_SYSTEM, MeshProfile, Setting};
use k8s_openapi::api::core::v1::{Container, Pod, PodSpec};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::Client;
use kube::api::{Api, ListParams};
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
    let found = fetch_inbound(client, relay, vec!["shop".into(), "istio-system".into()]).await;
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
                "data": {"mesh": "enableTracing: true\nrootNamespace: mesh-root\n"}})),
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
#[ignore = "requires live cluster: kind-lazyistio-lab"]
async fn live_pod_watch_smoke() {
    use tokio::sync::mpsc;

    let kubeconfig = kube::config::Kubeconfig::read().expect("kubeconfig");
    assert!(
        kubeconfig
            .contexts
            .iter()
            .any(|c| c.name == "kind-lazyistio-lab"),
        "context `kind-lazyistio-lab` not found in kubeconfig"
    );
    let options = kube::config::KubeConfigOptions {
        context: Some("kind-lazyistio-lab".to_string()),
        ..Default::default()
    };
    let config = kube::Config::from_custom_kubeconfig(kubeconfig, &options)
        .await
        .expect("cluster config");
    let client = kube::Client::try_from(config).expect("client");

    let (tx, mut rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(watch_pods(client, "default".to_string(), move |result| {
        let _ = tx.send(result);
    }));

    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let mut found = false;
    while std::time::Instant::now() < deadline {
        while let Ok(Ok(snapshot)) = rx.try_recv() {
            if snapshot
                .workloads
                .iter()
                .any(|w| w.namespace == "default" && w.has_sidecar)
            {
                found = true;
            }
        }
        if found {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    task.abort();
    assert!(
        found,
        "expected a sidecar'd bookinfo pod in `default` within 30s"
    );
}

#[tokio::test]
#[ignore = "requires live cluster: kind-lazyistio-lab"]
async fn live_resources_smoke() {
    let client = kube::Client::try_default().await.expect("client");
    let (resources, _) = fetch_istio_resources(client, "default")
        .await
        .expect("fetch");
    for r in &resources {
        println!("{:20} {:25} => {}", r.kind, r.name, r.summary);
    }
    let kinds: Vec<&str> = resources.iter().map(|r| r.kind.as_str()).collect();
    for expected in [
        "VirtualService",
        "DestinationRule",
        "Gateway",
        "AuthorizationPolicy",
        "PeerAuthentication",
    ] {
        assert!(
            kinds.contains(&expected),
            "missing kind {expected}: {kinds:?}"
        );
    }
    let reviews = resources
        .iter()
        .find(|r| r.kind == "VirtualService" && r.name == "reviews")
        .expect("reviews VS");
    assert!(
        reviews.summary.contains("v1 80%"),
        "unexpected reviews summary: {}",
        reviews.summary
    );
}

#[tokio::test]
#[ignore = "requires live cluster: kind-lazyistio-lab"]
async fn live_config_dump_smoke() {
    let client = kube::Client::try_default().await.expect("client");
    let pods: Api<Pod> = Api::namespaced(client.clone(), "default");
    let list = pods.list(&ListParams::default()).await.expect("list pods");
    let Some(pod) = list.items.into_iter().find(|p| {
        p.metadata
            .name
            .as_deref()
            .map(|n| n.starts_with("productpage"))
            .unwrap_or(false)
    }) else {
        panic!("no productpage pod in default");
    };
    let name = pod.metadata.name.clone().unwrap();
    let dump = fetch_config_dump(client, "default", &name)
        .await
        .expect("config_dump");
    println!(
        "config_dump top-level keys: {:?}",
        dump.as_object().map(|o| o.keys().collect::<Vec<_>>())
    );
    let routes = crate::mesh::envoy::route_rows(&dump);
    println!("routes: {}", routes.len());
    for r in routes.iter().take(8) {
        println!("  {:44} {}", r.vhost, r.route.match_);
    }
    assert!(!routes.is_empty(), "expected the routes of the application");
    let clusters = crate::mesh::envoy::parse_clusters(&dump);
    println!("clusters: {}", clusters.len());
    for c in clusters.iter().take(5) {
        println!("  cluster {} kind={} lb={}", c.name, c.kind, c.lb_policy);
    }
    let endpoints = crate::mesh::envoy::parse_endpoints(&dump);
    println!("endpoints: {}", endpoints.len());
    for e in endpoints.iter().take(6) {
        println!("  ep {} {}:{} {}", e.cluster, e.address, e.port, e.health);
    }
    assert!(!clusters.is_empty(), "expected clusters in config_dump");
    assert!(!endpoints.is_empty(), "expected endpoints in config_dump");
}

#[tokio::test]
#[ignore = "requires live cluster: kind-lazyistio-lab"]
async fn live_analyze_smoke() {
    let messages = fetch_analyze(&analyze_args("default", None, ISTIO_SYSTEM))
        .await
        .expect("analyze");
    for m in &messages {
        println!(
            "  [{:?}] {} {}: {}",
            m.severity,
            m.code,
            m.resource.as_deref().unwrap_or("-"),
            m.message
        );
    }
    println!("analyze messages: {}", messages.len());
}

#[tokio::test]
#[ignore = "requires live cluster: kind-lazyistio-lab"]
async fn live_logs_smoke() {
    let client = kube::Client::try_default().await.expect("client");
    let pods: Api<Pod> = Api::namespaced(client.clone(), "default");
    let list = pods.list(&ListParams::default()).await.expect("list pods");
    let Some(pod) = list.items.into_iter().find(|p| {
        p.metadata
            .name
            .as_deref()
            .map(|n| n.starts_with("productpage"))
            .unwrap_or(false)
    }) else {
        panic!("no productpage pod");
    };
    let name = pod.metadata.name.clone().unwrap();
    let logs = fetch_recent_logs(client, "default", &name, 20)
        .await
        .expect("logs");
    println!("log lines: {}", logs.lines().count());
    for line in logs.lines().take(3) {
        println!("  {line}");
    }
    assert!(!logs.is_empty(), "expected istio-proxy logs");
}

#[tokio::test]
#[ignore = "requires live cluster: kind-lazyistio-lab"]
async fn live_authz_smoke() {
    use crate::mesh::authz::{Peer, Verdict, access};
    let client = kube::Client::try_default().await.expect("client");
    let (policies, missing) = fetch_authorization_policies(client, "default", ISTIO_SYSTEM)
        .await
        .expect("policies");
    assert_eq!(missing, None);
    assert!(
        !policies.is_empty(),
        "expected at least one AuthorizationPolicy"
    );
    let peer = |app: &str| Peer {
        namespace: "default".to_string(),
        service_account: format!("bookinfo-{app}"),
        labels: BTreeMap::from([("app".to_string(), app.to_string())]),
        in_mesh: true,
    };
    let verdict =
        |from: &str, to: &str| access(&policies, &peer(from), &peer(to), ISTIO_SYSTEM).verdict;
    assert_eq!(verdict("productpage", "ratings"), Verdict::Conditional);
    assert_eq!(verdict("reviews", "ratings"), Verdict::Denied);
    assert_eq!(verdict("productpage", "details"), Verdict::Allowed);
}

/// Live smoke test: every setting that can be detected, on any cluster.
#[tokio::test]
#[ignore = "requires a live cluster"]
async fn live_discover_smoke() {
    let client = kube::Client::try_default().await.expect("client");
    let (detected, _) = discover(client, &Custom::default()).await.unwrap();
    println!("{detected:#?}");
    assert!(detected.values().all(|f| !f.failed));
    assert!(detected[&Setting::IstiodDeployment].value.is_some());
}

#[tokio::test]
#[ignore = "requires live cluster: kind-lazyistio-lab"]
async fn live_proxy_status_smoke() {
    let status = fetch_proxy_status(&proxy_status_args("default", None, ISTIO_SYSTEM))
        .await
        .expect("proxy-status");
    for s in &status {
        println!("  {} -> {:?}", s.pod, s.status);
    }
    assert!(!status.is_empty(), "expected proxy status for default ns");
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
    let reading = fetch_control_plane(client, "istio-system").await.unwrap();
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
    let error = fetch_control_plane(empty, "mesh")
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("no pod labeled app=istiod in mesh"),
        "{error}"
    );
}

#[test]
fn http_answers() {
    let ok = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
    assert_eq!(parse_response(ok).unwrap(), b"abc");
    let missing = parse_response(b"HTTP/1.1 404 Not Found\r\n\r\nnope").unwrap_err();
    assert_eq!(missing.to_string(), "answered HTTP/1.1 404 Not Found");
}

/// Reads the metrics of a real istiod.
#[tokio::test]
#[ignore = "requires a live cluster"]
async fn live_control_plane_smoke() {
    let client = Client::try_default().await.unwrap();
    let reading = fetch_control_plane(client, ISTIO_SYSTEM).await.unwrap();
    for r in &reading.replicas {
        let metrics = r.metrics.as_ref().unwrap();
        println!("{}: {} proxies", r.name, metrics.sum("pilot_xds"));
        assert!(metrics.has("pilot_info") && metrics.has("istiod_uptime_seconds"));
    }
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
