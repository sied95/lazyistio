//! Screen tests: render the whole app into an in-memory terminal at common
//! sizes and check that what matters is actually visible.
//!
//! `LAZYISTIO_SHOTS=<dir> cargo test screens` also writes each screen as HTML,
//! to look at a layout without a cluster.

use super::copy::copyable;
use super::detail::TABS;
use super::mtls::unix_now;
use super::prompt::hints;
use super::routes::{missing, share_columns, truncate_host};
use super::text::{truncate, truncate_pod, wrap_line};
use super::{left_heights, render};
use crate::app::{
    ACCESS_TAB, App, AppEvent, ClusterState, Focus, LOGS_TAB, Loaded, MTLS_TAB, PAGES, Page, Reach,
    RegistryReading, State, XDS_TAB, page_of,
};
use crate::commands::Outcome;
use crate::config::{self, Finding, Setting};
use crate::k8s::{
    self, ClusterInfo, Enrolment, Injection, IstioResource, IstiodProbe, NamespaceInfo,
    Redirection, SimulationEvidence, WorkloadInfo,
};
use crate::mesh::ambient::{Evidence as AmbientEvidence, WaypointGateway};
use crate::mesh::analyze::{AnalyzeMessage, Severity};
use crate::mesh::authz::AuthzPolicy;
use crate::mesh::diagnose::{self, Evidence, PodFacts};
use crate::mesh::envoy;
use crate::mesh::gateway;
use crate::mesh::inbound::{self, GatewayEntry, Origin};
use crate::mesh::istiod::{Metrics, Reading, Replica};
use crate::mesh::mtls::{Cert, Outbound, Secret};
use crate::mesh::pushed::Kind;
use crate::mesh::registry::Registry;
use crate::mesh::time;
use crate::mesh::xds::{ProxyStatus, SyncStatus};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::style::{Color, Modifier};
use ratatui::text::Line;
use rstest::rstest;
use serde_json::{Value, json};

fn workload(name: &str, sa: &str, has_sidecar: bool) -> WorkloadInfo {
    WorkloadInfo {
        namespace: "default".into(),
        name: name.into(),
        has_sidecar,
        is_gateway: false,
        proxy_version: has_sidecar.then(|| "1.29.2".into()),
        service_account: sa.into(),
        // `reviews-v1-<hash>-<id>` -> app=reviews, version=v1.
        labels: name
            .split('-')
            .zip(["app", "version", "pod-template-hash"])
            .map(|(value, key)| (key.to_string(), value.to_string()))
            .collect(),
        ip: String::new(),
        enrolment: Default::default(),
    }
}

fn cluster_name(service: &str, subset: &str) -> String {
    format!("outbound|9080|{subset}|{service}.default.svc.cluster.local")
}

fn istio_metadata(kind: &str, name: &str) -> Value {
    let config = format!("/apis/networking.istio.io/v1/namespaces/default/{kind}/{name}");
    json!({"filter_metadata": {"istio": {"config": config}}})
}

/// bookinfo as productpage sees it; reviews v3 has no healthy endpoint.
fn config_dump() -> Value {
    let cluster = |service: &str, subset: &str| {
        json!({"cluster": {
            "name": cluster_name(service, subset), "type": "EDS", "lb_policy": "LEAST_REQUEST",
            "metadata": istio_metadata("destination-rule", service),
        }})
    };
    let endpoint = |service: &str, subset: &str, ip: &str, health: &str| {
        json!({"endpoint_config": {
            "cluster_name": cluster_name(service, subset),
            "endpoints": [{"lb_endpoints": [{
                "health_status": health,
                "endpoint": {"address": {"socket_address": {"address": ip, "port_value": 9080}}},
            }]}],
        }})
    };
    let reviews_vs = istio_metadata("virtual-service", "reviews");
    json!({"configs": [
        {"dynamic_active_clusters": [
            cluster("details", ""), cluster("reviews", "v1"),
            cluster("reviews", "v2"), cluster("reviews", "v3"),
        ]},
        {"dynamic_endpoint_configs": [
            endpoint("details", "", "10.244.0.11", "HEALTHY"),
            endpoint("reviews", "v1", "10.244.0.12", "HEALTHY"),
            endpoint("reviews", "v2", "10.244.0.13", "HEALTHY"),
            endpoint("reviews", "v3", "10.244.0.14", "UNHEALTHY"),
        ]},
        {"dynamic_route_configs": [{"route_config": {"name": "9080", "virtual_hosts": [
            {"name": "details.default.svc.cluster.local:9080", "routes": [
                {"match": {"prefix": "/"}, "route": {"cluster": cluster_name("details", "")}},
            ]},
            {"name": "reviews.default.svc.cluster.local:9080", "routes": [
                {"metadata": reviews_vs.clone(),
                 "match": {"prefix": "/", "headers": [
                    {"name": "end-user", "string_match": {"exact": "jason"}}]},
                 "route": {"cluster": cluster_name("reviews", "v2")}},
                {"metadata": reviews_vs, "match": {"prefix": "/"},
                 "route": {"weighted_clusters": {"clusters": [
                    {"name": cluster_name("reviews", "v1"), "weight": 80},
                    {"name": cluster_name("reviews", "v3"), "weight": 20}]}}},
            ]},
        ]}}]},
        {"dynamic_listeners": [{"active_state": {"listener": {
            "name": "0.0.0.0_9080",
            "address": {"socket_address": {"address": "0.0.0.0", "port_value": 9080}},
            "default_filter_chain": {"filters": [{
                "name": "envoy.filters.network.http_connection_manager",
                "typed_config": {"rds": {"route_config_name": "9080"}},
            }]},
        }}}]},
    ]})
}

fn logs() -> String {
    let ok = "[2026-12-24T17:41:02.113Z] \"GET /reviews/0 HTTP/1.1\" 200 - via_upstream - \"-\" 0 379 21 20 \"-\" \"curl/8.7.1\" \"b7c1e0aa-52b7-9d0f-8f0e-6a2d1c4b9e11\" \"reviews:9080\" \"10.244.0.12:9080\" outbound|9080|v1|reviews.default.svc.cluster.local 10.244.0.9:51234 10.96.12.4:9080 10.244.0.9:40112 - -";
    let failed = ok
        .replace("200 - via_upstream", "503 UH no_healthy_upstream")
        .replace("|v1|", "|v3|");
    let notice = "2026-12-24T17:40:58.001Z\tinfo\txdsproxy\tconnected to upstream XDS server";
    [notice, ok, ok, &failed, ok].join("\n")
}

fn manifest(kind: &str, name: &str) -> Value {
    let (group, spec) = match (kind, name) {
        ("VirtualService", "reviews") => (
            "networking",
            json!({"hosts": ["reviews"], "http": [
                {"match": [{"headers": {"end-user": {"exact": "jason"}}}],
                 "route": [{"destination": {"host": "reviews", "subset": "v2"}}]},
                {"timeout": "2s", "retries": {"attempts": 3, "perTryTimeout": "500ms"},
                 "route": [{"destination": {"host": "reviews", "subset": "v1"}, "weight": 80},
                           {"destination": {"host": "reviews", "subset": "v3"}, "weight": 20}]},
            ]}),
        ),
        ("AuthorizationPolicy", _) => (
            "security",
            json!({
                "action": "ALLOW",
                "selector": {"matchLabels": {"app": "ratings"}},
                "rules": [{
                    "from": [{"source": {"principals": ["cluster.local/ns/default/sa/bookinfo-productpage"]}}],
                    "to": [{"operation": {"methods": ["GET"]}}],
                }],
            }),
        ),
        ("DestinationRule", "reviews") => {
            let subset = |v: &str| json!({"name": v, "labels": {"version": v}});
            let subsets = [subset("v1"), subset("v2"), subset("v3")];
            ("networking", json!({"host": "reviews", "subsets": subsets}))
        }
        _ => ("networking", json!({"host": name})),
    };
    json!({
        "apiVersion": format!("{group}.istio.io/v1"), "kind": kind, "spec": spec,
        "metadata": {
            "name": name, "namespace": "default", "generation": 2,
            "creationTimestamp": "2026-12-24T16:12:09Z",
            "managedFields": [{"manager": "kubectl-client-side-apply"}],
        },
    })
}

fn app() -> App {
    let config = kube::Config::new("http://127.0.0.1:1".parse().unwrap());
    let client = kube::Client::try_from(config.clone()).unwrap();
    let mut app = App::new(client, config);
    app.cluster = ClusterState::Loaded(ClusterInfo {
        context: "kind-lazyistio-lab".into(),
        istiod: IstiodProbe {
            found: true,
            version: Some("1.29.2".into()),
            replicas: Some((1, 1)),
            error: None,
        },
    });
    app.namespaces = [
        "default",
        "istio-system",
        "kube-node-lease",
        "kube-public",
        "kube-system",
        "local-path-storage",
    ]
    .map(|name| NamespaceInfo {
        name: name.into(),
        injection: if name == "default" {
            Injection::Enabled
        } else {
            Injection::Disabled
        },
        ambient: false,
    })
    .to_vec();
    app.namespaces_list.select(Some(0));
    app.workloads = vec![
        workload("details-v1-766844796b-8xk2p", "bookinfo-details", true),
        workload("legacy-batch-5d9c7b6f4-qq7zn", "default", false),
        workload(
            "productpage-v1-54bb874995-r4t6h",
            "bookinfo-productpage",
            true,
        ),
        workload("ratings-v1-5dc79b6bcd-lm2vz", "bookinfo-ratings", true),
        workload("reviews-v1-598b896c9d-7hj4k", "bookinfo-reviews", true),
        workload("reviews-v2-556d6457d-pn8sd", "bookinfo-reviews", true),
        workload("reviews-v3-564544b4d6-zt5cw", "bookinfo-reviews", true),
    ];
    app.workloads_loaded = true;
    app.workloads_list.select(Some(2));
    app.selected_workload = Some(app.workloads[2].clone());
    app.focus = Focus::Workloads;
    let sync = app
        .workloads
        .iter()
        .filter(|w| w.has_sidecar)
        .map(|w| ProxyStatus {
            pod: format!("{}.default", w.name),
            status: if w.name.starts_with("reviews-v2") {
                SyncStatus::Stale("RDS".into())
            } else {
                SyncStatus::Synced
            },
        })
        .collect();
    app.sync = Loaded::ready("default", sync);
    app.resources = [
        ("VirtualService", "bookinfo", "bookinfo → productpage"),
        ("VirtualService", "ratings", "ratings → v1"),
        (
            "VirtualService",
            "reviews",
            "reviews → v2 · v1 80% · v3 20%",
        ),
        ("DestinationRule", "details", "details  subsets v1"),
        ("DestinationRule", "productpage", "productpage  subsets v1"),
        ("DestinationRule", "ratings", "ratings  subsets v1"),
        ("DestinationRule", "reviews", "reviews  subsets v1 v2 v3"),
        ("Gateway", "bookinfo-gateway", "bookinfo-gateway *:80"),
        (
            "AuthorizationPolicy",
            "ratings-viewer",
            "ratings-viewer ALLOW",
        ),
        ("PeerAuthentication", "default", "default mTLS STRICT"),
    ]
    .map(|(kind, name, summary)| IstioResource {
        kind: kind.into(),
        namespace: "default".into(),
        name: name.into(),
        summary: summary.into(),
        manifest: manifest(kind, name),
    })
    .to_vec();
    app.resources_ns = Some("default".into());
    app.resources_loaded = true;
    app.set_envoy(envoy::EnvoyView::new(&config_dump()));
    app.logs = Loaded::ready("default/productpage-v1-54bb874995-r4t6h", logs());
    app.authz = Loaded::ready(
        "default",
        (
            vec![AuthzPolicy::from_manifest(&manifest(
                "AuthorizationPolicy",
                "ratings-viewer",
            ))],
            None,
        ),
    );
    app.peer_auth = Loaded::ready("default", (vec![], None));
    let ms = std::time::Duration::from_millis;
    let watch = app
        .commands
        .start("kubectl get pods -n default --watch".into(), false);
    app.commands.finish(watch, Outcome::Live);
    for (text, executed, outcome) in [
        (
            "kubectl get namespaces; kubectl get deploy istiod -n istio-system",
            false,
            Outcome::Done(ms(84)),
        ),
        (
            "istioctl proxy-status -n default -v 1",
            true,
            Outcome::Done(ms(1312)),
        ),
        (
            "kubectl get vs,dr,gw,se,ap,pa,sidecars,envoyfilters -n default -o yaml",
            false,
            Outcome::Partial(
                ms(143),
                "unable to read: EnvoyFilter: envoyfilters is forbidden".into(),
            ),
        ),
        (
            "istioctl proxy-config all productpage-v1-54bb874995-r4t6h.default -o json",
            false,
            Outcome::Done(ms(217)),
        ),
        (
            "istioctl analyze -n default -o json",
            true,
            Outcome::Running,
        ),
    ] {
        let id = app.commands.start(text.into(), executed);
        app.commands.finish(id, outcome);
    }
    app.analyze = Loaded::ready(
        "default",
        vec![crate::mesh::analyze::AnalyzeMessage {
            code: "IST0101".into(),
            severity: crate::mesh::analyze::Severity::Error,
            message: "Referenced host+subset in destinationrule not found: \"reviews+v4\"".into(),
            resource: Some("VirtualService default/reviews".into()),
        }],
    );
    app
}

fn draw(app: &mut App, w: u16, h: u16) -> String {
    let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
    terminal.draw(|frame| render(frame, app)).unwrap();
    let buffer = terminal.backend().buffer();
    if let Ok(dir) = std::env::var("LAZYISTIO_SHOTS") {
        let what = match &app.selected_resource {
            _ if app.prompt.is_some() => "Prompt".to_string(),
            _ if app.help.is_some() => {
                let help = app.help.as_ref().unwrap();
                format!("help-{}-{}", help.page.id, help.everywhere)
            }
            _ if app.explain.open => {
                let codes: Vec<&str> = app.explain.topics.iter().map(|t| t.code).collect();
                format!("explain-{}", codes.join("-"))
            }
            _ if app.simulating() => {
                let s = app.simulation.as_ref().unwrap();
                let id = s.request.host.replace('.', "_");
                format!(
                    "Simulation-{id}-{}-{}",
                    s.through_gateway,
                    s.evidence.is_some()
                )
            }
            _ if app.config_cursor.is_some() => {
                format!(
                    "Settings-{}",
                    if app.config_err.is_some() {
                        9
                    } else {
                        app.config_cursor.unwrap()
                    }
                )
            }
            _ if app.analysis.open => {
                format!(
                    "analyze-{}-{}",
                    app.analyze.value().is_some(),
                    app.analysis.cursor
                )
            }
            _ if app.whereis.open => {
                format!("where-{}-{}", app.whereis.host, app.whereis.found.is_some())
            }
            _ if app.gateways.open => {
                let rows = app.gateways.routes.as_ref().map(|r| r.rows.is_some());
                format!("gateways-{rows:?}-{}", app.gateways.cursor)
            }
            _ if app.istiod.open => {
                let state = &app.istiod;
                let step = [
                    state.now.is_some(),
                    state.before.is_some(),
                    state.error.is_some(),
                ];
                format!("istiod-{}", step.iter().filter(|s| **s).count())
            }
            None if app.detail_tab == XDS_TAB && app.selected_workload.is_some() => {
                let open = if app.open_pushed.is_some() {
                    "open"
                } else {
                    "table"
                };
                format!(
                    "{:?}-xds-{open}-{}-{}",
                    app.focus,
                    app.pushed_cursor,
                    app.envoy.as_ref().map_or(0, |e| e.pushed.len())
                )
            }
            Some(r) => format!("{}-{}-{}", r.kind, r.name, app.resource_tab + 1),
            None if app.request.is_some() => {
                let ready = app.request.as_ref().is_some_and(|r| r.diagnosis.is_some());
                format!("Request-{}-{ready}", app.request_tab + 1)
            }
            None if app.on_access_tab() => {
                let rows = app.access_report().map_or(0, |(r, _)| r.rows.len());
                format!("{:?}-access-{rows}-{}", app.focus, app.access_cursor)
            }
            None if app.showing_inbound() => {
                format!(
                    "Inbound-{}",
                    if app.inbound.value().is_some() {
                        app.inbound_cursor
                    } else {
                        9
                    }
                )
            }
            None => format!("{:?}-{}", app.focus, app.detail_tab + 1),
        };
        let name = format!("{w}x{h}-{what}");
        std::fs::write(format!("{dir}/{name}.html"), to_html(buffer)).unwrap();
    }
    buffer
        .content
        .chunks(w as usize)
        .map(|row| row.iter().map(|c| c.symbol()).collect::<String>() + "\n")
        .collect()
}

fn to_html(buffer: &ratatui::buffer::Buffer) -> String {
    let css = |c: Color| match c {
        Color::Rgb(r, g, b) => format!("rgb({r},{g},{b})"),
        _ => "inherit".to_string(),
    };
    let mut out = String::from(
        "<meta charset=utf8><body style='margin:0;background:#0f1318'><pre style=\"margin:0;\
         display:inline-block;font:14px/17px 'JetBrains Mono','DejaVu Sans Mono',monospace\">",
    );
    for row in buffer.content.chunks(buffer.area.width as usize) {
        for c in row {
            let weight = if c.modifier.contains(Modifier::BOLD) {
                700
            } else {
                400
            };
            let symbol = c.symbol().replace('&', "&amp;").replace('<', "&lt;");
            out += &format!(
                "<span style='color:{};background:{};font-weight:{weight}'>{symbol}</span>",
                css(c.fg),
                css(c.bg)
            );
        }
        out.push('\n');
    }
    out
}

/// The screen row containing `needle`, or a failure showing the screen.
fn row<'a>(screen: &'a str, needle: &str) -> &'a str {
    screen
        .lines()
        .find(|l| l.contains(needle))
        .unwrap_or_else(|| panic!("{needle:?} is not visible in:\n{screen}"))
}

#[rstest]
#[tokio::test]
async fn screens_show_what_matters(
    #[values((80, 24), (120, 36), (180, 50))] (w, h): (u16, u16),
    #[values(0, 1, 2, 3, 4, 5, 6)] tab: usize,
) {
    let mut app = app();
    app.detail_tab = tab;
    let screen = draw(&mut app, w, h);
    row(&screen, "kind-lazyistio-lab");
    row(&screen, "● 1/1 ready");
    row(&screen, "▸ product");
    row(&screen, "✗ NO SIDECAR");
    row(&screen, "VS  ");
    row(&screen, "q quit");
    // The active tab is always spelled out.
    let (full, short) = TABS[tab];
    assert!(screen.contains(full) || screen.contains(short), "{screen}");
}

#[rstest]
#[tokio::test]
async fn stale_proxy_is_visible(#[values((120, 36), (180, 50))] (w, h): (u16, u16)) {
    let screen = draw(&mut app(), w, h);
    assert!(
        row(&screen, "reviews-v2").contains("▲ STALE RDS"),
        "{screen}"
    );
}

#[rstest]
#[case(180, 50)]
#[case(120, 36)]
#[case(80, 24)]
#[tokio::test]
async fn routes_tab_has_the_table_and_the_selected_path(#[case] w: u16, #[case] h: u16) {
    let mut app = app();
    app.focus = Focus::Detail;
    // Opens on the first route someone configured, not on the first row.
    let screen = draw(&mut app, w, h);
    assert_eq!(app.routes_cursor, 1);
    row(&screen, "listener 0.0.0.0:9080 → route \"9080\"");
    row(&screen, "HOST ");
    let jason = row(&screen, "reviews · v2");
    assert!(jason.contains("end-") && jason.contains("100%"), "{jason}");
    row(&screen, "When this pod calls reviews:9080");

    // The default route: two destinations, one of them broken.
    app.move_selection(1);
    let screen = draw(&mut app, w, h);
    row(&screen, "✗");
    row(&screen, "├─▶ ");
    row(&screen, "└─▶ ");
    row(&screen, "0/1 healthy");
    row(&screen, "other requests");
    app.move_selection(9);
    assert_eq!(app.routes_cursor, 2);
}

#[tokio::test]
async fn routes_tab_on_a_wide_screen() {
    let mut app = app();
    app.routes_cursor = 2;
    let screen = draw(&mut app, 220, 50);
    row(&screen, "source: VS/reviews");
    row(&screen, "details.default.svc.cluster.local:9080  /*");
    row(&screen, "✗ no healthy endpoints");
    row(&screen, "productpage-v1 ");
    row(&screen, " └─▶ sidecar of this pod");
    row(&screen, "     │  listener 0.0.0.0:9080");
    row(
        &screen,
        "     │  route    9080  ·  vhost reviews.default.svc.cluster.local:9080",
    );
    row(&screen, "┼╌╌ leaves the pod");
    row(&screen, "│     arrives at the other pod");
    row(
        &screen,
        "├─▶ cluster  outbound|9080|v1|reviews.default.svc.cluster.local   80%  1/1 healthy",
    );
    row(
        &screen,
        "└─▶ cluster  outbound|9080|v3|reviews.default.svc.cluster.local   20%  0/1 healthy → 503 UH",
    );
    row(&screen, "(version=v3)");
    row(&screen, "defined by VS/reviews, DR/reviews");
}

/// A canary release behind an ingress gateway, seen from the stable pod.
fn app_with_canary() -> App {
    let mut app = app();
    let w = app.selected_workload.as_mut().unwrap();
    w.name = "cart-service-6b8d5c7f9d-n4w2t".into();
    w.ip = "10.1.2.3".into();
    w.labels = [(
        "rollouts-pod-template-hash".to_string(),
        "6b8d5c7f9d".to_string(),
    )]
    .into();
    let cluster = |svc: &str| format!("outbound|80||{svc}.default.svc.cluster.local");
    let vs = istio_metadata("virtual-service", "cart-service");
    let routes = json!([
        {"metadata": vs, "match": {"prefix": "/", "headers": [
            {"name": "X-Store-Canary", "string_match": {"exact": "true"}}]},
         "route": {"cluster": cluster("cart-service-canary")}},
        {"metadata": vs, "match": {"prefix": "/"}, "route": {"cluster": cluster("cart-service")}},
    ]);
    let any = json!({"name": "allow_any", "routes": [
        {"match": {"prefix": "/"}, "route": {"cluster": "PassthroughCluster"}}]});
    let ratelimit = |port: u16| {
        json!({"name": format!("edge-proxy-ratelimit.edge-proxy-ratelimit.svc.cluster.local:{port}"),
        "routes": [{"match": {"prefix": "/"}, "route": {"cluster": cluster("ratelimit")}}]})
    };
    let hosts = |name: &str| {
        let host = name.split(':').next().unwrap();
        let short = host.split('.').next().unwrap();
        json!({"name": name, "domains": [host, short], "routes": routes})
    };
    let routes_only = |config: &str, vhosts: Value| json!({"route_config": {"name": config, "virtual_hosts": vhosts}});
    let own = json!({"configs": [
        {"dynamic_active_clusters": [
            {"cluster": {"name": "inbound|8080||", "type": "ORIGINAL_DST"}},
            {"cluster": {"name": cluster("cart-service")}}, {"cluster": {"name": cluster("cart-service-canary")}},
            {"cluster": {"name": cluster("ratelimit")}},
            {"cluster": {"name": "PassthroughCluster", "type": "ORIGINAL_DST"}}]},
        {"dynamic_endpoint_configs": [
            {"endpoint_config": {"cluster_name": "PassthroughCluster"}},
            {"endpoint_config": {"cluster_name": cluster("cart-service"), "endpoints": [{"lb_endpoints": [
                {"health_status": "HEALTHY", "endpoint": {"address":
                    {"socket_address": {"address": "10.1.2.3", "port_value": 8080}}}}]}]}}]},
        {"dynamic_route_configs": [
            routes_only("80", json!([any, ratelimit(80), hosts("cart-service.default.svc.cluster.local:80")])),
            routes_only("8080", json!([any, ratelimit(8080)])),
            routes_only("9090", json!([any]))]},
    ]});
    app.envoy = None;
    app.set_envoy(envoy::EnvoyView::new(&own));
    let gateway = envoy::route_rows(&json!({"configs": [
        routes_only("http.8080", json!([hosts("cart-service.services.example.com:80")]))]}));
    let own_ref = ("default".to_string(), "cart-service".to_string());
    app.inbound = Loaded::ready(
        "default",
        inbound::Inbound {
            services: vec!["cart-service".into()],
            problems: vec![],
            east_west: vec![],
            ambient: None,
            gateway_routes: vec![inbound::GatewayRoutes {
                gateway: ("edge".into(), "public".into()),
                pod: ("istio-ingress".into(), "ingress-7d4-abcde".into()),
                routes: gateway.clone(),
                servers: gateway::servers_of(&json!({"spec": {"servers": [
                {"port": {"number": 80, "name": "web", "protocol": "HTTP"}, "hosts": ["*"]}]}})),
            }],
            entries: vec![inbound::Entry {
                source: envoy::Source::virtual_service(own_ref.clone()),
                hosts: vec!["cart-service.services.example.com".into()],
                mesh: true,
                http: true,
                tls: vec![],
                gateways: vec![
                    GatewayEntry {
                        gateway: ("edge".into(), "public".into()),
                        routes: Ok((
                            ("istio-ingress".into(), "ingress-7d4-abcde".into()),
                            inbound::rows_from(
                                &gateway,
                                &envoy::Source::virtual_service(own_ref.clone()),
                            ),
                        )),
                    },
                    GatewayEntry {
                        gateway: ("edge".into(), "old".into()),
                        routes: Err("Gateway not found".into()),
                    },
                ],
            }],
        },
    );
    app.focus = Focus::Detail;
    app
}

#[rstest]
#[tokio::test]
async fn inbound_side_shows_the_gateway(
    #[values((80, 24), (120, 36), (180, 50))] (w, h): (u16, u16),
) {
    let mut app = app_with_canary();
    press(&mut app, "e");
    let screen = draw(&mut app, w, h);
    row(&screen, "▸ Inbound");
    // Same table and same box as the other side.
    row(&screen, "DESTINATION");
    row(&screen, "external, via gateway edge/public");
    row(&screen, "When a client calls");
    row(&screen, "cart-service-canary");
    row(&screen, "X-Store-Canary=true");
    app.move_selection(1);
    let screen = draw(&mut app, w, h);
    row(&screen, "◀");
    if h > 24 {
        row(&screen, "gateway  edge/public");
        row(&screen, "arrives at its sidecar ─▶ cart-service :8080");
        row(&screen, "1/1 healthy");
        row(&screen, "in-mesh");
    }
    // A gateway without a route says why.
    app.move_selection(1);
    row(&draw(&mut app, w, h), "▲ Gateway not found");
    app.move_selection(99);
    row(
        &draw(&mut app, w, h),
        "When another pod calls cart-service:80",
    );

    // The filter works here too, and `e` goes back.
    press(&mut app, "/canary\n");
    assert_eq!(app.table_rows().0.len(), 2);
    press(&mut app, "\x1be");
    row(&draw(&mut app, w, h), "▸ Outbound");
    press(&mut app, ":inbound\n");
    assert!(app.showing_inbound());
}

#[tokio::test]
async fn inbound_side_is_plain_when_nothing_was_configured() {
    let mut app = app_with_canary();
    app.show_inbound = true;
    app.envoy = None;
    let found = app.inbound.value_mut().unwrap();
    found.entries.clear();
    found
        .problems
        .push("VirtualServices in istio-system: forbidden".into());
    let screen = draw(&mut app, 120, 36);
    row(&screen, "▲ results may be incomplete");
    row(&screen, "no VirtualService or HTTPRoute in default");
    row(&screen, "When another pod calls cart-service");
    app.inbound = Loaded::default();
    row(&draw(&mut app, 120, 36), "resolving services");
}

#[rstest]
#[tokio::test]
async fn outbound_side_has_no_false_alarms_or_twins(
    #[values((80, 24), (120, 36), (180, 50))] (w, h): (u16, u16),
) {
    let mut app = app_with_canary();
    let screen = draw(&mut app, w, h);
    assert!(
        !screen.contains('✗') || !row(&screen, "✗").contains("0/0"),
        "{screen}"
    );
    // Ports tell the rows apart, however narrow the column is.
    row(&screen, ":8080 ");
    assert!(
        app.visible_routes()
            .iter()
            .filter(|r| r.vhost == "allow_any")
            .count()
            == 1
    );
    app.move_selection(1);
    let screen = draw(&mut app, w, h);
    if h > 24 {
        row(&screen, "X-Store-Canary=true");
        row(&screen, "allow_any ×3");
        row(&screen, "served by this pod");
        row(&screen, "┆ cart-service  ");
    }
    app.move_selection(9);
    let screen = draw(&mut app, w, h);
    row(&screen, "When this pod calls an unknown host");
    row(&screen, "passthrough");
}

#[test]
fn columns_share_the_space() {
    assert_eq!(share_columns([10, 10, 10], 40), [10, 10, 10]);
    assert_eq!(share_columns([50, 5, 50], 45), [20, 5, 20]);
    assert_eq!(truncate_host("a-very-long-name:8080", 12), "a-very…:8080");
}

#[tokio::test]
async fn routes_can_be_filtered_and_survive_a_refresh() {
    let mut app = app();
    app.focus = Focus::Detail;
    press(&mut app, "/details\n");
    assert_eq!(app.visible_routes().len(), 1);
    row(
        &draw(&mut app, 120, 36),
        "When this pod calls details:9080  all requests",
    );
    // The way it is on screen, port included.
    press(&mut app, "/\x08\x08\x08\x08\x08\x08\x08details:9080\n");
    assert_eq!(app.visible_routes().len(), 1);
    press(&mut app, "\x1b");
    app.routes_cursor = 2;
    app.set_envoy(envoy::EnvoyView::new(&config_dump()));
    assert_eq!(app.routes_cursor, 2);
}

#[tokio::test]
async fn a_long_route_table_scrolls_above_the_path() {
    let mut app = app();
    app.focus = Focus::Detail;
    let mut dump = config_dump();
    let vhosts =
        &mut dump["configs"][2]["dynamic_route_configs"][0]["route_config"]["virtual_hosts"];
    let details = vhosts[0].clone();
    for i in 0..60 {
        let mut other = details.clone();
        other["name"] = json!(format!("svc-{i:02}.default.svc.cluster.local:9080"));
        vhosts.as_array_mut().unwrap().push(other);
    }
    app.set_envoy(envoy::EnvoyView::new(&dump));
    app.move_selection(99);
    let screen = draw(&mut app, 120, 36);
    row(&screen, "VIRTUAL HOST");
    row(&screen, "svc-59:9080");
    row(&screen, "When this pod calls svc-59:9080");
}

#[tokio::test]
async fn config_dump_failure_is_reported_in_every_envoy_tab() {
    let mut app = app();
    app.envoy = None;
    app.envoy_err = Some("port-forward to 15000".into());
    for tab in 0..3 {
        app.detail_tab = tab;
        row(&draw(&mut app, 120, 36), "port-forward to 15000");
    }
}

#[tokio::test]
async fn logs_that_failed_are_loading_again_after_a_refresh() {
    let mut app = app();
    app.detail_tab = LOGS_TAB;
    app.logs = Loaded::with("default/a", State::Failed("pods is forbidden".into()));
    row(&draw(&mut app, 120, 36), "pods is forbidden");
    app.refresh_detail();
    let screen = draw(&mut app, 120, 36);
    row(&screen, "loading istio-proxy logs");
    assert!(!screen.contains("forbidden"), "{screen}");
}

#[tokio::test]
async fn logs_take_one_row_per_request() {
    let mut app = app();
    app.detail_tab = LOGS_TAB;
    let screen = draw(&mut app, 120, 36);
    assert_eq!(screen.matches("17:41:02").count(), 4, "{screen}");
    let failed = row(&screen, " 503 ");
    assert!(
        failed.contains("GET  /reviews/0") && failed.contains("UH"),
        "{failed}"
    );
    row(&screen, "The destination has no endpoint");
    // Moving up leaves the newest line and keeps the cursor on screen.
    app.focus = Focus::Detail;
    assert_eq!(app.log_cursor(), Some(4));
    app.move_selection(-9);
    assert_eq!(app.log_cursor(), Some(0));
    row(&draw(&mut app, 80, 24), "xdsproxy");
}

#[tokio::test]
async fn logs_cursor_scrolls_only_as_needed() {
    let mut app = app();
    app.detail_tab = LOGS_TAB;
    app.focus = Focus::Detail;
    app.logs = Loaded::ready(
        "default/productpage-v1-54bb874995-r4t6h",
        (1..=90).map(|i| format!("line-{i:02}\n")).collect(),
    );
    draw(&mut app, 120, 36);
    app.move_selection(-60);
    row(&draw(&mut app, 120, 36), "line-30");
    let top = app.detail_scroll;
    app.move_selection(5);
    row(&draw(&mut app, 120, 36), "line-35");
    assert_eq!(app.detail_scroll, top);
}

/// App with the failed request open; its evidence is the bookinfo mesh with
/// reviews v3 scaled to zero.
fn app_with_request() -> App {
    let mut app = app();
    app.detail_tab = LOGS_TAB;
    app.focus = Focus::Detail;
    app.move_selection(-1);
    app.open_request();
    app
}

fn diagnose_open_request(app: &mut App) {
    let request = app.request.as_mut().unwrap();
    let entry = request.entry.clone().unwrap();
    let labels = |v: Value| v.as_object().unwrap().clone();
    let subset = |v: &str| json!({"name": v, "labels": {"version": v}});
    let pod = |v: &str| PodFacts {
        name: format!("reviews-{v}-x"),
        labels: labels(json!({"app": "reviews", "version": v})),
        ready: true,
        ip: "10.244.0.12".into(),
    };
    let evidence = Evidence {
        subject: Some(Ok(diagnose::resolve(&config_dump(), &entry))),
        service_selector: Some(Ok(Some(labels(json!({"app": "reviews"}))))),
        destination_rule: Some(Ok(Some(json!({
            "kind": "DestinationRule", "metadata": {"name": "reviews", "namespace": "default"},
            "spec": {"host": "reviews", "subsets": [subset("v1"), subset("v2"), subset("v3")]},
        })))),
        pods: Some(Ok(vec![pod("v1"), pod("v2")])),
        ..Default::default()
    };
    request.diagnosis = Some(diagnose::diagnose(&entry, &evidence, "default"));
}

#[rstest]
#[tokio::test]
async fn screens_of_a_request(
    #[values((80, 24), (120, 36), (180, 50))] (w, h): (u16, u16),
    #[values(0, 1)] tab: usize,
) {
    let mut app = app_with_request();
    assert_eq!(app.request_tab, 0);
    row(&draw(&mut app, w, h), "collecting evidence");
    diagnose_open_request(&mut app);
    app.request_tab = tab;
    let screen = draw(&mut app, w, h);
    row(&screen, "Request · 17:41:02");
    if tab == 0 {
        row(&screen, "503 UH  GET /reviews/0");
        row(&screen, "Subset v3 selects no pods");
        row(&screen, "✗ endpoints    0/1 healthy");
        row(&screen, "q quit");
    } else {
        row(&screen, "no_healthy_upstream");
        row(&screen, "request id");
    }
}

#[tokio::test]
async fn request_view_opens_the_blamed_resource_and_closes_step_by_step() {
    let mut app = app_with_request();
    diagnose_open_request(&mut app);
    let screen = draw(&mut app, 120, 36);
    row(&screen, "✗ subset       DR reviews: v3 = version=v3");
    row(&screen, "pods of reviews have version=v1, v2");
    row(&screen, "enter DR reviews");

    app.open_blamed_resource();
    row(&draw(&mut app, 120, 36), " DR reviews ");
    for expected in [" Request · 17:41:02 ", " 503 "] {
        assert!(app.close_top());
        row(&draw(&mut app, 120, 36), expected);
        assert_eq!(app.focus, Focus::Detail);
    }
    assert!(!app.close_top());
}

#[tokio::test]
async fn a_line_that_is_not_a_request_opens_as_text() {
    let mut app = app();
    app.detail_tab = LOGS_TAB;
    app.focus = Focus::Detail;
    app.move_selection(-9);
    app.open_request();
    let screen = draw(&mut app, 120, 36);
    row(&screen, "connected to upstream XDS");
    row(&screen, "1 Full line");
}

#[tokio::test]
async fn detail_scrolls_to_the_very_last_line() {
    let mut app = app();
    app.detail_tab = LOGS_TAB;
    app.logs = Loaded::ready(
        "default/productpage-v1-54bb874995-r4t6h",
        (1..=90).map(|i| format!("line-{i:02}\n")).collect(),
    );
    let screen = draw(&mut app, 120, 36);
    row(&screen, "line-90");
    // Nothing in there is a request, so the tab says how to get them.
    row(&screen, "meshConfig.accessLogFile");
    row(&screen, " 93/93 ");
}

/// App with the resource at `index` open, as Enter in its panel leaves it.
fn app_with_resource(index: usize) -> App {
    let mut app = app();
    app.focus = Focus::Resources;
    app.resources_list.select(Some(index));
    app.open_highlighted_resource();
    app.focus = Focus::Detail;
    app
}

#[rstest]
#[tokio::test]
async fn screens_of_a_resource(
    #[values((80, 24), (120, 36), (180, 50))] (w, h): (u16, u16),
    #[values(2, 8)] index: usize,
    #[values(0, 1)] tab: usize,
) {
    let mut app = app_with_resource(index);
    app.resource_tab = tab;
    let screen = draw(&mut app, w, h);
    row(&screen, if tab == 0 { "created" } else { "apiVersion: " });
    row(&screen, "1 Details  2 YAML");
    row(&screen, "esc close");
    row(&screen, "q quit");
}

#[tokio::test]
async fn resource_details_and_yaml() {
    let mut app = app_with_resource(2);
    let screen = draw(&mut app, 120, 36);
    row(&screen, " VS reviews ");
    row(&screen, "VirtualService · default");
    row(&screen, "│├─ end-user=jason");
    row(&screen, "│└─ all requests");
    row(&screen, "│   ├─ reviews · v1  80%");
    row(&screen, "│   └─ timeout  2s");

    app.resource_tab = 1;
    let screen = draw(&mut app, 120, 50);
    row(&screen, "│kind: VirtualService");
    row(&screen, "perTryTimeout: 500ms");
    row(&screen, "# omitted: managedFields");
    assert!(!screen.contains("kubectl-client-side-apply"), "{screen}");
}

#[tokio::test]
async fn open_resource_follows_the_cursor_and_closes_to_the_workload() {
    let mut app = app_with_resource(2);
    app.focus = Focus::Resources;
    app.move_selection(1);
    row(&draw(&mut app, 120, 36), " DR details ");

    assert!(app.close_resource());
    row(
        &draw(&mut app, 120, 36),
        " productpage-v1-54bb874995-r4t6h ",
    );
    // Nothing left to close: Esc quits from here.
    assert!(!app.close_resource());
}

#[tokio::test]
async fn refresh_updates_the_open_resource() {
    let mut app = app_with_resource(2);
    let mut fresh = app.resources.clone();
    fresh.remove(0);
    fresh[1].manifest["spec"]["hosts"] = json!(["novo-host"]);
    app.set_resources(fresh.clone(), &[]);
    // Same object, new content, new position in the list.
    assert_eq!(app.resources_list.selected(), Some(1));
    row(&draw(&mut app, 120, 36), "novo-host");

    // Another namespace loaded: what is open stays open.
    app.resources_ns = Some("payments".into());
    app.set_resources(vec![], &[]);
    assert!(app.selected_resource.is_some());

    // Deleted from its own namespace: closed.
    app.resources_ns = Some("default".into());
    app.set_resources(fresh.split_off(2), &[]);
    assert!(app.selected_resource.is_none());
}

#[tokio::test]
async fn command_log_shows_outcomes_and_unfolds_the_selection() {
    let mut app = app();
    let screen = draw(&mut app, 180, 50);
    row(&screen, "≈ kubectl get pods -n default --watch");
    row(&screen, "● live");
    row(&screen, "▲ 1 with issues");
    assert!(row(&screen, "$ istioctl proxy-status -n default -v 1").contains("✓ 1.3s"));
    assert!(!screen.contains("forbidden"), "{screen}");

    // Selecting an entry shows the whole command and the reason.
    app.focus = Focus::Commands;
    app.move_selection(-2);
    for (w, h) in [(80, 24), (120, 36)] {
        let screen = draw(&mut app, w, h);
        row(&screen, "forbidden");
        row(&screen, "▲ 143ms");
        row(&screen, "4/6");
    }
}

#[tokio::test]
async fn fetches_are_logged_with_their_failure() {
    let mut app = app();
    let before = app.commands.entries().len();
    // Nothing listens on the test address, so the fetch must fail.
    app.spawn_fetch(None);
    assert_eq!(app.commands.entries()[before].outcome, Outcome::Running);
    let Some(crate::app::AppEvent::Command { id, outcome }) = app.rx.recv().await else {
        panic!("the outcome must arrive before the data");
    };
    assert!(matches!(outcome, Outcome::Failed(..)), "{outcome:?}");
    app.commands.finish(id, outcome.clone());
    assert_eq!(app.commands.entries()[before].outcome, outcome);
    assert!(matches!(
        app.rx.recv().await,
        Some(crate::app::AppEvent::Data { .. })
    ));
}

/// Type `keys` as the user would. `\n` is Enter, `\t` Tab, `\x1b` Esc.
/// Returns whether the app was told to quit.
fn press(app: &mut App, keys: &str) -> bool {
    keys.chars().any(|c| {
        let code = match c {
            '\n' => KeyCode::Enter,
            '\t' => KeyCode::Tab,
            '\x1b' => KeyCode::Esc,
            '\x08' => KeyCode::Backspace,
            '↓' => KeyCode::Down,
            c => KeyCode::Char(c),
        };
        app.on_key(KeyEvent::new(code, KeyModifiers::NONE))
    })
}

/// The mTLS tab of productpage, `age` seconds into a one-day certificate.
fn app_with_mtls(age: i64) -> App {
    let mut app = app();
    app.detail_tab = MTLS_TAB;
    app.focus = Focus::Detail;
    let (now, hour, day) = (unix_now(), 3600, 86_400);
    let cert = |subject: &str, names: &[&str], start: i64, end: i64| Cert {
        subject: subject.into(),
        issuer: "O=cluster.local".into(),
        names: names.iter().map(|n| n.to_string()).collect(),
        not_before: now + start,
        not_after: now + end,
    };
    let id = "spiffe://cluster.local/ns/default/sa/bookinfo-productpage";
    let secret = |name: &str, certs| Secret {
        name: name.into(),
        certs,
    };
    let envoy = app.envoy.as_mut().unwrap();
    envoy.secrets = vec![
        // Half an hour of slack keeps the whole hours stable while tests run.
        secret(
            "default",
            vec![cert("", &[id], -age, 24 * hour - age + hour / 2)],
        ),
        secret(
            "ROOTCA",
            vec![cert("O=cluster.local", &[], -day, 3000 * day + hour)],
        ),
        secret(
            "kubernetes://shop-cert",
            vec![cert(
                "CN=shop",
                &["shop.example.com"],
                -day,
                12 * day + hour / 2,
            )],
        ),
        secret("kubernetes://missing", vec![]),
    ];
    let to = |service: &str, tls| {
        (
            format!("outbound|80||{service}.default.svc.cluster.local"),
            tls,
        )
    };
    envoy.outbound_tls = vec![
        to("details", Outbound::Auto(2, 2)),
        to("idle", Outbound::Auto(0, 0)),
        to("legacy", Outbound::Auto(0, 3)),
        to("ratings", Outbound::Required(1, 3)),
        to("reviews", Outbound::Auto(2, 3)),
    ];
    app.peer_auth = Loaded::ready(
        "default",
        (
            vec![json!({
                "metadata": {"namespace": "istio-system", "name": "default"},
                "spec": {"mtls": {"mode": "STRICT"}},
            })],
            None,
        ),
    );
    app
}

#[rstest]
#[tokio::test]
async fn mtls_tab_covers_both_directions(
    #[values((80, 24), (120, 36), (180, 50))] (w, h): (u16, u16),
) {
    let mut app = app_with_mtls(3600);
    let screen = draw(&mut app, w, h);
    row(&screen, "● 23h left");
    let (_, report) = copied(&mut app);
    let line = |needle: &str| row(&report, needle).to_string();
    assert!(line("identity").contains("/ns/default/sa/bookinfo-productpage"));
    assert!(
        !report.contains("expected") && !report.contains("not among"),
        "{report}"
    );
    assert!(line("root CA").contains("● 3000d left"), "{report}");
    assert!(line("shop.example.com").contains("names"));
    line("▲ 12d left");
    line("✗ not delivered to the proxy");
    line("● STRICT  only mTLS is accepted");
    line("set by PA/istio-system/default");
    line("1 of 5 destinations use mTLS  ·  1 without endpoints");
    line("✗ mTLS required, but 2 of 3 endpoints have no sidecar");
    line("▲ plaintext to 1 of 3 endpoints");
    assert!(line("legacy :80").contains("plaintext: no sidecar"));
}

#[tokio::test]
async fn mtls_tab_points_out_what_is_wrong() {
    let mut app = app_with_mtls(23 * 3600);
    row(&draw(&mut app, 180, 50), "▲ 1h left, renewal overdue");
    let mut app = app_with_mtls(26 * 3600);
    let secrets = &mut app.envoy.as_mut().unwrap().secrets;
    secrets[0].certs[0].issuer = "O=old-ca".into();
    secrets[0].certs[0].names = vec!["spiffe://cluster.local/ns/default/sa/other".into()];
    app.peer_auth = Loaded::ready(
        "default",
        (
            vec![],
            Some("unable to read PeerAuthentications in x".into()),
        ),
    );
    let screen = draw(&mut app, 180, 50);
    row(&screen, "✗ expired 1h ago");
    row(&screen, "▲ expected ns/default/sa/bookinfo-productpage");
    row(&screen, "O=old-ca  ▲ not among the root CAs");
    row(&screen, "▲ PERMISSIVE");
    row(&screen, "Istio default");
    row(&screen, "▲ incomplete result");

    app.envoy.as_mut().unwrap().secrets.clear();
    app.selected_workload.as_mut().unwrap().has_sidecar = false;
    let screen = draw(&mut app, 180, 50);
    row(&screen, "✗ the proxy has no workload certificate");
    row(&screen, "○ NOT ENFORCED");
    press(&mut app, "1:mtls\n");
    assert_eq!(app.detail_tab, MTLS_TAB);
}

/// Evidence for a request to cart-service: one pod, with these policies.
fn simulated(
    policies: Vec<Value>,
    peer_auth: Vec<Value>,
    through: Option<WorkloadInfo>,
) -> SimulationEvidence {
    let mut relay = workload("cart-service-1", "relay", true);
    relay.ip = "10.1.2.3".into();
    let canary = workload("cart-service-2", "relay", true);
    let service = |name: &str| ("default".to_string(), name.to_string());
    let policies: Vec<AuthzPolicy> = policies.iter().map(AuthzPolicy::from_manifest).collect();
    let everywhere = ["default", "istio-ingress"].map(String::from);
    SimulationEvidence {
        pods: [
            (service("cart-service"), Ok(vec![relay])),
            (service("cart-service-canary"), Ok(vec![canary])),
        ]
        .into(),
        policies: everywhere
            .clone()
            .map(|ns| (ns, Ok((policies.clone(), None))))
            .into(),
        peer_auth: everywhere.map(|ns| (ns, (peer_auth.clone(), None))).into(),
        gateway: through.map(Ok),
        ..Default::default()
    }
}

fn ingress() -> WorkloadInfo {
    WorkloadInfo {
        namespace: "istio-ingress".into(),
        ..workload("ingress-7d4-abcde", "ingress", true)
    }
}

fn authorization(rules: Value) -> Value {
    json!({"metadata": {"namespace": "default", "name": "relay"}, "spec": {"rules": rules}})
}

#[rstest]
#[tokio::test]
async fn simulation_follows_the_request(
    #[values((80, 24), (120, 36), (180, 50))] (w, h): (u16, u16),
) {
    let mut app = app_with_canary();
    // Starts from a request that takes the selected route.
    app.routes_cursor = 0;
    press(&mut app, "s");
    assert_eq!(
        app.prompt.as_ref().unwrap().text,
        "GET cart-service/ X-Store-Canary=true"
    );
    press(&mut app, "\n");
    let screen = draw(&mut app, w, h);
    row(&screen, "GET http://cart-service/");
    row(&screen, "x-store-canary: true");
    row(&screen, "reading policies…");
    let id = app.request_id();
    let ok = simulated(vec![], vec![], None);
    app.apply(AppEvent::Simulated {
        id: id + 1,
        evidence: ok.clone(),
    });
    assert!(
        app.simulation.as_ref().unwrap().evidence.is_none(),
        "an answer to something else"
    );
    app.apply(AppEvent::Simulated { id, evidence: ok });
    let screen = draw(&mut app, w, h);
    row(&screen, "The request reaches cart-service-canary");
    row(&screen, "✓ route 1");
    row(&screen, "1 more after it, not reached");
    let (what, text) = copied(&mut app);
    assert_eq!(what, "simulation");
    row(&text, "✓ allowed   no ALLOW policy applies");
    row(&text, "defined by VS/cart-service");

    // Without the header it is the stable one: edited in place.
    press(&mut app, "s");
    let typed = app.prompt.as_ref().unwrap().text.len();
    press(&mut app, &"\x08".repeat(typed));
    press(&mut app, "GET cart-service/x\n");
    let id = app.request_id();
    let only_post = authorization(json!([{"to": [{"operation": {"methods": ["POST"]}}]}]));
    app.apply(AppEvent::Simulated {
        id,
        evidence: simulated(vec![only_post], vec![], None),
    });
    let screen = draw(&mut app, w, h);
    row(&screen, "403: cart-service :80 denies the request.");
    row(&screen, "X-Store-Canary is missing");
    row(
        &copied(&mut app).1,
        "✗ denied    no ALLOW rule matches this request",
    );
    press(&mut app, "\x1b");
    row(&draw(&mut app, w, h), "▸ Outbound");
}

#[tokio::test]
async fn simulation_through_the_gateway() {
    let mut app = app_with_canary();
    app.show_inbound = true;
    press(&mut app, ":simulate\n");
    let example = "GET cart-service.services.example.com/ X-Store-Canary=true";
    assert_eq!(app.prompt.as_ref().unwrap().text, example);
    press(
        &mut app,
        &format!("{}\n", "\x08".repeat(" X-Store-Canary=true".len())),
    );
    // The gateway may call; the clients of the gateway have no identity.
    let from = |ns: &str| authorization(json!([{"from": [{"source": {"namespaces": [ns]}}]}]));
    let id = app.request_id();
    let evidence = simulated(vec![from("istio-ingress")], vec![], Some(ingress()));
    app.apply(AppEvent::Simulated { id, evidence });
    let screen = draw(&mut app, 180, 50);
    row(
        &screen,
        "via gateway edge/public  ·  pod istio-ingress/ingress-7d4-abcde",
    );
    row(&screen, "The request reaches cart-service :80.");
    row(&screen, "✓ allowed   AP/default/relay rule 1");
    // Health comes from what the sidecar knows of the same cluster.
    row(&screen, "100%  1/1 healthy");

    let id = app.request_id();
    app.apply(AppEvent::Simulated {
        id,
        evidence: simulated(vec![from("web")], vec![], Some(ingress())),
    });
    row(
        &draw(&mut app, 180, 50),
        "403: cart-service :80 denies the request.",
    );

    // `e` sends it from the workload, whose sidecar does not know the host.
    press(&mut app, "e");
    assert!(!app.simulation.as_ref().unwrap().through_gateway);
    row(
        &draw(&mut app, 180, 50),
        "The sidecar does not know cart-service.services.example.com",
    );
    // No gateway at all. The numbers of the tabs work too.
    press(&mut app, "2");
    app.inbound.value_mut().unwrap().gateway_routes.clear();
    let view = envoy::EnvoyView::new(&config_dump());
    app.set_envoy(view);
    row(
        &draw(&mut app, 180, 50),
        "No gateway routes to this workload.",
    );
}

#[tokio::test]
async fn simulation_does_not_guess() {
    let mut app = app_with_canary();
    app.routes_cursor = 1;
    press(&mut app, "s\n");
    let see = |app: &mut App, evidence: SimulationEvidence| {
        let id = app.request_id();
        app.apply(AppEvent::Simulated { id, evidence });
        draw(app, 180, 50)
    };
    // An address is not known here.
    let ip = authorization(json!([{"from": [{"source": {"ipBlocks": ["10.0.0.0/8"]}}]}]));
    let screen = see(&mut app, simulated(vec![ip], vec![], None));
    row(&screen, "which may deny it");
    row(
        &screen,
        "? depends   default/relay rule 1 allows it only with ipBlocks 10.0.0.0/8",
    );
    // Some policies could not be read.
    let mut partial = simulated(vec![], vec![], None);
    partial
        .policies
        .insert("default".into(), Ok((vec![], Some("forbidden".into()))));
    let screen = see(&mut app, partial);
    row(&screen, "The request is routed to cart-service :80.");
    row(&screen, "? policies not checked: forbidden");
    // mTLS comes before the policies.
    let strict = json!({"metadata": {"namespace": "default", "name": "pa"}, "spec": {"mtls": {"mode": "STRICT"}}});
    app.selected_workload.as_mut().unwrap().has_sidecar = false;
    let screen = see(&mut app, simulated(vec![], vec![strict], None));
    row(
        &screen,
        "The connection is refused: cart-service :80 only accepts mTLS.",
    );

    press(&mut app, "s");
    press(&mut app, &"\x08".repeat(80));
    press(&mut app, "GET\n");
    row(&draw(&mut app, 180, 50), "✗ enter a request");
    // The end of a long request is what stays in sight.
    press(&mut app, &format!(" host/{}end", "x".repeat(200)));
    row(&draw(&mut app, 120, 36), "xxxend");
}

#[tokio::test]
async fn a_kind_that_cannot_be_read_is_not_taken_for_deleted() {
    let mut app = app_with_resource(2);
    let skipped = |kind, absent| k8s::Skipped {
        kind,
        absent,
        error: "timeout".into(),
    };
    let rest: Vec<IstioResource> = app
        .resources
        .iter()
        .filter(|r| r.kind != "VirtualService")
        .cloned()
        .collect();
    app.set_resources(
        rest.clone(),
        &[
            skipped("VirtualService", false),
            skipped("EnvoyFilter", true),
        ],
    );
    assert!(app.selected_resource.is_some());
    // A kind this cluster does not have is no reason for a warning.
    let screen = draw(&mut app, 120, 36);
    row(&screen, "▲ unable to read VirtualService ");
    assert!(!screen.contains("EnvoyFilter"), "{screen}");
    app.set_resources(rest, &[]);
    assert!(app.selected_resource.is_none());
    assert!(!draw(&mut app, 120, 36).contains("unable to read"));
}

#[rstest]
#[tokio::test]
async fn an_old_configuration_says_so(
    #[values(0, 1, 2, 5, 6)] tab: usize,
    #[values(80, 180)] w: u16,
) {
    let mut app = app();
    app.detail_tab = tab;
    assert!(!draw(&mut app, w, 30).contains("previous configuration"));
    app.envoy_err = Some("port-forward to 15000".into());
    row(
        &draw(&mut app, w, 30),
        "▲ previous configuration, refresh failed",
    );
    app.detail_tab = LOGS_TAB;
    assert!(!draw(&mut app, w, 30).contains("previous configuration"));
}

#[tokio::test]
async fn a_refresh_keeps_the_screen_and_the_splash_takes_no_keys() {
    let mut app = app();
    app.cluster = ClusterState::Loading;
    let screen = draw(&mut app, 120, 36);
    row(&screen, "refreshing…");
    row(&screen, "▸ productpage");
    app.namespaces.clear();
    assert!(!draw(&mut app, 120, 36).contains("productpage"));
    let focus = app.focus;
    assert!(!press(&mut app, "\t3:y"));
    assert!(app.focus == focus && app.detail_tab == 0 && app.prompt.is_none());
    assert!(press(&mut app, "q"));
}

/// The settings view open, storing in a file of its own.
fn app_with_settings(name: &str) -> App {
    let mut app = app();
    let dir = std::env::temp_dir().join(format!("lazyistio-ui-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    app.kube_context = Some("kind-lazyistio-lab".into());
    app.load_config(dir.join("config.yaml"));
    app.set_detected(config::Detected::from([
        (
            Setting::IstiodNamespace,
            Finding::found(vec!["istio-system".into()]),
        ),
        (
            Setting::IstiodDeployment,
            Finding {
                note: Some("also found: istio-system/istiod-1-28".into()),
                ..Finding::found(vec!["istiod-1-29".into()])
            },
        ),
        (
            Setting::InjectionLabels,
            Finding::failed("unable to list namespaces: forbidden"),
        ),
        (
            Setting::RootNamespace,
            Finding::nothing("no ConfigMap istio-1-29 in istio-system"),
        ),
    ]));
    press(&mut app, ":config\n");
    app
}

#[rstest]
#[tokio::test]
async fn settings_tell_where_each_value_comes_from(
    #[values((80, 24), (120, 36), (180, 50))] (w, h): (u16, u16),
) {
    let mut app = app_with_settings(&format!("sources-{w}"));
    // The one of the temporary directory is as long as the system wants.
    app.config_path = Some("/home/me/.config/lazyistio/config.yaml".into());
    let screen = draw(&mut app, w, h);
    row(&screen, " Settings ");
    assert!(
        row(&screen, "istiod deployment").contains("detected"),
        "{screen}"
    );
    assert!(
        row(&screen, "injection labels").contains("default ▲"),
        "{screen}"
    );
    // The last one is further down on a small screen.
    if h > 24 {
        assert!(row(&screen, "log lines").contains("200"), "{screen}");
    }
    row(&screen, "Namespace of the control plane.");
    press(&mut app, "↓");
    row(&draw(&mut app, w, h), "also found:");
    press(&mut app, "↓");
    row(&draw(&mut app, w, h), "detection failed");
    let (_, text) = copied(&mut app);
    assert_eq!(text.lines().count(), 1 + Setting::ALL.len(), "{text}");
    // Closing it gives back what was there.
    press(&mut app, "\x1b");
    row(&draw(&mut app, w, h), "▸ Outbound");
}

#[tokio::test]
async fn settings_can_be_changed_and_reset() {
    let mut app = app_with_settings("edit");
    let path = app.config_path.clone().unwrap();
    app.config_cursor = Some(4);
    // A bad value stays in the prompt with the reason.
    press(&mut app, "\nEdge!\n");
    row(&draw(&mut app, 120, 36), "✗ \"Edge!\" is not a valid name");
    press(&mut app, "\x08\x08\x08\x08\x08\x08edge, edge-2\n");
    assert_eq!(app.notice, Some(Ok("saved: gateway namespaces".into())));
    // Effective at once, on screen and off.
    assert_eq!(
        app.profile.route_namespaces("shop"),
        ["shop", "istio-system", "edge", "edge-2"]
    );
    app.cluster = ClusterState::Loading;
    let screen = draw(&mut app, 120, 36);
    assert!(
        row(&screen, "gateway namespaces  ").contains("custom"),
        "{screen}"
    );
    let stored = config::load(&path, "kind-lazyistio-lab").unwrap();
    assert_eq!(stored, app.custom);
    assert_eq!(config::load(&path, "other"), Ok(Default::default()));

    app.cluster = ClusterState::Error("x".into());
    press(&mut app, "d");
    assert!(app.profile.gateway_namespaces.is_empty());
    assert_eq!(
        config::load(&path, "kind-lazyistio-lab"),
        Ok(Default::default())
    );
    // Confirming the detected value does not freeze it.
    app.config_cursor = Some(1);
    press(&mut app, "\n\n");
    assert_eq!(app.custom, Default::default());
    // Keys of the view underneath do nothing.
    press(&mut app, "e3/");
    assert!(!app.show_inbound && app.detail_tab == 0 && app.prompt.is_none());
}

#[tokio::test]
async fn ports_can_be_changed() {
    let mut app = app_with_settings("ports");
    app.cluster = ClusterState::Error("x".into());
    app.config_cursor = Setting::ALL
        .iter()
        .position(|s| *s == Setting::EnvoyAdminPort);
    press(&mut app, "\n\x08\x08\x08\x08\x0870000\n");
    row(&draw(&mut app, 120, 36), "✗ enter a number from 1 to 65535");
    press(&mut app, "\x08\x08\x08\x08\x0815099\n");
    assert_eq!(app.profile.envoy_admin_port, 15099);
    let result = Ok((app.detected.clone(), None));
    app.apply(AppEvent::Discovered {
        generation: 1,
        result,
    });
    let commands = app.commands.entries();
    assert!(
        commands
            .iter()
            .any(|e| e.text.ends_with("--proxy-admin-port 15099")),
        "{commands:?}"
    );
}

#[tokio::test]
async fn a_broken_config_file_is_reported_and_kept() {
    let mut app = app_with_settings("broken");
    let path = app.config_path.clone().unwrap();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, "contexts:\n  lab: {logLine: 5}\n").unwrap();
    app.load_config(path.clone());
    row(
        &draw(&mut app, 180, 50),
        "▲ config file ignored, see :config",
    );
    press(&mut app, "\n");
    assert!(app.prompt.is_none());
    row(&draw(&mut app, 120, 36), "▲ fix the config file");
    row(&draw(&mut app, 120, 36), "✗ config file ignored");
    assert!(std::fs::read_to_string(&path).unwrap().contains("logLine:"));
    std::fs::write(&path, "contexts:\n  kind-lazyistio-lab: {logLines: 5}\n").unwrap();
    press(&mut app, "r");
    assert_eq!((app.config_err.clone(), app.profile.log_lines), (None, 5));
}

/// `(what, text)` copied by `y`.
fn copied(app: &mut App) -> (String, String) {
    press(app, "y");
    assert!(std::mem::take(&mut app.copy_requested));
    let c = copyable(app).expect("something to copy");
    (c.what, c.text)
}

#[tokio::test]
async fn y_copies_what_is_in_focus() {
    let mut app = app();
    assert_eq!(
        copied(&mut app),
        ("pod name".into(), "productpage-v1-54bb874995-r4t6h".into())
    );
    app.focus = Focus::Namespaces;
    assert_eq!(copied(&mut app).1, "default");
    app.focus = Focus::Cluster;
    assert_eq!(copied(&mut app).1, "kind-lazyistio-lab");
    app.focus = Focus::Commands;
    assert_eq!(copied(&mut app).1, "istioctl analyze -n default -o json");

    app.focus = Focus::Detail;
    let (what, path) = copied(&mut app);
    assert_eq!(what, "route path");
    assert!(
        path.starts_with("When this pod calls reviews:9080  with header end-user=jason\n"),
        "{path}"
    );
    assert!(
        path.contains("cluster  outbound|9080|v2|reviews.default.svc.cluster.local"),
        "{path}"
    );
    assert!(!path.contains('┆') && !path.contains('…'), "{path}");
    press(&mut app, "3");
    assert!(copied(&mut app).1.contains("10.244.0.14"));
    press(&mut app, "4");
    let (what, line) = copied(&mut app);
    assert_eq!(
        (what.as_str(), &line),
        ("log line", &app.log_lines().last().unwrap().to_string())
    );

    press(&mut app, ":vs reviews\n");
    let (what, yaml) = copied(&mut app);
    assert_eq!(what, "YAML of VirtualService reviews");
    assert!(
        yaml.contains("kind: VirtualService") && !yaml.contains("managedFields"),
        "{yaml}"
    );
}

#[tokio::test]
async fn y_copies_a_diagnosis_with_its_log_line() {
    let mut app = app_with_request();
    app.focus = Focus::Detail;
    // Nothing to paste while the evidence is on its way.
    assert_eq!(copyable(&app), None);
    diagnose_open_request(&mut app);
    let (_, text) = copied(&mut app);
    assert!(text.starts_with("503 UH  GET /reviews/0\n"), "{text}");
    assert!(
        text.contains("Subset v3 selects no pods") && text.contains("Next steps"),
        "{text}"
    );
    assert!(
        text.trim_end()
            .ends_with(&app.request.as_ref().unwrap().line),
        "{text}"
    );

    // The confirmation leaves with the next key.
    app.notice = Some(Ok("copied: diagnosis".into()));
    row(&draw(&mut app, 80, 24), "✓ copied: diagnosis");
    press(&mut app, "2");
    assert!(!draw(&mut app, 80, 24).contains("copied"));
}

#[tokio::test]
async fn command_prompt_goes_to_a_namespace() {
    for keys in [
        ":ns kube-system\n",
        ":namespace kube-system\n",
        ":kube-system\n",
        ":kube-s\n",
    ] {
        let mut app = app();
        assert!(!press(&mut app, keys));
        assert_eq!(app.selected_namespace(), Some("kube-system"), "{keys:?}");
        assert!(app.focus == Focus::Workloads && app.prompt.is_none());
    }
    // Picking with the arrows, completing with Tab.
    let mut app = app();
    press(&mut app, ":ns kube↓↓\n");
    assert_eq!(app.selected_namespace(), Some("kube-public"));
    press(&mut app, ":n\t");
    assert_eq!(app.prompt.as_ref().unwrap().text, "ns ");
    press(&mut app, "loc\t\n");
    assert_eq!(app.selected_namespace(), Some("local-path-storage"));
}

#[tokio::test]
async fn command_prompt_is_forgiving_and_leaves_no_trace() {
    let mut app = app();
    press(&mut app, ":nada\n");
    row(&draw(&mut app, 120, 36), "no command or namespace \"nada\"");
    // Keys typed in the prompt are text, not shortcuts.
    assert!(!press(&mut app, "q"));
    assert_eq!(app.prompt.as_ref().unwrap().text, "nadaq");
    press(&mut app, "\x1b");
    assert!(app.prompt.is_none());
    press(&mut app, ":\x08");
    assert!(app.prompt.is_none());
    assert_eq!(app.selected_namespace(), Some("default"));
    assert!(press(&mut app, ":q\n"));
}

#[tokio::test]
async fn command_prompt_opens_things() {
    let mut app = app();
    press(&mut app, ":vs reviews\n");
    row(&draw(&mut app, 120, 36), " VS reviews ");
    press(&mut app, ":pods ratings\n");
    row(&draw(&mut app, 120, 36), " ratings-v1-5dc79b6bcd-lm2vz ");
    press(&mut app, ":logs\n");
    assert!(app.showing_logs() && app.focus == Focus::Detail);
}

#[rstest]
#[tokio::test]
async fn prompt_shows_completions(#[values((80, 24), (120, 36))] (w, h): (u16, u16)) {
    let mut app = app();
    press(&mut app, ":");
    let screen = draw(&mut app, w, h);
    row(&screen, "ns ");
    row(&screen, "go to a namespace");
    row(&screen, "VirtualService");
    press(&mut app, "vs ");
    let screen = draw(&mut app, w, h);
    row(&screen, "vs reviews");
    row(&screen, "view in namespace");
}

#[tokio::test]
async fn resources_are_separated_by_kind() {
    let mut app = app();
    let screen = draw(&mut app, 120, 50);
    row(&screen, "all 10  VS 3  DR 4  GW 1  AP 1  PA 1");

    press(&mut app, ":dr\n");
    assert_eq!(app.visible_resources().len(), 4);
    let screen = draw(&mut app, 120, 50);
    row(&screen, "Resources · DestinationRule");
    row(&screen, "1/4");
    // `t` walks the kinds that exist and comes back to all.
    press(&mut app, "t");
    assert_eq!(app.resource_kind, Some("Gateway"));
    press(&mut app, "TT");
    assert_eq!(app.resource_kind, Some("VirtualService"));
    press(&mut app, "T");
    assert_eq!(app.resource_kind, None);
    // Enter opens what is highlighted in the filtered list.
    press(&mut app, ":ap\n\n");
    row(&draw(&mut app, 120, 50), " AP ratings-viewer ");
    // Esc: resource, then kind, then quit.
    assert!(!press(&mut app, "\x1b"));
    assert!(!press(&mut app, "\x1b"));
    assert_eq!(app.resource_kind, None);
    assert!(press(&mut app, "\x1b"));

    press(&mut app, ":ef\n");
    row(&draw(&mut app, 120, 50), "no EnvoyFilter in this namespace");
}

#[tokio::test]
async fn slash_filters_the_list_in_focus() {
    let mut app = app();
    press(&mut app, "/REV");
    assert_eq!(app.selected_ns_workloads().len(), 3);
    row(&draw(&mut app, 120, 36), "enter apply");
    press(&mut app, "\n↓\n");
    assert!(
        app.selected_workload
            .as_ref()
            .unwrap()
            .name
            .starts_with("reviews-v2")
    );
    app.focus = Focus::Workloads;
    row(&draw(&mut app, 120, 36), "Workloads · default /REV");
    // Esc in the prompt restores the filter; Esc in the list drops it.
    press(&mut app, "/xyz\x1b");
    assert_eq!(app.filters.workloads, "REV");
    press(&mut app, "\x1b");
    assert_eq!(app.selected_ns_workloads().len(), 7);

    // Subsets and hosts count too.
    app.focus = Focus::Resources;
    press(&mut app, "/80%\n");
    assert_eq!(app.visible_resources().len(), 1);

    // The namespace only changes on Enter.
    app.focus = Focus::Namespaces;
    press(&mut app, "/public");
    assert_eq!(app.selected_namespace(), Some("default"));
    press(&mut app, "\n");
    assert_eq!(app.selected_namespace(), Some("kube-public"));
    row(&draw(&mut app, 120, 36), "▸ kube-public");
}

#[tokio::test]
async fn logs_can_be_filtered_and_diagnosed() {
    let mut app = app();
    app.focus = Focus::Detail;
    app.detail_tab = LOGS_TAB;
    press(&mut app, "/ 503 \n");
    let screen = draw(&mut app, 120, 36);
    assert_eq!(screen.matches("17:41:02").count(), 1, "{screen}");
    row(&screen, "/ 503 ");
    press(&mut app, "\n");
    assert_eq!(
        app.request.as_ref().unwrap().entry.as_ref().unwrap().status,
        503
    );
    // Back to the logs, still filtered.
    press(&mut app, "\x1b");
    assert_eq!(app.log_lines().len(), 1);
}

/// Namespaces that were asked for, from the pod watches in the command log.
fn watched(app: &App) -> Vec<(String, bool)> {
    app.commands
        .entries()
        .iter()
        .skip(6) // the fixture's own
        .filter_map(|e| {
            let ns = e
                .text
                .strip_prefix("kubectl get pods -n ")?
                .strip_suffix(" --watch")?;
            Some((ns.to_string(), e.outcome == Outcome::Cancelled))
        })
        .collect()
}

#[tokio::test]
async fn only_the_namespace_where_the_user_stops_is_loaded() {
    use std::time::{Duration, Instant};
    let mut app = app();
    let start = Instant::now();
    let at = |ms: u64| start + Duration::from_millis(ms);
    // The first one loads at once.
    assert!(app.sync_namespace(at(0)));
    assert_eq!(watched(&app), [("default".to_string(), false)]);
    assert!(!app.sync_namespace(at(50)));

    // Scrolling through the list loads nothing on the way.
    app.focus = Focus::Namespaces;
    for i in 1..=3 {
        app.move_selection(1);
        app.sync_namespace(at(100 * i));
    }
    row(&draw(&mut app, 120, 36), "loading pods…");
    assert_eq!(watched(&app).len(), 1);
    app.sync_namespace(at(600));
    assert_eq!(
        watched(&app),
        [
            ("default".to_string(), true),
            ("kube-public".to_string(), false)
        ]
    );
}

#[tokio::test]
async fn pods_keep_the_cursor_and_come_back_at_once() {
    use std::time::{Duration, Instant};
    let mut app = app();
    let start = Instant::now();
    app.sync_namespace(start);
    let snapshot = |names: &[&str], complete| k8s::PodSnapshot {
        workloads: names.iter().map(|n| workload(n, "sa", true)).collect(),
        complete,
    };
    app.set_workloads("default".into(), snapshot(&["b", "d"], false));
    row(&draw(&mut app, 120, 36), "refreshing…");
    app.workloads_list.select(Some(1));
    app.set_workloads("default".into(), snapshot(&["a", "b", "c", "d"], true));
    assert_eq!(app.workloads_list.selected(), Some(3));
    // Pods of a namespace no longer on screen are ignored.
    app.set_workloads("other".into(), snapshot(&["x"], true));
    assert_eq!(app.workloads.len(), 4);

    // Away and back: the last known pods show up before the new listing.
    press(&mut app, ":kube-public\n");
    app.sync_namespace(start + Duration::from_secs(1));
    app.sync_namespace(start + Duration::from_secs(2));
    assert!(app.workloads.is_empty());
    press(&mut app, ":default\n");
    app.sync_namespace(start + Duration::from_secs(3));
    assert_eq!(app.workloads.len(), 4);
    assert!(!app.workloads_loaded);
    // The first page of the new listing does not shrink the list.
    app.set_workloads("default".into(), snapshot(&["a"], false));
    assert_eq!(app.workloads.len(), 4);
}

#[test]
fn left_heights_fill_the_column_and_follow_focus() {
    let focuses = [
        Focus::Cluster,
        Focus::Namespaces,
        Focus::Workloads,
        Focus::Resources,
        Focus::Commands,
    ];
    for total in [10, 23, 35, 49, 80] {
        for focus in focuses {
            let h = left_heights(total, 2, 6, 40, 40, 40, focus);
            assert_eq!(h.iter().sum::<u16>(), total, "{total} {focus:?} {h:?}");
        }
    }
    // The command log gives way on short screens, unless it is in use.
    assert_eq!(left_heights(23, 2, 6, 40, 40, 40, Focus::Workloads)[4], 0);
    assert!(left_heights(23, 2, 6, 40, 40, 40, Focus::Commands)[4] >= 5);
    let workloads = left_heights(49, 2, 6, 40, 40, 40, Focus::Workloads);
    let resources = left_heights(49, 2, 6, 40, 40, 40, Focus::Resources);
    assert!(workloads[2] > resources[2] && resources[3] > workloads[3]);
    // When everything fits, Resources takes only what it needs.
    assert_eq!(left_heights(49, 2, 6, 7, 10, 40, Focus::Cluster)[3], 12);
}

#[test]
fn a_wrapped_check_stays_under_its_value() {
    let rows = |text: &'static str, max| -> Vec<String> {
        let rows = wrap_line(Line::from(text), max);
        rows.iter().map(Line::to_string).collect()
    };
    assert_eq!(
        rows("  ? remote    the policies are not visible", 28),
        [
            "  ? remote    the policies",
            "              are not",
            "              visible"
        ]
    );
    // Too narrow for a column, and a mark without a label.
    assert_eq!(
        rows("✗ endpoints    none healthy", 18),
        ["✗ endpoints   ", "  none healthy"]
    );
    assert_eq!(rows("✗ no pods here", 10), ["✗ no pods", "  here"]);
}

#[test]
fn wrapping_keeps_indentation_and_loses_no_text() {
    let line = Line::from("   └─ alpha beta gamma delta");
    let rows: Vec<String> = wrap_line(line, 18).iter().map(Line::to_string).collect();
    assert_eq!(rows, ["   └─ alpha beta", "        gamma", "        delta"]);
    // No space to break at: hard-split instead of overflowing.
    let rows = wrap_line(Line::from("x".repeat(25)), 10);
    assert!(rows.iter().all(|r| r.width() <= 10));
    assert_eq!(
        rows.iter()
            .map(|r| r.to_string().matches('x').count())
            .sum::<usize>(),
        25
    );
}

#[test]
fn truncation_keeps_the_pod_suffix() {
    assert_eq!(truncate("reviews", 7), "reviews");
    assert_eq!(truncate("reviews", 4), "rev…");
    assert_eq!(
        truncate_pod("productpage-v1-54bb874995-r4t6h", 20),
        "productpage-v1…r4t6h"
    );
}

/// The xDS tab of productpage: pushes of different ages, one of them refused.
fn app_with_pushes(rejected: bool) -> App {
    let mut app = app();
    let now = unix_now();
    let at = |ago: i64| time::date(now - ago).replace(' ', "T") + ":00.482Z";
    let version = |ago: i64, n: u32| format!("{}/{n}", at(ago).replace(".482", ""));
    let mut dump = config_dump();
    let mut n = 0;
    for section in dump["configs"].as_array_mut().unwrap() {
        for list in section.as_object_mut().unwrap().values_mut() {
            for entry in list.as_array_mut().unwrap() {
                let state = if entry["active_state"].is_object() {
                    &mut entry["active_state"]
                } else {
                    entry
                };
                n += 1;
                state["version_info"] = json!(version(3600 * n, 60 - n as u32));
                state["last_updated"] = json!(at(3600 * n));
            }
        }
    }
    if rejected {
        dump["configs"].as_array_mut().unwrap().push(json!({"dynamic_listeners": [{
            "name": "virtualInbound",
            "active_state": {"version_info": version(90_000, 12), "last_updated": at(90_000),
                "listener": {"name": "virtualInbound", "traffic_direction": "INBOUND"}},
            "error_state": {"last_update_attempt": at(120), "details":
                "Error adding/updating listener(s) virtualInbound: Didn't find a registered implementation for 'envoy.filters.http.luaa'"},
        }]}));
    }
    app.set_envoy(envoy::EnvoyView::new(&dump));
    app.detail_tab = XDS_TAB;
    app.focus = Focus::Detail;
    app
}

#[rstest]
#[tokio::test]
async fn screens_of_the_pushes(#[values((80, 24), (120, 36), (180, 50))] (w, h): (u16, u16)) {
    let mut app = app_with_pushes(true);
    let screen = draw(&mut app, w, h);
    row(&screen, "● in sync with istiod  ✗ 1 rejected");
    // Refused first, whatever its age.
    assert!(row(&screen, "✗ virtualInb").contains("LDS"), "{screen}");
    assert!(row(&screen, "TYPE").contains("PUSH"), "{screen}");
    row(&screen, "✗ rejected");
    row(&screen, "envoy.filters.http.luaa");
    press(&mut app, "↓");
    row(&draw(&mut app, w, h), "● in use");
}

#[tokio::test]
async fn pushes_can_be_narrowed_opened_and_copied() {
    let mut app = app_with_pushes(true);
    let (what, text) = copied(&mut app);
    assert_eq!(what, "resource status");
    assert!(
        text.contains("the previous version stays in use") && text.contains("#12, computed"),
        "{text}"
    );

    press(&mut app, "/v3\n");
    let screen = draw(&mut app, 120, 36);
    row(&screen, "/v3");
    assert!(!screen.contains("✗ virtualInbound"), "{screen}");
    press(&mut app, "\x1bt");
    assert_eq!(app.pushed_kind, Some(Kind::Listener));
    assert_eq!(app.visible_pushed().len(), 2);
    press(&mut app, "\n");
    let screen = draw(&mut app, 120, 36);
    row(&screen, "LDS virtualInbound");
    row(&screen, "✗ update rejected: Error adding");
    row(&screen, "version in use below");
    row(&screen, "traffic_direction: INBOUND");
    row(&screen, "esc back");
    assert_eq!(copied(&mut app).0, "YAML of listener virtualInbound");

    // Fixed in the meantime: the open resource and the cursor follow.
    let fresh = app_with_pushes(false).envoy.take().unwrap();
    app.set_envoy(fresh);
    row(&draw(&mut app, 120, 36), "LDS virtualInbound");
    // Closed step by step: the resource, the type, then the app.
    assert!(!press(&mut app, "\x1b"));
    assert!(!press(&mut app, "\x1b"));
    assert_eq!(app.pushed_kind, None);
    assert!(!draw(&mut app, 120, 36).contains("rejected"));
    assert!(press(&mut app, "\x1b"));
}

const CALM: &str = "\
pilot_info{version=\"1.29.2\"} 1
pilot_xds{version=\"1.29.2\"} 118
istiod_uptime_seconds 268000
process_resident_memory_bytes 1.93e+08
pilot_proxy_convergence_time_bucket{le=\"0.1\"} 900
pilot_proxy_convergence_time_bucket{le=\"0.5\"} 1000
pilot_proxy_convergence_time_bucket{le=\"+Inf\"} 1000
pilot_xds_config_size_bytes_bucket{type=\"cds\",le=\"1e+06\"} 100
pilot_xds_config_size_bytes_bucket{type=\"cds\",le=\"+Inf\"} 100
pilot_xds_pushes{type=\"cds\"} 420
pilot_xds_pushes{type=\"eds\"} 3170
pilot_push_triggers{type=\"endpoint\"} 2900
pilot_push_triggers{type=\"config\"} 38
pilot_inbound_updates{type=\"eds\"} 3010
citadel_server_root_cert_expiry_timestamp 2.1e+09
";

fn replica(name: &str, metrics: Result<&str, &str>) -> Replica {
    Replica {
        name: name.into(),
        ready: metrics.is_ok(),
        restarts: 0,
        metrics: metrics.map(Metrics::parse).map_err(String::from),
    }
}

#[rstest]
#[tokio::test]
async fn screens_of_istiod(#[values((80, 24), (120, 36), (180, 50))] (w, h): (u16, u16)) {
    let mut app = app();
    press(&mut app, ":istiod\n");
    row(&draw(&mut app, w, h), "reading the metrics of istiod");
    let reading = |at: i64, text: &str| Reading {
        at,
        replicas: vec![
            replica("istiod-7d4b9c6f8-k2x9p", Ok(text)),
            replica("istiod-7d4b9c6f8-w8r4z", Err("no answer in 10s")),
        ],
    };
    app.apply(AppEvent::ControlPlane(Ok(reading(1_800_000_000, CALM))));
    let screen = draw(&mut app, w, h);
    assert!(row(&screen, "k2x9p").contains("118"), "{screen}");
    assert!(
        row(&screen, "w8r4z").contains("▲ no answer in 10s"),
        "{screen}"
    );
    row(&screen, "▲ the results below cover 1 of 2");
    row(&screen, "● push p99     ≤ 0.5s");
    row(&screen, "08:00 UTC · r reads again");

    let worse = format!(
        "{CALM}pilot_total_xds_rejects{{type=\"lds\"}} 3\n\
        pilot_xds_lds_reject{{node=\"relay-6c9-x2z4p.shop\",err=\"INVALID_ARGUMENT\"}} 3\n"
    );
    app.apply(AppEvent::ControlPlane(Ok(reading(1_800_000_120, &worse))));
    let screen = draw(&mut app, w, h);
    row(&screen, "compared with 2min earlier");
    row(&screen, "✗ rejected");
    row(&screen, "LDS by relay-6c9-x2z4p.shop");
    let (what, text) = copied(&mut app);
    assert_eq!(what, "istiod report");
    assert!(
        text.contains("root CA") && text.contains("Activity since the last reading"),
        "{text}"
    );

    // A failed read keeps what is known.
    app.apply(AppEvent::ControlPlane(Err(anyhow::anyhow!(
        "listing pods: forbidden"
    ))));
    let screen = draw(&mut app, w, h);
    row(&screen, "✗ unable to read istiod: listing");
    row(&screen, "k2x9p");
    press(&mut app, "\x1b");
    row(&draw(&mut app, w, h), "▸ Outbound");
}

#[tokio::test]
async fn istiod_is_read_only_when_asked() {
    let mut app = app();
    let read = |app: &App| {
        app.commands
            .entries()
            .iter()
            .filter(|e| e.text.contains("15014"))
            .count()
    };
    app.fetch_what_shows();
    assert_eq!(read(&app), 0);
    app.focus = Focus::Cluster;
    press(&mut app, "\n");
    assert!(app.istiod.open && app.istiod.loading);
    app.fetch_what_shows();
    // Not again while the answer is on its way.
    press(&mut app, "r");
    assert_eq!(read(&app), 1);
    app.apply(AppEvent::ControlPlane(Ok(Reading {
        at: 0,
        replicas: vec![replica("istiod-1", Ok(CALM))],
    })));
    press(&mut app, "r");
    assert_eq!(read(&app), 2);
    // Keys of the view underneath do nothing, and opening something closes it.
    press(&mut app, "3");
    assert_eq!(app.detail_tab, 0);
    press(&mut app, ":endpoints\n");
    assert!(!app.istiod.open);
    assert_eq!(app.detail_tab, 2);
}

/// Routes of two VirtualServices to clusters the sidecar does not have.
#[rstest]
#[tokio::test]
async fn a_route_to_a_missing_cluster_tells_why(
    #[values((80, 24), (120, 36), (180, 50))] (w, h): (u16, u16),
) {
    let mut app = app();
    let cluster = |rest: &str| format!("outbound|{rest}.default.svc.cluster.local");
    let mut dump = config_dump();
    let vhost = |service: &str, port: u16, to: String| {
        json!({"name": format!("{service}.default.svc.cluster.local:{port}"),
        "routes": [{"metadata": istio_metadata("virtual-service", service), "match": {"prefix": "/"}, "route": {"cluster": to}}]})
    };
    dump["configs"].as_array_mut().unwrap().insert(
        0,
        json!({"dynamic_route_configs": [{"route_config": {"name": "80",
        "virtual_hosts": [
            vhost("reviews", 80, cluster("80|v1|reviews")),
            vhost("reviews", 9081, cluster("9080|v9|reviews")),
            vhost("details", 80, cluster("9999||details")),
            vhost("ratings", 80, cluster("80|v1|ratings")),
        ]}}]}),
    );
    app.envoy = None;
    app.set_envoy(envoy::EnvoyView::new(&dump));
    // Starts on a route that works.
    assert!(
        app.visible_routes()[app.routes_cursor]
            .vhost
            .ends_with(":9080")
    );
    app.focus = Focus::Detail;
    for (filter, note, reasons) in [
        (
            "reviews.default.svc.cluster.local:80",
            "NC",
            &[
                "Service reviews has no port 80",
                "Istio repeats every VirtualService on port 80",
            ][..],
        ),
        (
            ":9081",
            "✗",
            &["no DestinationRule defines subset v9 of reviews"],
        ),
        (
            "details.default.svc.cluster.local:80",
            "✗",
            &["Service details has no port 9999, it is served on 9080"],
        ),
        ("ratings", "✗", &["the sidecar does not know ratings"]),
    ] {
        app.filters.routes = filter.to_string();
        app.routes_cursor = 0;
        let screen = draw(&mut app, w, h);
        let line = screen
            .lines()
            .find(|l| l.contains(" 100%") && !l.contains('┆'))
            .unwrap();
        let detail = &line[line.find("100%").unwrap()..];
        assert_eq!(detail.contains('✗'), note == "✗", "{screen}");
        if h > 24 {
            row(
                &screen,
                if note == "✗" {
                    "missing → 503 NC"
                } else {
                    "no port 80 (503)"
                },
            );
            // It never gets out.
            assert!(!screen.contains("leaves the pod"), "{screen}");
            reasons.iter().for_each(|r| {
                row(&screen, r);
            });
        }
    }
    // Still on its way: not an error.
    dump["configs"].as_array_mut().unwrap().push(
        json!({"dynamic_warming_clusters": [{"cluster": {"name": cluster("80|v1|ratings")}}]}),
    );
    app.set_envoy(envoy::EnvoyView::new(&dump));
    assert_eq!(
        missing(
            &app,
            &envoy::destinations(&app.visible_routes()[0].route)[0]
        ),
        None
    );
}

#[tokio::test]
async fn the_path_tells_who_is_at_the_other_end() {
    let mut app = app();
    let cluster = |host: &str| format!("outbound|80||{host}");
    let hosts = [
        "egress.default.svc.cluster.local",
        "payment-gateway.shop.svc.cluster.local",
        "api.example.com",
        "a.default.svc.cluster.local",
        "b.default.svc.cluster.local",
    ];
    let vhosts: Vec<Value> = hosts
        .iter()
        .map(|h| {
            json!({"name": format!("{h}:80"),
        "routes": [{"match": {"prefix": "/"}, "route": {"cluster": cluster(h)}}]})
        })
        .collect();
    let eps: Vec<Value> = hosts
        .iter()
        .enumerate()
        .map(|(i, h)| {
            json!({"endpoint_config": {"cluster_name": cluster(h),
        "endpoints": [{"lb_endpoints": [{"health_status": "HEALTHY", "endpoint": {"address":
            {"socket_address": {"address": format!("10.0.0.{i}"), "port_value": 80}}}}]}]}})
        })
        .collect();
    let mut view = envoy::EnvoyView::new(&json!({"configs": [
        {"dynamic_endpoint_configs": eps},
        {"dynamic_route_configs": [{"route_config": {"name": "80", "virtual_hosts": vhosts}}]}]}));
    view.outbound_tls = vec![
        (cluster(hosts[1]), Outbound::Auto(1, 1)),
        (cluster(hosts[3]), Outbound::Auto(1, 1)),
        (cluster(hosts[4]), Outbound::Auto(0, 1)),
    ];
    app.envoy = Some(view);
    app.workloads[0].ip = "10.0.0.0".into();
    app.workloads[0].is_gateway = true;
    app.focus = Focus::Detail;
    for (host, expected) in hosts.iter().zip([
        "arrives at a gateway, which routes it further",
        // Its pods are not known here, and a name is not enough.
        "arrives at the other pod ",
        "arrives at a host outside the mesh, known through a ServiceEntry",
        "arrives at the other pod's sidecar ─▶ app",
        "arrives at the other pod's app directly: no sidecar",
    ]) {
        app.filters.routes = host.to_string();
        let screen = draw(&mut app, 180, 50);
        row(&screen, "leaves the pod");
        row(&screen, expected);
    }
}

/// With a `Sidecar` resource, not being known to the proxy does not mean being
/// outside the mesh.
#[rstest]
#[tokio::test]
async fn simulation_reads_the_sidecar_resource(
    #[values((80, 24), (120, 36), (180, 50))] (w, h): (u16, u16),
) {
    let mut app = app();
    let sidecar = json!({"kind": "Sidecar", "metadata": {"namespace": "default", "name": "narrow"}, "spec": {"egress": [
        {"hosts": ["./details.default.svc.cluster.local", "./orders.default.svc.cluster.local"]},
        {"port": {"number": 9080, "protocol": "HTTP"}, "hosts": ["./ratings.default.svc.cluster.local"]}]}});
    let simulate = |app: &mut App, text: &str| {
        press(app, &format!(":simulate\n{}{text}\n", "\x08".repeat(80)));
        // Lines wrap: compare without the breaks.
        draw(app, w, h);
        copied(app).1
    };
    app.focus = Focus::Detail;
    let text = simulate(&mut app, "payments/");
    row(
        &text,
        "The sidecar does not know payments: it goes straight to its address",
    );
    row(&text, "no Sidecar resource in this namespace applies");

    app.resources.push(IstioResource::from_manifest(sidecar));
    let text = simulate(&mut app, "payments/");
    row(
        &text,
        "payments is left out by the egress of Sidecar/narrow: it goes straight to its address",
    );
    row(&text, "it may still be in the mesh");
    assert!(!text.contains("unknown to the mesh"), "{text}");
    row(
        &simulate(&mut app, "ratings/"),
        "Sidecar/narrow only lists ratings on port 9080",
    );
    row(
        &simulate(&mut app, "orders/"),
        "Sidecar/narrow lists it: check that the Service",
    );
    row(
        &simulate(&mut app, "details/"),
        "The sidecar knows details on port 9080, not on 80",
    );
    // A host of a ServiceEntry, by its cluster.
    let mut view = envoy::EnvoyView::new(&config_dump());
    let name = "outbound|443||api.example.com".to_string();
    view.clusters.push(envoy::ClusterEntry {
        name,
        kind: "STRICT_DNS".into(),
        lb_policy: String::new(),
    });
    app.set_envoy(view);
    let text = simulate(&mut app, "https://api.example.com/");
    row(&text, "The connection goes to api.example.com :443.");
    row(
        &text,
        "the application starts TLS itself: HTTP routes do not apply",
    );
}

#[tokio::test]
async fn a_service_entry_can_be_part_of_the_mesh() {
    let mut app = app_with_canary();
    let cluster = "outbound|80||relay.mesh.internal".to_string();
    app.envoy.as_mut().unwrap().outbound_tls = vec![(cluster.clone(), Outbound::Auto(1, 1))];
    press(&mut app, "s\n");
    let s = app.simulation.as_ref().unwrap();
    assert!(matches!(app.reach(s, &cluster), Reach::Unknown(_)));
    assert!(matches!(
        app.reach(s, "outbound|80||api.example.com"),
        Reach::External
    ));
}

/// An east-west gateway has no virtual hosts: what counts is that the caller
/// knows the host, and the policies at the destination.
#[rstest]
#[tokio::test]
async fn east_west_gateways_pass_connections_on(
    #[values((80, 24), (120, 36), (180, 50))] (w, h): (u16, u16),
) {
    let mut app = app_with_canary();
    let gateway = (
        "istio-system".to_string(),
        "cross-network-gateway".to_string(),
    );
    app.inbound.value_mut().unwrap().east_west = vec![inbound::EastWest {
        gateway: gateway.clone(),
        only: true,
        hosts: vec!["*.local".into()],
    }];
    app.show_inbound = true;
    app.filters.routes.clear();
    let at = app
        .table_rows()
        .0
        .iter()
        .position(|r| matches!(r.from, Origin::EastWest { .. }))
        .unwrap();
    app.inbound_cursor = at;
    let screen = draw(&mut app, w, h);
    row(&screen, "other networks, via");
    if h > 24 {
        row(&screen, "(its egress must list the host)");
        row(&screen, "gateway  istio-system/cross-network-gateway");
        assert!(!row(&screen, "east-west gateway istio-system").contains("source"));
    }

    press(&mut app, "s");
    assert_eq!(app.prompt.as_ref().unwrap().text, "GET cart-service/");
    press(&mut app, "\n");
    let see = |app: &mut App, evidence: SimulationEvidence| {
        let id = app.request_id();
        app.apply(AppEvent::Simulated { id, evidence });
        draw(app, w, h);
        copied(app).1
    };
    let text = see(&mut app, simulated(vec![], vec![], None));
    assert!(
        !text.contains("404") && !text.contains("outside the mesh"),
        "{text}"
    );
    row(
        &text,
        "from a workload in another network, via east-west gateway istio-system/cross-network-gateway",
    );
    row(
        &text,
        "The request reaches cart-service :80, as long as the caller's sidecar knows the host.",
    );
    row(&text, "? caller    its sidecar must know cart-service");
    row(&text, "✓ gateway   passes the mTLS connection on by SNI");
    // Who calls is not known: a rule about it stays open. Others do not.
    let from = authorization(json!([{"from": [{"source": {"principals": ["*/sa/web"]}}]}]));
    let text = see(&mut app, simulated(vec![from], vec![], None));
    row(&text, "which may deny it");
    row(
        &text,
        "? depends   default/relay rule 1 allows it only with principals */sa/web",
    );
    let post = authorization(json!([{"to": [{"operation": {"methods": ["POST"]}}]}]));
    row(
        &see(&mut app, simulated(vec![post], vec![], None)),
        "403: cart-service :80 denies the request.",
    );
    // Hosts it does not expose, and pods that cannot take mTLS.
    let mut plain = simulated(vec![], vec![], None);
    plain
        .pods
        .values_mut()
        .flatten()
        .flatten()
        .for_each(|p| p.has_sidecar = false);
    row(
        &see(&mut app, plain),
        "is not reachable from other networks",
    );
    app.inbound.value_mut().unwrap().east_west[0].hosts = vec!["*.other".into()];
    press(&mut app, "s\n");
    row(
        &see(&mut app, simulated(vec![], vec![], None)),
        "The east-west gateway does not expose cart-service.",
    );

    // A service its own sidecar does not know, by the egress of a Sidecar.
    app.inbound.value_mut().unwrap().east_west[0].hosts = vec!["*.local".into()];
    app.envoy
        .as_mut()
        .unwrap()
        .routes
        .retain(|r| !r.vhost.starts_with("cart-service"));
    app.envoy
        .as_mut()
        .unwrap()
        .clusters
        .retain(|c| !c.name.contains("cart-service"));
    press(&mut app, "s\n");
    row(
        &see(&mut app, simulated(vec![], vec![], None)),
        "The request reaches cart-service :80, as long as",
    );
}

#[tokio::test]
async fn a_host_the_gateway_lacks_comes_with_what_it_has() {
    let mut app = app_with_canary();
    app.show_inbound = true;
    let gateway = json!({"spec": {"servers": [
        {"port": {"number": 15443, "name": "tls", "protocol": "HTTPS"}, "tls": {"mode": "ISTIO_MUTUAL"}, "hosts": ["*"]}]}});
    let routes = &mut app.inbound.value_mut().unwrap().gateway_routes[0];
    routes.servers = gateway::servers_of(&gateway);
    press(&mut app, &format!("s{}nothing/\n", "\x08".repeat(80)));
    let screen = draw(&mut app, 180, 50);
    row(&screen, "404: the gateway has no virtual host for nothing.");
    row(&screen, "listens  :15443 HTTPS ISTIO_MUTUAL  *");
    row(&screen, "hosts, not this one");
    row(&screen, "to here  cart-service.services.example.com:80");

    // Terminating mTLS, it is called with plain HTTP by the applications.
    app.inbound.value_mut().unwrap().gateway_routes[0]
        .routes
        .iter_mut()
        .for_each(|r| r.config = "https.15443.tls.public.edge".into());
    press(
        &mut app,
        &format!("s{}cart-service.services.example.com/\n", "\x08".repeat(80)),
    );
    let screen = draw(&mut app, 180, 50);
    assert!(!screen.contains("404"), "{screen}");
    row(&screen, "GET http://cart-service.services.example.com/");
    row(
        &screen,
        "from a workload in another cluster, via gateway edge/public",
    );
}

/// A gateway that ends the mTLS of other clusters knows full names only.
#[tokio::test]
async fn a_mutual_gateway_needs_the_full_name() {
    let mut app = app_with_canary();
    app.show_inbound = true;
    let full = "cart-service.default.svc.cluster.local";
    let gateway = json!({"spec": {"servers": [
        {"port": {"number": 15443, "name": "tls", "protocol": "HTTPS"}, "tls": {"mode": "ISTIO_MUTUAL"}, "hosts": ["*.local"]}]}});
    let found = app.inbound.value_mut().unwrap();
    let routes = &mut found.gateway_routes[0];
    routes.servers = gateway::servers_of(&gateway);
    let rename = |r: &mut envoy::RouteRow| {
        r.config = "https.15443.tls.public.edge".into();
        r.vhost = format!("{full}:15443");
        r.spec.domains = vec![full.to_string()].into();
    };
    routes.routes.iter_mut().for_each(rename);
    found.entries[0].gateways[0]
        .routes
        .as_mut()
        .unwrap()
        .1
        .iter_mut()
        .for_each(rename);

    app.inbound_cursor = 1;
    let screen = draw(&mut app, 180, 50);
    row(&screen, "other clusters, via gateway edge/public");
    row(&screen, "client in another cluster ─▶ its own sidecar");
    press(&mut app, "s");
    assert_eq!(app.prompt.as_ref().unwrap().text, format!("GET {full}/"));

    press(
        &mut app,
        &format!("{}GET cart-service/\n", "\x08".repeat(80)),
    );
    let see = |app: &mut App, policies: Vec<Value>| {
        let id = app.request_id();
        app.apply(AppEvent::Simulated {
            id,
            evidence: simulated(policies, vec![], Some(ingress())),
        });
        draw(app, 180, 50);
        copied(app).1
    };
    let text = see(&mut app, vec![]);
    row(
        &text,
        "from a workload in another cluster, via gateway edge/public",
    );
    row(
        &text,
        "The request reaches cart-service :80, as long as the caller's sidecar knows the host.",
    );
    row(&text, &format!("▲ host      must arrive as {full}"));
    row(&text, "the destination sees the gateway as the caller");
    // The policies there are about the identity of the gateway.
    let from = |ns: &str| authorization(json!([{"from": [{"source": {"namespaces": [ns]}}]}]));
    row(
        &see(&mut app, vec![from("istio-ingress")]),
        "✓ allowed   AP/default/relay rule 1",
    );
    row(
        &see(&mut app, vec![from("web")]),
        "403: cart-service :80 denies the request.",
    );
}

fn gateways() -> Vec<gateway::Gateway> {
    let id = |ns: &str, name: &str| (ns.to_string(), name.to_string());
    let server = |port: u16, name: &str, protocol: &str, tls: Value, host: &str| json!({"port": {"number": port, "name": name, "protocol": protocol}, "tls": tls, "hosts": [host]});
    let gateway = |name: &str, servers: Value, pods: Vec<(&str, bool)>| gateway::Gateway {
        id: id("istio-system", name),
        class: None,
        servers: gateway::servers_of(&json!({"spec": {"servers": servers}})),
        pods: Ok(pods
            .into_iter()
            .map(|(p, ready)| (id("istio-system", p), ready))
            .collect()),
    };
    vec![
        gateway(
            "cross-network-gateway",
            json!([server(
                15443,
                "tls",
                "HTTPS",
                json!({"mode": "ISTIO_MUTUAL"}),
                "*.local"
            )]),
            vec![
                ("istio-eastwestgateway-5d8f7c9b6d-x2k4q", true),
                ("istio-eastwestgateway-5d8f7c9b6d-pl2mk", true),
            ],
        ),
        gateway(
            "egress",
            json!([server(
                443,
                "tls",
                "TLS",
                json!({"mode": "PASSTHROUGH"}),
                "api.partner.com"
            )]),
            vec![],
        ),
        gateway(
            "passthrough",
            json!([server(
                15443,
                "tls",
                "TLS",
                json!({"mode": "AUTO_PASSTHROUGH"}),
                "*.local"
            )]),
            vec![("istio-eastwestgateway-5d8f7c9b6d-x2k4q", true)],
        ),
        gateway(
            "public",
            json!([
                server(
                    80,
                    "web",
                    "HTTP",
                    json!({"httpsRedirect": true}),
                    "*.example.com"
                ),
                server(
                    443,
                    "https",
                    "HTTPS",
                    json!({"mode": "SIMPLE", "credentialName": "c"}),
                    "*.example.com"
                )
            ]),
            vec![
                ("istio-ingressgateway-6f7d5c9b8d-k8s2x", true),
                ("istio-ingressgateway-6f7d5c9b8d-qz4rt", false),
            ],
        ),
    ]
}

#[rstest]
#[tokio::test]
async fn screens_of_the_gateways(#[values((80, 24), (120, 36), (180, 50))] (w, h): (u16, u16)) {
    let mut app = app();
    press(&mut app, ":gws\n");
    row(&draw(&mut app, w, h), "reading gateways…");
    app.apply(AppEvent::Gateways(Ok((gateways(), vec![]))));
    let screen = draw(&mut app, w, h);
    row(&screen, "GATEWAY");
    assert!(row(&screen, "mesh").contains("2/2"), "{screen}");
    row(&screen, ":15443 HTTPS ISTIO_MUTUAL");
    let (what, text) = copied(&mut app);
    assert_eq!(what, "gateway cross-network-gateway");
    row(&text, "the destination sees the gateway as the caller");
    press(&mut app, "↓");
    row(&copied(&mut app).1, "▲ no pod serves it");

    // An east-west one has nothing to list, and says what it does instead.
    press(&mut app, "↓\n");
    row(&draw(&mut app, w, h), "nothing to list here");
    assert!(app.gateways.routes.as_ref().unwrap().pod.is_none());
    press(&mut app, "\x1b/cross\n\n");
    row(&draw(&mut app, w, h), "reading routes…");
    let rows = envoy::route_rows(&json!({"configs": [{"route_config": {
        "name": "https.15443.tls.cross-network-gateway.istio-system", "virtual_hosts": [
            {"name": "relay.shop.svc.cluster.local:15443", "domains": ["relay.shop.svc.cluster.local"], "routes": [
                {"metadata": istio_metadata("virtual-service", "relay"), "match": {"prefix": "/"},
                 "route": {"cluster": "outbound|80||relay.shop.svc.cluster.local"}}]},
            {"name": "web.shop.svc.cluster.local:15443", "domains": ["web.shop.svc.cluster.local"], "routes": [
                {"match": {"prefix": "/"}, "route": {"cluster": "outbound|80||web.shop.svc.cluster.local"}}]}]}}]}));
    let id = (
        "istio-system".to_string(),
        "cross-network-gateway".to_string(),
    );
    app.apply(AppEvent::GatewayRoutes {
        id: ("x".into(), "other".into()),
        result: Ok(vec![]),
    });
    row(&draw(&mut app, w, h), "reading routes…");
    app.apply(AppEvent::GatewayRoutes {
        id,
        result: Ok(rows),
    });
    let screen = draw(&mut app, w, h);
    row(&screen, "relay.shop");
    row(&screen, "web.shop");
    let (_, text) = copied(&mut app);
    row(
        &text,
        "port     :15443 HTTPS ISTIO_MUTUAL  for workloads of the mesh",
    );
    row(
        &text,
        "to       outbound|80||relay.shop.svc.cluster.local  100%",
    );
    row(&text, "source   VS/default/relay");
    press(&mut app, "/web\n");
    assert!(!draw(&mut app, w, h).contains("relay.shop"));
    // Back step by step: the list, its filter, the workload.
    press(&mut app, "\x1b");
    row(&draw(&mut app, w, h), "GATEWAY");
    press(&mut app, "\x1b\x1b");
    assert!(!app.gateways.open);
    row(&draw(&mut app, w, h), "▸ Outbound");
}

/// One gateway with every kind of port: each request goes by the one that
/// takes it.
#[tokio::test]
async fn simulation_picks_the_port_of_the_gateway() {
    let mut app = app_with_canary();
    app.show_inbound = true;
    let vs = json!({"metadata": {"namespace": "default", "name": "db"}, "spec": {"tls": [{
        "match": [{"sniHosts": ["db.example.com"]}], "route": [{"destination": {"host": "cart-service", "port": {"number": 80}}}]}]}});
    let found = app.inbound.value_mut().unwrap();
    found.entries[0].tls = inbound::tls_rows(&vs);
    let routes = &mut found.gateway_routes[0];
    let mesh = routes.routes.iter().cloned().map(|mut r| {
        r.config = "https.15443.mesh.public.edge".into();
        r.vhost = "cart-service.default.svc.cluster.local:15443".into();
        r.spec.domains = vec!["cart-service.default.svc.cluster.local".to_string()].into();
        r
    });
    let mesh: Vec<_> = mesh.collect();
    routes.routes.extend(mesh);
    routes.servers = gateway::servers_of(&json!({"spec": {"servers": [
        {"port": {"number": 80, "name": "web", "protocol": "HTTP"}, "hosts": ["*.example.com"]},
        {"port": {"number": 443, "name": "tls", "protocol": "TLS"}, "tls": {"mode": "PASSTHROUGH"}, "hosts": ["*"]},
        {"port": {"number": 15443, "name": "mesh", "protocol": "HTTPS"}, "tls": {"mode": "ISTIO_MUTUAL"}, "hosts": ["*.local"]}]}}));
    let mut simulate = |text: &str| {
        press(
            &mut app,
            &format!(":simulate\n{}{text}\n", "\x08".repeat(90)),
        );
        let id = app.request_id();
        app.apply(AppEvent::Simulated {
            id,
            evidence: simulated(vec![], vec![], Some(ingress())),
        });
        draw(&mut app, 180, 50);
        copied(&mut app).1
    };
    let text = simulate("cart-service.services.example.com/");
    row(&text, "from a client outside the mesh");
    row(
        &text,
        "✓ gateway   :80 HTTP  HTTP routes and policies apply here",
    );
    let text = simulate("cart-service.default/");
    row(&text, "from a workload in another cluster");
    row(&text, "✓ gateway   :15443 HTTPS ISTIO_MUTUAL");
    let text = simulate("https://db.example.com/");
    row(&text, "The connection goes to cart-service :80");
    row(&text, "✓ gateway   :443 TLS PASSTHROUGH");
    // Only plain HTTP is served.
    app.inbound.value_mut().unwrap().gateway_routes[0]
        .servers
        .truncate(1);
    press(
        &mut app,
        &format!(":simulate\n{}https://x.com/\n", "\x08".repeat(90)),
    );
    row(
        &draw(&mut app, 180, 50),
        "No port of the gateway takes HTTPS requests.",
    );
}

/// A short name is about the namespace of the caller: the service may be there,
/// in another one.
#[tokio::test]
async fn a_service_of_another_namespace_is_pointed_out() {
    let mut app = app_with_canary();
    app.show_inbound = true;
    let routes = &mut app.inbound.value_mut().unwrap().gateway_routes[0];
    let mut other = routes.routes[1].clone();
    other.vhost = "broker.audit.svc.cluster.local:80".into();
    other.spec.domains = vec!["broker.audit.svc.cluster.local".to_string()].into();
    routes.routes.push(other);
    let simulate = |app: &mut App, text: &str| {
        press(app, &format!(":simulate\n{}{text}\n", "\x08".repeat(90)));
        draw(app, 180, 50);
        copied(app).1
    };
    let text = simulate(&mut app, "broker/");
    row(&text, "it has   broker.audit.svc.cluster.local");
    row(
        &text,
        "taken here as default: simulate GET broker.audit.svc.cluster.local/",
    );
    assert!(!text.contains("no VirtualService"), "{text}");
    assert!(!simulate(&mut app, "broker.audit/").contains("404:"));

    // The same from the workload, by what its sidecar knows.
    app.simulation = None;
    app.show_inbound = false;
    let name = "outbound|80||broker.audit.svc.cluster.local".to_string();
    app.envoy
        .as_mut()
        .unwrap()
        .clusters
        .push(envoy::ClusterEntry {
            name,
            kind: "EDS".into(),
            lb_policy: String::new(),
        });
    row(
        &simulate(&mut app, "broker/"),
        "it has   broker.audit.svc.cluster.local",
    );
}

/// Two clusters in one mesh: what runs in the other one is reached through the
/// gateway there, not through the one here.
#[tokio::test]
async fn services_of_another_cluster() {
    let mut app = app_with_canary();
    let broker = "outbound|80||broker.default.svc.cluster.local".to_string();
    let route = json!({"configs": [{"dynamic_route_configs": [{"route_config": {"name": "80", "virtual_hosts": [
        {"name": "broker.default.svc.cluster.local:80", "domains": ["broker.default.svc.cluster.local", "broker"],
         "routes": [{"match": {"prefix": "/"}, "route": {"cluster": broker}}]}]}}]}]});
    let view = app.envoy.as_mut().unwrap();
    view.routes.extend(envoy::route_rows(&route));
    view.clusters.push(envoy::ClusterEntry {
        name: broker.clone(),
        kind: "EDS".into(),
        lb_policy: String::new(),
    });
    let endpoint = |address: &str, port| envoy::EndpointEntry {
        cluster: broker.clone(),
        address: address.into(),
        port,
        health: "HEALTHY".into(),
        weight: 1,
        origin: (port == 15443).then(|| "west".to_string()),
        ..Default::default()
    };
    view.endpoints.push(endpoint("34.1.2.3", 15443));
    let simulate = |app: &mut App, text: &str, pods: Result<Vec<WorkloadInfo>, String>| {
        press(app, &format!(":simulate\n{}{text}\n", "\x08".repeat(90)));
        let id = app.request_id();
        let mut evidence = simulated(vec![], vec![], None);
        evidence
            .pods
            .insert(("default".into(), "broker".into()), pods);
        app.apply(AppEvent::Simulated { id, evidence });
        draw(app, 180, 50);
        copied(app).1
    };
    let text = simulate(
        &mut app,
        "broker/",
        Err("Service default/broker not found".into()),
    );
    row(
        &text,
        "The request is routed to broker :80, in another cluster.",
    );
    row(&text, "→ cluster west, by the gateway there 34.1.2.3:15443");
    row(
        &text,
        "▲ no Service in this cluster, and the DNS proxy of the sidecar is off",
    );
    row(
        &text,
        "? remote    the gateway and the policies of the other cluster",
    );
    assert!(!text.contains("not found"), "{text}");
    app.envoy.as_mut().unwrap().node.dns_proxy = true;
    row(&copied(&mut app).1, "the name resolves by the DNS proxy");
    // Coming in is not how it is reached.
    app.simulation = None;
    app.show_inbound = true;
    let text = simulate(&mut app, "broker/", Ok(vec![]));
    row(
        &text,
        "broker runs in another cluster: calls to it do not come in by this gateway.",
    );
    row(
        &text,
        "runs in  cluster west, by the gateway there 34.1.2.3:15443",
    );
    row(&text, "press e to call it from this workload");
    app.simulation = None;
    app.show_inbound = false;
    // Pods on both sides.
    app.envoy
        .as_mut()
        .unwrap()
        .endpoints
        .push(endpoint("10.9.9.9", 8080));
    let mut pod = workload("broker-1", "broker", true);
    pod.ip = "10.9.9.9".into();
    let text = simulate(&mut app, "broker/", Ok(vec![pod]));
    row(
        &text,
        "The request reaches broker :80. Part of the traffic goes to another cluster, not checked.",
    );
    row(&text, "✓ allowed");
    row(&text, "→ this cluster  about 50%");
    row(
        &text,
        "→ cluster west, by the gateway there 34.1.2.3:15443  about 50%",
    );
    // The tabs tell too.
    press(&mut app, "\x1b3");
    let screen = draw(&mut app, 180, 50);
    assert!(
        row(&screen, "34.1.2.3:15443").contains("⇄ west"),
        "{screen}"
    );
    press(&mut app, "1");

    // Coming in, the gateway here is not the one that has it.
    app.simulation = None;
    app.show_inbound = true;
    let text = simulate(&mut app, "broker/", Ok(vec![]));
    row(&text, "404");
    row(
        &text,
        "it does run in this cluster: calls from other clusters",
    );
    press(&mut app, "\x1be");
    app.filters.routes = "broker".into();
    row(
        &draw(&mut app, 180, 50),
        "arrives at pods here, and cluster west, by the gateway there 34.1.2.3:15443",
    );
}

/// The route tables mark what goes to other clusters.
#[rstest]
#[tokio::test]
async fn route_tables_tell_the_cluster(
    #[values((80, 24), (120, 36), (180, 50))] (w, h): (u16, u16),
) {
    let mut app = app();
    let endpoint = |service: &str, subset: &str, address: &str, port, origin: Option<&str>| {
        envoy::EndpointEntry {
            cluster: cluster_name(service, subset),
            address: address.into(),
            port,
            health: "HEALTHY".into(),
            weight: 3,
            origin: origin.map(String::from),
            ..Default::default()
        }
    };
    let view = app.envoy.as_mut().unwrap();
    view.endpoints.retain(|e| !e.cluster.contains("details"));
    for i in 1..4 {
        view.endpoints.push(endpoint(
            "details",
            "",
            &format!("10.51.0.{i}"),
            15443,
            Some("west"),
        ));
        view.endpoints.push(endpoint(
            "reviews",
            "v2",
            &format!("10.32.0.{i}"),
            15443,
            None,
        ));
    }
    app.focus = Focus::Detail;
    app.routes_cursor = 0;
    let screen = draw(&mut app, w, h);
    let line = |needle: &str| {
        let hit = |l: &&str| l.contains(needle) && l.contains("100%") && !l.contains('┆');
        screen
            .lines()
            .find(hit)
            .unwrap_or_else(|| panic!("{needle}: {screen}"))
            .to_string()
    };
    assert!(line("details").contains('⇄'), "{screen}");
    assert!(line("reviews · v2").contains('⇄'), "{screen}");
    if w == 180 {
        assert!(line("details").contains("⇄ west"), "{screen}");
        assert!(
            line("reviews · v2").contains("⇄ here + elsewhere"),
            "{screen}"
        );
        row(
            &screen,
            "arrives at cluster west, by the gateway there 10.51.0.1:15443 +2",
        );
    }
}

fn registry_reading() -> RegistryReading {
    let long = |c: &str| format!("region-01--{c}-prod--acme--cloud");
    let services = json!([
        {"hostname": "broker.default.svc.cluster.local", "clusterVIPs": {"Addresses": {long("payments"): ["10.96.10.150"]}}},
        {"hostname": "details.default.svc.cluster.local", "clusterVIPs": {"Addresses": {long("payments"): ["1"], long("checkout"): ["2"]}}},
    ]);
    let pod = |ip: &str| json!({"Addresses": [ip], "HealthStatus": 1});
    let shards = json!({
        "broker.default.svc.cluster.local": {"default": {"Shards": {}}},
        "details.default.svc.cluster.local": {"default": {"Shards": {format!("Kubernetes/{}", long("checkout")): [pod("10.0.0.1"), pod("10.0.0.2")]}}},
    });
    let registry = Registry::parse(
        services.to_string().as_bytes(),
        shards.to_string().as_bytes(),
    )
    .unwrap();
    RegistryReading {
        registry: registry.into(),
        at: 1_800_000_000,
        istiod: "istiod-1-29-7d4b9c6f8-k2x9p".into(),
    }
}

#[rstest]
#[tokio::test]
async fn where_a_service_runs(#[values((80, 24), (120, 36), (180, 50))] (w, h): (u16, u16)) {
    let mut app = app();
    let reads = |app: &App| {
        app.commands
            .entries()
            .iter()
            .filter(|e| e.text.contains("registryz"))
            .count()
    };
    press(&mut app, ":where broker\n");
    row(&draw(&mut app, w, h), "asking istiod");
    app.apply(AppEvent::Registry(Ok(registry_reading())));
    let screen = draw(&mut app, w, h);
    row(&screen, "✗ Not available");
    // Known although it has no pods, by a name that fits.
    assert!(
        row(&screen, "region-01--payments ").contains('0'),
        "{screen}"
    );
    let (what, text) = copied(&mut app);
    assert_eq!(what, "clusters of the service");
    row(&text, "it is in 1 cluster, and no pod is ready");
    row(&text, "get deploy,hpa,pods -n default");

    // From a route: another service, without asking again.
    press(&mut app, "\x1b");
    app.focus = Focus::Detail;
    app.routes_cursor = 0;
    press(&mut app, "w");
    assert_eq!(app.whereis.host, "details.default.svc.cluster.local");
    let (_, text) = copied(&mut app);
    row(&text, "▲ Available in 1 of the 2 clusters that have it.");
    assert!(row(&text, "region-01--checkout").contains('2'), "{text}");
    assert_eq!(reads(&app), 1);
    press(&mut app, "r");
    assert_eq!(reads(&app), 2);
    app.apply(AppEvent::Registry(Err(anyhow::anyhow!(
        "/debug/registryz of istiod-1: answered HTTP/1.1 403 Forbidden"
    ))));
    row(
        &copied(&mut app).1,
        "✗ unable to ask istiod: /debug/registryz of istiod-1: answered HTTP/1.1 403",
    );
    // istiod has pods that the sidecar did not get.
    app.envoy.as_mut().unwrap().endpoints.clear();
    row(
        &copied(&mut app).1,
        "▲ the sidecar of productpage-v1 has none of these endpoints",
    );
    press(&mut app, ":where detail\n");
    let (_, text) = copied(&mut app);
    row(&text, "istiod does not know detail among 2 services.");
    row(&text, "similar    details.default.svc.cluster.local");
}

#[tokio::test]
async fn a_service_without_endpoints_points_to_where() {
    let mut app = app();
    let view = app.envoy.as_mut().unwrap();
    for r in &mut view.routes {
        if let envoy::PathAction::Forward(dests) = &mut r.route.action {
            dests[0].endpoints = Some((0, 0));
        }
    }
    app.focus = Focus::Detail;
    app.routes_cursor = 0;
    row(
        &draw(&mut app, 180, 50),
        "istiod sent no endpoints for it: w tells in which clusters it runs",
    );
}

#[rstest]
#[tokio::test]
async fn codes_are_explained(#[values((80, 24), (120, 36), (180, 50))] (w, h): (u16, u16)) {
    let mut app = app();
    let asked = app.commands.entries().len();
    press(&mut app, ":explain\n");
    let screen = draw(&mut app, w, h);
    // What is in the log comes first, with how often.
    assert!(row(&screen, "No healthy").contains('1'), "{screen}");
    assert!(app.listed_topics()[0].0.code == "UH");
    press(&mut app, "/timeout\n");
    press(&mut app, "\n");
    row(&draw(&mut app, w, h), "Explain · UT");
    // Back to the list, as it was, then out of the filter, then out.
    press(&mut app, "\x1b");
    row(&draw(&mut app, w, h), "Explain /timeout");
    press(&mut app, "\x1b\x1b");
    assert!(!app.explain.open);

    press(&mut app, ":explain NoHealthyUpstream\n");
    let screen = draw(&mut app, w, h);
    row(&screen, "Explain · UH");
    row(&screen, "UH  No healthy upstream  HTTP 503");
    let (what, text) = copied(&mut app);
    assert_eq!(what, "explanation");
    row(
        &text,
        "1 of the last 4 requests in the log of productpage-v1",
    );
    row(&text, "   1 to reviews · v3 :9080");
    press(&mut app, ":explain rl\n");
    row(
        &copied(&mut app).1,
        "none of the last 4 requests in the log of productpage-v1 has it",
    );
    assert!(!press(&mut app, "\x1b"));
    assert!(!app.explain.open);
    assert_eq!(
        app.commands.entries().len(),
        asked,
        "nothing is asked of the cluster"
    );
}

#[tokio::test]
async fn x_explains_what_is_in_sight() {
    let codes = |app: &App| {
        app.explain
            .topics
            .iter()
            .map(|t| t.code)
            .collect::<Vec<_>>()
    };
    let mut app = app();
    app.focus = Focus::Detail;
    app.detail_tab = LOGS_TAB;
    app.logs_cursor = Some(3);
    row(&draw(&mut app, 180, 50), "x explain");
    press(&mut app, "x");
    assert_eq!(codes(&app), ["UH"]);
    press(&mut app, "\x1b");
    assert_eq!((app.explain.open, app.logs_cursor), (false, Some(3)));
    app.logs_cursor = Some(1);
    press(&mut app, "x");
    assert_eq!(codes(&app), ["via_upstream"]);
    press(&mut app, "\x1b");
    app.logs_cursor = Some(3);
    press(&mut app, "\nx");
    assert_eq!(codes(&app), ["UH"]);
    press(&mut app, "\x1b");
    assert!(app.request.is_some());
    press(&mut app, "\x1b");
    // A route: one of its destinations has no healthy endpoint.
    press(&mut app, "1");
    app.routes_cursor = 2;
    press(&mut app, "x");
    assert_eq!(codes(&app), ["UH"]);
    // On top of another view, and back to it.
    press(&mut app, "\x1b");
    press(&mut app, ":where reviews\n");
    press(&mut app, "x");
    assert!(app.listing_topics());
    press(&mut app, "\x1b");
    assert!(app.whereis.open && !app.explain.open);
}

#[rstest]
#[tokio::test]
async fn help_is_about_the_screen(#[values((80, 24), (120, 36), (180, 50))] (w, h): (u16, u16)) {
    let mut app = app();
    // Whatever is left out of the bottom line, the way to the help is not.
    for focus in [Focus::Workloads, Focus::Resources, Focus::Detail] {
        app.focus = focus;
        row(&draw(&mut app, w, h), "? help");
    }
    app.detail_tab = LOGS_TAB;
    app.logs_cursor = Some(3);
    press(&mut app, "?");
    let screen = draw(&mut app, w, h);
    row(&screen, "Help · Logs");
    let (what, text) = copied(&mut app);
    assert_eq!(what, "help");
    assert!(row(&text, "x ").contains("explain UH"), "{text}");
    press(&mut app, "2");
    row(&copied(&mut app).1, "needs attention");
    draw(&mut app, w, h);
    // Keys of what is under it do nothing.
    press(&mut app, "\nt");
    assert!(app.help.is_some() && app.request.is_none());
    press(&mut app, "\x1b");
    assert_eq!(
        (
            app.help.is_some(),
            app.focus,
            app.detail_tab,
            app.logs_cursor
        ),
        (false, Focus::Detail, LOGS_TAB, Some(3))
    );
    // From the help to the code.
    press(&mut app, "?x");
    assert_eq!(app.explain.topics[0].code, "UH");
    press(&mut app, "?");
    row(&draw(&mut app, w, h), "Help · Explain");
    press(&mut app, "??\x1b");
    assert!(app.explain.open && app.help.is_none());
    press(&mut app, "\x1b");
    // On a panel, and back to it.
    app.focus = Focus::Workloads;
    press(&mut app, "?");
    row(&draw(&mut app, w, h), "Help · Workloads");
    press(&mut app, "?");
    assert_eq!(app.focus, Focus::Workloads);
    // Going somewhere closes it.
    press(&mut app, "?:where reviews\n");
    assert!(app.help.is_none() && app.whereis.open && app.focus == Focus::Detail);
}

/// The bottom line and the help must not drift apart.
#[tokio::test]
async fn help_has_every_key_of_the_bottom_line() {
    let mut seen = std::collections::BTreeSet::new();
    let mut check = |app: &mut App| {
        let id = app.screen();
        let page = page_of(id).unwrap_or_else(|| panic!("no help for {id}"));
        let general = page_of("everywhere").unwrap();
        for (key, action) in hints(app) {
            let has = |p: &Page| {
                p.keys
                    .iter()
                    .any(|(k, _)| *k == key || k.split(' ').any(|k| k == key))
            };
            assert!(has(page) || has(general), "{id}: {key} {action}");
        }
        seen.insert(id);
    };
    let mut app = app();
    for focus in [
        Focus::Cluster,
        Focus::Namespaces,
        Focus::Workloads,
        Focus::Resources,
        Focus::Commands,
    ] {
        app.focus = focus;
        check(&mut app);
    }
    app.focus = Focus::Detail;
    for tab in 0..7 {
        app.detail_tab = tab;
        check(&mut app);
    }
    app.pushed_cursor = 0;
    press(&mut app, "\n");
    check(&mut app);
    press(&mut app, "\x1b1e");
    check(&mut app);
    press(&mut app, "e4");
    app.logs_cursor = Some(3);
    press(&mut app, "\n");
    check(&mut app);
    press(&mut app, "\x1b1:simulate\n\n");
    check(&mut app);
    press(&mut app, "\x1b");
    for command in [
        ":explain\n",
        ":explain uh\n",
        ":where reviews\n",
        ":gws\n",
        ":istiod\n",
        ":config\n",
        ":analyze\n",
        ":migrate\n",
    ] {
        press(&mut app, command);
        check(&mut app);
        press(&mut app, "\x1b");
    }
    app.selected_resource = Some(app.resources[0].clone());
    check(&mut app);
    app.selected_resource = None;
    app.selected_workload = None;
    check(&mut app);
    // `gateway-routes` needs a gateway, and has no key of its own.
    let missing: Vec<_> = PAGES
        .iter()
        .map(|p| p.id)
        .filter(|id| !seen.contains(id))
        .collect();
    assert_eq!(missing, ["gateway-routes", "everywhere"]);
}

/// An app with ratings open on Access, and its policies.
fn app_on_access() -> App {
    let policy = |ns: &str, name: &str, spec: Value| {
        AuthzPolicy::from_manifest(
            &json!({"metadata": {"namespace": ns, "name": name}, "spec": spec}),
        )
    };
    let mut app = app();
    app.workloads_list.select(Some(3));
    app.selected_workload = Some(app.workloads[3].clone());
    app.focus = Focus::Detail;
    app.detail_tab = ACCESS_TAB;
    app.authz = Loaded::ready(
        "default",
        (
            vec![
                AuthzPolicy::from_manifest(&manifest("AuthorizationPolicy", "ratings-viewer")),
                policy(
                    "istio-system",
                    "no-admin",
                    json!({"action": "DENY", "rules": [{"to": [{"operation": {"paths": ["/admin*"]}}]}]}),
                ),
                policy(
                    "default",
                    "partners",
                    json!({"rules": [
            {"from": [{"source": {"principals": ["cluster.local/ns/default/sa/ghost", "cluster.local/ns/shop/sa/front"]}}]},
            {"from": [{"source": {"namespaces": ["istio-system"]}}]}]}),
                ),
            ],
            None,
        ),
    );
    app
}

#[rstest]
#[tokio::test]
async fn access_tells_who_can_call(#[values((80, 24), (120, 36), (180, 50))] (w, h): (u16, u16)) {
    let mut app = app_on_access();
    app.access_cursor = 1;
    let screen = draw(&mut app, w, h);
    // DENY first, then who gets in, then everyone else.
    row(&screen, "✗ anyone ");
    assert!(
        row(&screen, "✓ default/bookinfo-productpage").contains("GET"),
        "{screen}"
    );
    row(&screen, "✓ default/ghost");
    row(&screen, "✓ namespace istio-system");
    row(&screen, "allowed, unless one of the DENY");
    let (what, text) = copied(&mut app);
    assert_eq!(what, "access rule");
    row(&text, "allowed, unless one of the DENY rules above matches");
    row(&text, "request  GET");
    row(&text, "used by productpage-v1");
    let mut at = |cursor: usize| {
        app.access_cursor = cursor;
        copied(&mut app).1
    };
    row(&at(0), "refused, whatever the ALLOW policies say");
    row(&at(2), "no pod uses this service account now");
    row(&at(3), "no namespace shop in this cluster");
    row(&at(99), "refused: no ALLOW rule matches");
    // The policy, and back to the same row.
    app.access_cursor = 0;
    press(&mut app, "\n");
    row(&draw(&mut app, w, h), "AP no-admin");
    press(&mut app, "\x1b");
    assert!(app.on_access_tab() && app.focus == Focus::Detail && app.access_cursor == 0);
    press(&mut app, "/shop\n");
    assert_eq!(app.access_report().unwrap().0.rows.len(), 1);
}

#[tokio::test]
async fn access_depends_on_what_the_pod_accepts() {
    let policy = |mode: &str, ports: Value| {
        (
            vec![
                json!({"metadata": {"namespace": "default", "name": "pa"}, "spec": {
            "selector": {"matchLabels": {"app": "ratings"}},
            "mtls": {"mode": mode}, "portLevelMtls": ports}}),
            ],
            None,
        )
    };
    let mut app = app_on_access();
    row(
        &draw(&mut app, 180, 50),
        "mTLS and plaintext are accepted: a caller without a sidecar has no identity",
    );
    app.peer_auth = Loaded::ready(
        "default",
        policy("STRICT", json!({"9090": {"mode": "DISABLE"}})),
    );
    let screen = draw(&mut app, 180, 50);
    row(&screen, "only mTLS is accepted (PA/default/pa)");
    row(&screen, "except on port 9090: mTLS is off");
    app.peer_auth = Loaded::ready("default", policy("DISABLE", json!({})));
    app.access_cursor = 1;
    let screen = draw(&mut app, 180, 50);
    row(&screen, "▲ mTLS is off (PA/default/pa)");
    row(&screen, "✗ default/bookinfo-productpage");
    row(&screen, "matches nobody: without mTLS");
    app.peer_auth = Loaded::default();
    row(
        &draw(&mut app, 180, 50),
        "reading AuthorizationPolicies and PeerAuthentications",
    );
    // No policy at all, then no sidecar.
    app.peer_auth = Loaded::ready("default", (vec![], None));
    app.authz = Loaded::ready("default", (vec![], None));
    row(
        &draw(&mut app, 180, 50),
        "allowed: no ALLOW policy applies to this pod",
    );
    app.selected_workload.as_mut().unwrap().has_sidecar = false;
    row(&draw(&mut app, 180, 50), "○ NOT ENFORCED");
}

#[rstest]
#[tokio::test]
async fn analysis_marks_the_resources(
    #[values((80, 24), (120, 36), (180, 50))] (w, h): (u16, u16),
) {
    let mut app = app();
    assert_eq!(app.analyze.value().unwrap().len(), 1);
    app.analyze = Loaded::default();
    assert!(!row(&draw(&mut app, w, h), "VS  reviews").contains('✗'));
    press(&mut app, ":analyze\n");
    row(&draw(&mut app, w, h), "running istioctl analyze");
    let message = |code: &str, severity, message: &str, resource: &str| AnalyzeMessage {
        code: code.into(),
        severity,
        message: message.into(),
        resource: Some(resource.into()),
    };
    app.analyze = Loaded::ready(
        "default",
        vec![
            message(
                "IST0101",
                Severity::Error,
                "Referenced host+subset in destinationrule not found: \"reviews+v4\"",
                "VirtualService default/reviews",
            ),
            message(
                "IST0118",
                Severity::Info,
                "Port name db (port: 3306) doesn't follow the naming convention",
                "Service default/mysql",
            ),
        ],
    );
    let screen = draw(&mut app, w, h);
    row(&screen, "✗ VS reviews");
    assert!(
        row(&screen, "VS  reviews").matches('✗').count() == 1,
        "{screen}"
    );
    row(&screen, "IST0101  A resource being referenced");
    // Its resource, with the message on top, and back.
    press(&mut app, "\n");
    let screen = draw(&mut app, w, h);
    assert!(
        row(&screen, "✗ IST0101").contains("Referenced host"),
        "{screen}"
    );
    press(&mut app, "\x1b");
    assert!(app.analysis.open && app.selected_resource.is_none() && app.focus == Focus::Detail);
    // What is not an Istio resource has nothing to open, and no mark.
    app.analysis.cursor = 1;
    press(&mut app, "\n");
    assert!(app.analysis.open && app.notice.is_some());
    press(&mut app, "/0118\n");
    assert_eq!(app.visible_messages().len(), 1);
    press(&mut app, "\x1b\x1b");
    assert!(!app.analysis.open && app.analyze.value().is_some());
}

fn enrolment(redirection: Redirection) -> Enrolment {
    Enrolment {
        redirection,
        node: "node-1".into(),
        ..Default::default()
    }
}

/// bookinfo in ambient mode, with reviews-v1 open.
fn ambient_app() -> App {
    let mut app = app();
    app.namespaces[0].injection = Injection::Disabled;
    app.namespaces[0].ambient = true;
    for w in &mut app.workloads {
        w.has_sidecar = false;
        w.proxy_version = None;
        w.enrolment = enrolment(Redirection::Enabled);
    }
    app.sync = Loaded::ready("default", vec![]);
    app.envoy = None;
    app.workloads_list.select(Some(4));
    app.selected_workload = Some(app.workloads[4].clone());
    app.focus = Focus::Detail;
    app
}

#[tokio::test]
async fn workloads_show_their_data_plane() {
    let mut app = ambient_app();
    app.workloads[1].enrolment = enrolment(Redirection::No);
    app.workloads[2].enrolment = enrolment(Redirection::Pending);
    app.workloads[3].enrolment = Enrolment {
        host_network: true,
        ..enrolment(Redirection::No)
    };
    let screen = draw(&mut app, 180, 50);
    assert!(row(&screen, "legacy-batch").contains("✗ NOT ENROLLED"));
    assert!(row(&screen, "▲ ambient pending").contains("productpage"));
    assert!(row(&screen, "host network").contains("ratings"));
    assert!(row(&screen, "details-v1").contains(" ambient"));
}

#[tokio::test]
async fn ambient_pods_are_not_asked_for_an_envoy() {
    const NOTICE: &str = "reading the ztunnel of its node";
    let mut app = ambient_app();
    // What the fixture already has in the log does not count.
    let before = app.commands.entries().len();
    app.select_highlighted_workload();
    let asked = |app: &App| {
        let all = app.commands.entries();
        all[before..]
            .iter()
            .any(|c| c.text.contains("proxy-config") || c.text.contains("istio-proxy"))
    };
    for tab in ["1", "2", "3", "6", "7"] {
        press(&mut app, tab);
        app.fetch_what_shows();
        let screen = draw(&mut app, 180, 50);
        row(&screen, NOTICE);
        assert!(!screen.contains("✗ unable to read"), "{screen}");
    }
    assert!(!asked(&app));
    // The Inbound side does not come from the pod: it still works.
    press(&mut app, "1e");
    assert!(!draw(&mut app, 180, 50).contains(NOTICE));
    // A sidecar is still asked.
    app.workloads[4].has_sidecar = true;
    app.select_highlighted_workload();
    assert!(asked(&app));
}

#[tokio::test]
async fn only_enrolled_pods_are_in_the_mesh() {
    let app = ambient_app();
    let mut w = app.workloads[0].clone();
    for (redirection, expected) in [
        (Redirection::Enabled, true),
        (Redirection::Pending, true),
        (Redirection::No, false),
    ] {
        w.enrolment.redirection = redirection;
        assert_eq!(app.as_peer(&w).in_mesh, expected);
        assert_eq!(app.is_ambient(&w), expected);
    }
    w.has_sidecar = true;
    assert!(app.as_peer(&w).in_mesh && !app.is_ambient(&w));
}

fn attached(kind: &str, name: &str, rules: Value) -> Value {
    json!({"targetRefs": [{"kind": kind, "name": name}], "rules": rules})
}

fn default_policy(name: &str, spec: Value) -> AuthzPolicy {
    AuthzPolicy::from_manifest(
        &json!({"metadata": {"namespace": "default", "name": name}, "spec": spec}),
    )
}

/// reviews-v1 in ambient mode, behind a waypoint, open on Access.
fn ambient_app_on_access() -> App {
    let mut app = ambient_app();
    app.detail_tab = ACCESS_TAB;
    let get = json!([{"operation": {"methods": ["GET"]}}]);
    let productpage =
        json!([{"source": {"principals": ["cluster.local/ns/default/sa/bookinfo-productpage"]}}]);
    app.authz = Loaded::ready(
        "default",
        (
            vec![
                default_policy(
                    "reviews-viewer",
                    attached(
                        "Service",
                        "reviews",
                        json!([{"from": productpage, "to": get}]),
                    ),
                ),
                default_policy(
                    "no-legacy",
                    json!({"action": "DENY", "rules": [{"from": [{"source": {"namespaces": ["legacy"]}}]}]}),
                ),
                default_policy("old-viewer", json!({"rules": [{"to": get}]})),
            ],
            None,
        ),
    );
    app.ambient = Loaded::ready(
        "default/reviews-v1-598b896c9d-7hj4k",
        AmbientEvidence {
            ztunnel_version: Some("1.29.2".into()),
            namespace_labels: [("istio.io/use-waypoint".to_string(), "waypoint".to_string())]
                .into(),
            services: vec![(("default".into(), "reviews".into()), Default::default())],
            gateways: vec![WaypointGateway::from_manifest(&json!({
            "metadata": {"namespace": "default", "name": "waypoint"},
            "status": {"addresses": [{"value": "10.0.0.1"}]}}))],
            ..Default::default()
        },
    );
    app
}

#[rstest]
#[tokio::test]
async fn ambient_access_has_a_section_for_each_way_in(
    #[values((80, 24), (120, 36), (180, 50))] (w, h): (u16, u16),
) {
    let mut app = ambient_app_on_access();
    // ztunnel lets the waypoint in.
    let waypoint = json!([{"source": {"principals": ["cluster.local/ns/default/sa/waypoint"]}}]);
    let policies = &mut app.authz.value_mut().unwrap().0;
    policies.push(default_policy(
        "waypoint",
        json!({"rules": [{"from": waypoint}]}),
    ));
    // Whatever the size, the cursor brings each row into sight.
    let mut seen = String::new();
    for _ in 0..6 {
        seen += &draw(&mut app, w, h);
        press(&mut app, "↓");
    }
    assert_eq!(app.access_cursor, 5);
    row(&seen, "ztunnel 1.29.2 enforces L4");
    row(&seen, "Through waypoint default/waypoint");
    row(&seen, "Straight to the pod, by ztunnel");
    assert!(row(&seen, "✓ default/bookinfo-productpage").contains("GET"));
    row(&seen, "✗ namespace legacy");
    row(&seen, "○ anyone");
    let screen = draw(&mut app, 180, 50);
    row(
        &screen,
        "Through waypoint default/waypoint, to Service reviews",
    );
    let line = |text: &str| screen.lines().position(|l| l.contains(text)).unwrap();
    assert!(line("✓ default/bookinfo-productpage") < line("Straight to the pod"));
    assert!(line("Straight to the pod") < line("✗ namespace legacy"));
    // Each row has a box of its own.
    let mut at = |cursor: usize| {
        app.access_cursor = cursor;
        copied(&mut app).1
    };
    row(&at(0), "policy   AP/default/reviews-viewer rule 1");
    row(
        &at(0),
        "way      through waypoint default/waypoint, to Service reviews",
    );
    row(&at(1), "refused: no ALLOW rule matches");
    row(&at(2), "way      straight to the pod, by ztunnel");
    row(&at(2), "policy   AP/default/no-legacy rule 1");
}

#[tokio::test]
async fn ambient_access_explains_what_ztunnel_does_with_a_rule() {
    let mut app = ambient_app_on_access();
    app.access_cursor = 3;
    row(
        &copied(&mut app).1,
        "ztunnel does not read HTTP (methods): this ALLOW is dropped, and what it lists is refused",
    );
    let deny =
        |operation: Value| json!({"action": "DENY", "rules": [{"to": [{"operation": operation}]}]});
    let mut with = |version: Option<&str>, operation: Value| {
        app.authz = Loaded::ready(
            "default",
            (vec![default_policy("deny", deny(operation))], None),
        );
        app.ambient.value_mut().unwrap().ztunnel_version = version.map(String::from);
        app.access_cursor = 1;
        (draw(&mut app, 180, 50), copied(&mut app).1)
    };
    let http = json!({"methods": ["GET"]});
    let (screen, text) = with(Some("1.29.2"), http.clone());
    row(&screen, "○ anyone");
    row(
        &text,
        "ztunnel does not read HTTP (methods): this DENY has no effect",
    );
    let wider = "refuses more than it says: ztunnel does not read HTTP (methods)";
    row(&with(Some("1.31.6"), http.clone()).1, wider);
    row(
        &with(Some("1.29.2"), json!({"methods": ["GET"], "ports": ["80"]})).1,
        wider,
    );
    let (screen, text) = with(None, http);
    row(&screen, "? anyone");
    row(
        &text,
        "depends on the version of ztunnel, which is not known: no effect, or refuses all it covers",
    );
}

#[tokio::test]
async fn ambient_access_warns() {
    const REFUSED: &str = "▲ ztunnel refuses the waypoint: nothing below gets through";
    const BYPASS: &str = "▲ the waypoint can be bypassed";
    let mut app = ambient_app_on_access();
    // Its only ALLOW is dropped, so not even the waypoint gets in.
    let screen = draw(&mut app, 180, 50);
    row(&screen, REFUSED);
    assert!(!screen.contains(BYPASS), "{screen}");
    // What the waypoint allows does not get through either.
    row(&screen, "✗ default/bookinfo-productpage");
    row(
        &copied(&mut app).1,
        "allowed by the waypoint, and then refused by ztunnel",
    );
    app.authz.value_mut().unwrap().0.truncate(2);
    let screen = draw(&mut app, 180, 50);
    assert!(!screen.contains(REFUSED), "{screen}");
    row(&screen, BYPASS);

    let ev = app.ambient.value_mut().unwrap();
    ev.missing = vec!["Services in default: not allowed".into()];
    row(
        &draw(&mut app, 180, 50),
        "▲ incomplete result: unable to read Services in default: not allowed",
    );
    app.authz.value_mut().unwrap().0.push(default_policy(
        "ext",
        json!({"action": "CUSTOM", "rules": [{}]}),
    ));
    row(
        &draw(&mut app, 180, 50),
        "AP/default/ext has no effect: ztunnel does not support CUSTOM",
    );
    app.selected_workload.as_mut().unwrap().enrolment = enrolment(Redirection::Pending);
    row(
        &draw(&mut app, 180, 50),
        "▲ the pod is not fully enrolled yet: this is what will be enforced",
    );
}

#[tokio::test]
async fn ambient_access_without_a_waypoint() {
    let mut app = ambient_app_on_access();
    app.ambient.value_mut().unwrap().namespace_labels.clear();
    let screen = draw(&mut app, 180, 50);
    row(&screen, "no waypoint: only L4 is enforced");
    assert!(!screen.contains("Through waypoint"), "{screen}");
    row(
        &screen,
        "AP/default/reviews-viewer has no effect: Service reviews has no waypoint in use",
    );

    let mut app = ambient_app_on_access();
    app.ambient.value_mut().unwrap().gateways.clear();
    row(
        &draw(&mut app, 180, 50),
        "▲ waypoint default/waypoint is not in use: it does not exist",
    );
    let ev = app.ambient.value_mut().unwrap();
    ev.unread_gateways.insert("default".into());
    let screen = draw(&mut app, 180, 50);
    row(&screen, "unable to tell whether there is a waypoint");
    assert!(!screen.contains("no waypoint:"), "{screen}");
}

#[tokio::test]
async fn ambient_access_tells_what_the_pod_accepts() {
    let mut app = ambient_app_on_access();
    let permissive = "mTLS and plaintext are accepted: a caller outside the mesh has no identity";
    row(&draw(&mut app, 180, 50), permissive);
    let policy = |mode: &str| {
        let pa = json!({"metadata": {"namespace": "default", "name": "pa"}, "spec": {"mtls": {"mode": mode}}});
        Loaded::ready("default", (vec![pa], None))
    };
    app.peer_auth = policy("STRICT");
    row(
        &draw(&mut app, 180, 50),
        "only mTLS is accepted (PA/default/pa): callers outside the mesh are refused",
    );
    // HBONE carries an identity anyway.
    app.peer_auth = policy("DISABLE");
    let screen = draw(&mut app, 180, 50);
    row(&screen, "a caller outside the mesh has no identity");
    assert!(!screen.contains("match nobody"), "{screen}");
}

#[tokio::test]
async fn ambient_access_opens_and_filters() {
    let mut app = ambient_app_on_access();
    app.access_cursor = 0;
    press(&mut app, "\n");
    row(&draw(&mut app, 180, 50), "AP reviews-viewer");
    press(&mut app, "\x1b");
    // Also one of the namespace of the waypoint.
    let mut infra = default_policy("infra", attached("Gateway", "waypoint", json!([{}])));
    infra.namespace = "infra".into();
    let ev = app.ambient.value_mut().unwrap();
    ev.gateways[0].id.0 = "infra".into();
    ev.gateways[0].from = crate::mesh::ambient::From::All;
    ev.namespace_labels
        .insert("istio.io/use-waypoint-namespace".into(), "infra".into());
    ev.waypoint_policies = vec![infra];
    app.filters.access = "infra".into();
    app.access_cursor = 0;
    let screen = draw(&mut app, 180, 50);
    row(&screen, "Through waypoint infra/waypoint");
    assert!(!screen.contains("Straight to the pod"), "{screen}");
    press(&mut app, "\n");
    row(&draw(&mut app, 180, 50), "AP infra");
    press(&mut app, "\x1b");
    app.filters.access = "nothing like it".into();
    row(&draw(&mut app, 180, 50), "no rule matches the filter");
    // And with nothing to copy, nothing breaks.
    press(&mut app, "y↓\n");
}

#[tokio::test]
async fn pods_whose_policies_are_not_enforced_or_not_covered() {
    let mut app = ambient_app_on_access();
    app.selected_workload.as_mut().unwrap().enrolment = enrolment(Redirection::No);
    let screen = draw(&mut app, 180, 50);
    row(&screen, "○ NOT ENFORCED");
    row(&screen, "not enrolled in ambient");
    let w = app.selected_workload.as_mut().unwrap();
    w.has_sidecar = true;
    w.labels.insert(
        "gateway.istio.io/managed".into(),
        "istio.io-mesh-controller".into(),
    );
    row(&draw(&mut app, 180, 50), "it serves nothing: no Service");
}

#[tokio::test]
async fn ambient_access_is_loading_until_the_evidence_lands() {
    let mut app = ambient_app_on_access();
    app.ambient = Loaded::default();
    app.fetch_what_shows();
    assert_eq!(app.ambient.state(), &State::Loading);
    row(
        &draw(&mut app, 180, 50),
        "reading what ztunnel and the waypoint enforce",
    );
}

#[tokio::test]
async fn a_deny_without_effect_is_no_caveat() {
    let mut app = ambient_app_on_access();
    app.authz = Loaded::ready(
        "default",
        (
            vec![
                default_policy(
                    "deny",
                    json!({"action": "DENY", "rules": [{"to": [{"operation": {"paths": ["/admin"]}}]}]}),
                ),
                default_policy(
                    "allow",
                    json!({"rules": [{"from": [{"source": {"namespaces": ["a"]}}]}]}),
                ),
            ],
            None,
        ),
    );
    // After the one row of the waypoint, and the DENY.
    app.access_cursor = 2;
    let (_, text) = copied(&mut app);
    row(&text, "namespace a");
    assert!(!text.contains("unless"), "{text}");
    app.ambient.value_mut().unwrap().ztunnel_version = None;
    row(
        &copied(&mut app).1,
        "allowed, unless one of the DENY rules above matches",
    );
}

/// The pod of cart-service in ambient mode, behind a waypoint, with one policy
/// for it and one for ztunnel.
fn simulated_ambient(
    policy: Value,
    through: Option<WorkloadInfo>,
    labels: &[(&str, &str)],
) -> SimulationEvidence {
    let mut evidence = simulated(vec![policy], vec![], through);
    let id = ("default".to_string(), "cart-service".to_string());
    for pod in evidence.pods.get_mut(&id).unwrap().as_mut().unwrap() {
        pod.has_sidecar = false;
        pod.enrolment = enrolment(Redirection::Enabled);
    }
    let labels = labels.iter().map(|(k, v)| (k.to_string(), v.to_string()));
    let ev = AmbientEvidence {
        namespace_labels: [("istio.io/use-waypoint".to_string(), "waypoint".to_string())].into(),
        services: vec![(id.clone(), labels.collect())],
        gateways: vec![WaypointGateway::from_manifest(&json!({
            "metadata": {"namespace": "default", "name": "waypoint"},
            "status": {"addresses": [{"value": "10.0.0.1"}]}}))],
        ..Default::default()
    };
    evidence.ambient = [(id, ev)].into();
    evidence.ztunnels = [("node-1".to_string(), Some("1.29.4".to_string()))].into();
    evidence
}

#[tokio::test]
async fn simulation_to_an_ambient_pod_follows_ztunnel() {
    let mut app = app_with_canary();
    press(&mut app, ":simulate\n");
    let typed = app.prompt.as_ref().unwrap().text.len();
    press(&mut app, &"\x08".repeat(typed));
    press(&mut app, "GET cart-service/x\n");
    let mut answer = |policy: Value| {
        let id = app.request_id();
        let evidence = simulated_ambient(policy, None, &[]);
        app.apply(AppEvent::Simulated { id, evidence });
        draw(&mut app, 180, 50)
    };
    // A sidecar would let it in; ztunnel drops the rule, and nobody gets in.
    let get = authorization(json!([{"to": [{"operation": {"methods": ["GET"]}}]}]));
    let screen = answer(get);
    row(
        &screen,
        "The connection is refused by the ztunnel of cart-service",
    );
    row(
        &screen,
        "✗ denied    no ALLOW rule matches this request  by ztunnel",
    );
    row(
        &screen,
        "waypoint default/waypoint is not on the way of this caller",
    );
    // One of the waypoint is of no use against a sidecar.
    let attached = json!({"metadata": {"namespace": "default", "name": "relay"},
        "spec": attached("Service", "cart-service", json!([]))});
    row(&answer(attached), "The request reaches cart-service");
}

#[rstest]
#[case(&[], "The request reaches cart-service")]
#[case(&[("istio.io/ingress-use-waypoint", "true")], "403: cart-service :80 denies the request.")]
#[tokio::test]
async fn an_ingress_gateway_skips_the_waypoint_unless_told(
    #[case] labels: &[(&str, &str)],
    #[case] expected: &str,
) {
    let mut app = app_with_canary();
    app.show_inbound = true;
    press(&mut app, ":simulate\n");
    press(
        &mut app,
        &format!("{}\n", "\x08".repeat(" X-Store-Canary=true".len())),
    );
    let id = app.request_id();
    let nobody = json!({"metadata": {"namespace": "default", "name": "relay"},
        "spec": attached("Service", "cart-service", json!([]))});
    let evidence = simulated_ambient(nobody, Some(ingress()), labels);
    app.apply(AppEvent::Simulated { id, evidence });
    row(&draw(&mut app, 180, 50), expected);
}

/// A DENY for a port, attached to a Service.
fn closed_port(service: &str, port: &str) -> Value {
    let mut spec = attached(
        "Service",
        service,
        json!([{"to": [{"operation": {"ports": [port]}}]}]),
    );
    spec["action"] = json!("DENY");
    json!({"metadata": {"namespace": "default", "name": "closed"}, "spec": spec})
}

/// The waypoint gets the request on the port of the Service, and ztunnel on the
/// one of the pod.
#[rstest]
#[case("80", "403: cart-service :80 denies the request.")]
#[case("8080", "The request reaches cart-service")]
#[tokio::test]
async fn policies_of_a_waypoint_are_about_the_port_of_the_service(
    #[case] port: &str,
    #[case] expected: &str,
) {
    let mut app = app_with_canary();
    app.show_inbound = true;
    for e in &mut app.envoy.as_mut().unwrap().endpoints {
        e.port = 8080;
    }
    press(&mut app, ":simulate\n");
    press(
        &mut app,
        &format!("{}\n", "\x08".repeat(" X-Store-Canary=true".len())),
    );
    let id = app.request_id();
    let evidence = simulated_ambient(
        closed_port("cart-service", port),
        Some(ingress()),
        &[("istio.io/ingress-use-waypoint", "true")],
    );
    app.apply(AppEvent::Simulated { id, evidence });
    row(&draw(&mut app, 180, 50), expected);
}

/// reviews-v1 in ambient mode, with what its ztunnel says.
fn ambient_app_with_ztunnel() -> App {
    let mut app = ambient_app();
    let w = app.selected_workload.clone().unwrap();
    let dump = json!({
        "version": {"istioVersion": "1.29.4"},
        "workloads": [
            {"uid": "a", "name": w.name, "namespace": "default", "protocol": "HBONE",
             "status": "Healthy", "workloadIps": ["10.0.0.1"], "authorizationPolicies": ["default/only-get"],
             "services": ["default/reviews.default.svc.cluster.local"]},
            {"uid": "b", "name": "legacy-0", "namespace": "old", "protocol": "TCP",
             "status": "Unhealthy", "workloadIps": ["10.0.0.2"]}],
        "policies": [{"name": "only-get", "namespace": "default", "action": "Allow",
            "scope": "WorkloadSelector", "rules": []}],
        "services": [
            {"name": "reviews", "namespace": "default", "ports": {"9080": 9080},
             "hostname": "reviews.default.svc.cluster.local",
             "waypoint": {"destination": "default/waypoint.default.svc.cluster.local"},
             "endpoints": {"a": {"status": "Healthy", "workloadUid": "a"}}},
            {"name": "legacy", "namespace": "old", "ports": {"80": 8080},
             "hostname": "legacy.old.svc.cluster.local",
             "endpoints": {"b": {"status": "Unhealthy", "workloadUid": "b"}}}],
    });
    let id = (w.namespace.as_str(), w.name.as_str());
    let view = crate::mesh::ztunnel::View::new(&dump, "node-1", id, &w.service_account);
    app.ztunnel = Loaded::ready(&format!("default/{}", w.name), view);
    app.peer_auth = Loaded::ready("default", (vec![], None));
    app
}

#[rstest]
#[tokio::test]
async fn tabs_of_an_ambient_pod_come_from_ztunnel(
    #[values((80, 24), (120, 36), (180, 50))] (w, h): (u16, u16),
) {
    let mut app = ambient_app_with_ztunnel();
    app.detail_tab = 0;
    let screen = draw(&mut app, w, h);
    row(&screen, "ztunnel does not route HTTP");
    assert!(row(&screen, "waypoint default/waypoint").contains("reviews"));
    app.detail_tab = 1;
    let screen = draw(&mut app, w, h);
    assert!(row(&screen, "legacy.old").contains("0/1"));
    app.detail_tab = 2;
    let screen = draw(&mut app, w, h);
    assert!(row(&screen, "10.0.0.2").contains("TCP"));
    row(&screen, "✗ UNHEALTHY");
    app.detail_tab = XDS_TAB;
    let screen = draw(&mut app, w, h);
    assert!(row(&screen, "AP/default/only-get").contains("▲ no rule"));
    row(&screen, "HBONE: others call it with mTLS");
    assert_eq!(copied(&mut app).0, "report of ztunnel");
    app.detail_tab = MTLS_TAB;
    let screen = draw(&mut app, w, h);
    row(&screen, "✗ ztunnel has no certificate");
    row(&screen, "1 of 2 services are called by HBONE");
    row(&screen, "legacy.old  plaintext to 1 of 1 pods");
}

#[rstest]
#[tokio::test]
async fn logs_of_an_ambient_pod_are_its_connections(
    #[values((80, 24), (120, 36), (180, 50))] (w, h): (u16, u16),
) {
    let mut app = ambient_app_with_ztunnel();
    app.detail_tab = LOGS_TAB;
    let pod = app.selected_workload.as_ref().unwrap().name.clone();
    let line = format!(
        "2026-12-29T12:31:04.6Z\terror\taccess\tconnection complete\tsrc.addr=10.0.0.3:39040 \
         src.workload=\"curl-1\" src.namespace=\"old\" src.identity=\"spiffe://c/ns/old/sa/curl\" \
         dst.addr=10.0.0.1:15008 dst.hbone_addr=10.0.0.1:9080 dst.workload=\"{pod}\" \
         dst.namespace=\"default\" direction=\"inbound\" bytes_sent=0 bytes_recv=0 duration=\"0ms\" \
         error=\"connection closed due to policy rejection: allow policies exist, but none allowed\""
    );
    app.logs = Loaded::ready(&format!("default/{pod}"), line);
    let screen = draw(&mut app, w, h);
    let shown = row(&screen, "← old/curl-1");
    assert!(
        shown.contains("12:31:04") && shown.contains(":9080 mTLS"),
        "{shown}"
    );
    press(&mut app, "\n");
    let screen = draw(&mut app, w, h);
    row(&screen, "an ALLOW policy covers the pod");
    row(&screen, "spiffe://c/ns/old/sa/curl");
    app.request = None;
    app.logs = Loaded::ready(&format!("default/{pod}"), String::new());
    row(
        &draw(&mut app, w, h),
        "connections are logged when they end",
    );
}

#[tokio::test]
async fn ambient_mode_has_no_mode_without_mtls() {
    let mut app = ambient_app_with_ztunnel();
    app.detail_tab = MTLS_TAB;
    let pa = json!({"metadata": {"namespace": "default", "name": "off"}, "spec": {"mtls": {"mode": "DISABLE"}}});
    app.peer_auth = Loaded::ready("default", (vec![pa], None));
    row(
        &draw(&mut app, 180, 50),
        "not supported in ambient mode, and ignored",
    );
}

#[rstest]
#[tokio::test]
async fn access_of_a_waypoint_is_by_what_it_serves(
    #[values((80, 24), (120, 36), (180, 50))] (w, h): (u16, u16),
) {
    let mut app = ambient_app();
    let pod = app.selected_workload.as_mut().unwrap();
    pod.labels = [
        ("gateway.istio.io/managed", "istio.io-mesh-controller"),
        ("gateway.networking.k8s.io/gateway-name", "waypoint"),
        ("istio.io/dataplane-mode", "none"),
    ]
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .into();
    let key = format!("default/{}", pod.name);
    let served = |kind, name: &str| crate::mesh::ambient::Served {
        kind,
        id: ("default".into(), name.into()),
    };
    let ev = crate::mesh::ambient::Evidence {
        served: vec![
            served("Service", "reviews"),
            served("ServiceEntry", "outside"),
        ],
        ..Default::default()
    };
    app.ambient = Loaded::ready(&key, ev);
    app.peer_auth = Loaded::ready("default", (vec![], None));
    let policy = AuthzPolicy::from_manifest(&json!({
        "metadata": {"namespace": "default", "name": "partners"},
        "spec": {"action": "DENY", "targetRefs": [{"kind": "ServiceEntry", "name": "outside"}],
            "rules": [{"from": [{"source": {"namespaces": ["guest"]}}]}]}}));
    app.authz = Loaded::ready("default", (vec![policy], None));
    app.detail_tab = ACCESS_TAB;
    let screen = draw(&mut app, w, h);
    row(&screen, "To ServiceEntry outside");
    assert!(row(&screen, "guest").contains('✗'), "{screen}");
}

/// reviews in ambient mode calls a service, with or without a waypoint.
fn ambient_simulation(waypoint: bool, url: &str) -> App {
    let mut app = ambient_app_with_ztunnel();
    let view = app.ztunnel.value_mut().unwrap();
    let service = &mut view.services[0];
    service.hostname = "reviews.default.svc.cluster.local".into();
    if !waypoint {
        service.waypoint = None;
    }
    let name = "inbound-vip|9080|http|reviews.default.svc.cluster.local";
    let routes =
        json!([{"name": "default.split.0", "match": {"prefix": "/"}, "route": {"cluster": name}}]);
    let dump = json!({"configs": [
        {"static_route_configs": [{"route_config": {"name": name, "virtual_hosts": [
            {"name": "inbound|http|9080", "domains": ["*"], "routes": routes}]}}]},
        {"dynamic_endpoint_configs": [{"endpoint_config": {"cluster_name": name, "endpoints": [{"lb_endpoints": [
            {"health_status": "HEALTHY", "endpoint": {"address": {"envoy_internal_address": {
                "server_listener_name": "connect_originate", "endpoint_id": "10.0.0.1:9080"}}}}]}]}}]}]});
    let pod = ("default".to_string(), "waypoint-1".to_string());
    app.waypoint = Loaded::ready("default/waypoint", (pod, envoy::EnvoyView::new(&dump)));
    press(
        &mut app,
        &format!(":simulate\n{}{url}\n", "\x08".repeat(90)),
    );
    app
}

#[rstest]
#[tokio::test]
async fn simulation_from_an_ambient_pod_shows_each_hop(
    #[values((80, 24), (120, 36), (180, 50))] (w, h): (u16, u16),
) {
    let id = ("default".to_string(), "reviews".to_string());
    let evidence = |app: &App, policy: Value| {
        let mut pod = app.selected_workload.clone().unwrap();
        pod.ip = "10.0.0.1".into();
        SimulationEvidence {
            pods: [(id.clone(), Ok(vec![pod]))].into(),
            policies: [(
                "default".into(),
                Ok((vec![AuthzPolicy::from_manifest(&policy)], None)),
            )]
            .into(),
            peer_auth: [("default".into(), (vec![], None))].into(),
            ztunnels: [("node-1".into(), Some("1.29.4".into()))].into(),
            ..Default::default()
        }
    };
    let deny = |attached: bool| {
        let mut spec = json!({"action": "DENY", "rules": [{"from": [{"source": {"namespaces": ["default"]}}]}]});
        if attached {
            spec["targetRefs"] = json!([{"kind": "Service", "name": "reviews"}]);
        }
        json!({"metadata": {"namespace": "default", "name": "no"}, "spec": spec})
    };
    // Stopped by the waypoint, and then by the ztunnel of the pod.
    let mut app = ambient_simulation(true, "GET reviews:9080/x");
    let found = evidence(&app, deny(true));
    app.apply(AppEvent::Simulated {
        id: app.request_id(),
        evidence: found,
    });
    let screen = draw(&mut app, w, h);
    row(&screen, "403: reviews :9080 denies the request.");
    row(&screen, "✗ waypoint  default/waypoint: refuses");
    let found = evidence(&app, deny(false));
    app.apply(AppEvent::Simulated {
        id: app.request_id(),
        evidence: found,
    });
    let screen = draw(&mut app, w, h);
    row(&screen, "The connection is refused by");
    row(&screen, "✓ waypoint  default/waypoint: lets it");
    row(&screen, "✗ ztunnel   of the destination: refus");

    // The pod listens on another port than the Service.
    for (port, expected) in [
        ("9080", "403: reviews :9080 denies the request."),
        ("8080", "The request reaches reviews :9080."),
    ] {
        let mut app = ambient_simulation(true, "GET reviews:9080/x");
        let route = app.simulation.as_mut().unwrap().route.as_mut().unwrap();
        for e in &mut route.ambient.as_mut().unwrap().endpoints {
            e.port = 8080;
        }
        let found = evidence(&app, closed_port("reviews", port));
        app.apply(AppEvent::Simulated {
            id: app.request_id(),
            evidence: found,
        });
        row(&draw(&mut app, w, h), expected);
    }

    let mut app = ambient_simulation(false, "GET reviews:9080/x");
    let found = evidence(&app, deny(true));
    app.apply(AppEvent::Simulated {
        id: app.request_id(),
        evidence: found,
    });
    let screen = draw(&mut app, w, h);
    row(&screen, "The request reaches reviews :9080.");
    row(&screen, "✓ ztunnel   of this node");

    let mut app = ambient_simulation(true, "GET nowhere.example.com/x");
    row(
        &draw(&mut app, w, h),
        "ztunnel does not know nowhere.example.com",
    );
}

#[tokio::test]
async fn simulation_from_an_ambient_pod_waits_for_ztunnel_and_not_for_envoy() {
    let mut app = ambient_simulation(true, "GET reviews:9080/x");
    app.envoy_err = Some("no Envoy: this pod is in ambient mode".into());
    app.simulation.as_mut().unwrap().route = None;
    app.waypoint = Loaded::default();
    let screen = draw(&mut app, 180, 50);
    row(&screen, "reading its ztunnel, and the waypoint");
    assert!(!screen.contains("Envoy configuration"), "{screen}");
    app.waypoint = Loaded::with("default/waypoint", State::Failed("no pod is ready".into()));
    row(&draw(&mut app, 180, 50), "✗ no pod is ready");
}

#[tokio::test]
async fn simulation_tells_a_waypoint_it_cannot_name() {
    let mut app = ambient_simulation(true, "GET reviews:9080/x");
    app.ztunnel.value_mut().unwrap().services[0].waypoint = Some("10.96.160.35".into());
    press(&mut app, "\x1b");
    press(
        &mut app,
        &format!(":simulate\n{}GET reviews:9080/x\n", "\x08".repeat(90)),
    );
    assert!(app.simulation.as_ref().unwrap().route.is_none());
    let screen = draw(&mut app, 180, 50);
    row(&screen, "✗ its waypoint is 10.96.160.35");
}

#[tokio::test]
async fn simulation_takes_the_closest_wildcard() {
    let mut app = ambient_simulation(false, "GET reviews:9080/x");
    let view = app.ztunnel.value_mut().unwrap();
    let like = view.services[0].clone();
    let service = |name: &str, hostname: &str| crate::mesh::ztunnel::Service {
        name: name.into(),
        hostname: hostname.into(),
        ..like.clone()
    };
    view.services = vec![
        service("a", "*.example.com"),
        service("b", "*.api.example.com"),
        service("c", "*.com"),
        service("d", "exact.api.example.com"),
        service("e", "*.api.example.com"),
    ];
    for (host, expected) in [("v1.api.example.com", "b"), ("exact.api.example.com", "d")] {
        press(
            &mut app,
            &format!(":simulate\n{}GET {host}:9080/x\n", "\x08".repeat(90)),
        );
        let route = app.simulation.as_ref().unwrap().route.as_ref().unwrap();
        let called = route.ambient.as_ref().unwrap().service.as_ref().unwrap();
        assert_eq!(called.1, expected);
    }
}

#[tokio::test]
async fn migration_does_not_take_gateways_for_sidecars() {
    let mut app = app();
    app.resources_ns = Some("default".into());
    app.resources_loaded = true;
    app.resources.clear();
    app.workloads.truncate(1);
    app.workloads[0].is_gateway = true;
    press(&mut app, ":migrate\n");
    assert_eq!(app.analysis.findings.as_deref(), Some(&[][..]));
    // It keeps what is about it.
    let labels = json!(app.workloads[0].labels);
    app.resources = vec![IstioResource::from_manifest(json!({
        "apiVersion": "security.istio.io/v1", "kind": "RequestAuthentication",
        "metadata": {"namespace": "default", "name": "jwt"},
        "spec": {"selector": {"matchLabels": labels}}}))];
    app.fetch_what_shows();
    assert_eq!(app.analysis.findings.as_deref(), Some(&[][..]));
    // A waypoint takes only what is attached to it.
    let managed = "gateway.istio.io/managed".to_string();
    app.workloads[0]
        .labels
        .insert(managed, "istio.io-mesh-controller".into());
    app.fetch_what_shows();
    assert_eq!(app.analysis.findings.as_ref().unwrap().len(), 1);
}

#[rstest]
#[tokio::test]
async fn migration_to_ambient_tells_what_to_change(
    #[values((80, 24), (120, 36), (180, 50))] (w, h): (u16, u16),
) {
    let mut app = app();
    app.resources_ns = Some("default".into());
    app.resources_loaded = false;
    press(&mut app, ":migrate\n");
    row(&draw(&mut app, w, h), "reading the resources");
    app.resources_loaded = true;
    app.fetch_what_shows();
    let screen = draw(&mut app, w, h);
    row(&screen, "To ambient mode");
    row(&screen, "WAYPOINT");
    // Nothing to do with the messages of istioctl.
    assert!(!screen.contains("IST0"));
    press(&mut app, "/VirtualService");
    press(&mut app, "\n");
    row(&draw(&mut app, w, h), "VS reviews");
    press(&mut app, "\n");
    assert!(app.selected_resource.is_some() && !app.analysis.open);
    press(&mut app, "\x1b");
    assert!(app.analysis.open && app.analysis.migration);
}

#[rstest]
#[tokio::test]
async fn istiod_view_tells_the_nodes_of_ambient_mode(
    #[values((80, 24), (120, 36), (180, 50))] (w, h): (u16, u16),
) {
    use crate::mesh::nodes::{NodeAgents, Nodes};
    let mut app = app();
    press(&mut app, ":istiod\n");
    app.namespaces[0].ambient = true;
    row(
        &draw(&mut app, w, h),
        "reading ztunnel and istio-cni on each",
    );
    // They come on their own, whether or not istiod answered.
    app.apply(AppEvent::Nodes(Some(Nodes {
        nodes: vec![NodeAgents {
            node: "node-1".into(),
            ..Default::default()
        }],
        ..Nodes::default()
    })));
    for _ in 0..2 {
        let screen = draw(&mut app, w, h);
        row(&screen, "Ambient data plane");
        row(&screen, "▲ node-1: no ztunnel runs here");
        app.apply(AppEvent::ControlPlane(Ok(Reading {
            at: 0,
            replicas: vec![],
        })));
    }
}
