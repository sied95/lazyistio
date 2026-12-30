//! The whole app against a real mesh in ambient mode.
//!
//! They need `lab/up.sh --ambient`, and run with
//! `cargo test live_ambient -- --ignored`. The current context has to be that
//! cluster. They send GETs between the pods of the lab, and one of them breaks
//! the ztunnel of a node for a while. What ztunnel does with some policies
//! depends on the version of Istio, and so does what is expected.

use crate::e2e::Lazyistio;
use crate::mesh::ambient::Reads;
use std::process::Command;
use std::time::Duration;

/// Everything is there within a second or two.
const PATIENCE: Duration = Duration::from_secs(15);

const CONTEXT: &str = "kind-lazyistio-ambient";

fn kubectl(args: &[&str]) -> String {
    let run = Command::new("kubectl")
        .args(["--context", CONTEXT])
        .args(args)
        .output()
        .expect("kubectl");
    String::from_utf8_lossy(&run.stdout).trim().to_string()
}

/// HTTP status that a GET from the curl of `ns` gets.
fn get(ns: &str, url: &str) -> String {
    get_from(ns, "curl", url)
}

/// `000` when there is no answer: ztunnel closes the connection it refuses. A
/// sidecar or a waypoint in the middle turns that into a 503.
fn get_from(ns: &str, deployment: &str, url: &str) -> String {
    let deployment = format!("deploy/{deployment}");
    let curl = [
        "exec",
        "-n",
        ns,
        &deployment,
        "-c",
        "curl",
        "--",
        "curl",
        "-s",
        "-m",
        "10",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        url,
    ];
    kubectl(&curl)
}

/// The version of a part of Istio.
fn istio(part: &str) -> String {
    let image = "jsonpath={.spec.template.spec.containers[0].image}";
    let image = kubectl(&["get", part, "-n", "istio-system", "-o", image]);
    let tag = image.rsplit_once(':').map(|(_, tag)| tag.to_string());
    tag.expect("a version in the image")
}

/// What the Istio of the lab makes of policies.
fn reads() -> Reads {
    let reads = Reads::by(Some(&istio("ds/ztunnel")), Some(&istio("deploy/istiod")));
    assert!(reads.empty_deny.is_some() && reads.trust_domain.is_some());
    reads
}

/// The ztunnel of the control plane, which carries no pod of the lab, replaced
/// by one that cannot start.
struct WithoutOneZtunnel {
    node: String,
}

impl WithoutOneZtunnel {
    fn new() -> Self {
        let node = kubectl(&[
            "get",
            "nodes",
            "-l",
            "node-role.kubernetes.io/control-plane",
            "-o",
            "jsonpath={.items[0].metadata.name}",
        ]);
        assert!(!node.is_empty());
        let out = Self { node };
        // Only the pod that is deleted gets the new image.
        Self::patch(r#"{"spec":{"updateStrategy":{"type":"OnDelete","rollingUpdate":null}}}"#);
        let broken = "istio-proxy=localhost/not-there:1";
        kubectl(&["set", "image", "ds/ztunnel", "-n", "istio-system", broken]);
        let on_node = format!("--field-selector=spec.nodeName={}", out.node);
        let ztunnel = ["-n", "istio-system", "-l", "app=ztunnel", &on_node];
        kubectl(&[&["delete", "pod"], &ztunnel[..]].concat());
        out
    }

    fn patch(patch: &str) {
        kubectl(&["patch", "ds/ztunnel", "-n", "istio-system", "-p", patch]);
    }
}

impl Drop for WithoutOneZtunnel {
    fn drop(&mut self) {
        let ds = ["ds/ztunnel", "-n", "istio-system"];
        kubectl(&[&["rollout", "undo"], &ds[..]].concat());
        Self::patch(
            r#"{"spec":{"updateStrategy":{"type":"RollingUpdate","rollingUpdate":{"maxSurge":1,"maxUnavailable":0}}}}"#,
        );
        kubectl(&[&["rollout", "status", "--timeout=120s"], &ds[..]].concat());
    }
}

fn pod(ns: &str, app: &str) -> String {
    let labels = format!("app={app}");
    let name = "jsonpath={.items[0].metadata.name}";
    kubectl(&["get", "pods", "-n", ns, "-l", &labels, "-o", name])
}

async fn on(ns: &str, app: &str) -> Lazyistio {
    let mut lazyistio = Lazyistio::start_in(CONTEXT, PATIENCE).await;
    if ns != "default" {
        lazyistio.press(&format!(":ns {ns}\n"));
        lazyistio.see(&[app]).await;
    }
    lazyistio.press(&format!(":pods {}\n", pod(ns, app)));
    lazyistio
}

#[tokio::test]
#[ignore = "requires live cluster: kind-lazyistio-ambient"]
async fn tabs_come_from_ztunnel() {
    get("legacy", "http://details.default:9080/details/0");
    let mut app = on("default", "details").await;
    app.press("1");
    app.see(&["ztunnel does not route HTTP", "waypoint default/waypoint"])
        .await;
    app.press("2");
    app.see(&["reviews", "3/3"]).await;
    app.press("3");
    app.see(&["HBONE", "● HEALTHY"]).await;
    app.press("4");
    let screen = app.see(&["← legacy/curl", "✗ policy rejection"]).await;
    println!("{screen}");
    app.press("6");
    app.see(&[
        "spiffe://cluster.local/ns/default/sa/bookinfo-details",
        "h left",
    ])
    .await;
    app.press("7");
    // Its only rule is about HTTP: Istio dropped it on the way.
    let screen = app.see(&["AP/default/details-get", "▲ no rule"]).await;
    println!("{screen}");
}

#[tokio::test]
#[ignore = "requires live cluster: kind-lazyistio-ambient"]
async fn the_simulation_of_a_sidecar_agrees_with_requests() {
    let mut app = on("legacy", "curl").await;
    app.press("1");
    app.see(&["reviews"]).await;
    // The waypoint would refuse it: a sidecar does not go through it.
    assert_eq!(
        get("legacy", "http://reviews.default:9080/reviews/0"),
        "200"
    );
    app.simulate("GET reviews.default:9080/reviews/0");
    let screen = app
        .see(&[
            "The request reaches reviews",
            "waypoint default/waypoint is not on the way",
        ])
        .await;
    println!("{screen}");
    app.press("\x1b");
    assert_eq!(
        get("legacy", "http://details.default:9080/details/0"),
        "503"
    );
    app.simulate("GET details.default:9080/details/0");
    app.see(&["The connection is refused by the ztunnel of details"])
        .await;
}

#[tokio::test]
#[ignore = "requires live cluster: kind-lazyistio-ambient"]
async fn inbound_follows_http_routes_and_waypoints() {
    let mut app = on("default", "ratings").await;
    app.see(&["HR", "KG"]).await;
    app.press("1e");
    let screen = app
        .see(&[
            "external, via gateway default/edge",
            "ratings.example.com",
            "in-mesh (ambient), via waypoint default/waypoint",
            "HR/ratings",
        ])
        .await;
    println!("{screen}");
    assert!(
        !screen.contains("autogenerated") && !screen.contains('▲'),
        "{screen}"
    );
}

#[tokio::test]
#[ignore = "requires live cluster: kind-lazyistio-ambient"]
async fn a_waypoint_shows_its_own_routes_and_endpoints() {
    let mut lazyistio = Lazyistio::start_in(CONTEXT, PATIENCE).await;
    let labels = "gateway.networking.k8s.io/gateway-name=waypoint";
    let name = "jsonpath={.items[0].metadata.name}";
    let pod = kubectl(&["get", "pods", "-n", "default", "-l", labels, "-o", name]);
    lazyistio.press(&format!(":pods {pod}\n"));
    lazyistio.press("1");
    let screen = lazyistio.see(&["reviews", "/ratings/*"]).await;
    println!("{screen}");
    assert!(!screen.contains("sidecar of this pod"), "{screen}");
    lazyistio.press("3");
    lazyistio.see(&["10.244.", "HEALTHY"]).await;
    lazyistio.press("5");
    let screen = lazyistio
        .see(&["To Service reviews", "AP/reviews-viewer", "others"])
        .await;
    println!("{screen}");
}

#[tokio::test]
#[ignore = "requires live cluster: kind-lazyistio-ambient"]
async fn the_simulation_of_an_ambient_pod_agrees_with_requests() {
    let mut app = on("default", "curl").await;
    let reads = reads();
    // Its DENY is only about HTTP. The waypoint is who gets refused.
    let ratings = match reads.empty_deny {
        Some(true) => ("503", "refused by the ztunnel of ratings"),
        _ => ("200", "The request reaches ratings"),
    };
    // Without a waypoint, the caller itself is. Istio 1.29 refuses the policy.
    let policy = ["get", "ap", "trusted-domain", "-n", "direct", "-o", "name"];
    let there = !kubectl(&policy).is_empty();
    assert!(there || istio("deploy/istiod").starts_with("1.29."));
    let trusted = match reads.trust_domain {
        Some(false) if there => ("000", "refused by the ztunnel of trusted"),
        _ => ("200", "The request reaches trusted"),
    };
    let cases = [
        (
            "reviews:9080/reviews/0",
            "403",
            "403: reviews :9080 denies the request",
        ),
        (
            "details:9080/details/0",
            "503",
            "refused by the ztunnel of details",
        ),
        ("ratings:9080/health", ratings.0, ratings.1),
        (
            "ratings-web:80/health",
            "403",
            "403: ratings-web :80 denies the request",
        ),
        ("open.direct:9080/health", "200", "The request reaches open"),
        ("trusted.direct:9080/health", trusted.0, trusted.1),
        (
            "ratings:1234/",
            "000",
            "The connection is closed: ratings is served on port 9080",
        ),
    ];
    for (url, status, said) in cases {
        assert_eq!(get("default", &format!("http://{url}")), status, "{url}");
        app.simulate(&format!("GET {url}"));
        let screen = app.see(&[said]).await;
        println!("{screen}");
        app.press("\x1b");
    }
}

#[tokio::test]
#[ignore = "requires live cluster: kind-lazyistio-ambient"]
async fn the_nodes_and_the_migration_are_checked() {
    let mut app = on("legacy", "curl").await;
    app.press(":migrate\n");
    println!("{}", app.see(&["To ambient mode", "ENROLL"]).await);
    app.press("\x1b:istiod\n");
    let screen = app
        .see(&["Ambient data plane", "3 of 3 nodes are fine", "ztunnel 1."])
        .await;
    println!("{screen}");
}

#[tokio::test]
#[ignore = "requires live cluster: kind-lazyistio-ambient"]
async fn strict_mtls_refuses_who_is_outside_the_mesh() {
    let url = "http://productpage.default:9080/health";
    let mut app = on("default", "productpage").await;
    app.press("5");
    let policy = "only mTLS is accepted (PA/default/productpage-strict)";
    let refused = "callers outside the mesh are refused";
    println!("{}", app.see(&[policy, refused]).await);
    assert_eq!(get("default", url), "200");
    assert_eq!(get("legacy", url), "200");
    assert_eq!(get_from("default", "outside", url), "000");
}

#[tokio::test]
#[ignore = "requires live cluster: kind-lazyistio-ambient"]
async fn a_node_without_a_ready_ztunnel_is_told() {
    let mut app = on("default", "curl").await;
    let broken = WithoutOneZtunnel::new();
    app.press(":istiod\n");
    let lost = "is not ready: its pods in ambient mode have no traffic";
    let node = format!("✗ {}: ztunnel-", broken.node);
    let screen = app.see(&[&node, lost, "2 of 3 nodes are fine"]).await;
    println!("{screen}");
    // The others go on.
    assert_eq!(get("default", "http://open.direct:9080/health"), "200");
    drop(broken);
    app.press("r");
    app.see(&["3 of 3 nodes are fine"]).await;
}
