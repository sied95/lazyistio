//! The whole app against a real mesh: keys go in, and the screen has to agree
//! with what `kubectl` and real requests say.
//!
//! They need the lab, `lab/up.sh`, and run with `cargo test e2e -- --ignored`.
//! `ISTIO_VERSION`, when set, is the version that has to show.

use crate::app::{App, Loaded};
use crate::k8s;
use crate::ui;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use std::process::Command;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, MutexGuard};

const PATIENCE: Duration = Duration::from_secs(60);

/// They share a cluster, and one of them breaks it for a while.
static CLUSTER: Mutex<()> = Mutex::const_new(());

struct Lazyistio {
    app: App,
    _alone: MutexGuard<'static, ()>,
}

impl Lazyistio {
    /// Started the way `main` does it, in the namespace of bookinfo.
    async fn start() -> Self {
        let alone = CLUSTER.lock().await;
        let cluster = k8s::connect().await.expect("a cluster");
        assert_eq!(
            cluster.context.as_deref(),
            Some("kind-lazyistio-lab"),
            "these tests change the cluster: only the lab will do"
        );
        let mut app = App::new(cluster.client, cluster.config);
        app.kube_context = cluster.context;
        app.istioctl = k8s::has_istioctl();
        app.spawn_discover();
        let mut lazyistio = Self { app, _alone: alone };
        lazyistio.see(&["istio-system"]).await;
        lazyistio.press(":ns default\n");
        lazyistio.see(&["productpage-v1"]).await;
        lazyistio
    }

    /// Started, with the pod of an app of bookinfo open.
    async fn on(app: &str) -> Self {
        let mut lazyistio = Self::start().await;
        lazyistio.press(&format!(":pods {}\n", pod_of(app)));
        lazyistio
    }

    fn press(&mut self, keys: &str) {
        for key in keys.chars() {
            let code = match key {
                '\n' => KeyCode::Enter,
                '\x1b' => KeyCode::Esc,
                '\x08' => KeyCode::Backspace,
                key => KeyCode::Char(key),
            };
            self.app.on_key(KeyEvent::new(code, KeyModifiers::NONE));
        }
    }

    fn simulate(&mut self, request: &str) {
        self.press(&format!(":simulate\n{}{request}\n", "\x08".repeat(90)));
    }

    /// What `run` does between two keys, once.
    fn screen(&mut self) -> String {
        while let Some(event) = self.app.next_event() {
            self.app.apply(event);
        }
        self.app.sync_namespace(Instant::now());
        self.app.fetch_what_shows();
        let mut terminal = Terminal::new(TestBackend::new(180, 50)).unwrap();
        terminal
            .draw(|frame| ui::render(frame, &mut self.app))
            .unwrap();
        terminal.backend().to_string()
    }

    /// Wait until all of it shows.
    async fn see(&mut self, expected: &[&str]) -> String {
        let start = Instant::now();
        loop {
            let screen = self.screen();
            let missing = expected.iter().find(|text| !screen.contains(**text));
            let Some(missing) = missing else {
                return screen;
            };
            assert!(
                start.elapsed() < PATIENCE,
                "{missing:?} did not show up in:\n{screen}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

fn kubectl(args: &[&str]) -> String {
    let output = Command::new("kubectl")
        .args(["--context", "kind-lazyistio-lab"])
        .args(args)
        .output()
        .expect("kubectl");
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "kubectl {args:?}: {error}");
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

/// The newest running pod of an app.
fn pod_of(app: &str) -> String {
    let label = format!("app={app}");
    let list = kubectl(&[
        "get",
        "pods",
        "-l",
        &label,
        "--field-selector=status.phase=Running",
        "--sort-by=.metadata.creationTimestamp",
        "-o",
        "name",
    ]);
    let newest = list.lines().last().unwrap_or_default();
    newest.trim_start_matches("pod/").to_string()
}

/// Status of real requests from the app container of productpage.
fn send(method: &str, url: &str, times: usize) -> Vec<u16> {
    let script = format!(
        "import urllib.request as u, urllib.error as e\n\
         for _ in range({times}):\n \
           try: print(u.urlopen(u.Request('http://{url}', method='{method}'), timeout=10).status)\n \
           except e.HTTPError as x: print(x.code)"
    );
    let pod = pod_of("productpage");
    let answers = kubectl(&[
        "exec",
        &pod,
        "-c",
        "productpage",
        "--",
        "python",
        "-c",
        &script,
    ]);
    answers.lines().map(|l| l.parse().expect(l)).collect()
}

/// The screen row with `needle`.
fn row<'a>(screen: &'a str, needle: &str) -> &'a str {
    let mut rows = screen.lines();
    rows.find(|l| l.contains(needle))
        .unwrap_or_else(|| panic!("{needle:?} is not in:\n{screen}"))
}

/// Without the pods of `reviews-v3`, which still gets 20% of the requests.
struct WithoutReviewsV3;

impl WithoutReviewsV3 {
    fn new() -> Self {
        let out = Self;
        kubectl(&["scale", "deploy/reviews-v3", "--replicas=0"]);
        kubectl(&[
            "wait",
            "--for=delete",
            "pod",
            "-l",
            "app=reviews,version=v3",
            "--timeout=90s",
        ]);
        out
    }
}

impl Drop for WithoutReviewsV3 {
    fn drop(&mut self) {
        kubectl(&["scale", "deploy/reviews-v3", "--replicas=1"]);
        kubectl(&["rollout", "status", "deploy/reviews-v3", "--timeout=90s"]);
    }
}

#[tokio::test]
#[ignore = "requires the lab"]
async fn the_mesh_is_recognized() {
    let mut app = Lazyistio::start().await;
    let screen = app.see(&["1/1 ready", "● SYNCED", "VS  reviews"]).await;
    if let Ok(version) = std::env::var("ISTIO_VERSION") {
        row(&screen, &format!("istiod {version}"));
    }
    // details, productpage, ratings, slow and three of reviews.
    assert_eq!(screen.matches("● SYNCED").count(), 7, "{screen}");
    assert!(!screen.contains("NO SIDECAR"), "{screen}");

    app.press(":config\n");
    let screen = app.see(&["istiod deployment"]).await;
    for setting in ["istiod namespace", "istiod deployment", "injection labels"] {
        assert!(row(&screen, setting).contains("detected"), "{screen}");
    }
}

#[tokio::test]
#[ignore = "requires the lab"]
async fn the_sync_state_comes_from_istiod_or_istioctl() {
    let mut app = Lazyistio::start().await;
    app.see(&["● SYNCED"]).await;
    app.app.istioctl = false;
    app.app.sync = Loaded::default();
    app.press("r");
    app.see(&["≈ istioctl proxy-status -n default"]).await;
    let screen = app.see(&["● SYNCED"]).await;
    assert_eq!(screen.matches("● SYNCED").count(), 7, "{screen}");

    // Nothing answers there.
    app.app.profile.istiod_metrics_port = 1;
    app.press("r");
    app.see(&["sync state unavailable"]).await;

    app.app.istioctl = true;
    app.press("r");
    app.see(&["$ istioctl proxy-status -n default"]).await;
    let screen = app.see(&["● SYNCED"]).await;
    assert_eq!(screen.matches("● SYNCED").count(), 7, "{screen}");
}

#[tokio::test]
#[ignore = "requires the lab"]
async fn routes_and_health_come_from_envoy() {
    let mut app = Lazyistio::on("productpage").await;
    app.press("/reviews:9080\n");
    let screen = app
        .see(&[
            "VS/reviews",
            "reviews · v1",
            "arrives at the other pod's sidecar",
        ])
        .await;
    assert!(row(&screen, "reviews · v1").contains("80%"), "{screen}");
    assert!(row(&screen, "reviews · v3").contains("20%"), "{screen}");

    app.press(":xds\n");
    app.see(&["in sync with istiod", "RDS"]).await;
    app.press(":mtls\n");
    app.see(&[
        "spiffe://cluster.local/ns/default/sa/bookinfo-productpage",
        "STRICT",
    ])
    .await;
}

#[tokio::test]
#[ignore = "requires the lab"]
async fn a_real_503_is_followed_to_its_cause() {
    let mut app = Lazyistio::on("productpage").await;
    let _broken = WithoutReviewsV3::new();
    let answers = send("GET", "reviews:9080/reviews/0", 60);
    assert!(answers.contains(&503), "{answers:?}");

    // Only the status: a port or an id can also have a 503 in it.
    app.press(":logs\n/503 uh\n");
    // Envoy writes its log every few seconds.
    let start = Instant::now();
    'read: loop {
        for _ in 0..30 {
            if app.screen().contains("503 UH") {
                break 'read;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(start.elapsed() < PATIENCE, "{}", app.screen());
        app.press("r");
    }
    app.press("\n");
    app.see(&[
        "503 UH  GET /reviews/0",
        "Subset v3 selects no pods",
        "✓ route",
        "✗ endpoints",
        "✗ subset",
    ])
    .await;
}

/// The log of the proxy of `details`, back to how it was when dropped.
struct ProxyLog(String);

impl ProxyLog {
    fn set_level(&self, level: &str) {
        let path = format!("logging?level={level}");
        let request = ["pilot-agent", "request", "POST", &path];
        let exec = ["exec", &self.0, "-c", "istio-proxy", "--"];
        kubectl(&[&exec[..], &request[..]].concat());
    }

    fn without_requests(&self) {
        let off = r#"{"spec": {"selector": {"matchLabels": {"app": "details"}},
            "accessLogging": [{"providers": [{"name": "envoy"}], "disabled": true}]},
            "apiVersion": "telemetry.istio.io/v1", "kind": "Telemetry",
            "metadata": {"name": "e2e-no-requests", "namespace": "default"}}"#;
        let path = std::env::temp_dir().join("lazyistio-e2e-telemetry.json");
        std::fs::write(&path, off).unwrap();
        kubectl(&["apply", "-f", path.to_str().unwrap()]);
    }
}

impl Drop for ProxyLog {
    fn drop(&mut self) {
        self.set_level("warning");
        let telemetry = "telemetries.telemetry.istio.io/e2e-no-requests";
        kubectl(&["delete", telemetry, "--ignore-not-found"]);
        // istiod sends the change to the proxies, which are STALE until they
        // confirm it. Other tests read their state once.
        std::thread::sleep(Duration::from_secs(3));
    }
}

#[tokio::test]
#[ignore = "requires the lab"]
async fn the_level_of_the_proxy_and_its_access_log_are_told() {
    let mut app = Lazyistio::on("details").await;
    // After the app, to be undone while the cluster is still held.
    let log = ProxyLog(pod_of("details"));
    app.press(":logs\n");
    app.see(&["level warning · access log on"]).await;
    log.set_level("debug");
    log.without_requests();
    let start = Instant::now();
    // istiod takes a moment to send it.
    while !app.screen().contains("level debug · access log off") {
        assert!(start.elapsed() < PATIENCE, "{}", app.screen());
        app.press("r");
        for _ in 0..20 {
            app.screen();
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

#[tokio::test]
#[ignore = "requires the lab"]
async fn the_simulation_agrees_with_real_requests() {
    let mut app = Lazyistio::on("productpage").await;
    app.see(&["reviews:9080"]).await;
    let target = "ratings:9080/ratings/0";
    for (method, status, verdict) in [("GET", 200, "✓ allowed"), ("POST", 403, "✗ denied")] {
        assert_eq!(send(method, target, 1), [status]);
        app.simulate(&format!("{method} {target}"));
        app.see(&[&format!("{method} http://{target}"), verdict])
            .await;
        app.press("\x1b");
    }

    // The policies on ratings, from the other side.
    let ratings = pod_of("ratings");
    app.press(&format!(":pods {ratings}\n:access\n"));
    let screen = app
        .see(&[
            "only mTLS is accepted",
            "AP/ratings-viewer",
            "✗ anyone else",
        ])
        .await;
    let caller = row(&screen, "✓ default/bookinfo-productpage");
    assert!(caller.contains("GET"), "{screen}");
}

#[tokio::test]
#[ignore = "requires the lab"]
async fn gateways_are_told_by_what_they_run() {
    let mut app = Lazyistio::on("productpage").await;
    app.see(&["reviews:9080"]).await;
    app.simulate("istio-ingressgateway.istio-system/");
    app.see(&["a gateway: where it sends the request next"])
        .await;
    app.press("\x1b");
    app.simulate("details:9080/");
    let screen = app.see(&["http://details:9080/", "✓ allowed"]).await;
    assert!(!screen.contains("a gateway:"), "{screen}");
    app.press("\x1b:inbound\n");
    app.see(&["via gateway default/bookinfo-gateway", "/productpage"])
        .await;

    app.press(":gws\n");
    let screen = app.see(&["● pod istio-system/istio-ingressgateway"]).await;
    let gateway = row(&screen, "default/bookinfo-gateway  1/1");
    assert!(gateway.contains("80 HTTP"), "{screen}");
    app.press("\n");
    app.see(&["/api/v1/products", "productpage"]).await;
}

#[tokio::test]
#[ignore = "requires the lab"]
async fn istiod_answers_about_itself_and_the_services() {
    let mut app = Lazyistio::start().await;
    app.press(":istiod\n");
    // The workloads and the two gateways.
    let screen = app.see(&["● istiod-", "proxy versions"]).await;
    assert!(row(&screen, "proxy versions").contains("(9)"), "{screen}");

    app.press("\x1b:where reviews\n");
    let screen = app.see(&["Available in 1 cluster"]).await;
    assert!(row(&screen, "Kubernetes  ✓").contains('3'), "{screen}");
}

#[tokio::test]
#[ignore = "requires the lab"]
async fn analyze_finds_what_is_wrong() {
    let mut app = Lazyistio::start().await;
    app.press(":analyze\n");
    app.see(&["no issues found"]).await;

    let _broken = {
        struct Broken;
        impl Drop for Broken {
            fn drop(&mut self) {
                kubectl(&["delete", "virtualservice", "e2e-broken"]);
            }
        }
        let manifest = std::env::temp_dir().join("lazyistio-e2e-broken.yaml");
        let text = "apiVersion: networking.istio.io/v1\nkind: VirtualService\n\
             metadata: {name: e2e-broken}\n\
             spec: {hosts: [nowhere], http: [{route: [{destination: {host: nowhere}}]}]}\n";
        std::fs::write(&manifest, text).unwrap();
        kubectl(&["apply", "-f", manifest.to_str().unwrap()]);
        Broken
    };
    app.press("r");
    app.see(&["IST0101", "e2e-broken"]).await;
}

/// A request to the slow service: its status, how many seconds it took, and how
/// many requests the service got.
fn ask_slow(case: &str) -> (u16, u64, u64) {
    let script = format!(
        "import http.client, time\n\
         def get(path):\n \
           c = http.client.HTTPConnection('slow', 9080, timeout=15)\n \
           c.request('GET', path, headers={{'x-case': '{case}'}})\n \
           r = c.getresponse()\n \
           return r.status, r.read()\n\
         before = int(get('/count')[1])\n\
         start = time.time()\n\
         status = get('/slow')[0]\n\
         print(status, round(time.time() - start), int(get('/count')[1]) - before)"
    );
    let exec = ["exec", &pod_of("productpage"), "-c", "productpage", "--"];
    let answer = kubectl(&[&exec[..], &["python", "-c", &script]].concat());
    let numbers: Vec<u64> = answer.split(' ').map(|n| n.parse().expect(n)).collect();
    (numbers[0] as u16, numbers[1], numbers[2])
}

#[tokio::test]
#[ignore = "requires the lab"]
async fn timeouts_and_retries_agree_with_real_requests() {
    let mut app = Lazyistio::on("productpage").await;
    // What Istio sets by itself, whatever its version.
    app.press("/details:9080\n");
    app.see(&["timeout  none  ·  retries 2, only on connection errors (default)"])
        .await;

    for (case, seconds, requests, warning) in [
        ("tries", 1, 1, "a slow try is not retried"),
        ("retried", 3, 3, "3 requests sent"),
        ("budget", 3, 2, "only 2 of the 4 tries fit"),
        ("delay", 3, 1, "delay does not count in the timeout"),
    ] {
        assert_eq!(ask_slow(case), (504, seconds, requests), "{case}");
        app.press(&format!("\x1b/x-case={case}\n"));
        let sent = format!("504 after {seconds}s, with {requests} request");
        app.see(&[&sent, warning]).await;
    }

    assert_eq!(ask_slow("abort"), (418, 0, 0));
    app.simulate("GET slow:9080/slow x-case=abort");
    app.see(&["418: the route injects this error"]).await;
}
