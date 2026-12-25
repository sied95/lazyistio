use super::*;
use rstest::rstest;
use serde_json::json;

fn cluster(subset: &str) -> String {
    format!("outbound|9080|{subset}|reviews.default.svc.cluster.local")
}

/// Sidecar config for `reviews`: v1 has `v1` healthy endpoints out of 1; v3
/// takes 20% and has none. `known` are the clusters Envoy has.
fn dump(v1_health: &str, known: &[&str], prefix: &str) -> Value {
    json!({"configs": [
        {"dynamic_active_clusters": known.iter()
            .map(|s| json!({"cluster": {"name": cluster(s)}})).collect::<Vec<_>>()},
        {"dynamic_endpoint_configs": [
            {"endpoint_config": {"cluster_name": cluster("v1"),
                "endpoints": [{"lb_endpoints": [{"health_status": v1_health}]}]}},
            {"endpoint_config": {"cluster_name": cluster("v3")}},
        ]},
        {"dynamic_route_configs": [{"route_config": {"virtual_hosts": [{
            "name": "reviews.default.svc.cluster.local:9080",
            "domains": ["reviews.default.svc.cluster.local", "reviews", "10.96.0.7"],
            "routes": [{
                "match": {"prefix": prefix},
                "metadata": {"filter_metadata": {"istio": {"config":
                    "/apis/networking.istio.io/v1/namespaces/default/virtual-service/reviews"}}},
                "route": {"weighted_clusters": {"clusters": [
                    {"name": cluster("v1"), "weight": 80}, {"name": cluster("v3"), "weight": 20}]}},
            }],
        }]}}]},
    ]})
}

fn entry(status: u16, flags: &str, cluster: &str) -> AccessLog {
    AccessLog {
        method: "GET".into(),
        path: "/reviews/0".into(),
        status,
        flags: flags.into(),
        duration_ms: "15".into(),
        cluster: cluster.into(),
        authority: "reviews:9080".into(),
        local_address: "10.96.0.7:9080".into(),
        ..Default::default()
    }
}

fn labels(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

fn pod(version: &str, ready: bool) -> PodFacts {
    PodFacts {
        name: format!("reviews-{version}-abc"),
        labels: labels(json!({"app": "reviews", "version": version})),
        ready,
        ip: "10.244.0.12".into(),
    }
}

fn rule(subsets: &[&str]) -> Value {
    json!({
        "metadata": {"name": "reviews", "namespace": "default"},
        "spec": {"host": "reviews", "subsets": subsets.iter()
            .map(|s| json!({"name": s, "labels": {"version": s}})).collect::<Vec<_>>()},
    })
}

/// Healthy cluster: v1 runs, v3 is defined but has no pod.
fn evidence(dump: &Value, entry: &AccessLog) -> Evidence {
    Evidence {
        subject: Some(Ok(resolve(dump, entry))),
        service_selector: Some(Ok(Some(labels(json!({"app": "reviews"}))))),
        virtual_service: Some(Ok(Some(json!({
            "metadata": {"name": "reviews"}, "spec": {"http": [{"timeout": "2s"}]},
        })))),
        destination_rule: Some(Ok(Some(rule(&["v1", "v3"])))),
        pods: Some(Ok(vec![pod("v1", true)])),
        upstream_log: None,
    }
}

fn step<'a>(d: &'a Diagnosis, label: &str) -> &'a Step {
    d.steps
        .iter()
        .find(|s| s.label == label)
        .unwrap_or_else(|| panic!("no step {label:?} in {d:#?}"))
}

#[test]
fn uh_subset_without_pods() {
    let e = entry(503, "UH", &cluster("v3"));
    let d = diagnose(
        &e,
        &evidence(&dump("HEALTHY", &["v1", "v3"], "/"), &e),
        "default",
    );
    assert_eq!(
        d.headline,
        "Subset v3 selects no pods: no pod of reviews has version=v3."
    );
    assert_eq!(d.certainty, Certainty::Fact);
    assert_eq!(step(&d, "route").text, "VS reviews → all requests");
    assert_eq!(
        step(&d, "destination").text,
        "reviews · v3 :9080  (20% of route traffic)"
    );
    assert_eq!(
        step(&d, "subset").notes,
        ["pods of reviews have version=v1"]
    );
    assert_eq!(d.resource.unwrap()["metadata"]["name"], "reviews");
}

#[test]
fn uh_follows_the_chain_to_the_broken_link() {
    let e = entry(503, "UH", &cluster("v3"));
    let base = evidence(&dump("HEALTHY", &["v1", "v3"], "/"), &e);
    let run = |change: &dyn Fn(&mut Evidence)| {
        let mut ev = base.clone();
        change(&mut ev);
        diagnose(&e, &ev, "default")
    };
    let d = run(&|ev| ev.service_selector = Some(Ok(None)));
    assert_eq!(
        d.headline,
        "Service reviews does not exist in namespace default."
    );
    let d = run(&|ev| ev.pods = Some(Ok(vec![])));
    assert!(
        d.headline
            .starts_with("No pod in default matches the selector"),
        "{}",
        d.headline
    );
    let d = run(&|ev| ev.pods = Some(Ok(vec![pod("v3", false)])));
    assert_eq!(
        d.headline,
        "Pods of reviews · v3 :9080 exist, but none are ready."
    );
    assert_eq!(step(&d, "pods").notes, ["reviews-v3-abc"]);
    let d = run(&|ev| ev.pods = Some(Ok(vec![pod("v3", true)])));
    assert_eq!(d.certainty, Certainty::Likely);
    // Nothing readable: state only what the Envoy config shows.
    let d = run(&|ev| {
        ev.pods = Some(Err("forbidden".into()));
        assert_eq!(ev.errors(), ["forbidden"]);
    });
    assert_eq!(d.headline, "reviews · v3 :9080 has no healthy endpoints.");
}

#[test]
fn uh_already_recovered_is_not_blamed_on_the_config() {
    let e = entry(503, "UH", &cluster("v1"));
    let d = diagnose(
        &e,
        &evidence(&dump("HEALTHY", &["v1", "v3"], "/"), &e),
        "default",
    );
    assert_eq!(d.certainty, Certainty::Unsure);
    assert!(
        d.headline
            .contains("The current configuration looks correct"),
        "{}",
        d.headline
    );
}

#[test]
fn nc_subset_missing() {
    let e = entry(503, "NC", "");
    let mut ev = evidence(&dump("HEALTHY", &["v1"], "/"), &e);
    // Defined but unknown to Envoy: a propagation problem.
    assert_eq!(diagnose(&e, &ev, "default").certainty, Certainty::Likely);

    ev.destination_rule = Some(Ok(Some(rule(&["v1", "v2"]))));
    let d = diagnose(&e, &ev, "default");
    assert_eq!(
        d.headline,
        "The route points to subset v3, which the DestinationRule does not define."
    );
    assert_eq!(step(&d, "subset").notes, ["defined subsets: v1, v2"]);
    assert_eq!(step(&d, "destination").mark, Mark::Bad);

    ev.destination_rule = Some(Ok(None));
    assert!(
        diagnose(&e, &ev, "default")
            .headline
            .contains("no DestinationRule defines it")
    );

    let ev = evidence(&dump("HEALTHY", &["v1", "v3"], "/"), &e);
    assert_eq!(diagnose(&e, &ev, "default").certainty, Certainty::Unsure);
}

#[test]
fn nr_unknown_host_or_unmatched_path() {
    let mut e = entry(404, "NR", "");
    let d = diagnose(
        &e,
        &evidence(&dump("HEALTHY", &["v1", "v3"], "/api"), &e),
        "default",
    );
    assert_eq!(
        d.headline,
        "No route of reviews:9080 matches GET /reviews/0."
    );
    assert_eq!(step(&d, "routes").notes, ["VS reviews → /api*"]);

    let d = diagnose(
        &e,
        &evidence(&dump("HEALTHY", &["v1", "v3"], "/"), &e),
        "default",
    );
    assert_eq!(d.certainty, Certainty::Unsure);

    e.authority = "reviwes:9080".into();
    let d = diagnose(
        &e,
        &evidence(&dump("HEALTHY", &["v1", "v3"], "/"), &e),
        "default",
    );
    assert_eq!(d.headline, "Host reviwes:9080 is unknown to the sidecar.");
}

#[test]
fn nr_plaintext_into_strict() {
    let e = AccessLog {
        flags: "NR".into(),
        details: "filter_chain_not_found".into(),
        ..Default::default()
    };
    let d = diagnose(&e, &Evidence::default(), "default");
    assert_eq!(d.certainty, Certainty::Likely);
    assert!(d.headline.contains("mTLS"), "{}", d.headline);
}

#[test]
fn relayed_error_tells_app_from_sidecar() {
    let mut e = entry(500, "", &cluster("v1"));
    e.upstream_host = "10.244.0.12:9080".into();
    e.request_id = "id".into();
    assert!(needs_upstream_log(&e));
    let mut ev = evidence(&dump("HEALTHY", &["v1", "v3"], "/"), &e);
    let d = diagnose(&e, &ev, "default");
    assert_eq!(
        d.headline,
        "Response 500 came from the destination. This sidecar only relayed it."
    );
    assert_eq!(step(&d, "pod").text, "reviews-v1-abc (10.244.0.12:9080)");

    let upstream = |status, flags: &str, details: &str| AccessLog {
        status,
        flags: flags.into(),
        details: details.into(),
        cluster: "inbound|9080||".into(),
        ..Default::default()
    };
    ev.upstream_log = Some(Ok(Some(upstream(500, "", "via_upstream"))));
    let d = diagnose(&e, &ev, "default");
    assert_eq!(
        d.headline,
        "The application in reviews-v1-abc returned 500. Istio only relayed it."
    );

    ev.upstream_log = Some(Ok(Some(upstream(503, "UF", "upstream_reset"))));
    let d = diagnose(&e, &ev, "default");
    assert!(
        d.headline
            .contains("came from the sidecar of reviews-v1-abc"),
        "{}",
        d.headline
    );

    let denied = "rbac_access_denied_matched_policy[none]";
    ev.upstream_log = Some(Ok(Some(upstream(403, "", denied))));
    let d = diagnose(&e, &ev, "default");
    assert_eq!(
        d.headline,
        "No AuthorizationPolicy on the destination allows this request."
    );
}

#[rstest]
#[case("rbac_access_denied_matched_policy[none]", Some(DeniedBy::NoAllow))]
#[case("rbac_access_denied_matched_policy[ns[default]-policy[deny-x]-rule[0]]",
       Some(DeniedBy::Policy { id: "default/deny-x".into(), rule: 1 }))]
#[case("rbac_access_denied_matched_policy[istio-ext-authz]",
       Some(DeniedBy::Policy { id: "istio-ext-authz".into(), rule: 0 }))]
#[case("via_upstream", None)]
fn rbac_details(#[case] details: &str, #[case] expected: Option<DeniedBy>) {
    assert_eq!(rbac_policy(details), expected);
}

#[rstest]
#[case(
    "UF",
    "delayed_connect_error:_Connection_refused",
    "",
    "refused the connection",
    Certainty::Fact
)]
#[case(
    "UF,URX",
    "x",
    "TLS_error:_WRONG_VERSION_NUMBER",
    "TLS settings do not match",
    Certainty::Likely
)]
#[case("UC", "x", "", "closed the connection", Certainty::Fact)]
#[case("UO", "x", "", "connection or request limit", Certainty::Fact)]
#[case("UT", "x", "", "timed out after 15ms", Certainty::Fact)]
#[case("FI", "x", "", "may have been removed since", Certainty::Unsure)]
#[case("DC", "x", "", "client closed the connection", Certainty::Fact)]
#[case("RL", "x", "", "rate limited", Certainty::Fact)]
#[case("", "direct_response", "", "configured on the route", Certainty::Fact)]
fn other_flags(
    #[case] flags: &str,
    #[case] details: &str,
    #[case] transport: &str,
    #[case] headline: &str,
    #[case] certainty: Certainty,
) {
    let mut e = entry(503, flags, &cluster("v1"));
    e.details = details.into();
    e.transport_failure = transport.into();
    let d = diagnose(
        &e,
        &evidence(&dump("HEALTHY", &["v1", "v3"], "/"), &e),
        "default",
    );
    assert!(d.headline.contains(headline), "{}", d.headline);
    assert_eq!(d.certainty, certainty);
}

#[test]
fn success_and_inbound() {
    let e = entry(200, "", &cluster("v1"));
    let d = diagnose(
        &e,
        &evidence(&dump("HEALTHY", &["v1", "v3"], "/"), &e),
        "default",
    );
    assert_eq!(d.headline, "Request succeeded: 200 in 15ms.");
    let d = diagnose(
        &entry(500, "", "inbound|9080||"),
        &Evidence::default(),
        "default",
    );
    assert_eq!(
        d.headline,
        "The application in this pod returned 500. Istio only relayed it."
    );
}

#[test]
fn resolve_prefers_the_port_the_client_used() {
    let mut d = dump("HEALTHY", &["v1", "v3"], "/");
    let vhosts = d["configs"][2]["dynamic_route_configs"][0]["route_config"]["virtual_hosts"]
        .as_array_mut()
        .unwrap();
    let mut other = vhosts[0].clone();
    other["name"] = json!("reviews.default.svc.cluster.local:80");
    vhosts.insert(0, other);
    let s = resolve(&d, &entry(200, "", &cluster("v1")));
    assert_eq!(
        s.target.unwrap().vhost,
        "reviews.default.svc.cluster.local:9080"
    );
    assert_eq!(s.dest.unwrap().endpoints, Some((1, 1)));
}

#[test]
fn rule_lookup_by_host() {
    let dr = |ns: &str, host: &str| json!({"metadata": {"namespace": ns}, "spec": {"host": host}});
    let hit = |rule: Value| rule_for_service(&[rule], "default", "reviews").is_some();
    assert!(hit(dr("default", "reviews")));
    assert!(hit(dr("other", "reviews.default")));
    assert!(hit(dr("other", "reviews.default.svc.cluster.local")));
    assert!(!hit(dr("other", "reviews")));
    assert!(!hit(dr("default", "ratings")));
}
