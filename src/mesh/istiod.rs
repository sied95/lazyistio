//! Health of the control plane (pure), from the metrics istiod exposes.
//!
//! Names and meanings follow `pilot/pkg/xds/monitoring.go` and friends of
//! Istio 1.29. A metric that is not there reads as zero, which is also how
//! istiod treats counters that never moved.

use super::time;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
struct Sample {
    name: String,
    labels: Vec<(String, String)>,
    value: f64,
}

/// Metrics of one replica, or of several added up.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Metrics {
    samples: Vec<Sample>,
}

impl Metrics {
    /// Parse the Prometheus text format, keeping what is used here.
    pub fn parse(text: &str) -> Self {
        const USED: [&str; 8] = [
            "workload_manager_",
            "pilot_",
            "citadel_",
            "galley_",
            "sidecar_injection_",
            "istiod_",
            "endpoint_no_pod",
            "process_",
        ];
        let used = |l: &&str| USED.iter().any(|p| l.starts_with(p));
        Self {
            samples: text.lines().filter(used).filter_map(parse_sample).collect(),
        }
    }

    fn named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Sample> {
        self.samples.iter().filter(move |s| s.name == name)
    }

    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    pub fn sum(&self, name: &str) -> f64 {
        self.named(name).map(|s| s.value).sum()
    }

    pub fn has(&self, name: &str) -> bool {
        self.named(name).next().is_some()
    }

    /// Totals by the value of a label, biggest first.
    pub fn by(&self, name: &str, label: &str) -> Vec<(String, f64)> {
        let mut totals: BTreeMap<&str, f64> = BTreeMap::new();
        for s in self.named(name) {
            *totals.entry(s.label(label)).or_default() += s.value;
        }
        let mut out: Vec<(String, f64)> = totals
            .into_iter()
            .filter(|(_, n)| *n > 0.0)
            .map(|(k, n)| (k.to_string(), n))
            .collect();
        out.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        out
    }

    /// Upper bound of the bucket where quantile `q` falls. `None` without
    /// observations; infinite past the last bucket.
    pub fn quantile(&self, histogram: &str, q: f64) -> Option<f64> {
        let name = format!("{histogram}_bucket");
        let mut buckets: Vec<(f64, f64)> = Vec::new();
        for s in self.named(&name) {
            let bound = match s.label("le") {
                "+Inf" => f64::INFINITY,
                le => le.parse().ok()?,
            };
            match buckets.iter_mut().find(|(b, _)| *b == bound) {
                Some((_, n)) => *n += s.value,
                None => buckets.push((bound, s.value)),
            }
        }
        buckets.sort_by(|a, b| a.0.total_cmp(&b.0));
        let total = buckets.last()?.1;
        (total > 0.0).then(|| {
            buckets
                .iter()
                .find(|(_, n)| *n >= q * total)
                .map(|(b, _)| *b)
        })?
    }

    /// What was counted after `before`. A counter that went down belongs to a
    /// restarted istiod: all of it is new.
    pub fn since(&self, before: &Metrics) -> Metrics {
        let key = |s: &Sample| (s.name.clone(), s.labels.clone());
        let old: BTreeMap<_, f64> = before.samples.iter().map(|s| (key(s), s.value)).collect();
        let samples = self.samples.iter().map(|s| {
            let value = match old.get(&key(s)) {
                Some(old) if *old <= s.value => s.value - old,
                _ => s.value,
            };
            Sample { value, ..s.clone() }
        });
        Metrics {
            samples: samples.collect(),
        }
    }

    pub fn add(&mut self, other: &Metrics) {
        self.samples.extend(other.samples.iter().cloned());
    }
}

impl Sample {
    fn label(&self, name: &str) -> &str {
        self.labels
            .iter()
            .find(|(k, _)| k == name)
            .map_or("", |(_, v)| v)
    }
}

/// `name{label="value",…} 1.5`
fn parse_sample(line: &str) -> Option<Sample> {
    let name_end = line.find(['{', ' '])?;
    let (name, mut rest) = line.split_at(name_end);
    let mut labels = Vec::new();
    if let Some(inner) = rest.strip_prefix('{') {
        rest = inner;
        loop {
            rest = rest.trim_start_matches([',', ' ']);
            if let Some(after) = rest.strip_prefix('}') {
                rest = after;
                break;
            }
            let (label, after) = rest.split_once("=\"")?;
            let mut value = String::new();
            let mut chars = after.char_indices();
            let end = loop {
                match chars.next()? {
                    (i, '"') => break i,
                    (_, '\\') => match chars.next()?.1 {
                        'n' => value.push('\n'),
                        c => value.push(c),
                    },
                    (_, c) => value.push(c),
                }
            };
            labels.push((label.to_string(), value));
            rest = &after[end + 1..];
        }
    }
    let value = rest.split_whitespace().next()?.parse().ok()?;
    Some(Sample {
        name: name.to_string(),
        labels,
        value,
    })
}

#[derive(Debug, Clone, PartialEq)]
pub struct Replica {
    pub name: String,
    pub ready: bool,
    pub restarts: i32,
    pub metrics: Result<Metrics, String>,
}

/// Problems in the configuration, `(metric, what it counts)`. Every replica
/// reads the same configuration and counts the same ones.
const CONFLICTS: [(&str, &str); 7] = [
    (
        "pilot_conflict_inbound_listener",
        "inbound listener conflicts",
    ),
    (
        "pilot_conflict_outbound_listener_tcp_over_current_tcp",
        "outbound TCP listener conflicts: two services on the same port and address",
    ),
    (
        "pilot_vservice_dup_domain",
        "hosts defined by more than one VirtualService",
    ),
    (
        "pilot_destrule_subsets",
        "subsets defined twice for the same host",
    ),
    (
        "pilot_duplicate_envoy_clusters",
        "clusters duplicated by ServiceEntries with the same host",
    ),
    (
        "pilot_dns_cluster_without_endpoints",
        "DNS clusters without endpoints",
    ),
    ("endpoint_no_pod", "endpoints without a pod"),
];

/// The control plane at one moment.
#[derive(Debug, Clone, PartialEq)]
pub struct Reading {
    /// Unix seconds.
    pub at: i64,
    pub replicas: Vec<Replica>,
}

impl Reading {
    /// All replicas added up, except for what each one counts by itself.
    pub fn total(&self) -> Metrics {
        let mut out = Metrics::default();
        let read = || self.replicas.iter().filter_map(|r| r.metrics.as_ref().ok());
        for m in read() {
            out.add(m);
        }
        for (name, _) in CONFLICTS
            .iter()
            .filter(|(name, _)| read().any(|m| m.has(name)))
        {
            out.samples.retain(|s| s.name != *name);
            let value = read().map(|m| m.sum(name)).fold(0.0, f64::max);
            out.samples.push(Sample {
                name: name.to_string(),
                labels: Vec::new(),
                value,
            });
        }
        out
    }

    /// What happened after an earlier reading, replica by replica: a new pod
    /// starts from zero. `None` when no replica could be read both times.
    pub fn since(&self, before: &Reading) -> Option<Metrics> {
        let mut out = Metrics::default();
        let mut any = false;
        for r in &self.replicas {
            let old = before.replicas.iter().find(|o| o.name == r.name);
            match (&r.metrics, old.map(|o| &o.metrics)) {
                (Ok(now), Some(Ok(old))) => {
                    any = true;
                    out.add(&now.since(old));
                }
                (Ok(now), None) => out.add(now),
                _ => {}
            }
        }
        any.then_some(out)
    }
}

/// Proxies are not spread over the replicas: happens after a rollout, since
/// connections stay where they are.
pub fn unbalanced(replicas: &[Replica]) -> bool {
    let proxies: Vec<f64> = replicas
        .iter()
        .filter(|r| r.ready)
        .filter_map(|r| Some(r.metrics.as_ref().ok()?.sum("pilot_xds")))
        .collect();
    let total: f64 = proxies.iter().sum();
    let most = proxies.iter().copied().fold(0.0, f64::max);
    // Not worth a word for a handful of proxies.
    proxies.len() > 1 && total >= 20.0 && most > 2.0 * (total - most) / (proxies.len() - 1) as f64
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Ok,
    /// Nothing to judge, just a fact.
    Info,
    Warning,
    Bad,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Check {
    pub label: &'static str,
    pub level: Level,
    pub text: String,
    /// Particulars, or what to do about it.
    pub notes: Vec<String>,
}

pub struct Section {
    pub title: &'static str,
    pub checks: Vec<Check>,
}

/// `<= 0.5s`, or `> 30s` past the last bucket (`last`).
fn bound(value: Option<f64>, last: &str) -> String {
    match value {
        None => "no data".to_string(),
        Some(v) if v.is_infinite() => format!("> {last}"),
        Some(v) => format!("≤ {v}s"),
    }
}

fn listed(items: &[(String, f64)]) -> String {
    let items: Vec<String> = items.iter().map(|(k, n)| format!("{k} {n}")).collect();
    items.join(" · ")
}

/// A counter of errors: new ones are a problem now, old ones only a hint.
fn errors(
    label: &'static str,
    what: &str,
    total: f64,
    new: Option<f64>,
    notes: Vec<String>,
) -> Check {
    let (level, text) = match (total, new) {
        (0.0, _) => (Level::Ok, "none".to_string()),
        (_, Some(new)) if new > 0.0 => (
            Level::Bad,
            format!("{new} {what} since the last reading, {total} in total"),
        ),
        (_, Some(_)) => (
            Level::Info,
            format!("no new ones, {total} {what} since istiod started"),
        ),
        (_, None) => (
            Level::Warning,
            format!("{total} {what} since istiod started"),
        ),
    };
    Check {
        label,
        level,
        notes: if level > Level::Info {
            notes
        } else {
            Vec::new()
        },
        text,
    }
}

/// Judge a reading. `new` is what happened since the previous one.
pub fn checks(total: &Metrics, new: Option<&Metrics>, now: i64) -> Vec<Section> {
    let recent = new.unwrap_or(total);
    let error = |label, what: &str, metrics: &[&str], notes: Vec<String>| {
        let sum = |m: &Metrics| metrics.iter().map(|n| m.sum(n)).sum::<f64>();
        errors(label, what, sum(total), new.map(sum), notes)
    };
    let note = |text: &str| vec![text.to_string()];

    let convergence = "pilot_proxy_convergence_time";
    // Quiet since the last reading: fall back to the whole life of istiod.
    let quiet = recent.quantile(convergence, 0.5).is_none();
    let source = if quiet { total } else { recent };
    let p99 = source.quantile(convergence, 0.99);
    let level = match p99 {
        None => Level::Info,
        Some(v) if v <= 5.0 => Level::Ok,
        Some(v) if v <= 30.0 => Level::Warning,
        Some(_) => Level::Bad,
    };
    let when = if quiet || new.is_none() {
        "since istiod started"
    } else {
        "since the last reading"
    };
    let queue = source.quantile("pilot_proxy_queue_time", 0.99);
    let mut push_time = Check {
        label: "push p99",
        level,
        text: match p99 {
            None => "no pushes yet".to_string(),
            Some(_) => format!(
                "{} from a change to the proxies · p50 {} · {when}",
                bound(p99, "30s"),
                bound(source.quantile(convergence, 0.5), "30s")
            ),
        },
        notes: Vec::new(),
    };
    if level >= Level::Warning {
        push_time.notes = vec![
            format!("p99 of the wait in the push queue: {}", bound(queue, "30s")),
            "check CPU throttling and memory of istiod, the number of replicas, and how much each proxy receives (Sidecar resources narrow it)".to_string(),
        ];
    }
    let mut rejecting: Vec<String> = Vec::new();
    for (kind, metric) in [
        ("LDS", "pilot_xds_lds_reject"),
        ("RDS", "pilot_xds_rds_reject"),
        ("CDS", "pilot_xds_cds_reject"),
        ("EDS", "pilot_xds_eds_reject"),
    ] {
        for s in recent.named(metric).filter(|s| s.value > 0.0) {
            let (node, code) = (s.label("node"), s.label("err"));
            rejecting.push(format!(
                "{kind} by {node}{}",
                if code.is_empty() {
                    String::new()
                } else {
                    format!(" ({code})")
                }
            ));
        }
    }
    let more = rejecting.len().saturating_sub(5);
    rejecting.truncate(5);
    if more > 0 {
        rejecting.push(format!("and {more} more"));
    }
    rejecting.push("the reason is in the xDS tab of the pod; usually an EnvoyFilter".to_string());
    let size = total.quantile("pilot_xds_config_size_bytes", 0.99);
    let size_text = |v: f64| match v {
        v if v.is_infinite() => "over 40MB".to_string(),
        v if v >= 1e6 => format!("up to {}MB", v / 1e6),
        v => format!("up to {}KB", v / 1e3),
    };
    let size = Check {
        label: "config size",
        level: match size {
            None => Level::Info,
            Some(v) if v <= 4e6 => Level::Ok,
            Some(v) if v <= 1e7 => Level::Warning,
            Some(_) => Level::Bad,
        },
        text: size.map_or("no data".to_string(), |v| {
            format!("99% of the pushes are {}", size_text(v))
        }),
        notes: match size {
            Some(v) if v > 4e6 => note(
                "big pushes strain istiod and the proxies: a Sidecar resource limits what each one receives",
            ),
            _ => Vec::new(),
        },
    };
    let delivery = Section {
        title: "Delivery to the proxies",
        checks: vec![
            push_time,
            error(
                "rejected",
                "updates rejected by proxies",
                &["pilot_total_xds_rejects"],
                rejecting,
            ),
            error(
                "errors",
                "errors while pushing",
                &["pilot_total_xds_internal_errors", "pilot_xds_write_timeout"],
                note("write timeouts point to proxies that are overloaded or unreachable"),
            ),
            size,
        ],
    };

    let kinds = ["cds", "lds", "rds", "eds", "sds", "nds", "ecds"];
    let mut pushes = recent.by("pilot_xds_pushes", "type");
    pushes.retain(|(k, _)| kinds.contains(&k.as_str()));
    pushes.iter_mut().for_each(|(k, _)| *k = k.to_uppercase());
    let info = |label, items: Vec<(String, f64)>| Check {
        label,
        level: Level::Info,
        text: if items.is_empty() {
            "none".to_string()
        } else {
            listed(&items)
        },
        notes: Vec::new(),
    };
    let activity = Section {
        title: if new.is_some() {
            "Activity since the last reading"
        } else {
            "Activity since istiod started"
        },
        checks: vec![
            info("pushes", pushes),
            info("triggers", recent.by("pilot_push_triggers", "type")),
            info("received", recent.by("pilot_inbound_updates", "type")),
        ],
    };

    let found: Vec<String> = CONFLICTS
        .iter()
        .filter(|(metric, _)| total.sum(metric) > 0.0)
        .map(|(metric, what)| format!("{} {what}", total.sum(metric)))
        .collect();
    let configuration = Section {
        title: "Configuration",
        checks: vec![
            Check {
                label: "conflicts",
                level: if found.is_empty() {
                    Level::Ok
                } else {
                    Level::Warning
                },
                text: if found.is_empty() {
                    "none".to_string()
                } else {
                    "istiod found conflicts and kept one side".to_string()
                },
                notes: found,
            },
            Check {
                label: "validation",
                level: Level::Info,
                text: match total.sum("galley_validation_failed") {
                    0.0 => "no resource rejected".to_string(),
                    n => format!("{n} resources rejected by the webhook since istiod started"),
                },
                notes: Vec::new(),
            },
        ],
    };

    let expiry = total
        .named("citadel_server_root_cert_expiry_timestamp")
        .map(|s| s.value as i64);
    let expiry = expiry.filter(|t| *t > 0).min();
    let left = expiry.map(|t| t - now);
    let root = Check {
        label: "root CA",
        level: match left {
            None => Level::Info,
            Some(s) if s <= 0 => Level::Bad,
            Some(s) if s < 30 * 86_400 => Level::Warning,
            Some(_) => Level::Ok,
        },
        text: match left {
            None => "expiry not reported".to_string(),
            Some(s) if s <= 0 => format!("expired {} ago", time::span(s)),
            Some(s) => format!("{} left", time::span(s)),
        },
        notes: Vec::new(),
    };
    let signing = [
        "citadel_server_csr_sign_err_count",
        "citadel_server_csr_parsing_err_count",
        "citadel_server_id_extraction_err_count",
    ];
    let security = Section {
        title: "Certificates and injection",
        checks: vec![
            root,
            error(
                "signing",
                "certificate requests failed",
                &signing,
                note("proxies without a certificate cannot use mTLS"),
            ),
            error(
                "identity",
                "callers failed to authenticate",
                &["citadel_server_authentication_failure_count"],
                note("check the service account tokens and the clocks of the nodes"),
            ),
            error(
                "secrets",
                "secrets could not be read for gateways",
                &["pilot_sds_certificate_errors_total"],
                note(
                    "check credentialName in the Gateways and whether istiod may read those secrets",
                ),
            ),
            error(
                "injection",
                "sidecar injections failed",
                &["sidecar_injection_failure_total"],
                note("pods may be running without a sidecar"),
            ),
        ],
    };
    vec![delivery, activity, configuration, security]
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    const TEXT: &str = r#"# HELP pilot_xds Number of endpoints connected to this pilot using XDS.
# TYPE pilot_xds gauge
pilot_xds{version="1.29.2"} 300
pilot_xds{version="1.28.1"} 12
go_gc_duration_seconds{quantile="0"} 1e-05
pilot_xds_pushes{type="cds"} 100
pilot_xds_pushes{type="cds_senderr"} 3
pilot_xds_pushes{type="eds"} 1.5e+03
pilot_proxy_convergence_time_bucket{le="0.1"} 50
pilot_proxy_convergence_time_bucket{le="0.5"} 90
pilot_proxy_convergence_time_bucket{le="1"} 100
pilot_proxy_convergence_time_bucket{le="+Inf"} 100
pilot_xds_rds_reject{node="relay-1.shop",err="INVALID_ARGUMENT"} 2
pilot_total_xds_rejects{type="rds"} 2
citadel_server_root_cert_expiry_timestamp 2000000
pilot_info{version="1.29.2",odd="a\"b,}c"} 1 1700000000
broken{
"#;

    #[test]
    fn prometheus_text() {
        let m = Metrics::parse(TEXT);
        assert_eq!(m.sum("pilot_xds"), 312.0);
        assert_eq!(
            m.by("pilot_xds", "version")[0],
            ("1.29.2".to_string(), 300.0)
        );
        assert_eq!(m.by("pilot_info", "odd"), [("a\"b,}c".to_string(), 1.0)]);
        assert!(!m.has("go_gc_duration_seconds") && !m.has("broken"));
        assert_eq!(m.quantile("pilot_proxy_convergence_time", 0.5), Some(0.1));
        assert_eq!(m.quantile("pilot_proxy_convergence_time", 0.99), Some(1.0));
        assert_eq!(m.quantile("missing", 0.5), None);
    }

    fn replica(name: &str, text: &str) -> Replica {
        Replica {
            name: name.into(),
            ready: true,
            restarts: 0,
            metrics: Ok(Metrics::parse(text)),
        }
    }

    #[test]
    fn readings_are_compared_by_replica() {
        let at = |at, replicas| Reading { at, replicas };
        let before = at(
            0,
            vec![
                replica("a", "pilot_total_xds_rejects 5"),
                replica("b", "pilot_total_xds_rejects 9"),
            ],
        );
        let after = at(
            60,
            vec![
                replica("a", "pilot_total_xds_rejects 7"),
                // Restarted in place, and a pod that was not there.
                replica("b", "pilot_total_xds_rejects 1"),
                replica("c", "pilot_total_xds_rejects 4"),
            ],
        );
        assert_eq!(
            after.since(&before).unwrap().sum("pilot_total_xds_rejects"),
            7.0
        );
        assert_eq!(after.total().sum("pilot_total_xds_rejects"), 12.0);
        let unread = Replica {
            metrics: Err("timeout".into()),
            ..replica("a", "")
        };
        assert_eq!(after.since(&at(0, vec![unread])), None);
    }

    #[test]
    fn conflicts_are_not_counted_once_per_replica() {
        let text = "pilot_vservice_dup_domain 3\npilot_total_xds_rejects 2";
        let reading = Reading {
            at: 0,
            replicas: vec![replica("a", text), replica("b", text)],
        };
        let found = checks(&reading.total(), None, 0);
        assert_eq!(
            check(&found, "conflicts").notes,
            ["3 hosts defined by more than one VirtualService"]
        );
        assert!(check(&found, "rejected").text.starts_with("4 "));
    }

    fn check(sections: &[Section], label: &str) -> Check {
        sections
            .iter()
            .flat_map(|s| &s.checks)
            .find(|c| c.label == label)
            .unwrap()
            .clone()
    }

    #[test]
    fn errors_matter_when_they_are_new() {
        let total = Metrics::parse(TEXT);
        let now = 1_000_000;
        let first = checks(&total, None, now);
        let rejected = check(&first, "rejected");
        assert_eq!(rejected.level, Level::Warning);
        assert_eq!(rejected.notes[0], "RDS by relay-1.shop (INVALID_ARGUMENT)");
        let push = check(&first, "push p99");
        assert_eq!(push.level, Level::Ok);
        assert_eq!(
            push.text,
            "≤ 1s from a change to the proxies · p50 ≤ 0.1s · since istiod started"
        );
        let idle = checks(&Metrics::parse("pilot_xds 1"), None, now);
        assert_eq!(check(&idle, "push p99").text, "no pushes yet");
        assert_eq!(check(&first, "pushes").text, "EDS 1500 · CDS 100");
        assert_eq!(check(&first, "root CA").level, Level::Warning);
        assert_eq!(check(&first, "injection").level, Level::Ok);

        let quiet = total.since(&total);
        let later = checks(&total, Some(&quiet), now);
        assert_eq!(
            (
                check(&later, "rejected").level,
                check(&later, "rejected").notes.len()
            ),
            (Level::Info, 0)
        );
        // Nothing was pushed in between: the times since the start are shown.
        assert!(
            check(&later, "push p99")
                .text
                .ends_with("since istiod started")
        );
        assert_eq!(
            check(&checks(&total, Some(&total), now), "rejected").level,
            Level::Bad
        );
        assert_eq!(
            check(&checks(&total, None, 3_000_000), "root CA").level,
            Level::Bad
        );
    }

    #[rstest]
    #[case("30", Level::Warning)]
    #[case("+Inf", Level::Bad)]
    fn slow_pushes(#[case] bucket: &str, #[case] expected: Level) {
        let text = format!(
            "pilot_proxy_convergence_time_bucket{{le=\"1\"}} 90\npilot_proxy_convergence_time_bucket{{le=\"{bucket}\"}} 100"
        );
        let found = check(&checks(&Metrics::parse(&text), None, 0), "push p99");
        assert_eq!(found.level, expected);
        assert_eq!(found.notes.len(), 2);
    }

    #[rstest]
    #[case(&["90", "10"], true)]
    #[case(&["55", "45"], false)]
    #[case(&["9", "1"], false)]
    #[case(&["100"], false)]
    fn balance(#[case] proxies: &[&str], #[case] expected: bool) {
        let replicas: Vec<Replica> = proxies
            .iter()
            .map(|n| replica("x", &format!("pilot_xds {n}")))
            .collect();
        assert_eq!(unbalanced(&replicas), expected);
    }
}
