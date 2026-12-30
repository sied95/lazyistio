//! The `:` prompt (pure): what can be typed, completion, and what it means.

use crate::mesh::explain;

/// Istio kinds as `(tag, kind, other names)`, in display order.
pub const KINDS: [(&str, &str, &[&str]); 14] = [
    ("HR", "HTTPRoute", &["httproutes"]),
    ("GR", "GRPCRoute", &["grpcroutes"]),
    ("VS", "VirtualService", &["virtualservices"]),
    ("DR", "DestinationRule", &["destinationrules"]),
    ("GW", "Gateway", &["gateways", "gtw"]),
    ("KG", "KubernetesGateway", &["kubernetesgateways", "kgw"]),
    ("SE", "ServiceEntry", &["serviceentries"]),
    ("AP", "AuthorizationPolicy", &["authorizationpolicies"]),
    ("PA", "PeerAuthentication", &["peerauthentications"]),
    ("RA", "RequestAuthentication", &["requestauthentications"]),
    ("SC", "Sidecar", &["sidecars"]),
    ("TM", "Telemetry", &["telemetries"]),
    ("WP", "WasmPlugin", &["wasmplugins"]),
    ("EF", "EnvoyFilter", &["envoyfilters"]),
];

/// Two-letter tag of a kind (`?` for the ones without one).
pub fn tag(kind: &str) -> &'static str {
    KINDS
        .iter()
        .find(|(_, k, _)| *k == kind)
        .map_or("?", |(t, ..)| t)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// The Namespaces panel, or a namespace by name.
    Namespace(Option<String>),
    /// Istio resources: all or one kind, here or in another namespace.
    Resources {
        kind: Option<&'static str>,
        namespace: Option<String>,
    },
    OpenResource {
        kind: &'static str,
        name: String,
    },
    Workloads {
        namespace: Option<String>,
    },
    OpenWorkload(String),
    Tab(usize),
    /// The Routes tab, on what comes in or on what goes out.
    Routes {
        inbound: bool,
    },
    Simulate,
    Log,
    Istiod,
    /// Where a service runs; without a name, the one in sight.
    Where(Option<String>),
    /// What `istioctl analyze` finds in the namespace.
    Analyze,
    /// What the namespace has to change to go to ambient mode.
    Migrate,
    /// What a code of Envoy means; without one, the ones in sight.
    Explain(Option<String>),
    Gateways,
    Config,
    Refresh,
    Quit,
}

/// Names that can follow a command.
#[derive(Debug, Default)]
pub struct Names {
    pub namespaces: Vec<String>,
    pub workloads: Vec<String>,
    /// `name.namespace`.
    pub services: Vec<String>,
    /// `(kind, name)` in the current namespace.
    pub resources: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suggestion {
    /// Full command line it stands for.
    pub text: String,
    pub hint: String,
}

/// `(name, other names, description)` of the commands that are not kinds.
const COMMANDS: [(&str, &[&str], &str); 23] = [
    ("ns", &["namespace", "namespaces", "n"], "go to a namespace"),
    ("pods", &["pod", "po", "workloads", "wl"], "workloads"),
    ("all", &["resources"], "all resource kinds"),
    ("routes", &["path"], "Routes tab"),
    ("inbound", &["in"], "how traffic reaches the pod"),
    ("outbound", &["out"], "destinations reachable from the pod"),
    ("simulate", &["sim"], "where a request would go"),
    ("clusters", &["cluster"], "Clusters tab"),
    ("endpoints", &["ep"], "Endpoints tab"),
    ("logs", &["log"], "Logs tab"),
    ("access", &["ab", "traffic", "who"], "who can call the pod"),
    ("mtls", &["tls", "certs"], "mTLS tab"),
    (
        "xds",
        &["config-dump", "pushes"],
        "configuration received from istiod",
    ),
    (
        "gws",
        &["gateways-all", "ingress", "egress", "eastwest"],
        "gateways of the cluster and what they route",
    ),
    ("where", &["whereis"], "clusters where a service runs"),
    (
        "analyze",
        &["analysis"],
        "problems istioctl finds in the namespace",
    ),
    (
        "migrate",
        &["ambient", "migration"],
        "what to change to leave sidecars for ambient mode",
    ),
    (
        "explain",
        &["flags", "codes"],
        "what the codes of Envoy mean",
    ),
    (
        "istiod",
        &["pilot", "control-plane"],
        "control plane health",
    ),
    ("commands", &["cmd"], "command log"),
    (
        "config",
        &["settings"],
        "lazyistio settings for this cluster",
    ),
    ("refresh", &["reload"], "reload all data"),
    ("quit", &["q", "exit"], "close the application"),
];

/// Canonical name of what the user typed as a command.
fn canonical(word: &str) -> Option<&'static str> {
    let word = word.to_lowercase();
    COMMANDS
        .iter()
        .find(|(name, others, _)| *name == word || others.contains(&word.as_str()))
        .map(|(name, ..)| *name)
        .or_else(|| kind_of(&word).map(|(tag, _)| tag))
}

/// `(tag, kind)` for a tag, a kind or its plural, in any case.
fn kind_of(word: &str) -> Option<(&'static str, &'static str)> {
    KINDS
        .iter()
        .find(|(tag, kind, others)| {
            word.eq_ignore_ascii_case(tag)
                || word.eq_ignore_ascii_case(kind)
                || others.iter().any(|o| word.eq_ignore_ascii_case(o))
        })
        .map(|(tag, kind, _)| (*tag, *kind))
}

/// Understand a complete command line. Names must match exactly; partial ones
/// are the job of [`suggest`].
pub fn parse(input: &str, names: &Names) -> Result<Command, String> {
    let mut words = input.split_whitespace();
    let Some(first) = words.next() else {
        return Err("enter a command or a namespace name".to_string());
    };
    let arg = words.next();
    if let Some(extra) = words.next() {
        return Err(format!("unexpected argument {extra:?}"));
    }
    let namespace = |name: &str| names.namespaces.iter().find(|n| *n == name).cloned();
    let unknown = |what: &str, name: &str| Err(format!("{what} {name:?} not found"));

    if let Some((_, kind)) = kind_of(first) {
        let Some(name) = arg else {
            return Ok(Command::Resources {
                kind: Some(kind),
                namespace: None,
            });
        };
        // A resource here wins over a namespace of the same name.
        if names.resources.iter().any(|(k, n)| k == kind && n == name) {
            return Ok(Command::OpenResource {
                kind,
                name: name.to_string(),
            });
        }
        return match namespace(name) {
            Some(ns) => Ok(Command::Resources {
                kind: Some(kind),
                namespace: Some(ns),
            }),
            None => unknown(kind, name),
        };
    }

    let command = canonical(first);
    if let (Some(extra), false) = (arg, takes_argument(command)) {
        return Err(match command {
            Some(name) => format!("{name} does not take {extra:?}"),
            None => format!("command {first:?} not found"),
        });
    }
    Ok(match (command, arg) {
        (Some("ns"), None) => Command::Namespace(None),
        (Some("ns"), Some(name)) => match namespace(name) {
            Some(ns) => Command::Namespace(Some(ns)),
            None => return unknown("namespace", name),
        },
        (Some("pods"), None) => Command::Workloads { namespace: None },
        (Some("pods"), Some(name)) => {
            if names.workloads.iter().any(|w| w == name) {
                Command::OpenWorkload(name.to_string())
            } else {
                match namespace(name) {
                    Some(ns) => Command::Workloads {
                        namespace: Some(ns),
                    },
                    None => return unknown("workload", name),
                }
            }
        }
        (Some("all"), None) => Command::Resources {
            kind: None,
            namespace: None,
        },
        (Some("all"), Some(name)) => match namespace(name) {
            Some(ns) => Command::Resources {
                kind: None,
                namespace: Some(ns),
            },
            None => return unknown("namespace", name),
        },
        (Some("routes"), _) => Command::Tab(0),
        (Some("inbound"), _) => Command::Routes { inbound: true },
        (Some("outbound"), _) => Command::Routes { inbound: false },
        (Some("simulate"), _) => Command::Simulate,
        (Some("clusters"), _) => Command::Tab(1),
        (Some("endpoints"), _) => Command::Tab(2),
        (Some("logs"), _) => Command::Tab(3),
        (Some("analyze"), _) => Command::Analyze,
        (Some("migrate"), _) => Command::Migrate,
        (Some("access"), _) => Command::Tab(4),
        (Some("mtls"), _) => Command::Tab(5),
        (Some("xds"), _) => Command::Tab(6),
        (Some("gws"), _) => Command::Gateways,
        (Some("where"), host) => Command::Where(host.map(String::from)),
        (Some("explain"), None) => Command::Explain(None),
        (Some("explain"), Some(code)) => match explain::find(code) {
            Some(topic) => Command::Explain(Some(topic.code.to_string())),
            None => return unknown("code", code),
        },
        (Some("istiod"), _) => Command::Istiod,
        (Some("commands"), _) => Command::Log,
        (Some("config"), _) => Command::Config,
        (Some("refresh"), _) => Command::Refresh,
        (Some("quit"), _) => Command::Quit,
        // Not a command: a namespace on its own is enough.
        _ => match namespace(first) {
            Some(ns) => Command::Namespace(Some(ns)),
            None => return Err(format!("no command or namespace {first:?}")),
        },
    })
}

fn takes_argument(command: Option<&str>) -> bool {
    matches!(command, Some("ns" | "pods" | "all" | "where" | "explain"))
}

/// Completions for what was typed so far, best first.
pub fn suggest(input: &str, names: &Names) -> Vec<Suggestion> {
    let input = input.trim_start();
    let suggestion = |text: String, hint: &str| Suggestion {
        text,
        hint: hint.to_string(),
    };
    let Some((first, partial)) = input.split_once(char::is_whitespace) else {
        // Still on the first word: commands by prefix, then namespaces.
        let typed = input.to_lowercase();
        let starts = |name: &str| name.to_lowercase().starts_with(&typed);
        let mut out: Vec<Suggestion> = Vec::new();
        for (name, others, hint) in COMMANDS.iter().take(3) {
            if starts(name) || others.iter().any(|o| starts(o)) {
                out.push(suggestion(name.to_string(), hint));
            }
        }
        for (tag, kind, others) in &KINDS {
            if starts(tag) || starts(kind) || others.iter().any(|o| starts(o)) {
                out.push(suggestion(tag.to_lowercase(), kind));
            }
        }
        for (name, others, hint) in COMMANDS.iter().skip(3) {
            if starts(name) || others.iter().any(|o| starts(o)) {
                out.push(suggestion(name.to_string(), hint));
            }
        }
        if !typed.is_empty() {
            out.extend(
                matching(names.namespaces.iter(), &typed)
                    .into_iter()
                    .map(|ns| suggestion(format!("ns {ns}"), "namespace")),
            );
        }
        return out;
    };

    let partial = partial.trim();
    let namespaces = |prefix: &str, hint: &str| -> Vec<Suggestion> {
        matching(names.namespaces.iter(), partial)
            .into_iter()
            .map(|ns| suggestion(format!("{prefix} {ns}"), hint))
            .collect()
    };
    if let Some((tag, kind)) = kind_of(first) {
        let tag = tag.to_lowercase();
        let here = names
            .resources
            .iter()
            .filter(|(k, _)| k == kind)
            .map(|(_, n)| n);
        let mut out: Vec<Suggestion> = matching(here, partial)
            .into_iter()
            .map(|name| suggestion(format!("{tag} {name}"), "open"))
            .collect();
        out.extend(namespaces(&tag, "view in namespace"));
        return out;
    }
    match canonical(first) {
        Some("ns") => namespaces("ns", "namespace"),
        Some("all") => namespaces("all", "view in namespace"),
        Some("where") => matching(names.services.iter(), partial)
            .into_iter()
            .map(|name| suggestion(format!("where {name}"), "service"))
            .collect(),
        Some("explain") => {
            let typed = partial.to_lowercase();
            let mut found: Vec<_> = explain::TOPICS
                .iter()
                .filter(|t| {
                    [t.code, t.name, t.status]
                        .iter()
                        .any(|text| text.to_lowercase().contains(&typed))
                })
                .collect();
            found.sort_by_key(|t| !t.code.to_lowercase().starts_with(&typed));
            found
                .into_iter()
                .map(|t| suggestion(format!("explain {}", t.code), t.name))
                .collect()
        }
        Some("pods") => {
            let mut out: Vec<Suggestion> = matching(names.workloads.iter(), partial)
                .into_iter()
                .map(|name| suggestion(format!("pods {name}"), "open"))
                .collect();
            out.extend(namespaces("pods", "view in namespace"));
            out
        }
        _ => Vec::new(),
    }
}

/// Names containing `partial`, the ones starting with it first.
fn matching<'a>(names: impl Iterator<Item = &'a String>, partial: &str) -> Vec<&'a String> {
    let partial = partial.to_lowercase();
    let mut out: Vec<&String> = names
        .filter(|n| n.to_lowercase().contains(&partial))
        .collect();
    out.sort_by_key(|n| !n.to_lowercase().starts_with(&partial));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn names() -> Names {
        let list = |names: &[&str]| names.iter().map(|n| n.to_string()).collect();
        Names {
            namespaces: list(&["default", "eu-payments", "logs", "payments", "reviews"]),
            services: vec!["reviews.default".into()],
            workloads: list(&["reviews-v1-a", "payments"]),
            resources: vec![
                ("VirtualService".into(), "reviews".into()),
                ("DestinationRule".into(), "ratings".into()),
            ],
        }
    }

    fn resources(kind: Option<&'static str>, namespace: Option<&str>) -> Command {
        Command::Resources {
            kind,
            namespace: namespace.map(String::from),
        }
    }

    #[rstest]
    #[case("ns payments", Command::Namespace(Some("payments".into())))]
    #[case("namespace payments", Command::Namespace(Some("payments".into())))]
    #[case("payments", Command::Namespace(Some("payments".into())))]
    #[case("  ns  ", Command::Namespace(None))]
    // A command wins over a namespace with the same name.
    #[case("logs", Command::Tab(3))]
    #[case("inbound", Command::Routes { inbound: true })]
    #[case("Outbound", Command::Routes { inbound: false })]
    #[case("ns logs", Command::Namespace(Some("logs".into())))]
    #[case("vs", resources(Some("VirtualService"), None))]
    #[case("EnvoyFilters", resources(Some("EnvoyFilter"), None))]
    #[case("vs reviews", Command::OpenResource { kind: "VirtualService", name: "reviews".into() })]
    // No DestinationRule `reviews` here, but there is such a namespace.
    #[case("dr reviews", resources(Some("DestinationRule"), Some("reviews")))]
    #[case("vs payments", resources(Some("VirtualService"), Some("payments")))]
    #[case("all payments", resources(None, Some("payments")))]
    #[case("pods", Command::Workloads { namespace: None })]
    #[case("po default", Command::Workloads { namespace: Some("default".into()) })]
    #[case("po reviews-v1-a", Command::OpenWorkload("reviews-v1-a".into()))]
    #[case("settings", Command::Config)]
    #[case("sim", Command::Simulate)]
    #[case("explain", Command::Explain(None))]
    #[case("explain uh", Command::Explain(Some("UH".into())))]
    #[case("Q", Command::Quit)]
    fn parses(#[case] input: &str, #[case] expected: Command) {
        assert_eq!(parse(input, &names()), Ok(expected));
    }

    #[rstest]
    #[case("")]
    #[case("nope")]
    #[case("ns nope")]
    #[case("explain XYZ")]
    #[case("vs nope")]
    #[case("pods nope")]
    #[case("logs x")]
    #[case("payments x")]
    #[case("ns payments x")]
    fn rejects(#[case] input: &str) {
        assert!(parse(input, &names()).is_err());
    }

    fn texts(input: &str) -> Vec<String> {
        suggest(input, &names())
            .into_iter()
            .map(|s| s.text)
            .collect()
    }

    #[test]
    fn suggests_commands_then_namespaces() {
        assert_eq!(texts("pay"), ["ns payments", "ns eu-payments"]);
        assert_eq!(texts("virt"), ["vs"]);
        assert_eq!(texts("lo"), ["logs", "ns logs"]);
        assert_eq!(texts("ns pay"), ["ns payments", "ns eu-payments"]);
        assert_eq!(texts("VS re"), ["vs reviews", "vs reviews"]);
        assert_eq!(texts("pods rev"), ["pods reviews-v1-a", "pods reviews"]);
        assert_eq!(texts("explain healthy up"), ["explain UH"]);
        assert_eq!(texts("explain u")[0], "explain UH");
        assert_eq!(texts("logs "), Vec::<String>::new());
        // With nothing typed, the list doubles as the help.
        assert_eq!(texts("").len(), COMMANDS.len() + KINDS.len());
    }

    #[test]
    fn every_suggestion_can_be_run() {
        for input in [
            "", "a", "e", "r", "ns ", "vs ", "dr ", "ef ", "pods ", "all ", "explain ",
        ] {
            for s in suggest(input, &names()) {
                assert!(
                    parse(&s.text, &names()).is_ok(),
                    "{input:?} -> {:?}",
                    s.text
                );
            }
        }
    }
}
