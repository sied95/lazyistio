//! What the proxy writes in its log besides the requests: how much of it, and
//! whether requests are there at all (pure).

use super::envoy::listeners;
use serde_json::Value;

/// How serious a line of Envoy or of the Istio agent is.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Severity {
    Error,
    Warning,
    Other,
}

/// A line that is not a request.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    /// `HH:MM:SS`, as logged (UTC).
    pub time: String,
    /// As written, since Envoy and the agent do not use the same names.
    pub level: String,
    pub message: String,
}

impl Entry {
    pub fn severity(&self) -> Severity {
        match self.level.as_str() {
            "error" | "critical" | "fatal" => Severity::Error,
            "warning" | "warn" => Severity::Warning,
            _ => Severity::Other,
        }
    }
}

const LEVELS: [&str; 9] = [
    "trace", "debug", "info", "warn", "warning", "error", "critical", "fatal", "off",
];

/// Reads `TIME<tab>LEVEL<tab>MESSAGE`, or the same in JSON.
pub fn parse_entry(line: &str) -> Option<Entry> {
    let (time, level, message) = if line.starts_with('{') {
        let v: Value = serde_json::from_str(line).ok()?;
        let text = |key: &str| v[key].as_str().map(String::from);
        let message = match (text("scope"), text("msg")?) {
            (Some(scope), message) => format!("{scope} {message}"),
            (None, message) => message,
        };
        (text("time")?, text("level")?, message)
    } else {
        let mut fields = line.splitn(3, '\t');
        let mut next = || fields.next().map(str::to_string);
        (next()?, next()?, next()?.replace('\t', " "))
    };
    LEVELS.contains(&level.as_str()).then(|| Entry {
        time: super::observability::clock(&time),
        level,
        message,
    })
}

/// The level of the loggers of a running Envoy.
#[derive(Debug, Clone, PartialEq)]
pub struct Level {
    /// Of most of them.
    pub main: String,
    /// `(logger, level)` of the others.
    pub others: Vec<(String, String)>,
}

/// Reads the answer of `/logging`: a `logger: level` in each line.
pub fn parse_level(text: &str) -> Option<Level> {
    let loggers: Vec<(&str, &str)> = text
        .lines()
        .filter_map(|line| line.trim().split_once(": "))
        .filter(|(_, level)| LEVELS.contains(level))
        .collect();
    let count = |level: &str| loggers.iter().filter(|(_, l)| *l == level).count();
    let main = loggers.iter().map(|(_, l)| *l).max_by_key(|l| count(l))?;
    let others = loggers.iter().filter(|(_, l)| *l != main);
    Some(Level {
        main: main.to_string(),
        others: others
            .map(|(name, level)| (name.to_string(), level.to_string()))
            .collect(),
    })
}

/// Where the proxy writes its requests, as configured.
#[derive(Debug, Clone, Default, PartialEq)]
pub enum AccessLogging {
    /// In its log.
    On,
    /// In its log, but only the requests that it receives.
    Received,
    /// In its log, but only the requests that it makes.
    Made,
    /// In its log, but only some of them.
    Filtered,
    /// Only to these, by the name of the Envoy extension.
    Elsewhere(Vec<String>),
    #[default]
    Off,
}

pub fn access_logging(config_dump: &Value) -> AccessLogging {
    let of = |inbound: bool| {
        let side = |l: &&Value| (l["traffic_direction"] == "INBOUND") == inbound;
        let mut listeners = listeners(config_dump).filter(side).peekable();
        listeners.peek()?;
        Some(of_listeners(listeners))
    };
    match (of(true), of(false)) {
        (Some(AccessLogging::On), Some(AccessLogging::Off)) => AccessLogging::Received,
        (Some(AccessLogging::Off), Some(AccessLogging::On)) => AccessLogging::Made,
        // Gateways have a single side.
        (Some(one), None) | (None, Some(one)) => one,
        (Some(received), Some(made)) if received == made => made,
        (Some(AccessLogging::Off), Some(some)) | (Some(some), Some(AccessLogging::Off)) => some,
        (Some(_), Some(_)) => AccessLogging::Filtered,
        (None, None) => AccessLogging::Off,
    }
}

fn of_listeners<'a>(listeners: impl Iterator<Item = &'a Value>) -> AccessLogging {
    let mut found = AccessLogging::Off;
    let filters = listeners.flat_map(|listener| {
        let chains = listener["filter_chains"].as_array().into_iter().flatten();
        let chains = chains.chain(listener.get("default_filter_chain"));
        chains.filter_map(|c| c["filters"].as_array()).flatten()
    });
    // The ones of the listener itself are only for connections that match nothing.
    let loggers = filters
        .filter_map(|f| f["typed_config"]["access_log"].as_array())
        .flatten();
    for logger in loggers {
        let name = logger["name"].as_str().unwrap_or_default();
        let config = &logger["typed_config"];
        let to_log = matches!(config["path"].as_str(), Some("/dev/stdout" | "/dev/stderr"))
            || name.ends_with(".stdout")
            || name.ends_with(".stderr");
        if to_log && logger.get("filter").is_none() {
            return AccessLogging::On;
        } else if to_log {
            found = AccessLogging::Filtered;
        } else if found != AccessLogging::Filtered {
            let name = match config["path"].as_str() {
                Some(path) => path,
                None => name.rsplit('.').next().unwrap_or(name),
            };
            match &mut found {
                AccessLogging::Elsewhere(names) if names.iter().any(|n| n == name) => {}
                AccessLogging::Elsewhere(names) => names.push(name.to_string()),
                _ => found = AccessLogging::Elsewhere(vec![name.to_string()]),
            }
        }
    }
    found
}

/// Levels to choose from, and what to expect of them.
pub const CHOICES: [(&str, &str); 5] = [
    ("debug", "each step of a request; headers show up too"),
    ("info", "a little more than the default"),
    ("warning", "the default of Istio"),
    ("error", "only what failed"),
    ("trace", "everything; heavy on the proxy"),
];

/// Changes the level of a running proxy, until it restarts.
pub fn level_command(level: &str, namespace: &str, pod: &str, context: Option<&str>) -> String {
    let mut command = format!("istioctl proxy-config log {pod}.{namespace} --level {level}");
    if let Some(context) = context {
        command += &format!(" --context {}", shell_word(context));
    }
    command
}

/// Quoted if the shell would take it for something else.
fn shell_word(word: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_./:@".contains(c);
    if !word.is_empty() && word.chars().all(plain) {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;
    use serde_json::json;

    #[rstest]
    #[case::envoy(
        "2026-12-24T17:40:58.001Z\twarning\tenvoy config external/x.cc:1\tgRPC closed",
        "warning",
        "envoy config external/x.cc:1 gRPC closed",
        Severity::Warning
    )]
    #[case::json(
        r#"{"level":"error","time":"2026-12-24T17:40:58.001Z","scope":"sds","msg":"no key"}"#,
        "error",
        "sds no key",
        Severity::Error
    )]
    fn lines_have_a_level(
        #[case] line: &str,
        #[case] level: &str,
        #[case] message: &str,
        #[case] severity: Severity,
    ) {
        let entry = parse_entry(line).unwrap();
        assert_eq!(entry.time, "17:40:58");
        assert_eq!(
            (entry.level.as_str(), entry.message.as_str()),
            (level, message)
        );
        assert_eq!(entry.severity(), severity);
    }

    #[test]
    fn other_lines_have_none() {
        assert_eq!(parse_entry("discoveryAddress: istiod:15012"), None);
        assert_eq!(parse_entry("a\tb\tc"), None);
        assert_eq!(parse_entry(r#"{"start_time":"2026"}"#), None);
    }

    #[test]
    fn the_level_is_the_one_of_most_loggers() {
        let level =
            parse_level("active loggers:\n  admin: warning\n  misc: error\n  rbac: warning\n");
        let others = vec![("misc".to_string(), "error".to_string())];
        let main = "warning".to_string();
        assert_eq!(level, Some(Level { main, others }));
        assert_eq!(parse_level("Forbidden"), None);
    }

    #[rstest]
    #[case("kind-lab", "kind-lab")]
    #[case("arn:aws:eks:x:1:cluster/shop", "arn:aws:eks:x:1:cluster/shop")]
    #[case("a b; it's", r"'a b; it'\''s'")]
    fn the_command_is_for_the_cluster_on_screen(#[case] context: &str, #[case] word: &str) {
        assert_eq!(
            level_command("debug", "shop", "cart-1", Some(context)),
            format!("istioctl proxy-config log cart-1.shop --level debug --context {word}")
        );
    }

    fn stdout() -> Value {
        json!({"name": "envoy.access_loggers.file", "typed_config": {"path": "/dev/stdout"}})
    }

    fn otel() -> Value {
        json!({"name": "envoy.access_loggers.open_telemetry", "typed_config": {}})
    }

    #[rstest]
    #[case::none(json!([]), AccessLogging::Off)]
    #[case::stdout(json!([otel(), stdout()]), AccessLogging::On)]
    #[case::elsewhere(json!([otel(), otel()]), AccessLogging::Elsewhere(vec!["open_telemetry".into()]))]
    #[case::filtered(
        json!([{"name": "envoy.access_loggers.file", "filter": {}, "typed_config": {"path": "/dev/stdout"}}, otel()]),
        AccessLogging::Filtered
    )]
    fn access_logging_is_read_from_the_filters(
        #[case] access_log: Value,
        #[case] expected: AccessLogging,
    ) {
        let dump = json!({"configs": [{"dynamic_listeners": [{"active_state": {"listener": {
            // Always there, for connections that match no filter chain.
            "access_log": [stdout()],
            "default_filter_chain": {"filters": [{"typed_config": {"access_log": access_log}}]},
        }}}]}]});
        assert_eq!(access_logging(&dump), expected);
    }

    #[rstest]
    #[case::received(json!([stdout()]), json!([]), AccessLogging::Received)]
    #[case::made(json!([]), json!([stdout()]), AccessLogging::Made)]
    #[case::both(json!([stdout()]), json!([stdout()]), AccessLogging::On)]
    fn each_side_can_be_off(
        #[case] inbound: Value,
        #[case] outbound: Value,
        #[case] expected: AccessLogging,
    ) {
        let listener = |direction: &str, access_log: Value| {
            json!({"active_state": {"listener": {"traffic_direction": direction,
                "filter_chains": [{"filters": [{"typed_config": {"access_log": access_log}}]}]}}})
        };
        let listeners = [listener("INBOUND", inbound), listener("OUTBOUND", outbound)];
        let dump = json!({"configs": [{"dynamic_listeners": listeners}]});
        assert_eq!(access_logging(&dump), expected);
    }
}
