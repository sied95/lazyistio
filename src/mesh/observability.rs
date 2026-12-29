//! Requests in the log of the proxy (pure).

/// One istio-proxy access-log entry, reduced to what a compact row shows.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct AccessLog {
    /// `HH:MM:SS`, as logged (UTC).
    pub time: String,
    pub method: String,
    pub path: String,
    /// Response code; 0 when there was no HTTP response (e.g. TCP).
    pub status: u16,
    /// Response flags, empty when Envoy logged `-`.
    pub flags: String,
    pub duration_ms: String,
    pub cluster: String,
    /// Why Envoy sent this response (`via_upstream`, `route_not_found`, ...).
    pub details: String,
    /// TLS/connection error towards the destination.
    pub transport_failure: String,
    pub request_id: String,
    /// Host the client asked for.
    pub authority: String,
    /// `IP:port` that got the request.
    pub upstream_host: String,
    /// `IP:port` the client was connecting to.
    pub local_address: String,
}

/// Parse an access-log line in Istio's default text format or in the JSON
/// encoding. `None` for anything else (Envoy/pilot-agent logs, custom formats).
pub fn parse_access_log(line: &str) -> Option<AccessLog> {
    let line = line.trim();
    if line.starts_with('{') {
        return parse_json_access_log(line);
    }
    let fields = log_fields(line)?;
    // [START] "METHOD PATH PROTO" CODE FLAGS DETAILS TERMINATION "FAILURE"
    // RX TX DURATION UPSTREAM_TIME "XFF" "UA" "REQ_ID" "AUTHORITY" "HOST" CLUSTER
    // UPSTREAM_LOCAL DOWNSTREAM_LOCAL DOWNSTREAM_REMOTE SNI ROUTE
    let status = fields.get(2)?.parse().ok()?;
    let mut request = fields.get(1)?.split(' ');
    let field = |i: usize| fields.get(i).map_or_else(String::new, |f| dash_to_empty(f));
    Some(AccessLog {
        time: clock(fields.first()?),
        method: dash_to_empty(request.next()?),
        path: dash_to_empty(request.next()?),
        status,
        flags: dash_to_empty(fields.get(3)?),
        duration_ms: dash_to_empty(fields.get(9)?),
        cluster: dash_to_empty(fields.get(16)?),
        details: field(4),
        transport_failure: field(6),
        request_id: field(13),
        authority: field(14),
        upstream_host: field(15),
        local_address: field(18),
    })
}

fn parse_json_access_log(line: &str) -> Option<AccessLog> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    let text = |key: &str| match v.get(key) {
        Some(serde_json::Value::String(s)) => dash_to_empty(s),
        Some(serde_json::Value::Number(n)) => n.to_string(),
        _ => String::new(),
    };
    Some(AccessLog {
        time: clock(v.get("start_time")?.as_str()?),
        method: text("method"),
        path: text("path"),
        status: text("response_code").parse().ok()?,
        flags: text("response_flags"),
        duration_ms: text("duration"),
        cluster: text("upstream_cluster"),
        details: text("response_code_details"),
        transport_failure: text("upstream_transport_failure_reason"),
        request_id: text("request_id"),
        authority: text("authority"),
        upstream_host: text("upstream_host"),
        local_address: text("downstream_local_address"),
    })
}

/// Split into fields, keeping `[...]` and `"..."` groups together. The line
/// must open with the bracketed timestamp.
fn log_fields(line: &str) -> Option<Vec<&str>> {
    let (time, mut rest) = line.strip_prefix('[')?.split_once(']')?;
    let mut out = vec![time];
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            return Some(out);
        }
        if let Some(quoted) = rest.strip_prefix('"') {
            let (field, tail) = quoted.split_once('"')?;
            out.push(field);
            rest = tail;
        } else {
            let (field, tail) = rest.split_once(' ').unwrap_or((rest, ""));
            out.push(field);
            rest = tail;
        }
    }
}

/// `2026-12-24T17:41:02.113Z` -> `17:41:02`.
pub(super) fn clock(timestamp: &str) -> String {
    let time = timestamp.split_once('T').map_or(timestamp, |(_, t)| t);
    time.split(['.', 'Z']).next().unwrap_or(time).to_string()
}

fn dash_to_empty(s: &str) -> String {
    if s == "-" {
        String::new()
    } else {
        s.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_text_access_log() {
        let line = r#"[2026-12-24T17:41:02.113Z] "GET /reviews/0 HTTP/1.1" 503 UH no_healthy_upstream - "-" 0 19 7 - "-" "curl/8.7.1" "b7c1" "reviews:9080" "-" outbound|9080|v3|reviews.default.svc.cluster.local - 10.96.12.4:9080 10.244.0.9:40112 - -"#;
        let log = parse_access_log(line).expect("access log");
        assert_eq!(log.time, "17:41:02");
        assert_eq!(
            (log.method.as_str(), log.path.as_str()),
            ("GET", "/reviews/0")
        );
        assert_eq!((log.status, log.flags.as_str()), (503, "UH"));
        assert_eq!(log.duration_ms, "7");
        assert_eq!(log.details, "no_healthy_upstream");
        assert_eq!(
            (log.request_id.as_str(), log.authority.as_str()),
            ("b7c1", "reviews:9080")
        );
        assert_eq!(
            (log.upstream_host.as_str(), log.local_address.as_str()),
            ("", "10.96.12.4:9080")
        );
        assert_eq!(
            log.cluster,
            "outbound|9080|v3|reviews.default.svc.cluster.local"
        );
    }

    #[test]
    fn parses_json_access_log() {
        let line = r#"{"start_time":"2026-12-24T17:41:02.113Z","method":"GET","path":"/x","response_code":200,"response_flags":"-","duration":12,"upstream_cluster":"c"}"#;
        let log = parse_access_log(line).expect("access log");
        assert_eq!(
            (log.status, log.flags.as_str(), log.duration_ms.as_str()),
            (200, "", "12")
        );
    }

    #[test]
    fn other_log_lines_are_not_access_logs() {
        for line in [
            "",
            "2026-12-24T17:41:02.113Z\tinfo\txdsproxy\tconnected",
            "[2026-12-24 17:41:02.113][15][warning][config] gRPC config stream closed",
            "{\"level\":\"info\"}",
        ] {
            assert_eq!(parse_access_log(line), None, "{line}");
        }
    }
}
