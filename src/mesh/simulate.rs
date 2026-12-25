//! Where a request would go (pure): picks the virtual host and the route the
//! way Envoy does, from the routes of a proxy. No traffic is sent.

use super::envoy::{EnvoyView, PathDest, RouteRow, short_service};
use super::sidecar::is_same_host;
use regex::Regex;
use serde_json::Value;

#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    pub method: String,
    pub https: bool,
    /// Lowercase, without port.
    pub host: String,
    pub port: u16,
    /// With the query, if any.
    pub path: String,
    /// Names in lowercase.
    pub headers: Vec<(String, String)>,
}

impl Request {
    /// Understand `[METHOD] host[:port][/path] [header=value]…`, or a `curl`
    /// command with `-X` and `-H`.
    pub fn parse(input: &str) -> Result<Self, String> {
        let mut words = split_words(input)?.into_iter().peekable();
        let curl = words.next_if(|w| w == "curl").is_some();
        let (mut method, mut url, mut headers) = (None, None, Vec::new());
        while let Some(word) = words.next() {
            let mut value = |flag: &str| words.next().ok_or(format!("{flag} needs a value"));
            match word.as_str() {
                "-X" | "--request" if curl => method = Some(value("-X")?),
                "-H" | "--header" if curl => headers.push(header(&value("-H")?)?),
                w if curl && w.starts_with('-') => {
                    return Err(format!("curl option {w} is not supported, only -X and -H"));
                }
                _ if url.is_some() => headers.push(header(&word)?),
                w if !curl && method.is_none() && w.chars().all(|c| c.is_ascii_uppercase()) => {
                    method = Some(word);
                }
                _ => url = Some(word),
            }
        }
        let url = url.ok_or("enter a request, such as GET reviews:9080/path x-user=ana")?;
        let (https, rest) = match url.split_once("://") {
            Some(("http", rest)) => (false, rest),
            Some(("https", rest)) => (true, rest),
            Some((scheme, _)) => {
                return Err(format!("{scheme} is not supported, only http and https"));
            }
            None => (false, url.as_str()),
        };
        let cut = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, path) = rest.split_at(cut);
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (
                host,
                port.parse()
                    .map_err(|_| format!("{port:?} is not a port"))?,
            ),
            None => (authority, if https { 443 } else { 80 }),
        };
        if host.is_empty() {
            return Err("the request has no host".to_string());
        }
        let path = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        Ok(Self {
            method: method.unwrap_or_else(|| "GET".to_string()),
            https,
            host: host.to_lowercase(),
            port,
            path,
            headers,
        })
    }

    pub fn authority(&self) -> String {
        match (self.https, self.port) {
            (false, 80) | (true, 443) => self.host.clone(),
            _ => format!("{}:{}", self.host, self.port),
        }
    }

    /// The path that routes and policies compare: without the query.
    pub fn bare_path(&self) -> &str {
        self.path.split(['?', '#']).next().unwrap_or("")
    }

    pub fn header(&self, name: &str) -> Option<String> {
        match name {
            ":method" => Some(self.method.clone()),
            ":authority" | "host" => Some(self.authority()),
            ":path" => Some(self.path.clone()),
            ":scheme" => Some(if self.https { "https" } else { "http" }.to_string()),
            _ => {
                // Envoy joins repeated headers.
                let values: Vec<&str> = self
                    .headers
                    .iter()
                    .filter(|(n, _)| n.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v.as_str())
                    .collect();
                (!values.is_empty()).then(|| values.join(","))
            }
        }
    }

    fn query(&self, name: &str) -> Option<String> {
        let (_, query) = self.path.split_once('?')?;
        query.split('&').find_map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            (key == name).then(|| value.to_string())
        })
    }
}

/// `name: value` (as in curl) or `name=value`.
fn header(text: &str) -> Result<(String, String), String> {
    let at = text.find([':', '=']).filter(|at| *at > 0);
    let at = at.ok_or(format!("{text:?} is not a header: use name=value"))?;
    Ok((
        text[..at].trim().to_lowercase(),
        text[at + 1..].trim().to_string(),
    ))
}

/// Split like a shell does, as far as quotes go.
fn split_words(input: &str) -> Result<Vec<String>, String> {
    let (mut words, mut word, mut quote) = (Vec::new(), None::<String>, None);
    for c in input.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => word.get_or_insert_default().push(c),
            None if c == '\'' || c == '"' => {
                quote = Some(c);
                word.get_or_insert_default();
            }
            None if c.is_whitespace() => words.extend(word.take()),
            None => word.get_or_insert_default().push(c),
        }
    }
    if quote.is_some() {
        return Err("a quote is not closed".to_string());
    }
    words.extend(word);
    Ok(words)
}

/// A request that a route is meant for, to start from. Conditions that are not
/// plain values are left for the user.
pub fn example(row: &RouteRow, home: &str) -> String {
    let (host, port) = row.vhost.rsplit_once(':').unwrap_or((&row.vhost, "80"));
    // A gateway only knows the names written in the VirtualService, and the
    // port in its virtual host is its own, not the one clients use.
    let gateway = row.config.starts_with("http.") || row.config.starts_with("https.");
    let port = if gateway { "80" } else { port };
    let host = match host {
        h if h.contains('*') => "example.com".to_string(),
        h if gateway => h.to_string(),
        h => short_service(h, home),
    };
    let host = if port == "80" {
        host
    } else {
        format!("{host}:{port}")
    };
    let m = &row.spec.matcher;
    let path = ["prefix", "path", "path_separated_prefix"]
        .iter()
        .find_map(|k| m[*k].as_str());
    let (mut method, mut headers) = ("GET", String::new());
    for h in m["headers"].as_array().into_iter().flatten() {
        let exact = h["string_match"]["exact"]
            .as_str()
            .or(h["exact_match"].as_str());
        match (h["name"].as_str(), exact, h["invert_match"].as_bool()) {
            (Some(":method"), Some(value), None | Some(false)) => method = value,
            (Some(name), Some(value), None | Some(false)) if !name.starts_with(':') => {
                let quote = if value.contains(' ') { "\"" } else { "" };
                headers += &format!(" {quote}{name}={value}{quote}");
            }
            _ => {}
        }
    }
    format!("{method} {host}{}{headers}", path.unwrap_or("/"))
}

/// Whether a condition holds. `Unknown` when it depends on something that is
/// not in the request.
#[derive(Debug, Clone, PartialEq)]
pub enum Answer {
    Yes,
    /// With what did not match.
    No(String),
    Unknown(String),
}

/// All must hold: one `No` settles it.
fn all(answers: impl IntoIterator<Item = Answer>) -> Answer {
    let mut out = Answer::Yes;
    for a in answers {
        match a {
            Answer::No(_) => return a,
            Answer::Unknown(_) if out == Answer::Yes => out = a,
            _ => {}
        }
    }
    out
}

/// Envoy regexes must match the whole value.
fn full_match(pattern: &str, value: &str) -> Result<bool, String> {
    Regex::new(&format!("^(?:{pattern})$"))
        .map(|r| r.is_match(value))
        .map_err(|_| format!("regular expression {pattern} is not supported here"))
}

/// Envoy `StringMatcher`. `Err` when it cannot be evaluated.
fn string_matcher(m: &Value, value: &str) -> Result<bool, String> {
    let fold = m["ignore_case"].as_bool() == Some(true);
    let norm = |s: &str| {
        if fold {
            s.to_lowercase()
        } else {
            s.to_string()
        }
    };
    let value = norm(value);
    let text = |key: &str| m[key].as_str().map(norm);
    if let Some(v) = text("exact") {
        Ok(value == v)
    } else if let Some(v) = text("prefix") {
        Ok(value.starts_with(&v))
    } else if let Some(v) = text("suffix") {
        Ok(value.ends_with(&v))
    } else if let Some(v) = text("contains") {
        Ok(value.contains(&v))
    } else if let Some(v) = m["safe_regex"]["regex"].as_str() {
        full_match(v, &value)
    } else {
        Err("a matcher is not supported here".to_string())
    }
}

fn answer(result: Result<bool, String>, no: impl FnOnce() -> String) -> Answer {
    match result {
        Ok(true) => Answer::Yes,
        Ok(false) => Answer::No(no()),
        Err(why) => Answer::Unknown(why),
    }
}

fn header_matches(h: &Value, request: &Request) -> Answer {
    let name = h["name"].as_str().unwrap_or("");
    let shown = name.strip_prefix(':').unwrap_or(name);
    let inverted = h["invert_match"].as_bool() == Some(true);
    let value = request.header(name);
    // Older Envoys have one field per kind of match.
    let old = ["exact", "prefix", "suffix", "contains"]
        .iter()
        .find_map(|kind| {
            let v = h[format!("{kind}_match")].as_str()?;
            Some(serde_json::json!({ *kind: v }))
        });
    let old = old.or_else(|| {
        let regex = h["safe_regex_match"].as_object()?;
        Some(serde_json::json!({ "safe_regex": regex }))
    });
    let matcher = h.get("string_match").cloned().or(old);

    let Some(matcher) = matcher else {
        let known = h.as_object().is_none_or(|h| {
            h.keys().all(|k| {
                matches!(
                    k.as_str(),
                    "name" | "present_match" | "invert_match" | "treat_missing_header_as_empty"
                )
            })
        });
        if !known {
            return Answer::Unknown(format!("the condition on {shown} is not supported here"));
        }
        let wanted = (h["present_match"].as_bool() != Some(false)) != inverted;
        return match (value.is_some() == wanted, wanted) {
            (true, _) => Answer::Yes,
            (false, true) => Answer::No(format!("{shown} is missing")),
            (false, false) => Answer::No(format!("{shown} is present")),
        };
    };
    let value = match value {
        Some(v) => v,
        None if h["treat_missing_header_as_empty"].as_bool() == Some(true) => String::new(),
        // Not even an inverted match holds for a header that is not there.
        None => return Answer::No(format!("{shown} is missing")),
    };
    let result = string_matcher(&matcher, &value).map(|m| m != inverted);
    answer(result, || format!("{shown} is {value}"))
}

fn query_matches(q: &Value, request: &Request) -> Answer {
    let name = q["name"].as_str().unwrap_or("");
    let Some(value) = request.query(name) else {
        let absent = q["present_match"].as_bool() == Some(false);
        return if absent {
            Answer::Yes
        } else {
            Answer::No(format!("query {name} is missing"))
        };
    };
    match q.get("string_match") {
        Some(m) => answer(string_matcher(m, &value), || {
            format!("query {name} is {value}")
        }),
        None => Answer::Yes,
    }
}

/// Envoy `RouteMatch`.
fn route_matches(m: &Value, request: &Request) -> Answer {
    let fold = m["case_sensitive"].as_bool() == Some(false);
    let norm = |s: &str| {
        if fold {
            s.to_lowercase()
        } else {
            s.to_string()
        }
    };
    let path = norm(request.bare_path());
    let text = |key: &str| m[key].as_str().map(norm);
    let on_path = if let Some(p) = text("prefix") {
        Ok(norm(&request.path).starts_with(&p))
    } else if let Some(p) = text("path") {
        Ok(path == p)
    } else if let Some(p) = text("path_separated_prefix") {
        Ok(path
            .strip_prefix(&p)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/')))
    } else if let Some(p) = m["safe_regex"]["regex"].as_str() {
        full_match(p, request.bare_path())
    } else {
        Err("the condition on the path is not supported here".to_string())
    };
    let list = |key: &str| m[key].as_array().into_iter().flatten();
    let headers = list("headers").map(|h| header_matches(h, request));
    let query = list("query_parameters").map(|q| query_matches(q, request));
    const KNOWN: [&str; 7] = [
        "prefix",
        "path",
        "path_separated_prefix",
        "safe_regex",
        "case_sensitive",
        "headers",
        "query_parameters",
    ];
    let others = m
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(k, _)| !KNOWN.contains(&k.as_str()));
    let others = others.map(|(k, _)| Answer::Unknown(format!("depends on {k}")));
    all(std::iter::once(answer(on_path, || {
        format!("path is {}", request.bare_path())
    }))
    .chain(headers)
    .chain(query)
    .chain(others))
}

/// The proxy that picks the route.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Proxy<'a> {
    /// The sidecar of a caller in this namespace: routes are kept by port.
    Sidecar(&'a str),
    /// An ingress gateway. Its listeners may be on other ports than the ones
    /// clients see, so the port does not count.
    Gateway,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// The route taken.
    Route(Box<RouteRow>),
    /// The virtual host is there, but none of its routes match: 404.
    NoRoute,
    /// The proxy has no virtual host for this one.
    UnknownHost,
    /// The sidecar has no HTTP routes on the port.
    UnknownPort,
    /// TLS started by the application: the sidecar cannot see the request.
    Opaque,
    /// The sidecar knows the host, but passes the connection on without looking
    /// inside: TLS started by the application, or a port that is not HTTP.
    Connection { tls: bool, dests: Vec<PathDest> },
    /// The virtual host only takes HTTPS and answers with a redirect.
    HttpsOnly,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Tried {
    /// Conditions of the route, as in the Routes tab.
    pub label: String,
    pub answer: Answer,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Resolution {
    /// `(route config, virtual host)`.
    pub vhost: Option<(String, String)>,
    /// Routes looked at, in order; the last one is the one taken, if any.
    pub tried: Vec<Tried>,
    /// Routes after the one taken, never looked at.
    pub skipped: usize,
    pub outcome: Outcome,
    /// The request as the destination gets it, after rewrites.
    pub sent: Request,
    /// A rewrite that could not be applied.
    pub unknown_rewrite: Option<String>,
    /// Ports on which the sidecar does know the host, when it does not on the
    /// one of the request.
    pub other_ports: Vec<u32>,
    /// The route is only for requests sent through this listener as an HTTP
    /// proxy (`HTTP_PROXY` egress of a `Sidecar`).
    pub via_http_proxy: Option<String>,
}

impl Resolution {
    /// Conditions that could not be evaluated before the route was taken: any
    /// of them could have changed the answer.
    pub fn doubts(&self) -> Vec<&Tried> {
        self.tried
            .iter()
            .filter(|t| matches!(t.answer, Answer::Unknown(_)))
            .collect()
    }
}

/// How specific a domain match is, following Envoy's search order: exact,
/// `*suffix`, `prefix*`, `*`; the longest first.
fn domain_rank(domain: &str, host: &str) -> Option<(u8, usize)> {
    let domain = domain.to_lowercase();
    if domain == "*" {
        Some((0, 0))
    } else if let Some(suffix) = domain.strip_prefix('*') {
        // The wildcard does not match the empty string.
        (host.len() > suffix.len() && host.ends_with(suffix)).then_some((2, suffix.len()))
    } else if let Some(prefix) = domain.strip_suffix('*') {
        (host.len() > prefix.len() && host.starts_with(prefix)).then_some((1, prefix.len()))
    } else {
        (domain == host).then_some((3, 0))
    }
}

/// Follow a request through the routes of a proxy.
pub fn resolve(rows: &[RouteRow], request: &Request, proxy: Proxy) -> Resolution {
    let mut out = Resolution {
        vhost: None,
        tried: Vec::new(),
        skipped: 0,
        outcome: Outcome::UnknownHost,
        sent: request.clone(),
        unknown_rewrite: None,
        other_ports: Vec::new(),
        via_http_proxy: None,
    };
    let sidecar = matches!(proxy, Proxy::Sidecar(_));
    if sidecar && request.https {
        out.outcome = Outcome::Opaque;
        return out;
    }
    let port = request.port.to_string();
    let on_port = |r: &&RouteRow| match proxy {
        // A port without a declared protocol has a listener and a route for
        // each service, `host:port`, that take whatever host they are sent.
        Proxy::Sidecar(home) => match r.config.rsplit_once(':') {
            Some((host, p)) => p == port && is_same_host(&request.host, host, home),
            None => r.config == port,
        },
        Proxy::Gateway => r.config.starts_with("https.") == request.https,
    };
    let candidates: Vec<&RouteRow> = rows.iter().filter(on_port).collect();

    // Whether clients send the port and whether Envoy ignores it both vary.
    let hosts = [
        format!("{}:{}", request.host, request.port),
        request.host.clone(),
    ];
    let best = candidates
        .iter()
        .filter_map(|r| {
            let ranks = r
                .spec
                .domains
                .iter()
                .flat_map(|d| hosts.iter().map(|h| domain_rank(d, h)));
            // The listener of a single service comes before the shared one.
            let alone = sidecar && r.config.contains(':');
            Some(((alone, ranks.flatten().max()?), *r))
        })
        // The first of equals, as Envoy has them in this order.
        .rev()
        .max_by_key(|(rank, _)| *rank);
    // An HTTP proxy listener takes any port, and says it in the domains.
    let known = best.is_some_and(|(_, r)| !super::envoy::is_catch_all(&r.vhost));
    let proxied = || {
        let has =
            |r: &&&RouteRow| r.config != port && r.spec.domains.iter().any(|d| *d == hosts[0]);
        rows.iter().collect::<Vec<_>>().iter().find(has).copied()
    };
    let proxied = if sidecar && !known { proxied() } else { None };
    let candidates = match proxied {
        Some(row) => {
            out.via_http_proxy = Some(row.listeners.first().unwrap_or(&row.config).clone());
            rows.iter().filter(|r| r.config == row.config).collect()
        }
        None => candidates,
    };
    let best = best.map(|(_, r)| r);
    let Some(first) = proxied.or(best) else {
        // The catch-all of every port is kept as a single row.
        let catch_all = rows.iter().find(|r| super::envoy::is_catch_all(&r.vhost));
        match catch_all.filter(|_| sidecar) {
            Some(row) => {
                out.vhost = Some((port, row.vhost.clone()));
                out.tried.push(Tried {
                    label: row.route.match_.clone(),
                    answer: Answer::Yes,
                });
                out.outcome = Outcome::Route(Box::new(row.clone()));
            }
            None if candidates.is_empty() && sidecar => {
                out.outcome = Outcome::UnknownPort;
            }
            None => {}
        }
        return out;
    };

    out.vhost = Some((first.config.clone(), first.vhost.clone()));
    if first.spec.https_only && !request.https {
        out.outcome = Outcome::HttpsOnly;
        return out;
    }
    let routes: Vec<&&RouteRow> = candidates
        .iter()
        .filter(|r| (&r.config, &r.vhost) == (&first.config, &first.vhost))
        .collect();
    out.outcome = Outcome::NoRoute;
    for (i, row) in routes.iter().enumerate() {
        let answer = route_matches(&row.spec.matcher, request);
        let taken = answer == Answer::Yes;
        out.tried.push(Tried {
            label: row.route.match_.clone(),
            answer,
        });
        if taken {
            out.skipped = routes.len() - i - 1;
            out.outcome = Outcome::Route(Box::new((**row).clone()));
            rewrite(&mut out, row);
            break;
        }
    }
    out
}

/// Follow a TLS connection through `tls` rules, by server name. `vhost` of the
/// rows is the name.
pub fn resolve_sni<'a>(rows: impl Iterator<Item = &'a RouteRow>, request: &Request) -> Resolution {
    let mut out = resolve(&[], request, Proxy::Gateway);
    let ranked = rows.filter_map(|r| Some((domain_rank(&r.vhost, &request.host)?, r)));
    if let Some((_, row)) = ranked.max_by_key(|(rank, _)| *rank) {
        let dests = super::envoy::destinations(&row.route).to_vec();
        out.outcome = Outcome::Connection { tls: true, dests };
    }
    out
}

/// What a sidecar does with a request, HTTP or not.
pub fn resolve_outbound(view: &EnvoyView, request: &Request, home: &str) -> Resolution {
    let mut out = resolve(&view.routes, request, Proxy::Sidecar(home));
    let settled = match &out.outcome {
        Outcome::Route(row) => !super::envoy::is_catch_all(&row.vhost),
        Outcome::NoRoute | Outcome::HttpsOnly | Outcome::Connection { .. } => true,
        Outcome::UnknownHost | Outcome::UnknownPort | Outcome::Opaque => false,
    };
    if settled {
        return out;
    }
    let by_name = view
        .tls_routes
        .iter()
        .filter(|r| request.https && r.port == request.port)
        .filter_map(|r| {
            Some((
                r.names
                    .iter()
                    .filter_map(|n| domain_rank(n, &request.host))
                    .max()?,
                r,
            ))
        })
        .max_by_key(|(rank, _)| *rank);
    let ports = view.ports_of(&request.host, home);
    let own = ports
        .iter()
        .find(|(port, _)| *port == u32::from(request.port));
    let dests = match (by_name, own) {
        (Some((_, route)), _) => route.dests.clone(),
        (None, Some((_, cluster))) => vec![view.whole(cluster)],
        (None, None) => {
            out.other_ports = ports.iter().map(|(port, _)| *port).collect();
            return out;
        }
    };
    out.vhost = None;
    out.tried.clear();
    out.outcome = Outcome::Connection {
        tls: request.https,
        dests,
    };
    out
}

/// Apply the rewrites of the route: the destination, and the policies there,
/// see the result.
fn rewrite(out: &mut Resolution, row: &RouteRow) {
    let action = &row.spec.rewrite;
    if let Some(host) = action["host_rewrite_literal"].as_str() {
        out.sent.host = host.split(':').next().unwrap_or(host).to_lowercase();
    }
    let request = out.sent.clone();
    let (path, query) = match request.path.split_once('?') {
        Some((path, query)) => (path, format!("?{query}")),
        None => (request.path.as_str(), String::new()),
    };
    if let Some(new) = action["prefix_rewrite"].as_str() {
        let m = &row.spec.matcher;
        let matched = ["prefix", "path", "path_separated_prefix"]
            .iter()
            .find_map(|k| m[*k].as_str());
        match matched {
            Some(old) => {
                out.sent.path = format!("{new}{}{query}", path.get(old.len()..).unwrap_or(""))
            }
            None => out.unknown_rewrite = Some(format!("path rewritten with prefix {new}")),
        }
    } else if let Some(pattern) = action["regex_rewrite"]["pattern"]["regex"].as_str() {
        let new = action["regex_rewrite"]["substitution"]
            .as_str()
            .unwrap_or("");
        // `\1` in Envoy is `${1}` here.
        let new = new.replace('$', "$$");
        let groups = Regex::new(r"\\(\d)").map(|r| r.replace_all(&new, "$${$1}").into_owned());
        match (Regex::new(pattern), groups) {
            (Ok(pattern), Ok(new)) => {
                out.sent.path = format!("{}{query}", pattern.replace_all(path, new.as_str()));
            }
            _ => out.unknown_rewrite = Some(format!("path rewritten with {pattern}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mesh::envoy::{destinations, route_rows};
    use rstest::rstest;
    use serde_json::json;

    fn request(text: &str) -> Request {
        Request::parse(text).unwrap()
    }

    #[test]
    fn requests_as_typed_or_pasted() {
        let r = request("reviews:9080/reviews/0?x=1 End-User=jason 'x-note: a b'");
        assert_eq!(
            (r.method.as_str(), r.authority().as_str()),
            ("GET", "reviews:9080")
        );
        assert_eq!(
            (r.path.as_str(), r.bare_path()),
            ("/reviews/0?x=1", "/reviews/0")
        );
        assert_eq!(r.header("end-user").as_deref(), Some("jason"));
        assert_eq!(r.header("X-Note").as_deref(), Some("a b"));
        assert_eq!(r.query("x").as_deref(), Some("1"));
        let r = request("curl -X POST -H 'X-Canary: true' https://Shop.example.com?a");
        assert_eq!(
            (r.method.as_str(), r.host.as_str(), r.port),
            ("POST", "shop.example.com", 443)
        );
        assert_eq!(
            (r.path.as_str(), r.authority().as_str()),
            ("/?a", "shop.example.com")
        );
        assert_eq!(r.headers, [("x-canary".to_string(), "true".to_string())]);
    }

    #[rstest]
    #[case("")]
    #[case("GET")]
    #[case("GET host:port/")]
    #[case("GET :80/")]
    #[case("GET host novalue")]
    #[case("ftp://host")]
    #[case("curl -k https://host")]
    #[case("curl -H")]
    #[case("GET host 'x=1")]
    fn requests_that_make_no_sense(#[case] text: &str) {
        assert!(Request::parse(text).is_err());
    }

    #[rstest]
    #[case(json!({"prefix": "/api"}), Some(true))]
    #[case(json!({"prefix": "/API"}), Some(false))]
    #[case(json!({"prefix": "/API", "case_sensitive": false}), Some(true))]
    #[case(json!({"path": "/api/v1"}), Some(true))]
    #[case(json!({"path_separated_prefix": "/api"}), Some(true))]
    #[case(json!({"path_separated_prefix": "/ap"}), Some(false))]
    #[case(json!({"safe_regex": {"regex": "/api/v[0-9]"}}), Some(true))]
    // The whole path has to match.
    #[case(json!({"safe_regex": {"regex": "/api"}}), Some(false))]
    #[case(json!({"safe_regex": {"regex": "("}}), None)]
    #[case(json!({"prefix": "/", "headers": [{"name": ":method", "string_match": {"exact": "GET"}}]}), Some(true))]
    #[case(json!({"prefix": "/", "headers": [{"name": "User", "string_match": {"prefix": "an"}}]}), Some(true))]
    #[case(json!({"prefix": "/", "headers": [{"name": "user", "exact_match": "bob"}]}), Some(false))]
    #[case(json!({"prefix": "/", "headers": [{"name": "user", "present_match": true}]}), Some(true))]
    #[case(json!({"prefix": "/", "headers": [{"name": "user", "present_match": true, "invert_match": true}]}), Some(false))]
    // Inverted: a missing header only counts when it is read as empty, which
    // is what `withoutHeaders` asks for.
    #[case(json!({"prefix": "/", "headers": [{"name": "x", "string_match": {"exact": "1"}, "invert_match": true}]}), Some(false))]
    #[case(json!({"prefix": "/", "headers": [{"name": "x", "string_match": {"exact": "1"}, "invert_match": true,
        "treat_missing_header_as_empty": true}]}), Some(true))]
    #[case(json!({"prefix": "/", "headers": [{"name": "x", "range_match": {"start": 1}}]}), None)]
    #[case(json!({"prefix": "/", "query_parameters": [{"name": "q", "string_match": {"exact": "1"}}]}), Some(true))]
    #[case(json!({"prefix": "/", "query_parameters": [{"name": "z", "present_match": true}]}), Some(false))]
    #[case(json!({"prefix": "/", "runtime_fraction": {}}), None)]
    // A condition that fails settles it, whatever the unknown ones are.
    #[case(json!({"prefix": "/x", "runtime_fraction": {}}), Some(false))]
    fn conditions(#[case] matcher: Value, #[case] expected: Option<bool>) {
        let found = match route_matches(&matcher, &request("GET host/api/v1?q=1 user=ana")) {
            Answer::Yes => Some(true),
            Answer::No(_) => Some(false),
            Answer::Unknown(_) => None,
        };
        assert_eq!(found, expected);
    }

    #[rstest]
    #[case("shop.example.com", Some("exact"))]
    #[case("a.shop.example.com", Some("*.shop.example.com"))]
    #[case("b.example.com", Some("*.example.com"))]
    #[case("shop.test", Some("shop.*"))]
    #[case("other", Some("*"))]
    fn the_most_specific_domain_wins(#[case] host: &str, #[case] expected: Option<&str>) {
        let domains = [
            "*",
            "shop.*",
            "*.example.com",
            "*.shop.example.com",
            "shop.example.com",
        ];
        let vhosts: Vec<Value> = domains
            .iter()
            .map(|d| {
                let name = if *d == "shop.example.com" { "exact" } else { d };
                json!({"name": name, "domains": [d], "routes": [
                {"match": {"prefix": "/"}, "route": {"cluster": "c"}}]})
            })
            .collect();
        let rows = route_rows(
            &json!({"configs": [{"route_config": {"name": "http.80", "virtual_hosts": vhosts}}]}),
        );
        let found = resolve(&rows, &request(host), Proxy::Gateway);
        assert_eq!(found.vhost.as_ref().map(|(_, v)| v.as_str()), expected);
    }

    /// A sidecar that knows `relay` on port 80, with a canary, and nothing
    /// else.
    fn rows() -> Vec<RouteRow> {
        let to = |cluster: &str| json!({"cluster": cluster});
        let relay = json!({"name": "relay.shop.svc.cluster.local:80",
            "domains": ["relay.shop.svc.cluster.local", "relay", "relay:80"], "routes": [
                {"match": {"prefix": "/", "headers": [{"name": "x-canary", "string_match": {"exact": "true"}}]},
                 "route": to("canary")},
                {"match": {"prefix": "/old/"}, "route": {"cluster": "stable", "prefix_rewrite": "/new/",
                    "host_rewrite_literal": "Inner.shop"}},
                {"match": {"safe_regex": {"regex": "/u/.*"}}, "route": {"cluster": "stable",
                    "regex_rewrite": {"pattern": {"regex": "^/u/(\\w+)"}, "substitution": "/users/\\1/$"}}},
                {"match": {"prefix": "/api"}, "route": to("stable")}]});
        let any = json!({"name": "allow_any", "domains": ["*"], "routes": [
            {"match": {"prefix": "/"}, "route": to("PassthroughCluster")}]});
        route_rows(&json!({"configs": [
            {"route_config": {"name": "80", "virtual_hosts": [any, relay]}},
            {"route_config": {"name": "8080", "virtual_hosts": [any]}}]}))
    }

    #[rstest]
    #[case("relay/x x-canary=true", Some("canary"), 1)]
    #[case("relay/api/1 x-canary=no", Some("stable"), 4)]
    #[case("relay/x", None, 4)]
    #[case("unknown.example.com/", Some("PassthroughCluster"), 1)]
    // The catch-all of 8080 was merged into another port's.
    #[case("unknown.example.com:8080/", Some("PassthroughCluster"), 1)]
    fn routes_are_tried_in_order(
        #[case] text: &str,
        #[case] cluster: Option<&str>,
        #[case] tried: usize,
    ) {
        let found = resolve(&rows(), &request(text), Proxy::Sidecar("default"));
        let taken = match &found.outcome {
            Outcome::Route(row) => Some(destinations(&row.route)[0].cluster.clone()),
            Outcome::NoRoute => None,
            other => panic!("{other:?}"),
        };
        assert_eq!((taken.as_deref(), found.tried.len()), (cluster, tried));
        assert_eq!(found.doubts(), Vec::<&Tried>::new());
    }

    #[test]
    fn the_destination_sees_the_rewritten_request() {
        let sent = |text: &str| resolve(&rows(), &request(text), Proxy::Sidecar("default")).sent;
        let old = sent("relay/old/a?b=1");
        assert_eq!(
            (old.path.as_str(), old.host.as_str()),
            ("/new/a?b=1", "inner.shop")
        );
        assert_eq!(sent("relay/u/ana?b=1").path, "/users/ana/$?b=1");
        assert_eq!(sent("relay/api").path, "/api");
    }

    #[test]
    fn requests_the_proxy_does_not_route() {
        let outcome =
            |rows: &[RouteRow], text: &str, proxy| resolve(rows, &request(text), proxy).outcome;
        assert_eq!(
            outcome(&rows(), "https://relay/", Proxy::Sidecar("default")),
            Outcome::Opaque
        );
        let only: Vec<RouteRow> = rows()
            .into_iter()
            .filter(|r| r.vhost != "allow_any")
            .collect();
        assert_eq!(
            outcome(&only, "relay:9090/", Proxy::Sidecar("default")),
            Outcome::UnknownPort
        );
        assert_eq!(
            outcome(&only, "other/", Proxy::Sidecar("default")),
            Outcome::UnknownHost
        );
        let gateway = route_rows(
            &json!({"configs": [{"route_config": {"name": "http.8080", "virtual_hosts": [
            {"name": "shop:80", "domains": ["shop"], "require_tls": "ALL", "routes": [
                {"match": {"prefix": "/"}, "route": {"cluster": "c"}}]}]}}]}),
        );
        assert_eq!(
            outcome(&gateway, "shop/", Proxy::Gateway),
            Outcome::HttpsOnly
        );
        assert_eq!(
            outcome(&gateway, "https://shop/", Proxy::Gateway),
            Outcome::UnknownHost
        );
    }

    #[test]
    fn a_route_suggests_a_request_that_takes_it() {
        for (i, row) in rows()
            .iter()
            .enumerate()
            .filter(|(_, r)| r.vhost != "allow_any")
        {
            let text = example(row, "shop");
            // A regular expression has no obvious example.
            if row.spec.matcher.get("safe_regex").is_none() {
                let found = resolve(&rows(), &request(&text), Proxy::Sidecar("default"));
                assert_eq!(
                    found.outcome,
                    Outcome::Route(Box::new(row.clone())),
                    "{i}: {text}"
                );
            }
        }
        assert_eq!(example(&rows()[0], "shop"), "GET relay/ x-canary=true");
    }

    fn view() -> EnvoyView {
        let any = json!({"name": "allow_any", "domains": ["*"], "routes": [
            {"match": {"prefix": "/"}, "route": {"cluster": "PassthroughCluster"}}]});
        let vhost = |name: &str, domains: Value, cluster: &str| {
            json!({"name": name, "domains": domains,
            "routes": [{"match": {"prefix": "/"}, "route": {"cluster": cluster}}]})
        };
        let cluster = |name: &str| json!({"cluster": {"name": name}});
        let chain = |name: &str, proxy: Value| {
            json!({"filter_chain_match": {"server_names": [name]},
            "filters": [{"name": "envoy.filters.network.tcp_proxy", "typed_config": proxy}]})
        };
        EnvoyView::new(&json!({"configs": [
            {"dynamic_route_configs": [
                {"route_config": {"name": "80", "virtual_hosts": [any]}},
                // One route for each service whose port has no protocol.
                {"route_config": {"name": "a.shop.svc.cluster.local:3000", "virtual_hosts": [
                    vhost("a.shop.svc.cluster.local:3000", json!(["*"]), "a")]}},
                {"route_config": {"name": "b.shop.svc.cluster.local:3000", "virtual_hosts": [
                    vhost("b.shop.svc.cluster.local:3000", json!(["*"]), "b")]}},
                // `HTTP_PROXY` egress listener.
                {"route_config": {"name": "15080", "virtual_hosts": [any,
                    vhost("api.example.com:8443", json!(["api.example.com", "api.example.com:8443"]), "api")]}}]},
            {"dynamic_active_clusters": [
                cluster("outbound|6379||redis.shop.svc.cluster.local"),
                cluster("outbound|443||pay.example.com"),
                cluster("outbound|9080||reviews.shop.svc.cluster.local")]},
            {"dynamic_listeners": [{"active_state": {"listener": {"name": "0.0.0.0_443",
                "address": {"socket_address": {"address": "0.0.0.0", "port_value": 443}}, "filter_chains": [
                    chain("*.partner.com", json!({"weighted_clusters": {"clusters": [
                        {"name": "egress-a", "weight": 3}, {"name": "egress-b", "weight": 1}]}})),
                    chain("x.partner.com", json!({"cluster": "egress-x"}))]}}}]},
        ]}))
    }

    #[rstest]
    #[case("a:3000/", "route a")]
    #[case("b.shop:3000/", "route b")]
    #[case("b.other:3000/", "route PassthroughCluster")]
    #[case("api.example.com:8443/", "route api")]
    #[case(
        "redis:6379/",
        "connection outbound|6379||redis.shop.svc.cluster.local 100"
    )]
    #[case(
        "https://pay.example.com/",
        "connection outbound|443||pay.example.com 100"
    )]
    #[case("https://x.partner.com/", "connection egress-x 100")]
    #[case("https://y.partner.com/", "connection egress-a 75 egress-b 25")]
    #[case("https://other.com/", "opaque")]
    #[case("reviews/", "route PassthroughCluster [9080]")]
    fn everything_the_sidecar_knows_counts(#[case] text: &str, #[case] expected: &str) {
        let found = resolve_outbound(&view(), &request(text), "shop");
        let mut summary = match &found.outcome {
            Outcome::Route(row) => format!("route {}", destinations(&row.route)[0].cluster),
            Outcome::Connection { dests, .. } => {
                dests.iter().fold("connection".to_string(), |s, d| {
                    format!("{s} {} {}", d.cluster, d.weight)
                })
            }
            Outcome::Opaque => "opaque".to_string(),
            other => format!("{other:?}"),
        };
        if !found.other_ports.is_empty() {
            summary += &format!(" {:?}", found.other_ports);
        }
        assert_eq!(summary, expected);
        assert_eq!(found.via_http_proxy.is_some(), text.starts_with("api."));
    }
}
