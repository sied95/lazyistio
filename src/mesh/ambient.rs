//! What enforces the policies on a pod in ambient mode (pure).
//!
//! The ztunnel of its node applies the ones without `targetRefs`, and reads
//! only L4. Istio leaves out the HTTP attributes of what it sends to ztunnel:
//! - an ALLOW rule with any of them is dropped. The policy still counts, so
//!   what it lists is refused;
//! - a DENY rule keeps the rest, so it can refuse more than it says.
//!
//! A waypoint, if there is one, applies the ones attached to it, HTTP included,
//! to what goes through it. It then calls the pod with an identity of its own.

use super::access::Caller;
use super::access::{self, Effect, Row};
use super::authz::{self, AuthzPolicy, Call, Decision, Enforced, Peer, Verdict};
use super::describe::objects;
use super::inbound::Ref;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

const L4_CONDITIONS: [&str; 5] = [
    "source.ip",
    "source.namespace",
    "source.principal",
    "destination.ip",
    "destination.port",
];
const HTTP_SOURCE: [&str; 4] = [
    "remoteIpBlocks",
    "notRemoteIpBlocks",
    "requestPrincipals",
    "notRequestPrincipals",
];
const HTTP_OPERATION: [&str; 6] = [
    "hosts",
    "notHosts",
    "methods",
    "notMethods",
    "paths",
    "notPaths",
];

/// Why ztunnel does not apply a rule as written, with the attributes it does
/// not get: the ones about HTTP, and some [about trust domains](is_trust_domain).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Note {
    /// An ALLOW rule that is left out.
    Dropped(Vec<String>),
    /// A DENY rule that matches nothing.
    NoEffect(Vec<String>),
    /// A DENY rule that refuses more than it says.
    Wider(Vec<String>),
    /// An ALLOW rule that lets in more than it says.
    Open(Vec<String>),
    /// A rule of which only some alternatives are applied.
    Partial(Vec<String>),
    /// The version of ztunnel, or of istiod, decides, and it is not known.
    Unknown(Vec<String>),
}

impl Note {
    fn into_attributes(self) -> Vec<String> {
        match self {
            Self::Dropped(all)
            | Self::NoEffect(all)
            | Self::Wider(all)
            | Self::Open(all)
            | Self::Partial(all)
            | Self::Unknown(all) => all,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotedRow {
    pub row: Row,
    pub note: Option<Note>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Applied {
    /// DENY, CUSTOM, ALLOW, and what is left. Rules without effect come after
    /// the others of the same action.
    pub rows: Vec<NotedRow>,
    /// ALLOW policies.
    pub allow: Vec<String>,
    /// `(namespace/name, why)` of policies that decide nothing.
    pub ignored: Vec<(String, String)>,
}

/// What the versions in use make of a policy. `None` when they do not tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Reads {
    /// See [`empty_deny_matches`].
    pub empty_deny: Option<bool>,
    /// See [`sends_trust_domains`].
    pub trust_domain: Option<bool>,
}

impl Reads {
    pub fn by(ztunnel: Option<&str>, istiod: Option<&str>) -> Self {
        Self {
            empty_deny: empty_deny_matches(ztunnel),
            trust_domain: sends_trust_domains(istiod),
        }
    }
}

/// Whether a DENY match with nothing left in it matches everything. ztunnel
/// changed that in 1.31.6 and 1.32.2; before, it matched nothing.
pub fn empty_deny_matches(ztunnel: Option<&str>) -> Option<bool> {
    let version = release(ztunnel)?;
    Some(match version {
        (1, 31, patch) => patch >= 6,
        (1, 32, patch) => patch >= 2,
        version => version >= (1, 33, 0),
    })
}

/// Whether istiod sends trust domains to ztunnel, as principals. It does from
/// 1.30.9, 1.31.5 and 1.32.1 on (CVE-2026-145367). Before, it took the condition
/// for one about HTTP, and said nothing about the fields of a source: ztunnel
/// got the rest of it.
pub fn sends_trust_domains(istiod: Option<&str>) -> Option<bool> {
    let version = release(istiod)?;
    Some(match version {
        (1, 30, patch) => patch >= 9,
        (1, 31, patch) => patch >= 5,
        (1, 32, patch) => patch >= 1,
        version => version >= (1, 33, 0),
    })
}

/// The condition that istiod turns into one about principals.
pub const TRUST_DOMAIN: &str = "source.trustDomain";
/// The fields of a source about the same.
const TRUST_DOMAINS: &str = "trustDomains";
const NOT_TRUST_DOMAINS: &str = "notTrustDomains";

pub fn is_trust_domain(attribute: &str) -> bool {
    [TRUST_DOMAIN, TRUST_DOMAINS, NOT_TRUST_DOMAINS].contains(&attribute)
}

/// Whether istiod can send it as the start of a principal: a wildcard has to be
/// the end of it.
fn fits(domain: &Value) -> bool {
    let domain = domain.as_str().unwrap_or_default();
    let start = domain.strip_suffix('*');
    domain == "*"
        || !start.unwrap_or(domain).contains('*') && !(start.is_some() && domain.contains('/'))
}

/// Takes the trust domains that ztunnel does not get out of a source, and tells
/// which fields they were in. Aliases are not known here, and not looked at.
fn unsent(source: &mut Map<String, Value>) -> Vec<String> {
    let list = |source: &Map<String, Value>, key: &str| {
        let all = source.get(key).and_then(Value::as_array);
        all.cloned().unwrap_or_default()
    };
    let mut lost = Vec::new();
    let domains = list(source, TRUST_DOMAINS);
    let principals = list(source, "principals");
    if !domains.is_empty() {
        let is_of = |principal: &str| {
            let of = |domain: &str| match domain.strip_suffix('*') {
                Some(start) => principal.starts_with(start),
                None => principal
                    .strip_prefix(domain)
                    .is_some_and(|rest| rest.starts_with('/')),
            };
            domains.iter().filter_map(Value::as_str).any(of)
        };
        let names = || principals.iter().filter_map(Value::as_str);
        // Next to principals, it is these that are narrowed down.
        let narrowed = principals.is_empty()
            || names().all(|p| !p.starts_with('*') && !p.ends_with('*')) && names().any(is_of);
        if !domains.iter().all(fits) || !narrowed {
            source.remove(TRUST_DOMAINS);
            if principals.is_empty() {
                source.insert("principals".to_string(), serde_json::json!(["*"]));
            }
            lost.push(TRUST_DOMAINS.to_string());
        }
    }
    let mut not = list(source, NOT_TRUST_DOMAINS);
    if !not.iter().all(fits) {
        not.retain(fits);
        source.remove(NOT_TRUST_DOMAINS);
        if !not.is_empty() {
            source.insert(NOT_TRUST_DOMAINS.to_string(), Value::Array(not));
        }
        lost.push(NOT_TRUST_DOMAINS.to_string());
    }
    lost
}

/// The part of a condition about trust domains that ztunnel gets, and whether
/// it is all of it.
fn trust_domains(condition: &Map<String, Value>) -> (Option<Map<String, Value>>, bool) {
    let list = |key: &str| {
        let all = condition.get(key).and_then(Value::as_array);
        all.cloned().unwrap_or_default()
    };
    let (values, mut not) = (list("values"), list("notValues"));
    if values.iter().chain(&not).all(fits) {
        return (Some(condition.clone()), true);
    }
    not.retain(fits);
    let mut left = condition.clone();
    left.insert("notValues".to_string(), Value::Array(not.clone()));
    if !values.iter().all(fits) {
        // Any identity will do, and there is one key for both lists.
        if not.is_empty() {
            let any = serde_json::json!({"key": "source.principal", "values": ["*"]});
            return (any.as_object().cloned(), false);
        }
        left.insert("values".to_string(), serde_json::json!(["*"]));
    }
    let empty = values.is_empty() && not.is_empty();
    ((!empty).then_some(left), false)
}

/// `None` for what is not a release, and for the ones before it: whether they
/// were cut before or after a change, the name does not say.
fn release(version: Option<&str>) -> Option<(u32, u32, u32)> {
    let (number, suffix) = version?.split_once('-').unwrap_or((version?, ""));
    if ["alpha", "beta", "rc"]
        .iter()
        .any(|p| suffix.starts_with(p))
    {
        return None;
    }
    let parts: Vec<u32> = number.split('.').map_while(|p| p.parse().ok()).collect();
    let [major, minor, patch] = parts[..] else {
        return None;
    };
    Some((major, minor, patch))
}

/// A policy as ztunnel has it. Rules keep their place in the original.
struct Sent {
    policy: AuthzPolicy,
    rules: Vec<(usize, Option<Note>)>,
    /// Rules without effect, as written.
    dead: Vec<(usize, Value, Note)>,
}

impl Sent {
    fn id(&self) -> String {
        format!("{}/{}", self.policy.namespace, self.policy.name)
    }
}

#[derive(Default)]
struct Received {
    policies: Vec<Sent>,
    ignored: Vec<(String, String)>,
}

fn receive(policies: &[AuthzPolicy], target: &Peer, root: &str, reads: Reads) -> Received {
    let mut out = Received::default();
    for p in policies.iter().filter(|p| p.covers(target, root)) {
        let why = match p.action() {
            _ if p.dry_run => Some("dry-run"),
            "ALLOW" | "DENY" => None,
            other => Some(other),
        };
        if let Some(why) = why {
            let id = format!("{}/{}", p.namespace, p.name);
            out.ignored.push((id, why.to_string()));
            continue;
        }
        let deny = p.action() == "DENY";
        let (mut rules, mut kept, mut dead) = (Vec::new(), Vec::new(), Vec::new());
        for (i, rule) in objects(p.spec.get("rules")).into_iter().enumerate() {
            match read(rule, deny, reads) {
                Ok((rule, note)) => {
                    kept.push(Value::Object(rule));
                    rules.push((i + 1, note));
                }
                Err(note) => dead.push((i + 1, Value::Object(rule.clone()), note)),
            }
        }
        out.policies.push(Sent {
            policy: with_rules(p, kept),
            rules,
            dead,
        });
    }
    out
}

fn with_rules(p: &AuthzPolicy, rules: Vec<Value>) -> AuthzPolicy {
    let mut p = p.clone();
    p.spec.insert("rules".to_string(), Value::Array(rules));
    p
}

/// The part of a rule that ztunnel applies, or why it applies none of it.
fn read(
    rule: &Map<String, Value>,
    deny: bool,
    reads: Reads,
) -> Result<(Map<String, Value>, Option<Note>), Note> {
    let empty_deny = reads.empty_deny;
    let mut lost: Vec<String> = Vec::new();
    // What istiod leaves out without a word, and what depends on its version.
    let (mut silent, mut unsure) = (Vec::new(), Vec::new());
    // Clauses must all hold; any entry of one is enough for it.
    let mut out = rule.clone();
    let (mut emptied, mut never, mut wider) = (false, false, false);
    for (key, inner, http) in [
        ("from", "source", &HTTP_SOURCE[..]),
        ("to", "operation", &HTTP_OPERATION[..]),
    ] {
        let entries = objects(rule.get(key));
        if entries.is_empty() {
            continue;
        }
        let (mut left, mut empty, mut anyone) = (Vec::new(), false, false);
        for entry in entries {
            let mut fields = entry
                .get(inner)
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            let before = lost.len() + silent.len();
            // An empty list is the same as none.
            fields.retain(|k, v| {
                let used = v.as_array().is_none_or(|a| !a.is_empty());
                let http = http.contains(&k.as_str());
                if used && http {
                    lost.push(k.clone());
                }
                used && !http
            });
            let domains = |k: &&String| key == "from" && is_trust_domain(k);
            let domains: Vec<String> = fields.keys().filter(domains).cloned().collect();
            match reads.trust_domain {
                None => unsure.extend(domains),
                Some(false) => {
                    fields.retain(|k, _| !domains.contains(k));
                    silent.extend(domains);
                }
                Some(true) if domains.is_empty() => {}
                Some(true) => {
                    let unsent = unsent(&mut fields);
                    // istiod sends no empty source then, but none at all.
                    anyone |= !unsent.is_empty() && fields.is_empty();
                    lost.extend(unsent);
                }
            }
            if fields.is_empty() {
                empty = true;
            } else {
                wider |= lost.len() + silent.len() > before;
                left.push(serde_json::json!({inner: fields}));
            }
        }
        emptied |= empty && !anyone;
        if anyone || deny && empty && empty_deny == Some(true) {
            out.remove(key);
            wider = true;
        } else {
            never |= left.is_empty();
            out.insert(key.to_string(), Value::Array(left));
        }
    }
    let mut when = Vec::new();
    for condition in objects(rule.get("when")) {
        let key = condition.get("key").and_then(Value::as_str).unwrap_or("?");
        if key == TRUST_DOMAIN && reads.trust_domain != Some(false) {
            if reads.trust_domain.is_none() {
                unsure.push(key.to_string());
            }
            let (left, whole) = trust_domains(condition);
            when.extend(left.map(Value::Object));
            if !whole {
                lost.push(key.to_string());
                wider = true;
            }
            continue;
        }
        if L4_CONDITIONS.contains(&key) {
            when.push(Value::Object(condition.clone()));
        } else {
            lost.push(key.to_string());
            emptied = true;
            never |= empty_deny != Some(true);
            wider = true;
        }
    }
    if rule.contains_key("when") {
        out.insert("when".to_string(), Value::Array(when));
    }
    if deny {
        lost.append(&mut silent);
    }
    for all in [&mut lost, &mut silent, &mut unsure] {
        let mut seen = BTreeSet::new();
        all.retain(|l| seen.insert(l.clone()));
    }

    if !unsure.is_empty() && (deny || lost.is_empty()) {
        return Err(Note::Unknown(unsure));
    }
    if lost.is_empty() {
        return match silent.is_empty() {
            true => Ok((rule.clone(), None)),
            // An ALLOW without anything left matches nobody.
            false if never => Err(Note::Dropped(silent)),
            false if wider => Ok((out, Some(Note::Open(silent)))),
            false => Ok((out, Some(Note::Partial(silent)))),
        };
    }
    match empty_deny {
        _ if !deny => Err(Note::Dropped(lost)),
        None if emptied => Err(Note::Unknown(lost)),
        _ if never => Err(Note::NoEffect(lost)),
        _ if wider => Ok((out, Some(Note::Wider(lost)))),
        _ => Ok((out, Some(Note::Partial(lost)))),
    }
}

/// Who gets to the pod through its ztunnel. Callers have an identity even with
/// a PeerAuthentication of `DISABLE`: HBONE always carries one.
pub fn ztunnel(policies: &[AuthzPolicy], target: &Peer, root: &str, reads: Reads) -> Applied {
    let received = receive(policies, target, root, reads);
    let sent: Vec<&AuthzPolicy> = received.policies.iter().map(|s| &s.policy).collect();
    let report = access::callers_of(&sent, true, true);
    let noted = |mut row: Row| {
        let mut note = None;
        if let Some((id, n)) = &mut row.rule
            && let Some(sent) = received.policies.iter().find(|s| s.id() == *id)
            && let Some((original, why)) = sent.rules.get(*n - 1)
        {
            *n = *original;
            note.clone_from(why);
        }
        NotedRow { row, note }
    };
    let mut rows: Vec<NotedRow> = report.rows.into_iter().map(noted).collect();
    // What is left, for everyone no rule is about.
    let rest = rows.pop_if(|r| r.row.rule.is_none());
    for sent in &received.policies {
        for (n, rule, note) in &sent.dead {
            let alone = with_rules(&sent.policy, vec![rule.clone()]);
            let written = access::callers_of(&[&alone], true, true).rows;
            rows.extend(written.into_iter().filter_map(|mut row| {
                row.rule.as_mut()?.1 = *n;
                row.blocked = None;
                Some(NotedRow {
                    row,
                    note: Some(note.clone()),
                })
            }));
        }
    }
    let effect = |r: &NotedRow| match r.row.effect {
        Effect::Deny => 0,
        Effect::Ask => 1,
        Effect::Allow => 2,
    };
    // Stable: the ones without effect were added last.
    rows.sort_by_key(effect);
    rows.extend(rest);
    Applied {
        rows,
        allow: report.allow,
        ignored: received.ignored,
    }
}

/// Whether ztunnel lets this caller in.
pub fn ztunnel_access(
    policies: &[AuthzPolicy],
    source: &Peer,
    target: &Peer,
    root: &str,
    reads: Reads,
) -> Verdict {
    let received = receive(policies, target, root, reads);
    let sent: Vec<&AuthzPolicy> = received.policies.iter().map(|s| &s.policy).collect();
    authz::access_by(&sent, source).verdict
}

/// What ztunnel does with a connection.
pub fn ztunnel_decides(
    policies: &[AuthzPolicy],
    source: &Peer,
    target: &Peer,
    call: &Call,
    root: &str,
    reads: Reads,
) -> Decision {
    let decide = |reads: Reads| {
        let received = receive(policies, target, root, reads);
        let enforced = received.policies.iter().map(|sent| {
            let kept = objects(sent.policy.spec.get("rules"));
            Enforced {
                policy: &sent.policy,
                rules: sent.rules.iter().map(|(n, _)| *n).zip(kept).collect(),
            }
        });
        authz::decide_by(enforced, source, call)
    };
    // What is not known matters when it changes the answer.
    let either = |known: Option<bool>| known.map_or(vec![false, true], |known| vec![known]);
    let mut answers = Vec::new();
    for empty_deny in either(reads.empty_deny) {
        for trust_domain in either(reads.trust_domain) {
            let answer = decide(Reads {
                empty_deny: Some(empty_deny),
                trust_domain: Some(trust_domain),
            });
            answers.push((empty_deny, trust_domain, answer));
        }
    }
    let differ = |same: &dyn Fn(bool, bool) -> bool| {
        let mut some = answers.iter().filter(|(e, t, _)| same(*e, *t));
        let first = some.next().map(|(_, _, answer)| answer);
        some.any(|(_, _, answer)| Some(answer) != first)
    };
    let mut why = Vec::new();
    if [false, true].iter().any(|t| differ(&|_, of| of == *t)) {
        why.push(
            "the version of ztunnel, which is not known, decides what a DENY rule about \
             HTTP does"
                .to_string(),
        );
    }
    if [false, true].iter().any(|e| differ(&|of, _| of == *e)) {
        why.push(
            "the version of istiod, which is not known, decides whether ztunnel gets the \
             trust domains of a rule"
                .to_string(),
        );
    }
    match why.is_empty() {
        true => answers.swap_remove(0).2,
        false => Decision::Depends(why),
    }
}

/// What a waypoint does with a request to `service`.
pub fn waypoint_decides<'a>(
    policies: impl Iterator<Item = &'a AuthzPolicy>,
    id: &Ref,
    service: Option<&Ref>,
    source: &Peer,
    call: &Call,
    root: &str,
) -> Decision {
    let mine = policies.filter(|p| !p.dry_run && is_attached_to(p, id, service, root));
    authz::decide_by(mine.map(Enforced::whole), source, call)
}

/// The identity a waypoint calls the pods with: Istio names its service account
/// after the Gateway.
pub fn waypoint_identity(id: &Ref) -> Peer {
    Peer {
        namespace: id.0.clone(),
        service_account: id.1.clone(),
        in_mesh: true,
        ..Default::default()
    }
}

pub type Labels = BTreeMap<String, String>;

const USE_WAYPOINT: &str = "istio.io/use-waypoint";
const USE_WAYPOINT_NAMESPACE: &str = "istio.io/use-waypoint-namespace";
const INGRESS_USE_WAYPOINT: &str = "istio.io/ingress-use-waypoint";
const WAYPOINT_FOR: &str = "istio.io/waypoint-for";
const WAYPOINT_CLASS: &str = "istio-waypoint";

/// Namespaces a waypoint works for.
#[derive(Debug, Clone, PartialEq)]
pub enum From {
    Same,
    All,
    /// A label selector of Kubernetes.
    Selector(Value),
}

/// A Gateway of the Gateway API, as a waypoint.
#[derive(Debug, Clone, PartialEq)]
pub struct WaypointGateway {
    pub id: Ref,
    pub class: String,
    /// `istio.io/waypoint-for`, when it has it.
    pub traffic: Option<String>,
    pub has_address: bool,
    pub from: From,
}

impl WaypointGateway {
    pub fn from_manifest(m: &Value) -> Self {
        let meta = |key: &str| m["metadata"][key].as_str().unwrap_or("").to_string();
        let listeners = m["spec"]["listeners"].as_array();
        let tunnel = listeners
            .into_iter()
            .flatten()
            .find(|l| l["protocol"] == "HBONE" && l["port"] == 15008);
        let namespaces = tunnel.map_or(&Value::Null, |l| &l["allowedRoutes"]["namespaces"]);
        Self {
            id: (meta("namespace"), meta("name")),
            class: m["spec"]["gatewayClassName"]
                .as_str()
                .unwrap_or("")
                .to_string(),
            traffic: m["metadata"]["labels"][WAYPOINT_FOR]
                .as_str()
                .map(String::from),
            has_address: m["status"]["addresses"]
                .as_array()
                .is_some_and(|a| !a.is_empty()),
            from: match namespaces["from"].as_str() {
                Some("All") => From::All,
                Some("Selector") => From::Selector(namespaces["selector"].clone()),
                _ => From::Same,
            },
        }
    }

    fn admits(&self, ns: &str, labels: &Labels) -> bool {
        match &self.from {
            From::Same => self.id.0 == ns,
            From::All => true,
            From::Selector(selector) => selects(selector, labels),
        }
    }
}

fn selects(selector: &Value, labels: &Labels) -> bool {
    let wanted = selector["matchLabels"].as_object();
    let equal = wanted
        .into_iter()
        .flatten()
        .all(|(k, v)| labels.get(k).map(String::as_str) == v.as_str());
    equal
        && objects(selector.get("matchExpressions")).iter().all(|e| {
            let text = |key: &str| e.get(key).and_then(Value::as_str).unwrap_or("");
            let has = labels.get(text("key"));
            let listed = has.is_some_and(|v| {
                let values = e.get("values").and_then(Value::as_array);
                values.is_some_and(|all| all.iter().any(|x| x.as_str() == Some(v)))
            });
            match text("operator") {
                "In" => listed,
                "NotIn" => !listed,
                "Exists" => has.is_some(),
                "DoesNotExist" => has.is_none(),
                _ => false,
            }
        })
}

/// What was read about a pod in ambient mode, besides the policies of its
/// namespace and the root one.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Evidence {
    pub ztunnel_version: Option<String>,
    pub namespace_labels: Labels,
    /// Services that select the pod, with their labels.
    pub services: Vec<(Ref, Labels)>,
    pub gateways: Vec<WaypointGateway>,
    /// `istio.io/waypoint-for` of the GatewayClasses that have it.
    pub class_traffic: BTreeMap<String, String>,
    /// Namespaces whose Gateways could not be read.
    pub unread_gateways: BTreeSet<String>,
    /// Policies of the namespaces of the waypoints, when they are others.
    pub waypoint_policies: Vec<AuthzPolicy>,
    /// What a waypoint serves, when the pod is one.
    pub served: Vec<Served>,
    /// What could not be read.
    pub missing: Vec<String>,
}

/// A Service or a ServiceEntry whose traffic goes through a waypoint.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Served {
    /// `Service` or `ServiceEntry`, as `targetRefs` name them.
    pub kind: &'static str,
    pub id: Ref,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unusable {
    Missing,
    /// It never had a pod ready.
    NoAddress,
    /// It does not work for this namespace.
    NotAdmitted,
    /// It takes another kind of traffic.
    Traffic(String),
    /// It is not known whether it is there.
    Unread,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Choice {
    None,
    Ready(Ref),
    /// Istio goes on without it.
    Unusable(Ref, Unusable),
}

/// The waypoint an object asks for, or else its namespace.
pub fn wanted_waypoint(own: &Labels, ns: &str, ns_labels: &Labels) -> Option<Ref> {
    let labels = [own, ns_labels]
        .into_iter()
        .find(|l| l.contains_key(USE_WAYPOINT))?;
    let name = labels[USE_WAYPOINT].as_str();
    let place = labels.get(USE_WAYPOINT_NAMESPACE).map_or(ns, |n| n);
    // Reserved: it opts out.
    (name != "none").then(|| (place.to_string(), name.to_string()))
}

/// The waypoint in effect for traffic to a Service (`service`), or to the IP
/// of a pod. `own` are the labels of that object.
pub fn choose(ev: &Evidence, own: &Labels, ns: &str, service: bool) -> Choice {
    let Some(id) = wanted_waypoint(own, ns, &ev.namespace_labels) else {
        return Choice::None;
    };
    let Some(gateway) = ev.gateways.iter().find(|g| g.id == id) else {
        let why = if ev.unread_gateways.contains(&id.0) {
            Unusable::Unread
        } else {
            Unusable::Missing
        };
        return Choice::Unusable(id, why);
    };
    let traffic = gateway
        .traffic
        .as_ref()
        .or_else(|| ev.class_traffic.get(&gateway.class))
        .map_or("service", String::as_str);
    let wanted = if service { "service" } else { "workload" };
    if !gateway.has_address {
        Choice::Unusable(id, Unusable::NoAddress)
    } else if !gateway.admits(ns, &ev.namespace_labels) {
        Choice::Unusable(id, Unusable::NotAdmitted)
    } else if traffic != "all" && traffic != wanted {
        Choice::Unusable(id, Unusable::Traffic(traffic.to_string()))
    } else {
        Choice::Ready(id)
    }
}

/// Waypoints in use for the Services of the pod.
pub fn waypoints_of(ev: &Evidence, ns: &str) -> BTreeSet<Ref> {
    let chosen = ev
        .services
        .iter()
        .map(|(_, labels)| choose(ev, labels, ns, true));
    chosen
        .filter_map(|c| match c {
            Choice::Ready(id) => Some(id),
            _ => None,
        })
        .collect()
}

/// Whether ingress gateways go through the waypoint of a Service. By default
/// they call its pods themselves, as sidecars always do.
pub fn ingress_uses_waypoint(own: &Labels, ns_labels: &Labels) -> bool {
    let set = [own, ns_labels]
        .into_iter()
        .find_map(|l| l.get(INGRESS_USE_WAYPOINT));
    set.is_some_and(|v| v == "true")
}

/// How a request gets to the pod.
#[derive(Debug, Clone, PartialEq)]
pub enum Way {
    /// Sent to `service`, or to the IP of the pod.
    Waypoint {
        id: Ref,
        service: Option<Ref>,
    },
    Direct,
    /// Seen from the waypoint: to any of these.
    Serves(Vec<Served>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Section {
    pub way: Way,
    pub applied: Applied,
    /// What ztunnel answers to the waypoint itself. `None` without one.
    pub waypoint_gets_in: Option<Verdict>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct AmbientReport {
    /// Through waypoints, by Service and then by IP, and last `Direct`.
    pub sections: Vec<Section>,
    /// Someone can call the pod without going through its waypoint.
    pub bypass: bool,
    /// Services whose waypoint ingress gateways skip.
    pub ingress_skips: Vec<Ref>,
    pub unusable: Vec<(Ref, Unusable)>,
    /// `(namespace/name, why)` of attached policies that no waypoint applies.
    pub unbound: Vec<(String, String)>,
}

/// Who can call a pod in ambient mode. `policies` are those of its namespace
/// and of the root one.
/// `istiod`: its version.
pub fn report(
    policies: &[AuthzPolicy],
    pod: &Peer,
    ev: &Evidence,
    root: &str,
    istiod: Option<&str>,
) -> AmbientReport {
    let reads = Reads::by(ev.ztunnel_version.as_deref(), istiod);
    let mut out = AmbientReport::default();
    let mut services: Vec<&(Ref, Labels)> = ev.services.iter().collect();
    services.sort_by(|a, b| a.0.cmp(&b.0));
    let targets = services
        .iter()
        .map(|(id, labels)| (Some(id), labels))
        .chain([(None, &pod.labels)]);
    let mut identities = BTreeSet::new();
    for (service, labels) in targets {
        match choose(ev, labels, &pod.namespace, service.is_some()) {
            Choice::None => {}
            // A waypoint for Services is not meant for the IP: no news.
            Choice::Unusable(_, Unusable::Traffic(_)) if service.is_none() => {}
            Choice::Unusable(id, why) => {
                if !out.unusable.contains(&(id.clone(), why.clone())) {
                    out.unusable.push((id, why));
                }
            }
            Choice::Ready(id) => {
                let all = policies.iter().chain(&ev.waypoint_policies);
                let applied = waypoint(all, &id, service, root);
                if let Some(service) = service
                    && !ingress_uses_waypoint(labels, &ev.namespace_labels)
                {
                    out.ingress_skips.push(service.clone());
                }
                let itself = waypoint_identity(&id);
                let answer = ztunnel_access(policies, &itself, pod, root, reads);
                identities.insert(id.clone());
                out.sections.push(Section {
                    way: Way::Waypoint {
                        id,
                        service: service.cloned(),
                    },
                    applied,
                    waypoint_gets_in: Some(answer),
                });
            }
        }
    }
    let direct = ztunnel(policies, pod, root, reads);
    out.bypass = !identities.is_empty() && lets_others_in(&direct, &identities);
    out.sections.push(Section {
        way: Way::Direct,
        applied: direct,
        waypoint_gets_in: None,
    });
    out.unbound = unbound(policies, pod, ev);
    out
}

/// Who a waypoint lets through to each of the things it serves. The ones that
/// have the same policies are together.
pub fn waypoint_report(
    policies: &[AuthzPolicy],
    id: &Ref,
    ev: &Evidence,
    root: &str,
) -> AmbientReport {
    let all = || policies.iter().chain(&ev.waypoint_policies);
    let mut groups: BTreeMap<Vec<Ref>, Vec<Served>> = BTreeMap::new();
    for s in &ev.served {
        let own = all().filter(|p| attached(p, id, Some((s.kind, &s.id)), root));
        let own = own.map(|p| (p.namespace.clone(), p.name.clone())).collect();
        groups.entry(own).or_default().push(s.clone());
    }
    let mut groups: Vec<Vec<Served>> = groups.into_values().collect();
    // Those with something of their own first, and then the rest.
    groups.sort_by_key(|g| g.len());
    let sections = groups.into_iter().map(|group| {
        let first = &group[0];
        let applied = applied_by(all(), id, Some((first.kind, &first.id)), root);
        Section {
            applied,
            way: Way::Serves(group),
            waypoint_gets_in: None,
        }
    });
    AmbientReport {
        sections: sections.collect(),
        ..Default::default()
    }
}

/// Whether ztunnel takes callers that are none of these waypoints.
fn lets_others_in(direct: &Applied, waypoints: &BTreeSet<Ref>) -> bool {
    direct.rows.iter().any(|r| {
        // Rules that widened still hold; the others are out.
        let holds = !matches!(
            r.note,
            Some(Note::Dropped(_) | Note::NoEffect(_) | Note::Unknown(_))
        );
        let waypoint = match &r.row.caller {
            Caller::Workload { namespace, account } => {
                waypoints.contains(&(namespace.clone(), account.clone()))
            }
            _ => false,
        };
        r.row.effect == Effect::Allow && r.row.blocked.is_none() && holds && !waypoint
    })
}

/// The attributes in the rules that the latest ztunnel does not get, or does
/// not read.
pub fn unread(p: &AuthzPolicy) -> Vec<String> {
    let deny = p.action() == "DENY";
    let latest = Reads {
        empty_deny: Some(true),
        trust_domain: Some(true),
    };
    let lost = |rule| match read(rule, deny, latest) {
        Ok((_, note)) => note,
        Err(note) => Some(note),
    };
    let notes = objects(p.spec.get("rules")).into_iter().filter_map(lost);
    notes.flat_map(Note::into_attributes).collect()
}

/// Whether some rule is about trust domains.
pub fn reads_trust_domains(p: &AuthzPolicy) -> bool {
    let filled = |v: &Value| v.as_array().is_some_and(|a| !a.is_empty());
    objects(p.spec.get("rules")).into_iter().any(|rule| {
        let condition = |c: &Map<String, Value>| {
            let key = c.get("key").and_then(Value::as_str);
            key.is_some_and(is_trust_domain)
        };
        let source = |f: &Map<String, Value>| {
            let source = f.get("source").and_then(Value::as_object);
            source.is_some_and(|s| s.iter().any(|(k, v)| is_trust_domain(k) && filled(v)))
        };
        objects(rule.get("when")).into_iter().any(condition)
            || objects(rule.get("from")).into_iter().any(source)
    })
}

/// What a policy is attached to: `(kind, name)`.
fn target_refs(p: &AuthzPolicy) -> Vec<(&str, &str)> {
    let old = p.spec.get("targetRef").and_then(Value::as_object);
    let refs = objects(p.spec.get("targetRefs"));
    let refs = if refs.is_empty() {
        old.into_iter().collect()
    } else {
        refs
    };
    refs.into_iter()
        .filter_map(|r| Some((r.get("kind")?.as_str()?, r.get("name")?.as_str()?)))
        .collect()
}

/// Whether a waypoint applies a policy to what is sent to `service`, or to the
/// IP of a pod.
fn is_attached_to(p: &AuthzPolicy, id: &Ref, service: Option<&Ref>, root: &str) -> bool {
    attached(p, id, service.map(|s| ("Service", s)), root)
}

/// The same for anything a waypoint serves, by its kind.
fn attached(p: &AuthzPolicy, id: &Ref, target: Option<(&str, &Ref)>, root: &str) -> bool {
    target_refs(p).into_iter().any(|(kind, name)| match kind {
        "Gateway" => p.namespace == id.0 && name == id.1,
        "Service" | "ServiceEntry" => {
            target.is_some_and(|(k, (ns, n))| k == kind && p.namespace == *ns && name == n)
        }
        "GatewayClass" => p.namespace == root && name == WAYPOINT_CLASS,
        _ => false,
    })
}

/// Who a waypoint lets through.
fn waypoint<'a>(
    policies: impl Iterator<Item = &'a AuthzPolicy>,
    id: &Ref,
    service: Option<&Ref>,
    root: &str,
) -> Applied {
    applied_by(policies, id, service.map(|s| ("Service", s)), root)
}

fn applied_by<'a>(
    policies: impl Iterator<Item = &'a AuthzPolicy>,
    id: &Ref,
    target: Option<(&str, &Ref)>,
    root: &str,
) -> Applied {
    let (dry, mine): (Vec<_>, Vec<_>) = policies
        .filter(|p| attached(p, id, target, root))
        .partition(|p| p.dry_run);
    let report = access::callers_of(&mine, true, true);
    let audit = report.audit.into_iter().map(|id| (id, "AUDIT".to_string()));
    let dry = dry
        .iter()
        .map(|p| (format!("{}/{}", p.namespace, p.name), "dry-run".to_string()));
    Applied {
        rows: report
            .rows
            .into_iter()
            .map(|row| NotedRow { row, note: None })
            .collect(),
        allow: report.allow,
        ignored: audit.chain(dry).collect(),
    }
}

fn unbound(policies: &[AuthzPolicy], pod: &Peer, ev: &Evidence) -> Vec<(String, String)> {
    let ns = &pod.namespace;
    let mut out = Vec::new();
    for p in policies.iter().filter(|p| p.namespace == *ns) {
        for (kind, name) in target_refs(p) {
            let id = (ns.clone(), name.to_string());
            let lost = match kind {
                "Service" => ev.services.iter().any(|(service, labels)| {
                    // Of one that could not be read, nothing is known.
                    *service == id
                        && !matches!(
                            choose(ev, labels, ns, true),
                            Choice::Ready(_) | Choice::Unusable(_, Unusable::Unread)
                        )
                }),
                "Gateway" => {
                    !ev.unread_gateways.contains(ns) && !ev.gateways.iter().any(|g| g.id == id)
                }
                _ => false,
            };
            if lost {
                let why = match kind {
                    "Service" => format!("Service {name} has no waypoint in use"),
                    _ => format!("Gateway {name} does not exist"),
                };
                out.push((format!("{ns}/{}", p.name), why));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mesh::access::Blocked;
    use rstest::rstest;
    use serde_json::json;

    const ROOT: &str = "istio-system";

    fn policy(name: &str, spec: Value) -> AuthzPolicy {
        AuthzPolicy::from_manifest(
            &json!({"metadata": {"namespace": "default", "name": name}, "spec": spec}),
        )
    }

    fn peer(sa: &str) -> Peer {
        Peer {
            namespace: "default".into(),
            service_account: sa.into(),
            labels: [("app".to_string(), "reviews".to_string())].into(),
            in_mesh: true,
            trust_domain: None,
        }
    }

    /// `effect from | what | rule | blocked | note` of each row.
    fn rows(applied: &Applied) -> Vec<String> {
        let line = |r: &NotedRow| {
            let what = r.row.what.as_deref().unwrap_or("any");
            let rule = r.row.rule.as_ref().map_or(0, |(_, n)| *n);
            let mut line = format!("{:?} {} | {what} | {rule}", r.row.effect, r.row.from);
            if let Some(Blocked::By(id)) = &r.row.blocked {
                line += &format!(" | by {id}");
            }
            if let Some(note) = &r.note {
                line += &format!(" | {note:?}").replace('"', "");
            }
            line
        };
        applied.rows.iter().map(line).collect()
    }

    fn applied(specs: &[Value], empty_deny: Option<bool>) -> Vec<String> {
        let all: Vec<_> = specs
            .iter()
            .enumerate()
            .map(|(i, s)| policy(&format!("p{i}"), s.clone()))
            .collect();
        let reads = Reads {
            empty_deny,
            trust_domain: Some(true),
        };
        rows(&ztunnel(&all, &peer("reviews"), ROOT, reads))
    }

    #[rstest]
    #[case("1.29.4", Some(false))]
    #[case("1.30.10", Some(false))]
    #[case("1.31.5", Some(false))]
    #[case("1.31.6", Some(true))]
    #[case("1.31.6-distroless", Some(true))]
    #[case("1.32.1", Some(false))]
    #[case("1.32.2", Some(true))]
    #[case("1.33.0", Some(true))]
    #[case("1.33-alpha.abc", None)]
    #[case("1.33.0-beta.1", None)]
    #[case("latest", None)]
    fn the_release_decides_what_an_empty_deny_does(
        #[case] version: &str,
        #[case] expected: Option<bool>,
    ) {
        assert_eq!(empty_deny_matches(Some(version)), expected);
        assert_eq!(empty_deny_matches(None), None);
    }

    #[rstest]
    #[case("1.29.10", Some(false))]
    #[case("1.30.8", Some(false))]
    #[case("1.30.9", Some(true))]
    #[case("1.31.4", Some(false))]
    #[case("1.31.5-distroless", Some(true))]
    #[case("1.32.0", Some(false))]
    #[case("1.32.1", Some(true))]
    #[case("1.33.0", Some(true))]
    #[case("1.33.0-beta.1", None)]
    #[case("latest", None)]
    fn the_release_decides_whether_trust_domains_are_sent(
        #[case] version: &str,
        #[case] expected: Option<bool>,
    ) {
        assert_eq!(sends_trust_domains(Some(version)), expected);
        assert_eq!(sends_trust_domains(None), None);
    }

    /// What is left of one policy that is all about a trust domain.
    fn of_trust_domain(action: &str, values: &Value, reads: Reads) -> String {
        let when = json!([{"when": [{"key": "source.trustDomain", "values": values}]}]);
        let all = [policy("p", json!({"action": action, "rules": when}))];
        rows(&ztunnel(&all, &peer("reviews"), ROOT, reads))[0].clone()
    }

    #[test]
    fn trust_domains_follow_the_version_of_istiod() {
        let local = json!(["cluster.local"]);
        let by = |istiod| Reads::by(Some("1.32.2"), istiod);
        assert_eq!(
            of_trust_domain("ALLOW", &local, by(Some("1.32.2"))),
            "Allow anyone | source.trustDomain = cluster.local | 1"
        );
        assert_eq!(
            of_trust_domain("DENY", &local, by(Some("1.32.2"))),
            "Deny anyone | source.trustDomain = cluster.local | 1"
        );
        assert!(
            of_trust_domain("ALLOW", &local, by(Some("1.29.10")))
                .ends_with("Dropped([source.trustDomain])")
        );
        // istiod leaves it out, and ztunnel makes everything of nothing.
        assert_eq!(
            of_trust_domain("DENY", &local, by(Some("1.32.0"))),
            "Deny anyone | any | 1 | Wider([source.trustDomain])"
        );
        let old = Reads::by(Some("1.29.10"), Some("1.29.10"));
        assert!(of_trust_domain("DENY", &local, old).ends_with("NoEffect([source.trustDomain])"));
        for action in ["ALLOW", "DENY"] {
            assert!(
                of_trust_domain(action, &local, by(None))
                    .ends_with("Unknown([source.trustDomain])")
            );
        }
    }

    /// istiod sends them as the start of a principal.
    #[test]
    fn some_wildcards_of_trust_domains_cannot_be_sent() {
        let new = Reads::by(Some("1.32.2"), Some("1.32.2"));
        for whole in [json!(["*"]), json!(["cluster.*"])] {
            assert!(!of_trust_domain("ALLOW", &whole, new).contains("Dropped"));
        }
        let middle = json!(["*.example"]);
        assert!(of_trust_domain("ALLOW", &middle, new).ends_with("Dropped([source.trustDomain])"));
        assert_eq!(
            of_trust_domain("DENY", &middle, new),
            "Deny anyone | source.principal = * | 1 | Wider([source.trustDomain])"
        );
    }

    /// What is left of one policy with these sources.
    fn of_sources(action: &str, sources: Value, ztunnel_is: &str, istiod: Option<&str>) -> String {
        let from: Vec<Value> = sources
            .as_array()
            .unwrap()
            .iter()
            .map(|s| json!({"source": s}))
            .collect();
        let all = [policy(
            "p",
            json!({"action": action, "rules": [{"from": from}]}),
        )];
        let reads = Reads::by(Some(ztunnel_is), istiod);
        rows(&ztunnel(&all, &peer("reviews"), ROOT, reads))[0].clone()
    }

    /// An old istiod says nothing about the fields of a source, and sends the
    /// rest of it.
    #[rstest]
    #[case("ALLOW", json!([{"namespaces": ["a"], "trustDomains": ["x"]}]),
        "Allow namespace a | any | 1 | Open([trustDomains])")]
    #[case("ALLOW", json!([{"namespaces": ["a"], "notTrustDomains": ["x"]}]),
        "Allow namespace a | any | 1 | Open([notTrustDomains])")]
    #[case("ALLOW", json!([{"trustDomains": ["x"]}]),
        "Allow trust domain x | any | 1 | Dropped([trustDomains])")]
    #[case("ALLOW", json!([{"trustDomains": ["x"]}, {"namespaces": ["a"]}]),
        "Allow namespace a | any | 1 | Partial([trustDomains])")]
    #[case("ALLOW", json!([{"requestPrincipals": ["j"], "trustDomains": ["x"]}]),
        "Allow JWT j, trust domain x | any | 1 | Dropped([requestPrincipals])")]
    #[case("DENY", json!([{"namespaces": ["a"], "trustDomains": ["x"]}]),
        "Deny namespace a | any | 1 | Wider([trustDomains])")]
    #[case("DENY", json!([{"trustDomains": ["x"]}]),
        "Deny trust domain x | any | 1 | NoEffect([trustDomains])")]
    fn an_old_istiod_leaves_trust_domains_out_of_a_source(
        #[case] action: &str,
        #[case] sources: Value,
        #[case] expected: &str,
    ) {
        let left = of_sources(action, sources, "1.30.8", Some("1.30.8"));
        assert_eq!(left, expected);
    }

    #[rstest]
    #[case("ALLOW", json!([{"namespaces": ["a"], "trustDomains": ["x"]}]),
        "Allow namespace a, trust domain x | any | 1")]
    #[case("DENY", json!([{"notTrustDomains": ["x"]}]),
        "Deny anyone, except trust domain x | any | 1")]
    // One of the principals is of that trust domain.
    #[case("ALLOW", json!([{"principals": ["x/ns/a/sa/b"], "trustDomains": ["x"]}]),
        "Allow a/b, trust domain x | any | 1")]
    // They cannot be told from others.
    #[case("ALLOW", json!([{"principals": ["*/ns/a/sa/b"], "trustDomains": ["x"]}]),
        "Allow a/b, trust domain x | any | 1 | Dropped([trustDomains])")]
    #[case("DENY", json!([{"principals": ["*/ns/a/sa/b"], "trustDomains": ["x"]}]),
        "Deny a/b | any | 1 | Wider([trustDomains])")]
    #[case("ALLOW", json!([{"principals": ["y/ns/a/sa/b"], "trustDomains": ["x"]}]),
        "Allow a/b, trust domain x | any | 1 | Dropped([trustDomains])")]
    #[case("ALLOW", json!([{"trustDomains": ["*.x"]}]),
        "Allow trust domain *.x | any | 1 | Dropped([trustDomains])")]
    #[case("DENY", json!([{"trustDomains": ["*.x"]}]),
        "Deny any workload of the mesh | any | 1 | Wider([trustDomains])")]
    // Whatever ztunnel does with an empty one, istiod sends none.
    #[case("DENY", json!([{"notTrustDomains": ["*.x"]}]),
        "Deny anyone | any | 1 | Wider([notTrustDomains])")]
    #[case("DENY", json!([{"notTrustDomains": ["*.x", "y"]}]),
        "Deny anyone, except trust domain y | any | 1 | Wider([notTrustDomains])")]
    fn istiod_sends_the_trust_domains_of_a_source(
        #[case] action: &str,
        #[case] sources: Value,
        #[case] expected: &str,
    ) {
        for release in ["1.30.9", "1.32.2"] {
            let left = of_sources(action, sources.clone(), release, Some(release));
            assert_eq!(left, expected, "{release}");
        }
    }

    #[rstest]
    fn trust_domains_of_a_source_are_unknown_with_istiod(
        #[values("ALLOW", "DENY")] action: &str,
        #[values("x", "*.x")] domain: &str,
    ) {
        let source = json!([{"namespaces": ["a"], "trustDomains": [domain]}]);
        let left = of_sources(action, source, "1.32.2", None);
        assert!(left.ends_with("Unknown([trustDomains])"), "{left}");
    }

    #[rstest]
    #[case(Some("cluster.local"), "1.32.2", Decision::Allowed(Some(("default/p".into(), 1))))]
    #[case(Some("cluster.local"), "1.29.10", Decision::Denied(None))]
    fn a_trust_domain_decides_a_connection(
        #[case] domain: Option<&str>,
        #[case] version: &str,
        #[case] expected: Decision,
    ) {
        let when = json!([{"when": [{"key": "source.trustDomain", "values": ["cluster.local"]}]}]);
        let policies = [policy("p", json!({"rules": when}))];
        let call = Call {
            method: "GET",
            host: "reviews",
            path: "/",
            any_caller: false,
            port: Some(9080),
            header: &|_| None,
        };
        let from = |domain: Option<&str>| Peer {
            trust_domain: domain.map(String::from),
            ..peer("web")
        };
        let decide = |from: &Peer, v| {
            ztunnel_decides(
                &policies,
                from,
                &peer("reviews"),
                &call,
                ROOT,
                Reads::by(Some("1.32.2"), v),
            )
        };
        assert_eq!(decide(&from(domain), Some(version)), expected);
        // Another may be an alias of it, and one that is not known may be any.
        for other in [Some("other"), None] {
            let decision = decide(&from(other), Some("1.32.2"));
            assert!(matches!(decision, Decision::Depends(_)), "{decision:?}");
        }
        let unknown = decide(&from(domain), None);
        let Decision::Depends(why) = unknown else {
            panic!("{unknown:?}");
        };
        assert!(why[0].contains("version of istiod"), "{why:?}");
        // Without mTLS there is none.
        let plain = Peer {
            in_mesh: false,
            ..from(domain)
        };
        assert_eq!(decide(&plain, Some("1.32.2")), Decision::Denied(None));
    }

    #[test]
    fn http_allow_is_dropped() {
        let get = json!({"rules": [{"from": [{"source": {"namespaces": ["a"]}}],
            "to": [{"operation": {"methods": ["GET"]}}]}]});
        assert_eq!(
            applied(&[get], Some(true)),
            [
                "Allow namespace a | GET | 1 | Dropped([methods])",
                "Deny anyone | any | 0",
            ]
        );
    }

    #[test]
    fn rule_numbers_survive() {
        let two = json!({"rules": [
            {"to": [{"operation": {"paths": ["/x"]}}]},
            {"from": [{"source": {"namespaces": ["a"]}}]}]});
        assert_eq!(
            applied(&[two], Some(true)),
            [
                "Allow namespace a | any | 2",
                "Allow anyone | /x | 1 | Dropped([paths])",
                "Deny anyone else | any | 0",
            ]
        );
    }

    #[test]
    fn other_allows_still_count() {
        let dropped = json!({"rules": [{"to": [{"operation": {"methods": ["GET"]}}]}]});
        let a = json!({"rules": [{"from": [{"source": {"namespaces": ["a"]}}]}]});
        let rows = applied(&[dropped, a], Some(false));
        assert_eq!(rows[0], "Allow namespace a | any | 1");
        assert_eq!(rows[2], "Deny anyone else | any | 0");
    }

    #[rstest]
    fn mixed_deny_is_wider(#[values(Some(true), Some(false), None)] version: Option<bool>) {
        let deny = json!({"action": "DENY", "rules": [{"from": [{"source": {"namespaces": ["a"]}}],
            "to": [{"operation": {"methods": ["GET"], "ports": ["80"]}}]}]});
        assert_eq!(
            applied(&[deny], version)[0],
            "Deny namespace a | port 80 | 1 | Wider([methods])"
        );
    }

    #[test]
    fn http_only_deny_follows_the_version() {
        let deny =
            json!({"action": "DENY", "rules": [{"to": [{"operation": {"paths": ["/admin"]}}]}]});
        let allow = json!({"rules": [{"from": [{"source": {"namespaces": ["a"]}}]}]});
        let both = [deny, allow];
        assert_eq!(
            applied(&both, Some(false)),
            [
                "Deny anyone | /admin | 1 | NoEffect([paths])",
                "Allow namespace a | any | 1",
                "Deny anyone else | any | 0",
            ]
        );
        assert_eq!(
            applied(&both, Some(true)),
            [
                "Deny anyone | any | 1 | Wider([paths])",
                "Allow namespace a | any | 1 | by default/p0",
            ]
        );
        assert_eq!(
            applied(&both, None),
            [
                "Deny anyone | /admin | 1 | Unknown([paths])",
                "Allow namespace a | any | 1",
                "Deny anyone else | any | 0",
            ]
        );
    }

    #[test]
    fn one_entry_of_two_left_empty() {
        let deny = json!({"action": "DENY", "rules": [{"to": [
            {"operation": {"methods": ["GET"]}}, {"operation": {"ports": ["80"]}}]}]});
        let first = |version| applied(std::slice::from_ref(&deny), version)[0].clone();
        assert_eq!(
            first(Some(false)),
            "Deny anyone | port 80 | 1 | Partial([methods])"
        );
        assert_eq!(
            first(Some(true)),
            "Deny anyone | any | 1 | Wider([methods])"
        );
        assert!(first(None).ends_with("Unknown([methods])"));
    }

    #[test]
    fn http_when_empties_its_clause() {
        let deny = json!({"action": "DENY", "rules": [{"from": [{"source": {"namespaces": ["a"]}}],
            "when": [{"key": "request.headers[x]", "values": ["y"]},
                     {"key": "destination.port", "values": ["80"]}]}]});
        let first = |version| applied(std::slice::from_ref(&deny), version)[0].clone();
        assert!(first(Some(false)).ends_with("NoEffect([request.headers[x]])"));
        assert_eq!(
            first(Some(true)),
            "Deny namespace a | destination.port = 80 | 1 | Wider([request.headers[x]])"
        );
    }

    #[test]
    fn custom_audit_and_dry_run_are_ignored() {
        let rule = json!([{}]);
        let mut dry = policy("dry", json!({"action": "DENY", "rules": rule}));
        dry.dry_run = true;
        let all = [
            policy("ext", json!({"action": "CUSTOM", "rules": rule})),
            policy("log", json!({"action": "AUDIT", "rules": rule})),
            dry,
        ];
        let got = ztunnel(&all, &peer("reviews"), ROOT, Reads::default());
        let ignored: Vec<_> = got
            .ignored
            .iter()
            .map(|(a, b)| format!("{a} {b}"))
            .collect();
        assert_eq!(
            ignored,
            [
                "default/ext CUSTOM",
                "default/log AUDIT",
                "default/dry dry-run"
            ]
        );
        assert_eq!(rows(&got), ["Allow anyone | any | 0"]);
        // The annotation is how a policy says so.
        let manifest = json!({"metadata": {"annotations": {"istio.io/dry-run": "true"}}});
        assert!(AuthzPolicy::from_manifest(&manifest).dry_run);
    }

    #[test]
    fn attached_policies_are_not_for_ztunnel() {
        let spec = json!({"targetRefs": [{"kind": "Service", "name": "reviews"}], "action": "DENY", "rules": [{}]});
        let got = ztunnel(
            &[policy("p", spec)],
            &peer("reviews"),
            ROOT,
            Reads::default(),
        );
        assert!(got.ignored.is_empty());
        assert_eq!(rows(&got), ["Allow anyone | any | 0"]);
    }

    #[test]
    fn the_waypoint_is_a_caller_like_any_other() {
        let only = |accounts: &[&str]| {
            let names: Vec<_> = accounts
                .iter()
                .map(|a| format!("cluster.local/ns/default/sa/{a}"))
                .collect();
            let spec = json!({"rules": [{"from": [{"source": {"principals": names}}]}]});
            let from = peer("waypoint");
            ztunnel_access(
                &[policy("p", spec)],
                &from,
                &peer("reviews"),
                ROOT,
                Reads::default(),
            )
        };
        assert_eq!(only(&["productpage"]), Verdict::Denied);
        assert_eq!(only(&["productpage", "waypoint"]), Verdict::Allowed);
    }

    fn labels(pairs: &[(&str, &str)]) -> Labels {
        let owned = |(k, v): &(&str, &str)| (k.to_string(), v.to_string());
        pairs.iter().map(owned).collect()
    }

    fn id(ns: &str, name: &str) -> Ref {
        (ns.to_string(), name.to_string())
    }

    /// A waypoint with an address, as `istioctl waypoint apply` makes it.
    fn gateway(ns: &str, name: &str) -> WaypointGateway {
        WaypointGateway::from_manifest(&json!({
            "metadata": {"namespace": ns, "name": name},
            "spec": {"gatewayClassName": "istio-waypoint",
                "listeners": [{"name": "mesh", "port": 15008, "protocol": "HBONE"}]},
            "status": {"addresses": [{"value": "10.0.0.1"}]},
        }))
    }

    /// reviews in a namespace with a waypoint for Services.
    fn evidence() -> Evidence {
        Evidence {
            ztunnel_version: Some("1.29.4".into()),
            namespace_labels: labels(&[(USE_WAYPOINT, "waypoint")]),
            services: vec![(id("default", "reviews"), Labels::new())],
            gateways: vec![gateway("default", "waypoint")],
            ..Default::default()
        }
    }

    fn to(kind: &str, name: &str, rules: Value) -> Value {
        json!({"targetRefs": [{"kind": kind, "name": name}], "rules": rules})
    }

    fn only(accounts: &[&str]) -> Value {
        let name = |a: &&str| format!("cluster.local/ns/default/sa/{a}");
        let names: Vec<_> = accounts.iter().map(name).collect();
        json!({"rules": [{"from": [{"source": {"principals": names}}]}]})
    }

    #[test]
    fn labels_of_the_object_win() {
        let ns = labels(&[(USE_WAYPOINT, "shared"), (USE_WAYPOINT_NAMESPACE, "infra")]);
        let want = |own: &[(&str, &str)]| wanted_waypoint(&labels(own), "default", &ns);
        assert_eq!(want(&[]), Some(id("infra", "shared")));
        assert_eq!(want(&[(USE_WAYPOINT, "mine")]), Some(id("default", "mine")));
        assert_eq!(want(&[(USE_WAYPOINT, "none")]), None);
        assert_eq!(
            wanted_waypoint(&Labels::new(), "default", &Labels::new()),
            None
        );
    }

    #[test]
    fn waypoint_of_another_namespace() {
        let mut ev = evidence();
        ev.namespace_labels = labels(&[
            (USE_WAYPOINT, "shared"),
            (USE_WAYPOINT_NAMESPACE, "infra"),
            ("team", "a"),
        ]);
        ev.gateways = vec![gateway("infra", "shared")];
        let there = id("infra", "shared");
        let mut with = |from: From| {
            ev.gateways[0].from = from;
            choose(&ev, &Labels::new(), "default", true)
        };
        let refused = Choice::Unusable(there.clone(), Unusable::NotAdmitted);
        assert_eq!(with(From::Same), refused);
        assert_eq!(with(From::All), Choice::Ready(there.clone()));
        for (selector, expected) in [
            (json!({"matchLabels": {"team": "a"}}), true),
            (json!({"matchLabels": {"team": "b"}}), false),
            (
                json!({"matchExpressions": [{"key": "team", "operator": "In", "values": ["a", "b"]}]}),
                true,
            ),
            (
                json!({"matchExpressions": [{"key": "team", "operator": "DoesNotExist"}]}),
                false,
            ),
        ] {
            let got = with(From::Selector(selector));
            assert_eq!(got == Choice::Ready(there.clone()), expected, "{got:?}");
        }
    }

    #[rstest]
    #[case(None, None, true, false)]
    #[case(Some("workload"), None, false, true)]
    #[case(Some("all"), None, true, true)]
    #[case(Some("none"), None, false, false)]
    #[case(None, Some("all"), true, true)]
    #[case(Some("service"), Some("all"), true, false)]
    fn traffic_decides_who_it_serves(
        #[case] own: Option<&str>,
        #[case] class: Option<&str>,
        #[case] services: bool,
        #[case] pods: bool,
    ) {
        let mut ev = evidence();
        ev.gateways[0].traffic = own.map(String::from);
        ev.class_traffic
            .extend(class.map(|t| ("istio-waypoint".to_string(), t.to_string())));
        let ready = |service| {
            choose(&ev, &Labels::new(), "default", service)
                == Choice::Ready(id("default", "waypoint"))
        };
        assert_eq!((ready(true), ready(false)), (services, pods));
    }

    #[test]
    fn waypoints_that_are_not_used() {
        let mut ev = evidence();
        let why = |ev: &Evidence| report(&[], &peer("reviews"), ev, ROOT, None).unusable;
        let only = |why| vec![(id("default", "waypoint"), why)];
        assert_eq!(why(&ev), []);
        ev.gateways[0].has_address = false;
        assert_eq!(why(&ev), only(Unusable::NoAddress));
        ev.gateways.clear();
        assert_eq!(why(&ev), only(Unusable::Missing));
        // Not being able to tell is not the same as it not being there.
        ev.unread_gateways.insert("default".into());
        assert_eq!(why(&ev), only(Unusable::Unread));
        let report = report(&[], &peer("reviews"), &ev, ROOT, None);
        assert_eq!(report.sections.len(), 1);
        assert!(!report.bypass);
    }

    #[test]
    fn two_services_two_sections() {
        let mut ev = evidence();
        let other = labels(&[(USE_WAYPOINT, "canary")]);
        ev.services.push((id("default", "beta"), other));
        ev.gateways.push(gateway("default", "canary"));
        let to_canary = policy("p", to("Gateway", "canary", json!([])));
        let report = report(&[to_canary], &peer("reviews"), &ev, ROOT, None);
        let ways: Vec<_> = report.sections.iter().map(|s| s.way.clone()).collect();
        let way = |gw: &str, service: &str| Way::Waypoint {
            id: id("default", gw),
            service: Some(id("default", service)),
        };
        assert_eq!(
            ways,
            [
                way("canary", "beta"),
                way("waypoint", "reviews"),
                Way::Direct
            ]
        );
        // An ALLOW with no rule lets nobody in, at that waypoint only.
        assert_eq!(rows(&report.sections[0].applied), ["Deny anyone | any | 0"]);
        assert_eq!(
            rows(&report.sections[1].applied),
            ["Allow anyone | any | 0"]
        );
    }

    #[test]
    fn a_waypoint_applies_what_is_attached_to_it() {
        let mut ev = evidence();
        ev.gateways[0].traffic = Some("all".into());
        let get = json!([{"to": [{"operation": {"methods": ["GET"]}}]}]);
        let mut from_root = policy("class", to("GatewayClass", "istio-waypoint", get.clone()));
        // Only the root namespace may attach to the class.
        let ignored = from_root.clone();
        from_root.namespace = ROOT.into();
        let mut dry = policy("dry", to("Gateway", "waypoint", get.clone()));
        dry.dry_run = true;
        let all = [
            policy("service", to("Service", "reviews", get.clone())),
            policy("other", to("Service", "ratings", get.clone())),
            policy("selector", json!({"rules": get})),
            ignored,
            from_root,
            dry,
        ];
        let report = report(&all, &peer("reviews"), &ev, ROOT, None);
        let [by_service, by_ip, _] = &report.sections[..] else {
            panic!("{report:?}")
        };
        let ids = ["default/service", "istio-system/class"];
        assert_eq!(by_service.applied.allow, ids);
        // HTTP holds here.
        assert_eq!(
            rows(&by_service.applied),
            [
                "Allow anyone | GET | 1",
                "Allow anyone | GET | 1",
                "Deny anyone else | any | 0"
            ]
        );
        assert_eq!(
            by_service.applied.ignored,
            [("default/dry".to_string(), "dry-run".to_string())]
        );
        // Sent to the IP, policies of the Service do not count.
        assert_eq!(by_ip.applied.allow, ids[1..]);
    }

    #[test]
    fn the_waypoint_must_get_in_too() {
        let ev = evidence();
        let get = |accounts: &[&str]| {
            let report = report(
                &[policy("p", only(accounts))],
                &peer("reviews"),
                &ev,
                ROOT,
                None,
            );
            (report.sections[0].waypoint_gets_in, report.bypass)
        };
        assert_eq!(get(&["productpage"]), (Some(Verdict::Denied), true));
        assert_eq!(
            get(&["productpage", "waypoint"]),
            (Some(Verdict::Allowed), true)
        );
        assert_eq!(get(&["waypoint"]), (Some(Verdict::Allowed), false));
    }

    #[test]
    fn a_waypoint_can_be_bypassed_unless_others_are_refused() {
        let bypass = |specs: &[Value]| {
            let all: Vec<_> = specs.iter().map(|s| policy("p", s.clone())).collect();
            report(&all, &peer("reviews"), &evidence(), ROOT, None).bypass
        };
        assert!(bypass(&[]));
        // Nobody gets in, so nobody goes around it.
        assert!(!bypass(&[
            json!({"rules": [{"to": [{"operation": {"methods": ["GET"]}}]}]})
        ]));
        assert!(!bypass(&[json!({"action": "DENY", "rules": [{}]})]));
    }

    #[test]
    fn policies_that_reach_no_waypoint() {
        let all = [
            policy("a", to("Service", "reviews", json!([]))),
            policy("b", to("Gateway", "gone", json!([]))),
            policy("c", to("Service", "ratings", json!([]))),
        ];
        let mut ev = evidence();
        let names = |ev: &Evidence| {
            let found = report(&all, &peer("reviews"), ev, ROOT, None).unbound;
            found.into_iter().map(|(id, _)| id).collect::<Vec<_>>()
        };
        assert_eq!(names(&ev), ["default/b"]);
        ev.namespace_labels.clear();
        assert_eq!(names(&ev), ["default/a", "default/b"]);
        ev.unread_gateways.insert("default".into());
        assert_eq!(names(&ev), ["default/a"]);
    }

    #[rstest]
    // Dropped: the policy is left with no rule, and lets nobody in.
    #[case("ALLOW", json!([{"to": [{"operation": {"methods": ["GET"]}}]}]), "1.29.4", Decision::Denied(None))]
    #[case("DENY", json!([{"to": [{"operation": {"methods": ["GET"]}}]}]), "1.29.4", Decision::Allowed(None))]
    #[case("DENY", json!([{"to": [{"operation": {"methods": ["GET"]}}]}]), "1.33.0", Decision::Denied(Some(("default/p".into(), 1))))]
    // Rules keep the place they were written in.
    #[case("ALLOW", json!([
        {"to": [{"operation": {"methods": ["GET"]}}]},
        {"to": [{"operation": {"ports": ["9080"]}}]}
    ]), "1.29.4", Decision::Allowed(Some(("default/p".into(), 2))))]
    fn ztunnel_decides_a_connection(
        #[case] action: &str,
        #[case] rules: Value,
        #[case] version: &str,
        #[case] expected: Decision,
    ) {
        let policies = [policy("p", json!({"action": action, "rules": rules}))];
        let call = Call {
            method: "GET",
            host: "reviews",
            path: "/",
            any_caller: false,
            port: Some(9080),
            header: &|_| None,
        };
        let decide = |v| {
            let reads = Reads::by(v, v);
            ztunnel_decides(
                &policies,
                &peer("web"),
                &peer("reviews"),
                &call,
                ROOT,
                reads,
            )
        };
        assert_eq!(decide(Some(version)), expected);
        // Without the version, only what does not depend on it is told.
        match action {
            "DENY" => assert!(matches!(decide(None), Decision::Depends(_))),
            _ => assert_eq!(decide(None), expected),
        }
    }

    #[test]
    fn a_waypoint_tells_who_gets_to_what_it_serves() {
        let to = |kind: &str, name: &str| {
            json!({"action": "ALLOW", "targetRefs": [{"kind": kind, "name": name}],
                "rules": [{"from": [{"source": {"namespaces": [name]}}]}]})
        };
        let policies = [
            policy("web", to("Service", "web")),
            policy("out", to("ServiceEntry", "outside")),
            // Of another waypoint, and of ztunnel.
            policy("other", to("Gateway", "other")),
            policy("l4", json!({"rules": [{}]})),
        ];
        let served = |kind, name: &str| Served {
            kind,
            id: ("default".into(), name.into()),
        };
        let ev = Evidence {
            served: vec![
                served("Service", "a"),
                served("Service", "b"),
                served("Service", "outside"),
                served("Service", "web"),
                served("ServiceEntry", "outside"),
            ],
            ..Default::default()
        };
        let id = ("default".to_string(), "waypoint".to_string());
        let report = waypoint_report(&policies, &id, &ev, ROOT);
        let found: Vec<(usize, Vec<&str>)> = report
            .sections
            .iter()
            .map(|s| {
                let Way::Serves(all) = &s.way else { panic!() };
                (
                    all.len(),
                    s.applied.rows.iter().map(|r| r.row.from.as_str()).collect(),
                )
            })
            .collect();
        assert_eq!(found.len(), 3);
        assert_eq!((found[0].0, found[1].0), (1, 1));
        assert!(
            found
                .iter()
                .any(|(_, rows)| rows.iter().any(|r| r.contains("web")))
        );
        // The other three have no policy: everyone gets through.
        assert_eq!((found[2].0, found[2].1.len()), (3, 1), "{found:?}");
    }
}
