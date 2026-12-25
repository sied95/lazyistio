//! What the codes of the Envoy access log mean (`:explain`). The texts are in
//! `src/explain/`, so they can be corrected without touching code.

use super::observability::AccessLog;
use std::sync::LazyLock;

#[derive(Debug, PartialEq)]
pub struct Topic {
    /// As it shows up in the log: `UH`, `via_upstream`.
    pub code: &'static str,
    pub name: &'static str,
    /// HTTP status that goes with it.
    pub status: &'static str,
    /// Makes sense by itself.
    pub summary: &'static str,
    pub text: Vec<&'static str>,
    pub causes: Vec<&'static str>,
    pub check: Vec<&'static str>,
    /// Codes of other entries.
    pub see: Vec<&'static str>,
}

/// Every entry, the most common first.
pub static TOPICS: LazyLock<Vec<Topic>> =
    LazyLock::new(|| parse(include_str!("../explain/envoy-codes.md")));

fn parse(text: &'static str) -> Vec<Topic> {
    text.split("\n# ").skip(1).filter_map(topic).collect()
}

fn topic(entry: &'static str) -> Option<Topic> {
    let mut lines = entry.lines().map(str::trim).filter(|l| !l.is_empty());
    let mut title = lines.next()?.split('|').map(str::trim);
    let mut out = Topic {
        code: title.next()?,
        name: title.next()?,
        status: title.next()?,
        summary: lines.next()?,
        text: Vec::new(),
        causes: Vec::new(),
        check: Vec::new(),
        see: Vec::new(),
    };
    let mut section = "";
    for line in lines {
        if let Some(name) = line.strip_prefix("## ") {
            section = name;
        } else if let Some(codes) = line.strip_prefix("See:") {
            out.see = codes.split(',').map(str::trim).collect();
        } else {
            let item = line.strip_prefix("- ").unwrap_or(line);
            match section {
                "Common causes" => out.causes.push(item),
                "Check" => out.check.push(item),
                _ => out.text.push(item),
            }
        }
    }
    Some(out)
}

/// The entry of a code, in any case, or of its long name in Envoy
/// (`NoHealthyUpstream`).
pub fn find(code: &str) -> Option<&'static Topic> {
    let named = |t: &&Topic| t.name.replace(' ', "").eq_ignore_ascii_case(code);
    let mut all = TOPICS.iter();
    all.find(|t| t.code.eq_ignore_ascii_case(code))
        .or_else(|| TOPICS.iter().find(named))
}

/// A response flag in one sentence.
pub fn summary(flag: &str) -> &'static str {
    find(flag).map_or("Unknown response flag.", |t| t.summary)
}

/// What there is to say about a request of the log, the cause first.
pub fn topics(e: &AccessLog) -> Vec<&'static Topic> {
    let mut codes: Vec<&str> = Vec::new();
    // Not flags, but they tell more than the flag they come with.
    for detail in [
        "rbac_access_denied",
        "filter_chain_not_found",
        "direct_response",
    ] {
        if e.details.contains(detail) {
            codes.push(detail);
        }
    }
    if e.cluster == "BlackHoleCluster" {
        codes.push(&e.cluster);
    }
    // Retries running out is never the cause.
    let (last, flags): (Vec<&str>, Vec<&str>) = e.flags.split(',').partition(|f| *f == "URX");
    codes.extend(flags.into_iter().chain(last));
    if e.details == "via_upstream" {
        codes.push(&e.details);
    }
    if e.cluster == "PassthroughCluster" {
        codes.push(&e.cluster);
    }
    codes.into_iter().filter_map(find).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;
    use std::collections::HashSet;

    /// Response flags of Envoy 1.37 (`stream_info/utility.h`).
    const FLAGS: [&str; 30] = [
        "DC", "LH", "UH", "UT", "LR", "UR", "UF", "UC", "UO", "URX", "NR", "DI", "FI", "RL",
        "UAEX", "RLSE", "SI", "IH", "DPE", "UMSDR", "RFCF", "NFCF", "DT", "UPE", "NC", "OM", "DF",
        "DO", "DR", "UDO",
    ];

    #[test]
    fn every_flag_of_envoy_has_an_entry() {
        for flag in FLAGS {
            assert_eq!(find(flag).map(|t| t.code), Some(flag));
        }
        let codes: HashSet<_> = TOPICS.iter().map(|t| t.code).collect();
        assert_eq!(codes.len(), TOPICS.len(), "repeated code");
        assert_eq!(TOPICS.len(), FLAGS.len() + 6);
    }

    #[test]
    fn entries_are_complete_and_point_to_each_other() {
        for t in TOPICS.iter() {
            assert!(
                t.summary.ends_with('.') && t.summary.len() < 80,
                "{}: {}",
                t.code,
                t.summary
            );
            assert!(!t.name.is_empty() && !t.status.is_empty(), "{}", t.code);
            assert!(!t.see.is_empty(), "{}", t.code);
            for code in &t.see {
                assert!(
                    *code != t.code && TOPICS.iter().any(|o| o.code == *code),
                    "{} -> {code}",
                    t.code
                );
            }
        }
    }

    #[rstest]
    #[case("uh", Some("UH"))]
    #[case("NoHealthyUpstream", Some("UH"))]
    #[case("VIA_UPSTREAM", Some("via_upstream"))]
    // Not flags of Envoy.
    #[case("DE", None)]
    #[case("", None)]
    fn finds(#[case] typed: &str, #[case] code: Option<&str>) {
        assert_eq!(find(typed).map(|t| t.code), code);
    }

    #[rstest]
    #[case("UH", "no_healthy_upstream", "outbound|80||a.b", &["UH"])]
    #[case("URX,UF", "upstream_reset", "outbound|80||a.b", &["UF", "URX"])]
    #[case("", "via_upstream", "outbound|80||a.b", &["via_upstream"])]
    #[case("", "via_upstream", "PassthroughCluster", &["via_upstream", "PassthroughCluster"])]
    #[case("", "rbac_access_denied_matched_policy[none]", "", &["rbac_access_denied"])]
    #[case("NR", "filter_chain_not_found", "", &["filter_chain_not_found", "NR"])]
    #[case("UH", "", "BlackHoleCluster", &["BlackHoleCluster", "UH"])]
    #[case("", "", "", &[])]
    fn the_cause_comes_first(
        #[case] flags: &str,
        #[case] details: &str,
        #[case] cluster: &str,
        #[case] codes: &[&str],
    ) {
        let e = AccessLog {
            flags: flags.into(),
            details: details.into(),
            cluster: cluster.into(),
            ..Default::default()
        };
        assert_eq!(topics(&e).iter().map(|t| t.code).collect::<Vec<_>>(), codes);
    }
}
