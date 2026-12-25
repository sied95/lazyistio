//! Output of `istioctl proxy-status` (pure).

#[derive(Debug, Clone, PartialEq)]
pub enum SyncStatus {
    Synced,
    /// The first resource that is stale.
    Stale(String),
    /// Nothing is stale, but something was never sent.
    NotSent,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProxyStatus {
    pub pod: String,
    pub status: SyncStatus,
}

/// Columns are two or more spaces apart; values such as `SYNCED (24m)` have
/// single ones.
fn split_columns(line: &str) -> Vec<&str> {
    line.split("  ")
        .map(str::trim)
        .filter(|column| !column.is_empty())
        .collect()
}

/// Reads the table of `istioctl proxy-status -v 1`: NAME, CLUSTER, CDS, ECDS, EDS,
/// LDS, RDS, ISTIOD, VERSION. `STALE` wins over `NOT_SENT`; anything else counts as
/// in sync.
pub fn parse_proxy_status_table(table: &str) -> Result<Vec<ProxyStatus>, String> {
    let mut out = Vec::new();
    let mut lines = table.lines();
    lines.next();
    for line in lines {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let cols = split_columns(line);
        if cols.is_empty() {
            return Err("malformed proxy-status row".to_string());
        }
        let pod = cols[0].to_string();
        let mut first_stale: Option<String> = None;
        let mut not_sent = false;
        const RESOURCES: [&str; 5] = ["CDS", "ECDS", "EDS", "LDS", "RDS"];
        for (resource, col) in RESOURCES.iter().zip(cols.iter().skip(2)) {
            let v = col.to_ascii_uppercase();
            if v.starts_with("STALE") {
                if first_stale.is_none() {
                    first_stale = Some(resource.to_string());
                }
            } else if v.starts_with("NOT_SENT") {
                not_sent = true;
            }
        }
        let status = match first_stale {
            Some(r) => SyncStatus::Stale(r),
            None if not_sent => SyncStatus::NotSent,
            None => SyncStatus::Synced,
        };
        out.push(ProxyStatus { pod, status });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: &str = "\
NAME                                       CLUSTER     CDS            ECDS     EDS            LDS            RDS            ISTIOD                    VERSION
productpage-v1-5d9d7d6c86-x5vm6.default    Kubernetes  SYNCED (23m)   IGNORED  SYNCED (23m)   SYNCED (23m)   SYNCED (23m)   istiod-5bdb4bbcc7-f2dqx  1.29.2
reviews-v2-57bbcdf465-2bzq6.default        Kubernetes  STALE (30s)    IGNORED  SYNCED (30s)   SYNCED (30s)   SYNCED (30s)   istiod-5bdb4bbcc7-f2dqx  1.29.2
ratings-v1-554f9d5d57-wnlqg.default        Kubernetes  NOT_SENT       IGNORED  NOT_SENT       SYNCED (26m)   SYNCED (26m)   istiod-5bdb4bbcc7-f2dqx  1.29.2
";

    #[test]
    fn parses_proxy_status_table() {
        let parsed = parse_proxy_status_table(TABLE).unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].pod, "productpage-v1-5d9d7d6c86-x5vm6.default");
        assert_eq!(parsed[0].status, SyncStatus::Synced);
        assert_eq!(parsed[1].status, SyncStatus::Stale("CDS".to_string()));
        assert_eq!(parsed[2].status, SyncStatus::NotSent);
    }

    #[test]
    fn stale_wins_over_not_sent() {
        let table = "NAME  CLUSTER  CDS  ECDS  EDS  LDS  RDS\na.shop  Kubernetes  NOT_SENT  NA  SYNCED  STALE (1m)  SYNCED\n";
        let parsed = parse_proxy_status_table(table).unwrap();
        assert_eq!(parsed[0].status, SyncStatus::Stale("LDS".to_string()));
    }
}
