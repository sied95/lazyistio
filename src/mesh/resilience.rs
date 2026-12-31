//! Timeouts, retries and injected faults of a route, as Envoy applies them.

use super::envoy::RouteRow;
use serde_json::Value;
use std::time::Duration;

/// What a route does when the destination is slow or fails.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Resilience {
    /// For all the tries together. Istio sets none by default.
    pub timeout: Option<Duration>,
    pub retry: Option<Retry>,
    pub fault: Option<Fault>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Retry {
    /// Besides the first try.
    pub attempts: u32,
    pub per_try: Option<Duration>,
    /// Conditions of Envoy, such as `5xx` and `connect-failure`.
    pub on: Vec<String>,
    /// Statuses that are retried too.
    pub statuses: Vec<u64>,
}

/// Injected on purpose, before the request leaves the proxy.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Fault {
    pub delay: Option<(Duration, Percent)>,
    /// `503`, or `gRPC 14`.
    pub abort: Option<(String, Percent)>,
}

#[derive(Debug, Clone, Copy, PartialEq, PartialOrd)]
pub struct Percent(pub f64);

impl std::fmt::Display for Percent {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}%", self.0)
    }
}

/// What a request comes to when the destination takes it and never answers.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Slow {
    /// Until the caller gets a 504. `None` is for ever.
    pub wait: Option<Duration>,
    /// How many requests the destination gets for it.
    pub requests: u32,
}

/// What Istio asks for when nobody says what to retry: not being able to connect,
/// and the gRPC answers that say so. Not a slow destination, nor a 503 from it.
const DEFAULT_ON: [&str; 5] = [
    "connect-failure",
    "refused-stream",
    "unavailable",
    "cancelled",
    "retriable-status-codes",
];
const DEFAULT_ATTEMPTS: u32 = 2;

impl Resilience {
    /// Of an entry of `routes` in Envoy. `None` if it does not forward.
    pub fn of(route: &Value) -> Option<Self> {
        let action = route.get("route")?;
        Some(Self {
            timeout: duration(&action["timeout"]),
            retry: action.get("retry_policy").and_then(Retry::of),
            fault: route["typed_per_filter_config"]
                .get("envoy.filters.http.fault")
                .and_then(Fault::of),
        })
    }

    /// Nobody configured anything.
    pub fn is_default(&self) -> bool {
        self.timeout.is_none()
            && self.fault.is_none()
            && self.retry.as_ref().is_none_or(Retry::is_default)
    }

    pub fn timeout_text(&self) -> String {
        self.timeout.map_or("none".to_string(), seconds)
    }

    pub fn retries_text(&self) -> String {
        self.retry.as_ref().map_or("none".to_string(), Retry::text)
    }

    pub fn when_slow(&self) -> Slow {
        let mut slow = self.once_sent();
        // The timeout only starts after it.
        let delay = self.fault.as_ref().and_then(|f| f.delay);
        if let Some((delay, _)) = delay.filter(|(_, share)| share.0 >= 100.0) {
            slow.wait = slow.wait.map(|wait| wait + delay);
        }
        slow
    }

    fn once_sent(&self) -> Slow {
        let retry = self.retry.as_ref();
        let Some(per_try) = retry.and_then(|r| r.per_try) else {
            return Slow {
                wait: self.timeout,
                requests: 1,
            };
        };
        let tries = retry
            .filter(|r| r.after_slow())
            .map_or(1, |r| r.attempts + 1);
        let all = per_try * tries;
        match self.timeout {
            Some(timeout) if timeout < all => Slow {
                wait: Some(timeout),
                requests: timeout.as_secs_f64().div_euclid(per_try.as_secs_f64()) as u32
                    + u32::from(timeout.as_nanos() % per_try.as_nanos() != 0),
            },
            _ => Slow {
                wait: Some(all),
                requests: tries,
            },
        }
    }

    /// What is configured and does not do what it seems to.
    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(retry) = &self.retry
            && let Some(per_try) = retry.per_try
        {
            let tries = retry.attempts + 1;
            let fit = self.when_slow().requests;
            let cut = seconds(per_try);
            match self.timeout {
                Some(timeout) if timeout <= per_try => out.push(format!(
                    "the timeout of {} ends before the {cut} of a single try",
                    seconds(timeout)
                )),
                _ if !retry.after_slow() => {
                    out.push("a slow try is not retried: retryOn needs 5xx or reset".to_string())
                }
                Some(timeout) if fit < tries => out.push(format!(
                    "only {fit} of the {tries} tries fit in the timeout of {}",
                    seconds(timeout)
                )),
                _ => {}
            }
        }
        if let Some(fault) = &self.fault {
            if fault.delay.is_some() && self.timeout.is_some() {
                out.push("the injected delay does not count in the timeout".to_string());
            }
            let retried = self.retry.as_ref().is_some_and(|r| !r.is_default());
            if fault.abort.is_some() && retried {
                out.push("the injected error is not retried".to_string());
            }
        }
        out
    }
}

impl Retry {
    fn of(policy: &Value) -> Option<Self> {
        let on = policy["retry_on"].as_str().unwrap_or_default();
        let retry = Self {
            // Envoy tries once more when it is not told how many times.
            attempts: policy["num_retries"].as_u64().unwrap_or(1) as u32,
            per_try: duration(&policy["per_try_timeout"]),
            on: on
                .split(',')
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .map(String::from)
                .collect(),
            statuses: policy["retriable_status_codes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_u64)
                .collect(),
        };
        (retry.attempts > 0 && !retry.on.is_empty()).then_some(retry)
    }

    fn default_conditions(&self) -> bool {
        self.statuses.is_empty() && self.on.iter().all(|c| DEFAULT_ON.contains(&c.as_str()))
    }

    pub fn is_default(&self) -> bool {
        self.attempts == DEFAULT_ATTEMPTS && self.per_try.is_none() && self.default_conditions()
    }

    /// Whether a try that ran out of time gets another. Not by default.
    fn after_slow(&self) -> bool {
        let covers = ["5xx", "gateway-error", "reset"];
        self.on.iter().any(|c| covers.contains(&c.as_str()))
    }

    fn text(&self) -> String {
        let mut out = self.attempts.to_string();
        if let Some(per_try) = self.per_try {
            out.push_str(&format!(" × {}", seconds(per_try)));
        }
        if self.default_conditions() {
            out.push_str(", only on connection errors");
            if self.is_default() {
                out.push_str(" (default)");
            }
            return out;
        }
        let on = self.on.iter().filter(|c| *c != "retriable-status-codes");
        let on: Vec<String> = on
            .cloned()
            .chain(self.statuses.iter().map(u64::to_string))
            .collect();
        format!("{out}, on {}", on.join(", "))
    }
}

impl Fault {
    fn of(config: &Value) -> Option<Self> {
        let share = |part: &Value| Some(percent(&part["percentage"])).filter(|p| p.0 > 0.0);
        let abort = &config["abort"];
        let status = match (&abort["http_status"], &abort["grpc_status"]) {
            (Value::Number(status), _) => Some(status.to_string()),
            (_, Value::Number(status)) => Some(format!("gRPC {status}")),
            _ => None,
        };
        let delay = &config["delay"];
        let fault = Self {
            delay: duration(&delay["fixed_delay"]).zip(share(delay)),
            abort: status.zip(share(abort)),
        };
        (fault.delay.is_some() || fault.abort.is_some()).then_some(fault)
    }

    /// No request gets to the destination.
    pub fn stops_all(&self) -> Option<&str> {
        let (status, share) = self.abort.as_ref()?;
        (share.0 >= 100.0).then_some(status)
    }

    pub fn text(&self) -> String {
        let of = |share: Percent| match share.0 {
            all if all >= 100.0 => "all requests".to_string(),
            _ => format!("{share} of requests"),
        };
        let delay = self
            .delay
            .map(|(wait, share)| format!("delays {} by {}", of(share), seconds(wait)));
        let abort = self
            .abort
            .as_ref()
            .map(|(status, share)| format!("answers {status} to {}", of(*share)));
        let parts: Vec<String> = delay.into_iter().chain(abort).collect();
        parts.join(", ")
    }
}

/// Whether requests of this row can meet an injected fault.
pub fn has_fault(row: &RouteRow) -> bool {
    row.spec
        .resilience
        .as_ref()
        .is_some_and(|r| r.fault.is_some())
}

/// `0s` is how Envoy says that there is none.
fn duration(value: &Value) -> Option<Duration> {
    let number = value.as_str()?.strip_suffix('s')?.parse().ok()?;
    Duration::try_from_secs_f64(number)
        .ok()
        .filter(|d| !d.is_zero())
}

/// `1.5s`, or `250ms`.
pub fn seconds(d: Duration) -> String {
    if d < Duration::from_secs(1) {
        format!("{}ms", d.as_millis())
    } else {
        format!("{}s", d.as_secs_f64())
    }
}

fn percent(value: &Value) -> Percent {
    let numerator = value["numerator"].as_f64().unwrap_or(0.0);
    let of = match value["denominator"].as_str() {
        Some("MILLION") => 1e6,
        Some("TEN_THOUSAND") => 1e4,
        _ => 100.0,
    };
    Percent(numerator * 100.0 / of)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;
    use serde_json::json;

    const DEFAULT: &str =
        "connect-failure,refused-stream,unavailable,cancelled,retriable-status-codes";

    fn route(timeout: &str, retry: Value) -> Resilience {
        let mut action = json!({"cluster": "x", "timeout": timeout});
        if !retry.is_null() {
            action["retry_policy"] = retry;
        }
        Resilience::of(&json!({"route": action})).unwrap()
    }

    /// Measured against a destination that never answers, on Istio 1.32.
    #[rstest]
    #[case::nothing_set("0s", json!({"retry_on": DEFAULT, "num_retries": 2}), None, 1)]
    #[case::timeout("3s", json!({"retry_on": DEFAULT, "num_retries": 2}), Some(3), 1)]
    #[case::tries_by_default("0s", json!({"retry_on": DEFAULT, "num_retries": 3, "per_try_timeout": "1s"}), Some(1), 1)]
    #[case::tries("0s", json!({"retry_on": "5xx", "num_retries": 3, "per_try_timeout": "1s"}), Some(4), 4)]
    #[case::tries_that_do_not_fit("3s", json!({"retry_on": "5xx,reset", "num_retries": 3, "per_try_timeout": "2s"}), Some(3), 2)]
    #[case::one_try_takes_it_all("3s", json!({"retry_on": "5xx", "num_retries": 3}), Some(3), 1)]
    #[case::no_retries("0s", Value::Null, None, 1)]
    fn a_destination_that_does_not_answer(
        #[case] timeout: &str,
        #[case] retry: Value,
        #[case] wait: Option<u64>,
        #[case] requests: u32,
    ) {
        let wait = wait.map(Duration::from_secs);
        assert_eq!(route(timeout, retry).when_slow(), Slow { wait, requests });
    }

    #[test]
    fn as_many_tries_as_fit() {
        let retry = json!({"retry_on": "reset", "num_retries": 9, "per_try_timeout": "0.3s"});
        assert_eq!(route("0.9s", retry.clone()).when_slow().requests, 3);
        assert_eq!(route("1s", retry).when_slow().requests, 4);
    }

    #[rstest]
    #[case("0s", json!({"retry_on": DEFAULT, "num_retries": 2}), "2, only on connection errors (default)", "")]
    #[case("0s", json!({"retry_on": DEFAULT, "num_retries": 3, "per_try_timeout": "1s"}), "3 × 1s, only on connection errors", "a slow try is not retried")]
    #[case("3s", json!({"retry_on": "5xx,reset", "num_retries": 3, "per_try_timeout": "2s"}), "3 × 2s, on 5xx, reset", "only 2 of the 4 tries fit")]
    #[case("1s", json!({"retry_on": "5xx", "num_retries": 3, "per_try_timeout": "1.5s"}), "3 × 1.5s, on 5xx", "ends before the 1.5s of a single try")]
    #[case("9s", json!({"retry_on": "5xx", "num_retries": 3, "per_try_timeout": "2s"}), "3 × 2s, on 5xx", "")]
    #[case("0s", json!({"retry_on": "connect-failure,retriable-status-codes", "num_retries": 2, "retriable_status_codes": [503]}), "2, on connect-failure, 503", "")]
    #[case("0s", Value::Null, "none", "")]
    fn retries_in_words(
        #[case] timeout: &str,
        #[case] retry: Value,
        #[case] text: &str,
        #[case] warning: &str,
    ) {
        let route = route(timeout, retry);
        assert_eq!(route.retries_text(), text);
        let warnings = route.warnings();
        assert_eq!(warnings.is_empty(), warning.is_empty(), "{warnings:?}");
        assert!(warnings.concat().contains(warning), "{warnings:?}");
    }

    #[test]
    fn faults() {
        let of = |config: Value| {
            let filters = json!({"envoy.filters.http.fault": config});
            let route = json!({"route": {"timeout": "2s"}, "typed_per_filter_config": filters});
            Resilience::of(&route).unwrap()
        };
        let share = |n: u32| json!({"numerator": n, "denominator": "MILLION"});
        let both = of(json!({
            "delay": {"fixed_delay": "0.250s", "percentage": share(125_000)},
            "abort": {"http_status": 503, "percentage": share(1_000_000)},
        }));
        let fault = both.fault.as_ref().unwrap();
        assert_eq!(
            fault.text(),
            "delays 12.5% of requests by 250ms, answers 503 to all requests"
        );
        assert_eq!(fault.stops_all(), Some("503"));
        assert_eq!(
            both.warnings(),
            ["the injected delay does not count in the timeout"]
        );
        // 7s, and not 2s, for the real one.
        let all = of(json!({"delay": {"fixed_delay": "5s", "percentage": share(1_000_000)}}));
        assert_eq!(all.when_slow().wait, Some(Duration::from_secs(7)));
        let off = of(json!({"abort": {"http_status": 503, "percentage": share(0)}}));
        assert_eq!(off.fault, None);
    }

    #[test]
    fn only_routes_that_forward_have_them() {
        assert_eq!(Resilience::of(&json!({"redirect": {}})), None);
        assert!(route("0s", Value::Null).is_default());
        assert!(!route("1s", Value::Null).is_default());
    }
}
