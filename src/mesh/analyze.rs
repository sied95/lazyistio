//! Output of `istioctl analyze` (pure).

use serde_json::Value;

/// Declared from the most to the least severe: sorting relies on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Error,
    Warning,
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalyzeMessage {
    pub code: String,
    pub severity: Severity,
    pub message: String,
    pub resource: Option<String>,
}

impl AnalyzeMessage {
    /// `(kind, namespace, name)` of the resource, when that is what it is:
    /// istioctl writes `VirtualService default/reviews`.
    pub fn about(&self) -> Option<(&str, &str, &str)> {
        let mut words = self.resource.as_deref()?.split_whitespace();
        let kind = words.next()?;
        let (ns, name) = words.next()?.split_once('/')?;
        Some((kind, ns, name))
    }

    fn severity_key(&self) -> (Severity, &str) {
        (self.severity, self.code.as_str())
    }
}

/// Accepts a flat array of messages, or the `{"messages": [...]}` wrapper that
/// istioctl writes.
pub fn parse_analyze(json: &str) -> Result<Vec<AnalyzeMessage>, String> {
    let parsed: Value =
        serde_json::from_str(json).map_err(|e| format!("invalid analyze JSON: {e}"))?;

    let top: Vec<&Value> = match &parsed {
        Value::Array(items) => items.iter().collect(),
        Value::Object(map) if map.contains_key("messages") => vec![&parsed],
        _ => return Err("analyze output must be a JSON array of messages".to_string()),
    };

    let mut out = Vec::new();
    for item in top {
        flatten_one(item, &mut out)?;
    }
    Ok(out)
}

fn flatten_one(v: &Value, out: &mut Vec<AnalyzeMessage>) -> Result<(), String> {
    if let Some(obj) = v.as_object()
        && !obj.contains_key("code")
        && let Some(Value::Array(msgs)) = obj.get("messages")
    {
        for m in msgs {
            out.push(parse_message(m)?);
        }
        return Ok(());
    }
    out.push(parse_message(v)?);
    Ok(())
}

fn parse_message(v: &Value) -> Result<AnalyzeMessage, String> {
    let obj = v
        .as_object()
        .ok_or_else(|| "analyze message must be a JSON object".to_string())?;

    let code = obj
        .get("code")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "analyze message missing \"code\"".to_string())?
        .to_string();

    let message = obj
        .get("message")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("analyze message {code} missing \"message\""))?
        .to_string();

    let level = obj
        .get("level")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("analyze message {code} missing \"level\""))?;
    let severity = match level {
        "Error" => Severity::Error,
        "Warning" => Severity::Warning,
        "Info" => Severity::Info,
        other => {
            return Err(format!(
                "analyze message {code} has unknown level {other:?}"
            ));
        }
    };

    let resource = ["resource", "resourceName", "origin", "key"]
        .iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str))
        .map(str::to_string);

    Ok(AnalyzeMessage {
        code,
        severity,
        message,
        resource,
    })
}

/// Most severe first, keeping the original order within a severity.
pub fn sort_by_severity(messages: &mut [AnalyzeMessage]) {
    messages.sort_by(|a, b| a.severity_key().cmp(&b.severity_key()));
}

const UNKNOWN_CODE: &str =
    "Unknown Istio analysis code; see https://istio.io/latest/docs/reference/config/analysis/";

/// Case-insensitive. Unknown codes get a link to the documentation.
pub fn explain_code(code: &str) -> &'static str {
    match code.trim().to_ascii_uppercase().as_str() {
        "IST0001" => {
            "There was an internal error in the toolchain; almost always a bug in the implementation."
        }
        "IST0002" => "A feature the configuration depends on is deprecated.",
        "IST0101" => "A resource being referenced does not exist (missing reference).",
        "IST0102" => {
            "The namespace is not enabled for Istio injection; label it istio-injection=enabled or disable it explicitly."
        }
        "IST0103" => "A pod is missing the Istio proxy; restart or redeploy the workload.",
        "IST0106" => "The resource has a schema validation error.",
        "IST0107" => "An Istio annotation is applied to the wrong kind of resource.",
        "IST0108" => "An Istio annotation is not recognized for any kind of resource.",
        "IST0109" => "Conflicting hosts on VirtualServices associated with the mesh gateway.",
        "IST0110" => "A Sidecar resource selects the same workloads as another Sidecar resource.",
        "IST0111" => "More than one Sidecar in a namespace has no workload selector.",
        "IST0112" => {
            "A VirtualService routes to a multi-port service without specifying which port to use."
        }
        "IST0116" => {
            "A deployment's pods are associated with multiple services using the same port but different protocols."
        }
        "IST0118" => {
            "Port name does not follow Istio's naming convention (bad port name); protocol detection is applied to the port."
        }
        "IST0123" => "The namespace has more than one type of injection label.",
        "IST0125" => "An Istio annotation is not valid.",
        "IST0126" => "A service registry in Mesh Networks is unknown.",
        "IST0127" => "No workloads match the resource's labels.",
        "IST0128" => {
            "No caCertificates set in DestinationRule: no verification of the server certificate."
        }
        "IST0129" => {
            "No caCertificates set in DestinationRule for a given port: no server certificate verification."
        }
        "IST0130" => {
            "A VirtualService rule will never be used because a previous rule uses the same match."
        }
        "IST0131" => "A VirtualService rule match duplicates a match in a previous rule.",
        "IST0132" => "Host defined in VirtualService not found in Gateway.",
        "IST0133" => "The resource has a schema validation warning.",
        "IST0134" => {
            "Virtual IP addresses are required for ports serving TCP (or unset) protocol when PILOT_ENABLE_IP_AUTOALLOCATE is not set."
        }
        "IST0135" => "The resource uses a deprecated Istio annotation.",
        "IST0136" => "An Istio annotation may not be suitable for production.",
        "IST0137" => {
            "Two services selecting the same workload with the same targetPort must refer to the same port."
        }
        "IST0138" => {
            "Duplicate certificate in multiple gateways may cause 404s if clients reuse HTTP2 connections."
        }
        "IST0139" => {
            "Webhook is invalid or references a control plane service that does not exist."
        }
        "IST0140" => "Route rules have no effect on ingress gateway requests.",
        "IST0141" => "Required permissions to install Istio are missing.",
        "IST0142" => "The Kubernetes version is not supported.",
        "IST0143" => "A port exposed in a Service is bound to a localhost address.",
        "IST0144" => "Application pods should not run as user ID (UID) 1337.",
        "IST0145" => {
            "Gateways should not have the same selector, port and matched hosts of a server."
        }
        "IST0146" => "Deployments with `image: auto` should be targeted for injection.",
        "IST0147" => "Pods with `image: auto` should be targeted for injection.",
        "IST0148" => {
            "User namespace should be injectable if Istio is installed with enableNamespacesByDefault."
        }
        "IST0149" => "VirtualService uses JWT claim based routing without request authentication.",
        "IST0150" => {
            "ExternalName service port name may prevent TCP named ports and unmatched traffic from being forwarded correctly."
        }
        "IST0151" => {
            "EnvoyFilter has no priority but a relative patch operation set; it may not be applied."
        }
        "IST0152" => "The REPLACE operation is only valid for HTTP_FILTER and NETWORK_FILTER.",
        "IST0153" => {
            "The ADD operation is ignored when applyTo is ROUTE_CONFIGURATION or HTTP_ROUTE."
        }
        "IST0154" => {
            "The REMOVE operation is ignored when applyTo is ROUTE_CONFIGURATION or HTTP_ROUTE."
        }
        "IST0155" => {
            "EnvoyFilter has no priority, a relative patch operation and proxyVersion set; it may not be applied during an upgrade."
        }
        "IST0156" => "The Gateway API CRD version is not supported.",
        "IST0157" => "A Telemetry with empty providers will be ignored.",
        "IST0158" => {
            "The Istio proxy image of the pods does not match the image defined in the injection configuration."
        }
        "IST0159" => {
            "A Telemetry resource selects the same workloads as another Telemetry resource."
        }
        "IST0160" => "More than one Telemetry resource in a namespace has no workload selector.",
        "IST0161" => "The credential provided for the Gateway resource is invalid.",
        "IST0162" => "Gateway port not exposed by service.",
        "IST0163" => "Address for the ingress gateway on the external control plane is not valid.",
        "IST0164" => {
            "Address for the ingress gateway on the external control plane is an IP, not a hostname."
        }
        "IST0165" => "VirtualServices should not reference internal Gateways.",
        "IST0166" => "Selector has no effect when applied to Kubernetes Gateways.",
        "IST0167" => "The policy applied has no impact.",
        "IST0168" => "Cannot automatically detect whether a change is fully compatible or not.",
        "IST0169" => "The provided configuration object may be incompatible due to an upgrade.",
        "IST0170" => {
            "Services in different clusters under a multi-cluster deployment are inconsistent."
        }
        "IST0171" => "A condition with a negative status is present.",
        "IST0172" => "The Gateway API CRD version will not be supported in the future.",
        "IST0173" => "Subsets defined in the destination rule do not select any pods.",
        "IST0174" => "Host defined in destination rule does not match any services in the mesh.",
        "IST0175" => {
            "RequestAuthentication resources exist but BLOCKED_CIDRS_IN_JWKS_URIS is not configured on istiod."
        }
        "IST0176" => {
            "A Gateway API CRD is installed below the minimum required version; resources of this kind will not be processed."
        }
        "IST0177" => {
            "Multiple ServiceEntries define the same host and port with conflicting protocols."
        }
        "IST0178" => {
            "EnvoyFilters with route-dependent filters may cause the routing cache to be cleared after the filter runs."
        }
        _ => UNKNOWN_CODE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"[
        {
            "code": "IST0101",
            "level": "Error",
            "message": "Referenced selector not found: \"ns/unknown-gateway\"",
            "resource": "VirtualService/bookinfo/reviews"
        },
        {
            "code": "IST0102",
            "level": "Warning",
            "message": "The namespace is not enabled for Istio injection. Run 'kubectl label namespace default istio-injection=enabled' to enable it.",
            "resourceName": "Namespace/default"
        },
        {
            "code": "IST0103",
            "level": "Info",
            "message": "The pod is missing the Istio proxy.",
            "origin": "Pod/default/reviews-v1-abc"
        },
        {
            "code": "IST0103",
            "level": "Warning",
            "message": "The pod is missing the Istio proxy."
        }
    ]"#;

    #[test]
    fn parse_mixed_severities() {
        let msgs = parse_analyze(SAMPLE).expect("valid sample must parse");
        assert_eq!(msgs.len(), 4);

        assert_eq!(msgs[0].code, "IST0101");
        assert_eq!(msgs[0].severity, Severity::Error);
        assert_eq!(
            msgs[0].resource.as_deref(),
            Some("VirtualService/bookinfo/reviews")
        );

        assert_eq!(msgs[1].code, "IST0102");
        assert_eq!(msgs[1].severity, Severity::Warning);
        assert_eq!(msgs[1].resource.as_deref(), Some("Namespace/default"));

        assert_eq!(msgs[2].severity, Severity::Info);
        assert_eq!(
            msgs[2].resource.as_deref(),
            Some("Pod/default/reviews-v1-abc")
        );

        assert_eq!(msgs[3].severity, Severity::Warning);
        assert_eq!(msgs[3].resource, None);
    }

    #[test]
    fn parse_real_istioctl_wrapper_shape() {
        // `istioctl analyze -o json` actually emits [{istioNamespace, messages:[...]}].
        let wrapped = r#"[
            {
                "istioNamespace": "istio-system",
                "messages": [
                    {
                        "code": "IST0101",
                        "documentationUrl": "https://istio.io/latest/docs/reference/config/analysis/ist0101/",
                        "level": "Error",
                        "message": "Referenced selector not found",
                        "origin": "VirtualService/bookinfo/reviews"
                    },
                    {
                        "code": "IST0118",
                        "level": "Info",
                        "message": "Port name is not under naming convention."
                    }
                ]
            }
        ]"#;
        let msgs = parse_analyze(wrapped).expect("wrapper shape must parse");
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].code, "IST0101");
        assert_eq!(msgs[0].severity, Severity::Error);
        assert_eq!(
            msgs[0].resource.as_deref(),
            Some("VirtualService/bookinfo/reviews")
        );
        assert_eq!(msgs[1].code, "IST0118");
        assert_eq!(msgs[1].severity, Severity::Info);
    }

    #[test]
    fn parse_single_wrapper_object() {
        let single = r#"{
            "istioNamespace": "istio-system",
            "messages": [
                {"code": "IST0102", "level": "Warning", "message": "namespace not injected"}
            ]
        }"#;
        let msgs = parse_analyze(single).expect("single wrapper object must parse");
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].code, "IST0102");
    }

    #[test]
    fn parse_empty_array_ok() {
        assert_eq!(parse_analyze("[]").unwrap(), Vec::new());
    }

    #[test]
    fn parse_invalid_json_errors() {
        assert!(parse_analyze("not json").is_err());
        assert!(parse_analyze("").is_err());
    }

    #[test]
    fn parse_non_array_errors() {
        assert!(parse_analyze("{\"foo\": 1}").is_err());
        assert!(parse_analyze("\"string\"").is_err());
        assert!(parse_analyze("42").is_err());
    }

    #[test]
    fn parse_missing_or_bad_fields_errors() {
        assert!(parse_analyze(r#"[{"level": "Error", "message": "x"}]"#).is_err());
        assert!(parse_analyze(r#"[{"code": "", "level": "Error", "message": "x"}]"#).is_err());
        assert!(parse_analyze(r#"[{"code": "IST0101", "message": "x"}]"#).is_err());
        assert!(parse_analyze(r#"[{"code": "IST0101", "level": "Error"}]"#).is_err());
        assert!(
            parse_analyze(r#"[{"code": "IST0101", "level": "Fatal", "message": "x"}]"#).is_err()
        );
        assert!(parse_analyze(r#"[1, 2]"#).is_err());
    }

    #[test]
    fn severity_ordering_error_before_warning_before_info() {
        assert!(Severity::Error < Severity::Warning);
        assert!(Severity::Warning < Severity::Info);
        assert!(Severity::Error < Severity::Info);

        let mut msgs = parse_analyze(SAMPLE).unwrap();
        sort_by_severity(&mut msgs);
        let sev: Vec<Severity> = msgs.iter().map(|m| m.severity).collect();
        assert_eq!(
            sev,
            vec![
                Severity::Error,
                Severity::Warning,
                Severity::Warning,
                Severity::Info
            ],
            "most severe (Error) must come first"
        );
        assert_eq!(msgs[1].code, "IST0102");
        assert_eq!(msgs[2].code, "IST0103");
    }

    #[test]
    fn explain_known_codes() {
        for code in ["IST0101", "IST0102", "IST0118"] {
            let expl = explain_code(code);
            assert_ne!(expl, UNKNOWN_CODE, "{code} must be known");
            assert!(!expl.is_empty());
        }
        assert!(explain_code("IST0101").contains("does not exist"));
        assert!(explain_code("IST0102").contains("injection"));
        assert!(explain_code("IST0118").contains("port"));
        assert_ne!(explain_code("IST0101"), explain_code("IST0102"));
    }

    #[test]
    fn explain_is_case_insensitive() {
        assert_eq!(explain_code("ist0102"), explain_code("IST0102"));
        assert_eq!(explain_code("  ist0118  "), explain_code("IST0118"));
    }

    #[test]
    fn explain_unknown_falls_back() {
        assert_eq!(explain_code("IST9999"), UNKNOWN_CODE);
        assert_eq!(explain_code("banana"), UNKNOWN_CODE);
        assert_eq!(explain_code(""), UNKNOWN_CODE);
    }
}
