//! Gathers what [`crate::mesh::diagnose`] needs to explain a request.

use super::pods::fetch_pod_facts;
use super::proxy::{fetch_config_dump, fetch_recent_logs};
use super::resources::{fetch_dynamic_crd_objects, get_networking, to_map};
use crate::mesh::diagnose::{self, Evidence};
use crate::mesh::observability::{self, AccessLog};
use k8s_openapi::api::core::v1::Service;
use kube::Client;
use kube::api::Api;
use std::time::Duration;

/// Read everything [`diagnose::diagnose`] needs to explain one access-log
/// entry of a pod. Lookups are independent: one that fails is recorded in the
/// evidence and the others still count.
pub async fn gather_evidence(
    client: Client,
    namespace: String,
    pod: String,
    entry: AccessLog,
    root_namespace: String,
) -> Evidence {
    let mut ev = Evidence::default();
    if diagnose::is_inbound(&entry) {
        return ev;
    }
    let dump = fetch_config_dump(client.clone(), &namespace, &pod);
    let dump = match tokio::time::timeout(Duration::from_secs(20), dump).await {
        Ok(result) => result.map_err(|e| format!("{e:#}")),
        Err(_) => Err("Envoy did not respond within 20s".to_string()),
    };
    // Without the config, the cluster in the log still says where it went.
    let subject = match &dump {
        Ok(dump) => diagnose::resolve(dump, &entry),
        Err(_) => diagnose::Subject {
            cluster: Some(entry.cluster.clone()).filter(|c| !c.is_empty()),
            ..Default::default()
        },
    };
    ev.subject = Some(dump.map(|_| subject.clone()));

    if let Some((ns, name)) = subject.virtual_service() {
        ev.virtual_service = Some(
            get_networking(
                client.clone(),
                &ns,
                "VirtualService",
                "virtualservices",
                &name,
            )
            .await,
        );
    }
    let Some((ns, service)) = subject.service() else {
        return ev;
    };
    let rule = subject
        .dest
        .as_ref()
        .and_then(|d| d.destination_rule.clone());
    let (selector, rule, pods) = tokio::join!(
        fetch_selector(client.clone(), &ns, &service),
        find_rule(
            client.clone(),
            rule,
            [&namespace, &ns, &root_namespace],
            &service
        ),
        fetch_pod_facts(client.clone(), &ns),
    );
    if diagnose::needs_upstream_log(&entry)
        && let Ok(pods) = &pods
    {
        let ip = entry
            .upstream_host
            .rsplit_once(':')
            .map_or("", |(ip, _)| ip);
        if let Some(target) = pods.iter().find(|p| p.ip == ip) {
            // The same request carries the same id on both sides.
            let found = fetch_recent_logs(client, &ns, &target.name, 2000).await;
            ev.upstream_log = Some(match found {
                Ok(logs) => Ok(logs
                    .lines()
                    .rev()
                    .filter_map(observability::parse_access_log)
                    .find(|l| {
                        l.request_id == entry.request_id && diagnose::is_inbound_or_denied(l)
                    })),
                Err(e) => Err(format!("{e:#}")),
            });
        }
    }
    ev.service_selector = Some(selector);
    ev.destination_rule = Some(rule);
    ev.pods = Some(pods);
    ev
}

/// The DestinationRule Envoy says it applied, or else the one for the host.
pub(super) async fn find_rule(
    client: Client,
    applied: Option<(String, String)>,
    // Istio looks in the caller's namespace, the service's, then the root's.
    [home, namespace, root]: [&str; 3],
    service: &str,
) -> diagnose::Lookup<serde_json::Value> {
    const KIND: &str = "DestinationRule";
    const PLURAL: &str = "destinationrules";
    if let Some((ns, name)) = applied {
        return get_networking(client, &ns, KIND, PLURAL, &name).await;
    }
    let mut places = vec![home, namespace, root];
    places.dedup();
    for ns in places {
        let rules =
            fetch_dynamic_crd_objects(client.clone(), ns, "networking.istio.io", KIND, PLURAL)
                .await
                .map_err(|e| format!("{e:#}"))?;
        if let Some(rule) = diagnose::rule_for_service(&rules, namespace, service) {
            return Ok(Some(rule.clone()));
        }
    }
    Ok(None)
}

pub(super) async fn fetch_selector(
    client: Client,
    namespace: &str,
    name: &str,
) -> diagnose::Lookup<serde_json::Map<String, serde_json::Value>> {
    let api: Api<Service> = Api::namespaced(client, namespace);
    match api.get_opt(name).await {
        Ok(service) => Ok(service.map(|s| to_map(s.spec.and_then(|s| s.selector)))),
        Err(e) => Err(format!("Service {namespace}/{name}: {e}")),
    }
}
