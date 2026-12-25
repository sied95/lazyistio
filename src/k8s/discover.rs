//! How the mesh of this cluster is set up.

use super::connect::{is_unreachable, problem};
use super::namespaces::{LABEL_INJECTION, LABEL_REV, NamespaceLabels, list_namespaces};
use crate::config::{Custom, Detected, Finding, ISTIO_SYSTEM, Setting};
use anyhow::Result;
use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::core::v1::ConfigMap;
use kube::Client;
use kube::api::{Api, ListParams};

/// Ask the cluster how its mesh is set up. Fails only when it does not answer:
/// what could not be read says so. Custom values narrow where to look.
///
/// The namespaces it had to list come along, to save listing them again.
pub async fn discover(
    client: Client,
    custom: &Custom,
) -> Result<(Detected, Option<Vec<NamespaceLabels>>)> {
    let one = |setting| custom.get(setting).and_then(|v| v.into_iter().next());
    let namespaces = async {
        match list_namespaces(client.clone()).await {
            Err(e) if is_unreachable(&e) => Err(anyhow::Error::msg(problem(&e))),
            answer => Ok(answer),
        }
    };
    let istiod = async {
        let (namespace, deployment) =
            discover_istiod(client.clone(), one(Setting::IstiodNamespace)).await;
        // The mesh config sits next to istiod and shares its revision.
        let found = |f: &Finding| f.value.as_ref().and_then(|v| v.first().cloned());
        let ns = one(Setting::IstiodNamespace)
            .or_else(|| found(&namespace))
            .unwrap_or_else(|| ISTIO_SYSTEM.to_string());
        let name = one(Setting::IstiodDeployment)
            .or_else(|| found(&deployment))
            .unwrap_or_default();
        let root = discover_root_namespace(client.clone(), &ns, &name).await;
        Ok((namespace, deployment, root))
    };
    let (namespaces, (namespace, deployment, root)) = tokio::try_join!(namespaces, istiod)?;
    let labels = match &namespaces {
        Ok(list) => find_injection_labels(list),
        Err(e) => Finding::failed(format!("unable to list namespaces: {}", problem(e))),
    };
    let detected = Detected::from([
        (Setting::IstiodNamespace, namespace),
        (Setting::IstiodDeployment, deployment),
        (Setting::InjectionLabels, labels),
        (Setting::RootNamespace, root),
    ]);
    Ok((detected, namespaces.ok()))
}

/// `(namespace, name)` of the istiod deployment, found by label (`app=istiod`)
/// so that revisions (`istiod-1-29`) count too. Looks in `istio-system`, then
/// everywhere; or only in `namespace` when the user named one.
pub(super) async fn discover_istiod(
    client: Client,
    namespace: Option<String>,
) -> (Finding, Finding) {
    let query = ListParams::default().labels("app=istiod");
    let place = namespace.as_deref().unwrap_or(ISTIO_SYSTEM);
    let near: Api<Deployment> = Api::namespaced(client.clone(), place);
    let mut found = near.list(&query).await.map(|l| l.items);
    if namespace.is_none() && !matches!(&found, Ok(items) if !items.is_empty()) {
        let everywhere: Api<Deployment> = Api::all(client);
        match (everywhere.list(&query).await, &found) {
            (Ok(list), _) => found = Ok(list.items),
            // istio-system could be read and has none: that is an answer.
            (Err(_), Ok(_)) => {}
            (Err(e), Err(_)) => found = Err(e),
        }
    }
    let mut candidates: Vec<(String, String)> = match found {
        Ok(items) => items
            .into_iter()
            .filter_map(|d| Some((d.metadata.namespace?, d.metadata.name?)))
            .collect(),
        Err(e) => {
            let failed = Finding::failed(format!("unable to list deployments: {}", problem(&e)));
            return (failed.clone(), failed);
        }
    };
    // Conventional names first, for charts that label more than istiod.
    candidates.sort_by_key(|(ns, name)| (!name.starts_with("istiod"), ns.clone(), name.clone()));
    let mut candidates = candidates.into_iter();
    let Some((ns, name)) = candidates.next() else {
        let nothing = Finding::nothing("no deployment labeled app=istiod");
        return (nothing.clone(), nothing);
    };
    let others: Vec<String> = candidates
        .map(|(ns, name)| format!("{ns}/{name}"))
        .collect();
    let note = (!others.is_empty()).then(|| format!("also found: {}", others.join(", ")));
    let finding = |value| Finding {
        note: note.clone(),
        ..Finding::found(vec![value])
    };
    (finding(ns), finding(name))
}

/// `rootNamespace` of the mesh config: ConfigMap `istio`, or `istio-<rev>`
/// next to `istiod-<rev>`.
pub(super) async fn discover_root_namespace(client: Client, ns: &str, istiod: &str) -> Finding {
    let name = format!("istio{}", istiod.strip_prefix("istiod").unwrap_or_default());
    let api: Api<ConfigMap> = Api::namespaced(client, ns);
    let map = match api.get_opt(&name).await {
        Ok(Some(map)) => map,
        Ok(None) => return Finding::nothing(format!("no ConfigMap {name} in {ns}")),
        Err(e) => return Finding::failed(format!("unable to read ConfigMap {ns}/{name}: {e}")),
    };
    let mesh = map
        .data
        .and_then(|mut d| d.remove("mesh"))
        .unwrap_or_default();
    let root = serde_saphyr::from_str::<serde_json::Value>(&mesh)
        .ok()
        .and_then(|mesh| Some(mesh["rootNamespace"].as_str()?.to_string()));
    match root {
        Some(root) if !root.is_empty() => Finding::found(vec![root]),
        _ => Finding::nothing(format!("rootNamespace is not set in ConfigMap {ns}/{name}")),
    }
}

/// Which of the known injection labels the namespaces use.
pub(super) fn find_injection_labels(namespaces: &[NamespaceLabels]) -> Finding {
    const CANDIDATES: [&str; 3] = [LABEL_REV, LABEL_INJECTION, "istio-discovery"];
    let used = |key: &&str| {
        namespaces
            .iter()
            .any(|(_, labels)| labels.contains_key(*key))
    };
    let keys: Vec<String> = CANDIDATES
        .iter()
        .filter(|k| used(k))
        .map(|k| k.to_string())
        .collect();
    if keys.is_empty() {
        Finding::nothing("no namespace has a known injection label")
    } else {
        Finding::found(keys)
    }
}
