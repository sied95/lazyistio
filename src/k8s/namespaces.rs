//! Namespaces and how they join the mesh.

use k8s_openapi::api::core::v1::Namespace;
use kube::Client;
use kube::api::{Api, ListParams};
use std::collections::BTreeMap;

pub(super) const LABEL_REV: &str = "istio.io/rev";
pub(super) const LABEL_INJECTION: &str = "istio-injection";
pub(super) const INJECTION_ENABLED: &str = "enabled";
pub(super) const LABEL_DATAPLANE_MODE: &str = "istio.io/dataplane-mode";
pub(super) const DATAPLANE_AMBIENT: &str = "ambient";

#[derive(Debug, Clone, PartialEq)]
pub enum Injection {
    Enabled,
    Revision(String),
    Disabled,
}

#[derive(Debug, Clone)]
pub struct NamespaceInfo {
    pub name: String,
    pub injection: Injection,
    pub ambient: bool,
}

pub fn is_injected(injection: &Injection) -> bool {
    matches!(injection, Injection::Enabled | Injection::Revision(_))
}

pub fn is_ambient(labels: &BTreeMap<String, String>) -> bool {
    labels.get(LABEL_DATAPLANE_MODE).map(String::as_str) == Some(DATAPLANE_AMBIENT)
}

/// Injection of a namespace, from its labels. `istio-injection` wins over a
/// revision (`istio.io/rev`), which wins over custom labels; without any of
/// them injection is off.
pub fn injection_from_labels(
    labels: &BTreeMap<String, String>,
    label_keys: &[String],
) -> Injection {
    let uses = |key: &str| label_keys.iter().any(|k| k == key);
    // With `istio-injection` on the namespace, whatever its value, Istio does
    // not look at the revision.
    if uses(LABEL_INJECTION)
        && let Some(value) = labels.get(LABEL_INJECTION)
    {
        return if value == INJECTION_ENABLED {
            Injection::Enabled
        } else {
            Injection::Disabled
        };
    }
    if uses(LABEL_REV)
        && let Some(rev) = labels.get(LABEL_REV)
    {
        return Injection::Revision(rev.clone());
    }
    let enabled = |key: &String| labels.get(key).map(String::as_str) == Some(INJECTION_ENABLED);
    if label_keys.iter().filter(|k| *k != LABEL_REV).any(enabled) {
        Injection::Enabled
    } else {
        Injection::Disabled
    }
}

pub type NamespaceLabels = (String, BTreeMap<String, String>);

pub(super) async fn list_namespaces(client: Client) -> kube::Result<Vec<NamespaceLabels>> {
    let api: Api<Namespace> = Api::all(client);
    let list = api.list_metadata(&ListParams::default()).await?;
    let entry = |ns: kube::core::PartialObjectMeta<Namespace>| {
        (
            ns.metadata.name.unwrap_or_default(),
            ns.metadata.labels.unwrap_or_default(),
        )
    };
    Ok(list.items.into_iter().map(entry).collect())
}

pub(super) fn describe_namespaces(
    list: Vec<NamespaceLabels>,
    label_keys: &[String],
) -> Vec<NamespaceInfo> {
    let mut namespaces: Vec<NamespaceInfo> = list
        .into_iter()
        .map(|(name, labels)| {
            let injection = injection_from_labels(&labels, label_keys);
            let ambient = is_ambient(&labels);
            NamespaceInfo {
                name,
                injection,
                ambient,
            }
        })
        .collect();

    namespaces.sort_by(|a, b| {
        let rank = |i: &Injection| match i {
            Injection::Enabled | Injection::Revision(_) => 0,
            Injection::Disabled => 1,
        };
        rank(&a.injection)
            .cmp(&rank(&b.injection))
            .then_with(|| a.name.cmp(&b.name))
    });

    namespaces
}
