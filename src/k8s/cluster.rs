//! What the Cluster panel shows.

use super::connect::problem;
use super::namespaces::{NamespaceInfo, NamespaceLabels, describe_namespaces, list_namespaces};
use crate::config::MeshProfile;
use anyhow::{Result, anyhow};
use k8s_openapi::api::apps::v1::Deployment;
use kube::Client;
use kube::api::Api;

#[derive(Debug, Clone)]
pub struct ClusterInfo {
    pub context: String,
    pub istiod: IstiodProbe,
}

/// `error` tells "unavailable" from "not found".
#[derive(Debug, Clone)]
pub struct IstiodProbe {
    pub found: bool,
    pub version: Option<String>,
    /// `(ready, desired)`.
    pub replicas: Option<(i32, i32)>,
    pub error: Option<String>,
}

pub async fn fetch(
    client: Client,
    context: String,
    profile: &MeshProfile,
    known: Option<Vec<NamespaceLabels>>,
) -> Result<(ClusterInfo, Vec<NamespaceInfo>)> {
    // Independent calls: an error on istiod must not hide the namespaces.
    let (istiod, namespaces) = tokio::join!(
        fetch_istiod(
            client.clone(),
            &profile.istiod_namespace,
            &profile.istiod_name
        ),
        async {
            match known {
                Some(list) => Ok(list),
                None => list_namespaces(client)
                    .await
                    .map_err(|e| anyhow!("unable to list namespaces: {}", problem(&e))),
            }
        }
    );
    let namespaces =
        namespaces.map(|list| describe_namespaces(list, &profile.injection_label_keys));
    let cluster = ClusterInfo { context, istiod };
    Ok((cluster, namespaces?))
}

/// The named context or, in-cluster, the URL of the API server.
pub fn context_name_from(config: &kube::Config, current_context: Option<&str>) -> String {
    current_context
        .map(String::from)
        .unwrap_or_else(|| config.cluster_url.to_string())
}

/// Never fails: the reason goes in `error`.
pub(super) async fn fetch_istiod(
    client: Client,
    namespace: &str,
    istiod_name: &str,
) -> IstiodProbe {
    let api: Api<Deployment> = Api::namespaced(client, namespace);
    match api.get(istiod_name).await {
        Ok(deploy) => {
            let version = deploy
                .spec
                .as_ref()
                .and_then(|s| s.template.spec.as_ref())
                .and_then(|p| p.containers.first())
                .and_then(|c| c.image.as_deref())
                .and_then(|img| img.rsplit_once(':').map(|(_, tag)| tag.to_string()));
            // During a broken rollout the desired count alone would look
            // healthy.
            let ready = deploy.status.as_ref().and_then(|s| s.ready_replicas);
            let desired = deploy.spec.as_ref().and_then(|s| s.replicas);
            let replicas = match (ready, desired) {
                (Some(r), d) => Some((r, d.unwrap_or(r))),
                (None, Some(d)) => Some((0, d)),
                (None, None) => None,
            };
            IstiodProbe {
                found: true,
                version,
                replicas,
                error: None,
            }
        }
        Err(kube::Error::Api(e)) if e.code == 404 => IstiodProbe {
            found: false,
            version: None,
            replicas: None,
            error: None,
        },
        Err(e) => IstiodProbe {
            found: false,
            version: None,
            replicas: None,
            error: Some(problem(&e)),
        },
    }
}
