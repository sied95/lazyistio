//! Istio resources.

use crate::mesh::authz::AuthzPolicy;
use crate::mesh::diagnose;
use anyhow::{Context, Result};
use kube::Client;
use kube::api::{Api, ListParams};
use kube::core::{ApiResource, DynamicObject, GroupVersionKind};
use std::collections::BTreeMap;

pub(super) const GATEWAY_API: &str = "gateway.networking.k8s.io";

/// Both APIs have a `Gateway`: this is the other one, as Istio names it.
const KUBERNETES_GATEWAY: &str = "KubernetesGateway";

fn named<'a>(group: &str, kind: &'a str) -> &'a str {
    if group == GATEWAY_API && kind == "Gateway" {
        KUBERNETES_GATEWAY
    } else {
        kind
    }
}

#[derive(Debug, Clone)]
pub struct IstioResource {
    pub kind: String,
    pub namespace: String,
    pub name: String,
    pub summary: String,
    /// The full resource, as `kubectl get -o json` would return it.
    pub manifest: serde_json::Value,
}

impl IstioResource {
    pub fn from_manifest(manifest: serde_json::Value) -> Self {
        let text = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_string();
        let group = text(&manifest["apiVersion"]);
        let group = group.split('/').next().unwrap_or_default();
        let kind = named(group, manifest["kind"].as_str().unwrap_or_default()).to_string();
        Self {
            namespace: text(&manifest["metadata"]["namespace"]),
            name: text(&manifest["metadata"]["name"]),
            summary: crate::mesh::istio::summarize_resource(&kind, &manifest),
            kind,
            manifest,
        }
    }

    /// What the API calls it.
    pub fn api_kind(&self) -> &str {
        if self.kind == KUBERNETES_GATEWAY {
            "Gateway"
        } else {
            &self.kind
        }
    }

    /// Same object in the cluster (its content may differ between fetches).
    pub fn is_same(&self, other: &Self) -> bool {
        (&self.kind, &self.namespace, &self.name) == (&other.kind, &other.namespace, &other.name)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Skipped {
    pub kind: &'static str,
    /// The cluster does not have this kind: nothing is missing.
    pub absent: bool,
    pub error: String,
}

/// Istio resources of a namespace, and the kinds that could not be read: one
/// that fails does not hide the others.
pub async fn fetch_istio_resources(
    client: Client,
    namespace: &str,
) -> Result<(Vec<IstioResource>, Vec<Skipped>)> {
    // (group, kind, plural); versions are in `api_versions`.
    const KINDS: &[(&str, &str, &str)] = &[
        (GATEWAY_API, "HTTPRoute", "httproutes"),
        (GATEWAY_API, "GRPCRoute", "grpcroutes"),
        ("networking.istio.io", "VirtualService", "virtualservices"),
        ("networking.istio.io", "DestinationRule", "destinationrules"),
        ("networking.istio.io", "Gateway", "gateways"),
        (GATEWAY_API, "Gateway", "gateways"),
        ("networking.istio.io", "ServiceEntry", "serviceentries"),
        (
            "security.istio.io",
            "AuthorizationPolicy",
            "authorizationpolicies",
        ),
        (
            "security.istio.io",
            "PeerAuthentication",
            "peerauthentications",
        ),
        (
            "security.istio.io",
            "RequestAuthentication",
            "requestauthentications",
        ),
        ("networking.istio.io", "Sidecar", "sidecars"),
        ("telemetry.istio.io", "Telemetry", "telemetries"),
        ("extensions.istio.io", "WasmPlugin", "wasmplugins"),
        ("networking.istio.io", "EnvoyFilter", "envoyfilters"),
    ];

    let mut out = Vec::new();
    let mut skipped = Vec::new();
    let lists = KINDS.iter().map(|&(group, kind, plural)| {
        let client = &client;
        async move {
            (
                named(group, kind),
                list_kind(client, namespace, group, kind, plural).await,
            )
        }
    });
    for (kind, result) in futures::future::join_all(lists).await {
        match result {
            Ok(manifests) => out.extend(manifests.into_iter().map(IstioResource::from_manifest)),
            Err(e) => skipped.push(Skipped {
                kind,
                absent: matches!(&e, kube::Error::Api(e) if e.code == 404),
                error: e.to_string(),
            }),
        }
    }
    // KINDS is in display order (routing first), so the resources that matter
    // most stay visible when the panel is short.
    let rank = |r: &IstioResource| {
        KINDS
            .iter()
            .position(|(group, kind, _)| named(group, kind) == r.kind)
    };
    out.sort_by(|a, b| rank(a).cmp(&rank(b)).then_with(|| a.name.cmp(&b.name)));
    Ok((out, skipped))
}

/// API versions a kind may be served under, newest first. `v1` only exists
/// from Istio 1.22 on, and EnvoyFilter was never promoted out of `v1alpha3`.
pub(super) fn api_versions(kind: &str) -> &'static [&'static str] {
    match kind {
        "EnvoyFilter" => &["v1alpha3"],
        "AuthorizationPolicy" | "PeerAuthentication" | "RequestAuthentication" => {
            &["v1", "v1beta1"]
        }
        "HTTPRoute" => &["v1", "v1beta1"],
        "GRPCRoute" => &["v1", "v1alpha2"],
        "Telemetry" => &["v1", "v1alpha1"],
        "WasmPlugin" => &["v1alpha1"],
        _ => &["v1", "v1beta1", "v1alpha3"],
    }
}

pub(super) async fn list_kind(
    client: &Client,
    namespace: &str,
    group: &str,
    kind: &str,
    plural: &str,
) -> kube::Result<Vec<serde_json::Value>> {
    list_kind_in(client, Some(namespace), group, kind, plural).await
}

/// Full manifests of one kind, using the newest API version the cluster serves;
/// of every namespace when none is given.
pub(super) async fn list_kind_in(
    client: &Client,
    namespace: Option<&str>,
    group: &str,
    kind: &str,
    plural: &str,
) -> kube::Result<Vec<serde_json::Value>> {
    let mut versions = api_versions(kind).iter().peekable();
    loop {
        let version = versions.next().expect("every kind has a version");
        let gvk = GroupVersionKind::gvk(group, version, kind);
        let ar = ApiResource::from_gvk_with_plural(&gvk, plural);
        let api: Api<DynamicObject> = match namespace {
            Some(namespace) => Api::namespaced_with(client.clone(), namespace, &ar),
            None => Api::all_with(client.clone(), &ar),
        };
        match api.list(&ListParams::default()).await {
            Ok(list) => {
                let manifests = list.items.into_iter().map(|obj| full_manifest(obj, &ar));
                return Ok(manifests.collect());
            }
            // Listing answers 404 when the version (or the CRD) is not there.
            Err(kube::Error::Api(e)) if e.code == 404 && versions.peek().is_some() => {}
            Err(e) => return Err(e),
        }
    }
}

/// Fetch the AuthorizationPolicies that can affect a namespace: its own and
/// the root namespace's. The second value is the reason when the root ones
/// could not be read (the answer is then incomplete, not wrong).
pub async fn fetch_authorization_policies(
    client: Client,
    namespace: &str,
    root_namespace: &str,
) -> Result<(Vec<AuthzPolicy>, Option<String>)> {
    let list = |ns: String| {
        let client = client.clone();
        async move {
            fetch_dynamic_crd_objects(
                client,
                &ns,
                "security.istio.io",
                "AuthorizationPolicy",
                "authorizationpolicies",
            )
            .await
        }
    };
    let (own, root) = if namespace == root_namespace {
        (list(namespace.to_string()).await, None)
    } else {
        let (own, root) = tokio::join!(
            list(namespace.to_string()),
            list(root_namespace.to_string())
        );
        (own, Some(root))
    };
    let mut manifests = own?;
    let mut missing = None;
    if let Some(root) = root {
        match root {
            Ok(root) => manifests.extend(root),
            Err(e) => {
                missing = Some(format!(
                    "unable to read policies in {root_namespace}: {e:#}"
                ))
            }
        }
    }
    let policies = manifests.iter().map(AuthzPolicy::from_manifest).collect();
    Ok((policies, missing))
}

/// Fetch the PeerAuthentications that can affect a namespace: its own and the
/// root namespace's. The second value is why some could not be read.
pub async fn fetch_peer_authentications(
    client: Client,
    namespace: &str,
    root_namespace: &str,
) -> (Vec<serde_json::Value>, Option<String>) {
    let mut places = vec![namespace, root_namespace];
    places.dedup();
    let lists = futures::future::join_all(places.iter().map(|ns| {
        list_kind(
            &client,
            ns,
            "security.istio.io",
            "PeerAuthentication",
            "peerauthentications",
        )
    }));
    let (mut found, mut errors) = (Vec::new(), Vec::new());
    for (ns, list) in places.iter().zip(lists.await) {
        match list {
            Ok(items) => found.extend(items),
            Err(e) => errors.push(format!("unable to read PeerAuthentications in {ns}: {e}")),
        }
    }
    (found, (!errors.is_empty()).then(|| errors.join("; ")))
}

pub(super) async fn get_networking(
    client: Client,
    namespace: &str,
    kind: &str,
    plural: &str,
    name: &str,
) -> diagnose::Lookup<serde_json::Value> {
    get_in_group(client, "networking.istio.io", namespace, kind, plural, name).await
}

pub(super) async fn get_in_group(
    client: Client,
    group: &str,
    namespace: &str,
    kind: &str,
    plural: &str,
    name: &str,
) -> diagnose::Lookup<serde_json::Value> {
    // A 404 here may mean the object or the API version: try them all.
    for version in api_versions(kind) {
        let gvk = GroupVersionKind::gvk(group, version, kind);
        let ar = ApiResource::from_gvk_with_plural(&gvk, plural);
        let api: Api<DynamicObject> = Api::namespaced_with(client.clone(), namespace, &ar);
        match api.get_opt(name).await {
            Ok(Some(obj)) => return Ok(Some(full_manifest(obj, &ar))),
            Ok(None) => {}
            Err(e) => return Err(format!("{kind} {namespace}/{name}: {e}")),
        }
    }
    Ok(None)
}

pub(super) fn to_map(
    labels: Option<BTreeMap<String, String>>,
) -> serde_json::Map<String, serde_json::Value> {
    labels
        .unwrap_or_default()
        .into_iter()
        .map(|(k, v)| (k, v.into()))
        .collect()
}

/// Rebuild the full JSON of an object (`DynamicObject` splits the metadata
/// out, and list items come without their type).
pub(super) fn full_manifest(obj: DynamicObject, ar: &ApiResource) -> serde_json::Value {
    let mut value = obj.data;
    if let Ok(meta) = serde_json::to_value(&obj.metadata) {
        value["metadata"] = meta;
    }
    value["apiVersion"] = ar.api_version.clone().into();
    value["kind"] = ar.kind.clone().into();
    value
}

pub(super) async fn fetch_dynamic_crd_objects(
    client: Client,
    namespace: &str,
    group: &str,
    kind: &str,
    plural: &str,
) -> Result<Vec<serde_json::Value>> {
    list_kind(&client, namespace, group, kind, plural)
        .await
        .with_context(|| format!("listing {plural}"))
}
