//! The sidecar of a pod: Envoy admin interface and log.

use super::pods::ISTIO_PROXY_CONTAINER;
use anyhow::{Context, Result};
use http::Request;
use http::header::{CONNECTION, HOST};
use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use k8s_openapi::api::core::v1::Pod;
use kube::Client;
use kube::api::{Api, LogParams};
use tokio::io::{AsyncRead, AsyncWrite};

/// Envoy's `/config_dump`, through a port-forward to the admin port.
pub async fn fetch_config_dump(
    client: Client,
    namespace: &str,
    pod: &str,
    port: u16,
) -> Result<serde_json::Value> {
    // Endpoints are left out of the dump unless asked for.
    envoy_admin(client, namespace, pod, port, "/config_dump?include_eds").await
}

/// Only the routes of a pod's Envoy. A shared ingress gateway can have tens of
/// megabytes of clusters and endpoints that nobody asked for.
pub(super) async fn fetch_route_dump(
    client: Client,
    namespace: &str,
    pod: &str,
    port: u16,
) -> Result<serde_json::Value> {
    envoy_admin(
        client,
        namespace,
        pod,
        port,
        "/config_dump?resource=dynamic_route_configs",
    )
    .await
}

/// Routes of a waypoint, which has them inside its listener.
pub(super) async fn fetch_waypoint_routes(
    client: Client,
    namespace: &str,
    pod: &str,
    port: u16,
) -> Result<serde_json::Value> {
    let path = "/config_dump?resource=static_route_configs";
    envoy_admin(client, namespace, pod, port, path).await
}

/// Names of the clusters of a pod's Envoy.
pub(super) async fn fetch_cluster_names(
    client: Client,
    namespace: &str,
    pod: &str,
    port: u16,
) -> Result<Vec<String>> {
    let path = "/config_dump?resource=dynamic_active_clusters&mask=cluster.name";
    let dump = envoy_admin(client, namespace, pod, port, path).await?;
    let all = dump["configs"].as_array().into_iter().flatten();
    let names = all.filter_map(|c| c["cluster"]["name"].as_str().map(String::from));
    Ok(names.collect())
}

/// Only the listeners, shaped like the section of a full dump.
pub(super) async fn fetch_listener_dump(
    client: Client,
    namespace: &str,
    pod: &str,
    port: u16,
) -> Result<serde_json::Value> {
    let dump = envoy_admin(
        client,
        namespace,
        pod,
        port,
        "/config_dump?resource=dynamic_listeners",
    )
    .await?;
    Ok(serde_json::json!({"configs": [{"dynamic_listeners": dump["configs"]}]}))
}

pub(super) async fn envoy_admin(
    client: Client,
    namespace: &str,
    pod: &str,
    port: u16,
    path: &str,
) -> Result<serde_json::Value> {
    let body = http_get(client, namespace, pod, port, path).await?;
    serde_json::from_slice(&body).context("parse config_dump json")
}

/// GET from a port of a pod, through a port-forward.
pub(super) async fn http_get(
    client: Client,
    namespace: &str,
    pod: &str,
    port: u16,
    path: &str,
) -> Result<Vec<u8>> {
    let pods: Api<Pod> = Api::namespaced(client, namespace);
    let mut pf = pods
        .portforward(pod, &[port])
        .await
        .with_context(|| format!("port-forward to {port}"))?;
    let stream = pf.take_stream(port).context("take port-forward stream")?;
    http_get_over(stream, path)
        .await
        .with_context(|| format!("port {port}"))
}

/// The body of the answer, unless it is an error. Does not wait for the
/// connection to close: some clusters take a second to do it.
pub(super) async fn http_get_over(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    path: &str,
) -> Result<Vec<u8>> {
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
    // Ends with the exchange; what goes wrong is also told to the request.
    tokio::spawn(connection);
    let request = Request::get(path)
        .header(HOST, "localhost")
        .header(CONNECTION, "close")
        .body(Empty::<Bytes>::new())?;
    let response = sender.send_request(request).await.context("no answer")?;
    let status = response.status();
    anyhow::ensure!(status.is_success(), "answered {status}");
    let body = response.into_body().collect().await;
    Ok(body.context("the answer was cut short")?.to_bytes().into())
}

pub async fn fetch_recent_logs(
    client: Client,
    namespace: &str,
    pod: &str,
    tail: i64,
) -> Result<String> {
    let pods: Api<Pod> = Api::namespaced(client, namespace);
    let params = LogParams {
        container: Some(ISTIO_PROXY_CONTAINER.to_string()),
        tail_lines: Some(tail),
        ..Default::default()
    };
    pods.logs(pod, &params)
        .await
        .context("fetching istio-proxy logs")
}
