//! The sidecar of a pod: Envoy admin interface and log.

use super::pods::ISTIO_PROXY_CONTAINER;
use anyhow::{Context, Result};
use k8s_openapi::api::core::v1::Pod;
use kube::Client;
use kube::api::{Api, LogParams};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(super) fn split_http(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    let idx = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    Some((&raw[..idx], &raw[idx + 4..]))
}

pub(super) fn dechunk(mut body: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = body
            .windows(2)
            .position(|w| w == b"\r\n")
            .context("chunk size line")?;
        let size_field = std::str::from_utf8(&body[..line_end]).context("chunk size utf8")?;
        // Ignore chunk extensions: "size;ext".
        let size_hex = size_field.split(';').next().unwrap_or(size_field).trim();
        let size = usize::from_str_radix(size_hex, 16).context("chunk size hex")?;
        body = &body[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        let chunk_end = size.min(body.len());
        out.extend_from_slice(&body[..chunk_end]);
        body = &body[chunk_end..];
        if body.starts_with(b"\r\n") {
            body = &body[2..];
        }
    }
}

/// Envoy's `/config_dump`, through a port-forward to the admin port.
pub async fn fetch_config_dump(
    client: Client,
    namespace: &str,
    pod: &str,
) -> Result<serde_json::Value> {
    // Endpoints are left out of the dump unless asked for.
    envoy_admin(client, namespace, pod, "/config_dump?include_eds").await
}

/// Only the routes of a pod's Envoy. A shared ingress gateway can have tens of
/// megabytes of clusters and endpoints that nobody asked for.
pub(super) async fn fetch_route_dump(
    client: Client,
    namespace: &str,
    pod: &str,
) -> Result<serde_json::Value> {
    envoy_admin(
        client,
        namespace,
        pod,
        "/config_dump?resource=dynamic_route_configs",
    )
    .await
}

/// Only the listeners, shaped like the section of a full dump.
pub(super) async fn fetch_listener_dump(
    client: Client,
    namespace: &str,
    pod: &str,
) -> Result<serde_json::Value> {
    let dump = envoy_admin(
        client,
        namespace,
        pod,
        "/config_dump?resource=dynamic_listeners",
    )
    .await?;
    Ok(serde_json::json!({"configs": [{"dynamic_listeners": dump["configs"]}]}))
}

pub(super) async fn envoy_admin(
    client: Client,
    namespace: &str,
    pod: &str,
    path: &str,
) -> Result<serde_json::Value> {
    let body = http_get(client, namespace, pod, 15000, path).await?;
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
    let mut stream = pf.take_stream(port).context("take port-forward stream")?;

    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .context("write request")?;
    stream.flush().await.context("flush")?;

    let mut buf = Vec::new();
    stream
        .read_to_end(&mut buf)
        .await
        .context("read response")?;

    parse_response(&buf)
}

/// The body of an HTTP/1.1 response, unless it is an error.
pub(super) fn parse_response(raw: &[u8]) -> Result<Vec<u8>> {
    let (headers, body) = split_http(raw).context("split http response")?;
    let status = String::from_utf8_lossy(headers.split(|b| *b == b'\r').next().unwrap_or_default());
    anyhow::ensure!(
        status
            .split(' ')
            .nth(1)
            .is_some_and(|code| code.starts_with('2')),
        "answered {status}"
    );
    if headers
        .windows(7)
        .any(|w| w.eq_ignore_ascii_case(b"chunked"))
    {
        dechunk(body).context("de-chunk body")
    } else {
        Ok(body.to_vec())
    }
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
