//! What is asked of GitHub. Its API is not used: it limits the requests of each
//! address, and a whole office can share one.

use super::Version;
use anyhow::{Context, Result, anyhow, bail};
use http::header::{CONTENT_LENGTH, LOCATION, USER_AGENT};
use http::{Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Empty};
use hyper::body::{Bytes, Incoming};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::connect::proxy::Tunnel;
use hyper_util::client::proxy::matcher::Matcher;
use hyper_util::rt::TokioExecutor;
use std::time::Duration;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Without a single byte in the meantime.
const STALLED: Duration = Duration::from_secs(30);
/// Many times the size of a release.
const LARGEST: u64 = 200 << 20;

pub(super) struct Github {
    repository: String,
    proxy: Matcher,
}

impl Github {
    pub(super) fn new() -> Self {
        Self {
            repository: env!("CARGO_PKG_REPOSITORY").to_string(),
            proxy: Matcher::from_env(),
        }
    }

    #[cfg(test)]
    pub(super) fn at(repository: String) -> Self {
        Self {
            repository,
            proxy: Matcher::builder().build(),
        }
    }

    /// `/releases/latest` redirects to the page of the release.
    pub(super) async fn latest(&self) -> Result<Version> {
        let answer = self
            .ask(&format!("{}/releases/latest", self.repository))
            .await?;
        let page = location(&answer).with_context(|| {
            format!(
                "GitHub did not tell the latest release ({})",
                answer.status()
            )
        })?;
        page.rsplit_once("/tag/")
            .and_then(|(_, tag)| Version::parse(tag))
            .with_context(|| format!("no version in {page}"))
    }

    pub(super) async fn size(&self, version: Version, file: &str) -> Result<Option<u64>> {
        Ok(length(&self.open(version, file).await?))
    }

    /// Tells the bytes so far, and how many there are.
    pub(super) async fn download(
        &self,
        version: Version,
        file: &str,
        progress: impl Fn(u64, Option<u64>),
    ) -> Result<Vec<u8>> {
        let answer = self.open(version, file).await?;
        let total = length(&answer);
        let mut body = answer.into_body();
        let mut out = Vec::new();
        progress(0, total);
        while let Some(frame) = tokio::time::timeout(STALLED, body.frame())
            .await
            .map_err(|_| anyhow!("the download stalled"))?
        {
            let frame = frame.context("the download was cut")?;
            if let Some(data) = frame.data_ref() {
                out.extend_from_slice(data);
                progress(out.len() as u64, total);
            }
            if out.len() as u64 > LARGEST {
                bail!("{file} is too large");
            }
        }
        Ok(out)
    }

    async fn open(&self, version: Version, file: &str) -> Result<Response<Incoming>> {
        let mut url = format!("{}/releases/download/{version}/{file}", self.repository);
        for _ in 0..5 {
            let answer = tokio::time::timeout(STALLED, self.ask(&url))
                .await
                .map_err(|_| anyhow!("no answer about {file}"))??;
            match answer.status() {
                StatusCode::OK => return Ok(answer),
                status if status.is_redirection() => {
                    let next = location(&answer).context("a redirect to nowhere")?;
                    if self.repository.starts_with("https:") && !next.starts_with("https:") {
                        bail!("{file} is not served over HTTPS");
                    }
                    url = next.to_string();
                }
                StatusCode::NOT_FOUND => bail!("{version} has no {file}"),
                status => bail!("unable to download {file}: {status}"),
            }
        }
        bail!("too many redirects for {file}")
    }

    /// One request, without following redirects.
    async fn ask(&self, url: &str) -> Result<Response<Incoming>> {
        let uri: Uri = url.parse()?;
        let host = uri.host().unwrap_or_default().to_string();
        let request = Request::get(uri.clone())
            .header(USER_AGENT, concat!("lazyistio/", env!("CARGO_PKG_VERSION")))
            .body(Empty::<Bytes>::new())?;
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_connect_timeout(Some(CONNECT_TIMEOUT));
        let tls = HttpsConnectorBuilder::new()
            .with_native_roots()
            .context("no certificates to trust in this system")?
            .https_or_http()
            .enable_http1();
        let client = Client::builder(TokioExecutor::new());
        let answer = match self.proxy.intercept(&uri) {
            None => {
                client
                    .build(tls.wrap_connector(http))
                    .request(request)
                    .await
            }
            Some(proxy) => {
                if proxy.uri().scheme_str() != Some("http") {
                    bail!("only HTTP proxies are supported, not {}", proxy.uri());
                }
                let mut tunnel = Tunnel::new(proxy.uri().clone(), http);
                if let Some(auth) = proxy.basic_auth() {
                    tunnel = tunnel.with_auth(auth.clone());
                }
                client
                    .build(tls.wrap_connector(tunnel))
                    .request(request)
                    .await
            }
        };
        answer.map_err(|e| anyhow!("unable to reach {host}: {}", root_cause(&e)))
    }
}

fn root_cause(e: &dyn std::error::Error) -> String {
    let mut cause = e;
    while let Some(source) = cause.source() {
        cause = source;
    }
    cause.to_string()
}

fn location(answer: &Response<Incoming>) -> Option<&str> {
    answer.headers().get(LOCATION)?.to_str().ok()
}

fn length(answer: &Response<Incoming>) -> Option<u64> {
    answer
        .headers()
        .get(CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .parse()
        .ok()
}
