//! Connecting to the cluster, and why it did not work in terms the user can
//! act on.

use anyhow::{Result, anyhow, bail};
use hyper_util::client::proxy::matcher::Matcher;
use kube::client::AuthError;
use kube::config::{KubeConfigOptions, Kubeconfig, KubeconfigError};
use kube::{Client, Config};
use std::io::ErrorKind;
use std::time::Duration;

/// A cluster behind a VPN that is off should not take long to say so.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Connection {
    pub client: Client,
    pub config: Config,
    /// The context in use, so that `istioctl` uses the same one even if the
    /// kubeconfig changes. `None` when running in-cluster.
    pub context: Option<String>,
}

/// Connect with the current context or, without a kubeconfig, with the service
/// account of the pod.
pub async fn connect() -> Result<Connection> {
    let kubeconfig = match Kubeconfig::read() {
        Ok(kubeconfig) => kubeconfig,
        Err(e) if is_missing(&e) => return in_cluster(no_kubeconfig(&e)),
        Err(e) => bail!("unable to read the kubeconfig: {e}"),
    };
    let current = kubeconfig.current_context.clone();
    let Some(context) = current.filter(|c| !c.is_empty()) else {
        return in_cluster(choose_context(
            "the kubeconfig has no current context",
            &kubeconfig,
        ));
    };
    if !kubeconfig.contexts.iter().any(|c| c.name == context) {
        let problem = format!("the current context, {context}, is not in the kubeconfig");
        bail!(choose_context(&problem, &kubeconfig));
    }
    let options = KubeConfigOptions {
        context: Some(context.clone()),
        ..Default::default()
    };
    let mut config = Config::from_custom_kubeconfig(kubeconfig, &options)
        .await
        .map_err(|e| anyhow!("unable to use the context {context}: {e}"))?;
    config.connect_timeout = Some(CONNECT_TIMEOUT);
    let (no_proxy, no_proxy_lower) = (std::env::var("NO_PROXY"), std::env::var("no_proxy"));
    let no_proxy = no_proxy.or(no_proxy_lower).unwrap_or_default();
    if skips_proxy(&config.cluster_url, &no_proxy) {
        config.proxy_url = None;
    }
    let exec = config.auth_info.exec.as_ref();
    let command = exec.and_then(|e| e.command.clone());
    let client = Client::try_from(config.clone()).map_err(|e| match (&e, command) {
        (kube::Error::Auth(AuthError::AuthExecStart(io)), Some(command))
            if io.kind() == ErrorKind::NotFound =>
        {
            anyhow!(
                "the context {context} signs in with `{command}`, which was not found\n\n\
                 Install it, or add it to the PATH."
            )
        }
        _ => anyhow!("unable to use the context {context}: {}", problem(&e)),
    })?;
    Ok(Connection {
        client,
        config,
        context: Some(context),
    })
}

/// `otherwise` is what to say when this is not a pod.
fn in_cluster(otherwise: String) -> Result<Connection> {
    let mut config = Config::incluster().map_err(|_| anyhow!(otherwise))?;
    config.connect_timeout = Some(CONNECT_TIMEOUT);
    Ok(Connection {
        client: Client::try_from(config.clone())?,
        config,
        context: None,
    })
}

fn is_missing(e: &KubeconfigError) -> bool {
    match e {
        KubeconfigError::ReadConfig(io, _) => io.kind() == ErrorKind::NotFound,
        KubeconfigError::FindPath => true,
        _ => false,
    }
}

fn no_kubeconfig(e: &KubeconfigError) -> String {
    let place = match e {
        KubeconfigError::ReadConfig(_, path) => format!(" at {}", path.display()),
        _ => String::new(),
    };
    format!("no kubeconfig{place}\n\nCreate one, or set KUBECONFIG to the path of yours.")
}

fn choose_context(problem: &str, kubeconfig: &Kubeconfig) -> String {
    let names: Vec<&str> = kubeconfig.contexts.iter().map(|c| &*c.name).collect();
    if names.is_empty() {
        return format!("{problem}\n\nIt has no contexts to choose from.");
    }
    format!(
        "{problem}\n\nChoose one with `kubectl config use-context <name>`:\n  {}",
        names.join("\n  ")
    )
}

/// The rules of `kubectl`: never for this machine, nor for what NO_PROXY lists.
/// kube only looks at HTTPS_PROXY.
fn skips_proxy(cluster: &http::Uri, no_proxy: &str) -> bool {
    let host = cluster.host().unwrap_or_default();
    let ip = host.trim_matches(['[', ']']).parse::<std::net::IpAddr>();
    let local = host == "localhost" || ip.is_ok_and(|ip| ip.is_loopback());
    let matcher = Matcher::builder()
        .all("http://proxy.invalid")
        .no(no_proxy)
        .build();
    local || matcher.intercept(cluster).is_none()
}

/// What went wrong with a request, without the layers it went through.
pub(super) fn problem(e: &kube::Error) -> String {
    match e {
        kube::Error::Api(status) => match status.code {
            401 => "the cluster refused the credentials (401): sign in again".to_string(),
            403 => format!("no permission: {}", status.message),
            code => format!("{} ({code})", status.message),
        },
        kube::Error::Auth(AuthError::AuthExecRun { cmd, status, out }) => {
            let said = String::from_utf8_lossy(&out.stderr);
            format!("signing in failed: {cmd} ({status}) {}", said.trim())
        }
        kube::Error::Auth(e) => format!("signing in failed: {e}"),
        e if is_unreachable(e) => format!("unable to reach the cluster: {}", root_cause(e)),
        e => e.to_string(),
    }
}

/// No answer at all, so asking for something else is a waste of time.
pub(super) fn is_unreachable(e: &kube::Error) -> bool {
    matches!(
        e,
        kube::Error::Service(_) | kube::Error::HyperError(_) | kube::Error::Auth(_)
    )
}

fn root_cause(e: &dyn std::error::Error) -> String {
    let mut cause = e;
    while let Some(source) = cause.source() {
        cause = source;
    }
    cause.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_proxy_is_not_for_every_cluster() {
        let skips = |url: &str, no: &str| skips_proxy(&url.parse().unwrap(), no);
        assert!(skips("https://127.0.0.1:6443", ""));
        assert!(skips("https://[::1]:6443", ""));
        assert!(skips("https://localhost:6443", ""));
        assert!(!skips("https://10.1.2.3:6443", ""));
        assert!(skips("https://10.1.2.3:6443", "10.0.0.0/8"));
        assert!(skips("https://k8s.corp.example", ".corp.example,other"));
        assert!(!skips("https://k8s.corp.example", "other"));
    }

    #[test]
    fn a_missing_context_lists_the_ones_there_are() {
        let kubeconfig = Kubeconfig::from_yaml(
            "contexts: [{name: dev, context: {cluster: a, user: u}}, {name: prod, context: {cluster: b, user: u}}]",
        )
        .unwrap();
        let text = choose_context("the kubeconfig has no current context", &kubeconfig);
        assert!(text.ends_with(":\n  dev\n  prod"), "{text}");
    }

    #[test]
    fn a_refused_request_says_what_to_do() {
        let answer = |code, message: &str| {
            let status = kube::core::Status::failure(message, "x").with_code(code);
            problem(&kube::Error::Api(Box::new(status)))
        };
        assert!(answer(401, "Unauthorized").contains("sign in again"));
        assert_eq!(
            answer(403, "namespaces is forbidden"),
            "no permission: namespaces is forbidden"
        );
    }
}
