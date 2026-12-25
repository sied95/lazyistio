//! Runs of `istioctl`.

use crate::config::ISTIO_SYSTEM;
use anyhow::{Context, Result};

/// Said wherever `istioctl` would have been used.
pub const NO_ISTIOCTL: &str = "istioctl was not found on the PATH";

pub fn has_istioctl() -> bool {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path).any(|dir| dir.join("istioctl").is_file())
}

pub async fn run_istioctl(args: &[String]) -> Result<String> {
    let output = istioctl_output(args).await?;
    if !output.status.success() {
        return Err(istioctl_failure(args, &output));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

pub(super) async fn istioctl_output(args: &[String]) -> Result<std::process::Output> {
    tokio::process::Command::new("istioctl")
        .args(args)
        // Leaving the namespace cancels the run: do not leave it behind.
        .kill_on_drop(true)
        .output()
        .await
        .context("unable to run istioctl")
}

pub(super) fn istioctl_failure(args: &[String], output: &std::process::Output) -> anyhow::Error {
    anyhow::anyhow!(
        "istioctl {} exited {}: {}",
        args.join(" "),
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    )
}

pub fn analyze_args(namespace: &str, context: Option<&str>, istiod: &str) -> Vec<String> {
    pinned(&["analyze", "-n", namespace, "-o", "json"], context, istiod)
}

pub fn proxy_status_args(namespace: &str, context: Option<&str>, istiod: &str) -> Vec<String> {
    pinned(
        &["proxy-status", "-n", namespace, "-v", "1"],
        context,
        istiod,
    )
}

/// Pin an `istioctl` run to the context the app is connected to, and to the
/// namespace of istiod when it is not the usual one.
pub(super) fn pinned(args: &[&str], context: Option<&str>, istiod: &str) -> Vec<String> {
    let context = context.map(|c| ["--context", c]).into_iter().flatten();
    let istiod = (istiod != ISTIO_SYSTEM).then_some(["--istioNamespace", istiod]);
    let istiod = istiod.into_iter().flatten();
    args.iter()
        .copied()
        .chain(context)
        .chain(istiod)
        .map(String::from)
        .collect()
}

pub async fn fetch_analyze(args: &[String]) -> Result<Vec<crate::mesh::analyze::AnalyzeMessage>> {
    let output = istioctl_output(args).await?;
    // istioctl exits with an error when it finds problems: the messages are the
    // answer.
    let json = String::from_utf8_lossy(&output.stdout);
    match crate::mesh::analyze::parse_analyze(&json) {
        Ok(messages) => Ok(messages),
        Err(_) if !output.status.success() => Err(istioctl_failure(args, &output)),
        Err(e) => Err(anyhow::Error::msg(e)),
    }
}

/// istioctl 1.29 ignores `--output json` here, so the table is what gets
/// parsed.
pub async fn fetch_proxy_status(args: &[String]) -> Result<Vec<crate::mesh::xds::ProxyStatus>> {
    let table = run_istioctl(args).await?;
    crate::mesh::xds::parse_proxy_status_table(&table).map_err(anyhow::Error::msg)
}
