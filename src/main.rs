mod app;
mod clipboard;
mod commands;
mod config;
#[cfg(test)]
mod e2e;
mod k8s;
mod mesh;
mod palette;
mod run;
mod ui;
mod update;

use std::io::IsTerminal;
use std::process::ExitCode;

// The allocator of musl makes a large Envoy config several times slower to read.
#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

const HELP: &str = "\
Understand and debug an Istio service mesh without leaving the terminal.

Usage: lazyistio [--help | --version]

It connects to the current context of the kubeconfig (KUBECONFIG, or
~/.kube/config), and only reads. Press ? inside for the keys.

Requires a cluster you can read. Optional: istioctl on the PATH, for
:analyze.

When it starts, it asks GitHub if there is a new version. To turn that off, set
LAZYISTIO_NO_UPDATE_CHECK=1.";

#[tokio::main]
async fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        None => {}
        Some("-h" | "--help") => {
            println!("{HELP}");
            return ExitCode::SUCCESS;
        }
        Some("-V" | "--version") => {
            println!("lazyistio {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Some(other) => {
            eprintln!("lazyistio: unknown argument {other}, see --help");
            return ExitCode::from(2);
        }
    }
    match start().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("lazyistio: {e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn start() -> anyhow::Result<()> {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        anyhow::bail!("needs an interactive terminal");
    }
    // Before the screen opens: the command that signs in may have something to
    // ask, and what goes wrong stays readable.
    let cluster = k8s::connect().await?;
    // Also installs a panic hook that restores the terminal.
    let mut terminal = ratatui::try_init()?;
    let result = run::run(&mut terminal, cluster).await;
    ratatui::restore();
    result
}
