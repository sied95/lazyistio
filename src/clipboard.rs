//! Puts text on the user's clipboard.

use anyhow::{Context, Result, bail};
use crossterm::clipboard::CopyToClipboard;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Sent {
    /// A clipboard tool took it.
    Copied,
    /// The terminal was asked to copy it (OSC 52). It does not answer, and
    /// some terminals ignore the request.
    ToTerminal,
    /// Same, on a Linux desktop where this package would have made it sure.
    WithoutTool(&'static str),
}

/// Clipboard tools worth trying, best first. Over SSH they would reach the
/// clipboard of the wrong machine; only the terminal is local.
fn tools(macos: bool, env: impl Fn(&str) -> bool) -> Vec<&'static [&'static str]> {
    if env("SSH_CONNECTION") || env("SSH_TTY") {
        return Vec::new();
    }
    let mut out: Vec<&'static [&'static str]> = Vec::new();
    if macos {
        out.push(&["pbcopy"]);
    }
    if env("WAYLAND_DISPLAY") {
        // Left to guess, wl-copy may offer YAML as something that is not text.
        out.push(&["wl-copy", "--type", "text/plain"]);
    }
    if env("DISPLAY") {
        out.push(&["xclip", "-selection", "clipboard"]);
        out.push(&["xsel", "--clipboard", "--input"]);
    }
    out
}

/// The package to install when none of these tools worked.
fn package(tools: &[&[&str]]) -> Option<&'static str> {
    match *tools.first()?.first()? {
        "wl-copy" => Some("wl-clipboard"),
        "xclip" => Some("xclip"),
        _ => None,
    }
}

pub async fn copy(text: &str) -> Result<Sent> {
    let env = |name: &str| std::env::var_os(name).is_some_and(|v| !v.is_empty());
    let tools = tools(cfg!(target_os = "macos"), env);
    for tool in &tools {
        // A tool that hangs must not freeze the screen.
        let run = tokio::time::timeout(Duration::from_secs(2), pipe_to(tool, text));
        if matches!(run.await, Ok(Ok(()))) {
            return Ok(Sent::Copied);
        }
    }
    crossterm::execute!(std::io::stdout(), CopyToClipboard::to_clipboard_from(text))
        .context("write to the terminal")?;
    Ok(package(&tools).map_or(Sent::ToTerminal, Sent::WithoutTool))
}

async fn pipe_to(tool: &[&str], text: &str) -> Result<()> {
    let mut command = Command::new(tool[0]);
    if cfg!(target_os = "macos") {
        // pbcopy mangles `→` and the like without a UTF-8 locale.
        command.env("LC_CTYPE", "UTF-8");
    }
    let mut child = command
        .args(&tool[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let mut stdin = child.stdin.take().context("no stdin")?;
    stdin.write_all(text.as_bytes()).await?;
    // Closing it is what tells the tool the text is complete.
    drop(stdin);
    let status = child.wait().await?;
    if !status.success() {
        bail!("{} failed: {status}", tool[0]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_the_tool_of_the_machine_the_user_is_at() {
        let names = |macos, vars: &[&str]| -> Vec<&str> {
            tools(macos, |v| vars.contains(&v))
                .iter()
                .map(|t| t[0])
                .collect()
        };
        assert_eq!(names(true, &[]), ["pbcopy"]);
        assert_eq!(
            names(false, &["WAYLAND_DISPLAY", "DISPLAY"]),
            ["wl-copy", "xclip", "xsel"]
        );
        assert!(names(true, &["SSH_TTY"]).is_empty());
        assert!(names(false, &[]).is_empty());
    }

    #[test]
    fn names_the_package_a_linux_desktop_misses() {
        let missing = |macos, var: &str| package(&tools(macos, |v| v == var));
        assert_eq!(missing(false, "WAYLAND_DISPLAY"), Some("wl-clipboard"));
        assert_eq!(missing(false, "DISPLAY"), Some("xclip"));
        assert_eq!(missing(false, "SSH_TTY"), None);
        assert_eq!(missing(true, ""), None);
    }

    #[tokio::test]
    async fn the_tool_gets_the_whole_text() {
        let dir = std::env::temp_dir().join(format!("lazyistio-copy-{}", std::process::id()));
        let path = dir.to_str().unwrap();
        let text = "reviews → v2\n".repeat(20_000);
        pipe_to(&["sh", "-c", &format!("cat > {path}")], &text)
            .await
            .unwrap();
        assert_eq!(std::fs::read_to_string(path).unwrap(), text);
        std::fs::remove_file(path).unwrap();
        assert!(pipe_to(&["false"], "x").await.is_err());
        assert!(pipe_to(&["no-such-tool-here"], "x").await.is_err());
    }
}
