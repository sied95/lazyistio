//! The program on disk: who put it there, and how to replace it.

use super::Version;
use anyhow::{Context, Result, bail};
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const PROGRAM: &str = "lazyistio";
const REPOSITORY: &str = env!("CARGO_PKG_REPOSITORY");

/// Why it is not replaced from here, and what to run instead.
#[derive(Debug, Clone, PartialEq)]
pub struct ByHand {
    pub why: String,
    pub command: String,
}

/// Where this program is, with the links followed: they stay as they are.
pub(super) fn this_program() -> Result<PathBuf> {
    std::env::current_exe()
        .and_then(fs::canonicalize)
        .context("unable to tell where lazyistio is installed")
}

/// The file of a release for this system, named after `uname`.
pub(super) fn archive_name() -> Option<String> {
    let system = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => "Darwin-arm64",
        ("macos", "x86_64") => "Darwin-x86_64",
        ("linux", "aarch64") => "Linux-aarch64",
        ("linux", "x86_64") => "Linux-x86_64",
        _ => return None,
    };
    Some(format!("{PROGRAM}-{system}.tar.gz"))
}

/// `None` when it can be replaced from here.
pub(super) fn by_hand(program: &Path, version: Version) -> Option<ByHand> {
    let cargo_home = std::env::var_os("CARGO_HOME").map(PathBuf::from);
    if let Some(by_hand) = managed(program, cargo_home.as_deref(), version) {
        return Some(by_hand);
    }
    let Some(archive) = archive_name() else {
        return Some(ByHand {
            why: "There is no binary for this system.".to_string(),
            command: from_source(version),
        });
    };
    let folder = program.parent()?;
    if can_write(folder) {
        return None;
    }
    Some(ByHand {
        why: format!("This user cannot write in {}.", folder.display()),
        command: format!(
            "curl -fsSL {REPOSITORY}/releases/download/{version}/{archive} | sudo tar xz -C {} {PROGRAM}",
            quoted(folder)
        ),
    })
}

/// Something else keeps track of the file, and would not know that it changed.
fn managed(program: &Path, cargo_home: Option<&Path>, version: Version) -> Option<ByHand> {
    let has = |name: &str| program.iter().any(|part| part == name);
    let folder = program.parent()?;
    let named = |name: &str| folder.file_name() == Some(OsStr::new(name));
    let (why, command) = if program.starts_with("/nix/store") {
        (
            "Nix installed it.",
            "nix profile upgrade lazyistio".to_string(),
        )
    } else if has("Cellar") {
        (
            "Homebrew installed it.",
            "brew upgrade lazyistio".to_string(),
        )
    } else if folder.ends_with(".cargo/bin") || cargo_home.is_some_and(|c| folder == c.join("bin"))
    {
        ("Cargo installed it.", from_source(version))
    } else if has("target") && (named("debug") || named("release")) {
        (
            "It was built from a clone of the repository.",
            "git pull && cargo build --release --locked".to_string(),
        )
    } else {
        return None;
    };
    Some(ByHand {
        why: why.to_string(),
        command,
    })
}

fn from_source(version: Version) -> String {
    format!("cargo install --git {REPOSITORY} --tag {version} --locked")
}

fn quoted(path: &Path) -> String {
    let text = path.display().to_string();
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-+@".contains(c);
    if text.chars().all(plain) {
        text
    } else {
        format!("'{}'", text.replace('\'', r"'\''"))
    }
}

/// Next to the program, so that a rename is enough to put it in its place.
fn temporary(folder: &Path) -> Temporary {
    Temporary(folder.join(format!(".{PROGRAM}-update-{}", std::process::id())))
}

struct Temporary(PathBuf);

impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// The permissions do not tell it all: the disk may be read-only.
fn can_write(folder: &Path) -> bool {
    let file = temporary(folder);
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&file.0)
        .is_ok()
}

pub(super) fn verify(archive: &[u8], name: &str, sums: &str) -> Result<()> {
    let expected = sums
        .lines()
        .filter_map(|line| line.split_once(char::is_whitespace))
        .find(|(_, file)| file.trim_start_matches([' ', '*']) == name)
        .map(|(sum, _)| sum)
        .with_context(|| format!("no checksum for {name}"))?;
    let found = format!("{:x}", Sha256::digest(archive));
    if !found.eq_ignore_ascii_case(expected) {
        bail!("the checksum of {name} does not match");
    }
    Ok(())
}

pub(super) struct Content {
    pub(super) program: Vec<u8>,
    /// Empty if there is none: it is no reason not to install.
    pub(super) changelog: String,
}

pub(super) fn unpack(archive: &[u8]) -> Result<Content> {
    let mut program = None;
    let mut changelog = Vec::new();
    let mut archive = tar::Archive::new(GzDecoder::new(archive));
    for file in archive.entries()? {
        let mut file = file.context("the download is damaged")?;
        let path = file.path()?.into_owned();
        if path == Path::new(PROGRAM) {
            file.read_to_end(program.insert(Vec::new()))?;
        } else if path == Path::new("CHANGELOG.md") {
            file.read_to_end(&mut changelog)?;
        }
    }
    Ok(Content {
        program: program.with_context(|| format!("the download has no {PROGRAM} in it"))?,
        changelog: String::from_utf8_lossy(&changelog).into_owned(),
    })
}

/// The program that runs is not touched: it goes on from the old file, which is
/// gone when it ends.
pub(super) fn replace(path: &Path, program: &[u8], version: Version) -> Result<()> {
    let folder = path.parent().context("no folder to install in")?;
    let new = temporary(folder);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&new.0)
        .with_context(|| format!("unable to write in {}", folder.display()))?;
    file.write_all(program)?;
    file.set_permissions(fs::metadata(path)?.permissions())?;
    file.sync_all()?;
    drop(file);
    runs(&new.0, version)?;
    fs::rename(&new.0, path).with_context(|| format!("unable to replace {}", path.display()))
}

/// Before it takes the place of one that does.
fn runs(program: &Path, version: Version) -> Result<()> {
    let mut tries = 0;
    let output = loop {
        let run = Command::new(program)
            .arg("--version")
            .stdin(Stdio::null())
            .output();
        match run {
            // Another command that started meanwhile can hold it for a moment.
            Err(e) if e.kind() == ErrorKind::ExecutableFileBusy && tries < 20 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
            run => break run.context("the new version does not run here")?,
        }
    };
    let said = String::from_utf8_lossy(&output.stdout);
    if format!("v{}", said.trim().trim_start_matches("lazyistio ")) != version.to_string() {
        bail!("the new version does not run here ({})", output.status);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    #[rstest]
    #[case("/nix/store/abc-lazyistio-0.1.1/bin/lazyistio", "nix profile")]
    #[case("/opt/homebrew/Cellar/lazyistio/0.1.1/bin/lazyistio", "brew upgrade")]
    #[case("/home/ana/.cargo/bin/lazyistio", "cargo install --git")]
    #[case("/data/cargo/bin/lazyistio", "--tag v9.0.0")]
    #[case("/src/lazyistio/target/release/lazyistio", "git pull")]
    fn who_installed_it_updates_it(#[case] path: &str, #[case] command: &str) {
        let home = Path::new("/data/cargo");
        let found = managed(Path::new(path), Some(home), Version([9, 0, 0])).unwrap();
        assert!(found.command.contains(command), "{found:?}");
    }

    #[rstest]
    #[case("/home/ana/.local/bin/lazyistio")]
    #[case("/usr/local/bin/lazyistio")]
    #[case("/home/ana/target/lazyistio")]
    fn a_plain_file_is_nobodys(#[case] path: &str) {
        assert_eq!(managed(Path::new(path), None, Version([9, 0, 0])), None);
    }

    #[test]
    fn a_folder_with_spaces_is_quoted() {
        assert_eq!(quoted(Path::new("/usr/local/bin")), "/usr/local/bin");
        assert_eq!(quoted(Path::new("/a b/it's")), r"'/a b/it'\''s'");
    }
}
