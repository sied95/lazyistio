//! Newer releases of lazyistio: finding one, and putting it in the place of
//! the program that runs. It talks to GitHub, never to the cluster.

mod github;
mod install;
mod news;

pub use install::ByHand;
pub use news::News;

use anyhow::{Context, Result, bail};
use github::Github;
use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

/// Set to anything, nothing is looked for unless `:update` asks.
const OPT_OUT: &str = "LAZYISTIO_NO_UPDATE_CHECK";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version([u64; 3]);

impl Version {
    pub fn current() -> Self {
        Self::parse(env!("CARGO_PKG_VERSION")).unwrap_or(Self([0; 3]))
    }

    /// `v1.2.3` or `1.2.3`. Pre-releases are not offered to anyone.
    pub fn parse(text: &str) -> Option<Self> {
        let mut numbers = text.strip_prefix('v').unwrap_or(text).split('.');
        let mut next = || numbers.next()?.parse().ok();
        let version = Self([next()?, next()?, next()?]);
        numbers.next().is_none().then_some(version)
    }

    pub fn notes(self) -> String {
        format!("{}/releases/tag/{self}", env!("CARGO_PKG_REPOSITORY"))
    }
}

/// As in the tag.
impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let [major, minor, patch] = self.0;
        write!(f, "v{major}.{minor}.{patch}")
    }
}

/// A newer version, and what it takes to have it.
#[derive(Debug, Clone, PartialEq)]
pub struct Offer {
    pub version: Version,
    /// The program that runs.
    pub path: PathBuf,
    pub how: How,
}

#[derive(Debug, Clone, PartialEq)]
pub enum How {
    /// It can be replaced from here, with a download of `size` bytes.
    Here {
        size: Option<u64>,
    },
    ByHand(ByHand),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Step {
    Download { done: u64, total: Option<u64> },
    Verify,
    Install,
}

pub fn may_look() -> bool {
    std::env::var_os(OPT_OUT).is_none_or(|v| v.is_empty())
}

/// The latest version, if it is newer than this one.
pub async fn newer() -> Result<Option<Version>> {
    let latest = within(10, Github::new().latest()).await?;
    Ok((latest > Version::current()).then_some(latest))
}

/// Same, with how to install it.
pub async fn offer() -> Result<Option<Offer>> {
    let Some(version) = newer().await? else {
        return Ok(None);
    };
    let path = install::this_program()?;
    let by_hand = install::by_hand(&path, version);
    let how = match by_hand {
        Some(by_hand) => How::ByHand(by_hand),
        None => {
            let archive = install::archive_name().context("no binary for this system")?;
            let size = within(20, Github::new().size(version, &archive)).await?;
            How::Here { size }
        }
    };
    Ok(Some(Offer { version, path, how }))
}

/// Until the last step nothing is written, so stopping it leaves no trace. Tells
/// what is new in the version.
pub async fn install(offer: &Offer, tell: impl Fn(Step)) -> Result<Vec<News>> {
    fetch_and_replace(&Github::new(), offer, tell).await
}

async fn fetch_and_replace(
    github: &Github,
    offer: &Offer,
    tell: impl Fn(Step),
) -> Result<Vec<News>> {
    let name = install::archive_name().context("no binary for this system")?;
    let archive = github
        .download(offer.version, &name, |done, total| {
            tell(Step::Download { done, total });
        })
        .await?;
    tell(Step::Verify);
    let sums = github
        .download(offer.version, "SHA256SUMS", |_, _| {})
        .await
        .context("unable to read the checksums")?;
    install::verify(&archive, &name, &String::from_utf8_lossy(&sums))?;
    tell(Step::Install);
    let (path, version) = (offer.path.clone(), offer.version);
    tokio::task::spawn_blocking(move || {
        let content = install::unpack(&archive)?;
        install::replace(&path, &content.program, version)?;
        Ok(news::of(&content.changelog, version))
    })
    .await?
}

async fn within<T>(seconds: u64, work: impl Future<Output = Result<T>>) -> Result<T> {
    match tokio::time::timeout(Duration::from_secs(seconds), work).await {
        Ok(answer) => answer,
        Err(_) => bail!("GitHub did not answer in {seconds}s"),
    }
}

#[cfg(test)]
mod tests;
