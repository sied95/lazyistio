//! What is new in a version, from the changelog that comes with it.

use super::Version;

/// An entry of the changelog, such as `- **Title**: text`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct News {
    pub title: Option<String>,
    pub text: String,
}

/// The entries of a version, and nothing if it has no section.
pub(super) fn of(changelog: &str, version: Version) -> Vec<News> {
    let mut entries: Vec<String> = Vec::new();
    let section = changelog
        .lines()
        .skip_while(|line| heading(line) != Some(version))
        .skip(1)
        .take_while(|line| !line.starts_with("## "));
    let mut open = false;
    for line in section {
        if let Some(entry) = line.strip_prefix("- ") {
            entries.push(entry.trim().to_string());
            open = true;
        } else if open
            && line.starts_with(' ')
            && let Some(entry) = entries.last_mut()
        {
            entry.push(' ');
            entry.push_str(line.trim());
        } else {
            open = false;
        }
    }
    entries.iter().map(|entry| parse(entry)).collect()
}

fn heading(line: &str) -> Option<Version> {
    Version::parse(line.strip_prefix("## ")?.trim())
}

fn parse(entry: &str) -> News {
    let plain = |text: &str| text.replace(['`', '*'], "").trim().to_string();
    let titled = entry
        .strip_prefix("**")
        .and_then(|rest| rest.split_once("**"));
    match titled {
        Some((title, text)) => News {
            title: Some(plain(title)),
            text: plain(text.trim_start_matches(':')),
        },
        None => News {
            title: None,
            text: plain(entry),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHANGELOG: &str = include_str!("../../CHANGELOG.md");

    /// It is what the next `:update` shows, so it cannot be forgotten.
    #[test]
    fn this_version_is_in_the_changelog() {
        let version = Version::current();
        assert!(
            !of(CHANGELOG, version).is_empty(),
            "nothing about {version}"
        );
    }

    #[test]
    fn only_the_entries_of_the_version() {
        let text = "# Changelog\n\n## 0.2.0\n\n### New\n\n- **`:nodes`**: ztunnel\n  of each node.\n\
                    \n### Fixed\n\n- A bug.\n\nMore about it.\n\n## 0.1.9\n\n- Old.\n";
        let news = |title: Option<&str>, text: &str| News {
            title: title.map(String::from),
            text: text.to_string(),
        };
        let of = |version: &str| of(text, Version::parse(version).unwrap());
        let new = [
            news(Some(":nodes"), "ztunnel of each node."),
            news(None, "A bug."),
        ];
        assert_eq!(of("0.2.0"), new);
        assert_eq!(of("0.1.9"), [news(None, "Old.")]);
        assert_eq!(of("0.3.0"), []);
    }
}
