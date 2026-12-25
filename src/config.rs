//! Settings: how lazyistio reads a mesh.
//!
//! Each one comes from the config file, else from what was detected in the
//! cluster, else from Istio's default. The source is kept next to the value,
//! so a wrong guess can be seen and corrected. Values are per kube context:
//! two clusters rarely have the same Istio.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const ISTIO_SYSTEM: &str = "istio-system";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Setting {
    IstiodNamespace,
    IstiodDeployment,
    InjectionLabels,
    RootNamespace,
    GatewayNamespaces,
    LogLines,
}

impl Setting {
    /// In display order.
    pub const ALL: [Setting; 6] = [
        Setting::IstiodNamespace,
        Setting::IstiodDeployment,
        Setting::InjectionLabels,
        Setting::RootNamespace,
        Setting::GatewayNamespaces,
        Setting::LogLines,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Setting::IstiodNamespace => "istiod namespace",
            Setting::IstiodDeployment => "istiod deployment",
            Setting::InjectionLabels => "injection labels",
            Setting::RootNamespace => "root namespace",
            Setting::GatewayNamespaces => "gateway namespaces",
            Setting::LogLines => "log lines",
        }
    }

    pub fn about(self) -> &'static str {
        match self {
            Setting::IstiodNamespace => "Namespace of the control plane.",
            Setting::IstiodDeployment => "Deployment probed for version and readiness.",
            Setting::InjectionLabels => "Namespace labels that enable sidecar injection.",
            Setting::RootNamespace => {
                "Namespace whose policies and configuration apply to the whole mesh."
            }
            Setting::GatewayNamespaces => {
                "Additional namespaces searched for the VirtualServices shown in Inbound."
            }
            Setting::LogLines => "Number of istio-proxy log lines loaded per pod.",
        }
    }

    /// Whether more than one value makes sense.
    pub fn is_list(self) -> bool {
        matches!(self, Setting::InjectionLabels | Setting::GatewayNamespaces)
    }

    /// Whether the cluster is asked for it.
    pub fn is_detected(self) -> bool {
        !matches!(self, Setting::GatewayNamespaces | Setting::LogLines)
    }

    fn default_value(self) -> Vec<String> {
        let values: &[&str] = match self {
            Setting::IstiodNamespace | Setting::RootNamespace => &[ISTIO_SYSTEM],
            Setting::IstiodDeployment => &["istiod"],
            Setting::InjectionLabels => &["istio.io/rev", "istio-injection"],
            Setting::GatewayNamespaces => &[],
            Setting::LogLines => &["200"],
        };
        values.iter().map(|v| v.to_string()).collect()
    }

    /// Understand what the user typed. Empty input means no custom value.
    pub fn parse(self, input: &str) -> Result<Option<Vec<String>>, String> {
        let mut values: Vec<String> = Vec::new();
        for value in input.split([',', ' ']).filter(|v| !v.is_empty()) {
            if !values.iter().any(|v| v == value) {
                values.push(value.to_string());
            }
        }
        if values.is_empty() {
            return Ok(None);
        }
        if values.len() > 1 && !self.is_list() {
            return Err(format!("{} takes a single value", self.name()));
        }
        if self == Setting::LogLines {
            return match values[0].parse::<u32>() {
                Ok(1..=MAX_LOG_LINES) => Ok(Some(values)),
                _ => Err(format!("enter a number from 1 to {MAX_LOG_LINES}")),
            };
        }
        let label = self == Setting::InjectionLabels;
        let valid = |c: char| {
            c.is_ascii_lowercase()
                || c.is_ascii_digit()
                || matches!(c, '-' | '.')
                || label && (c.is_ascii_uppercase() || matches!(c, '/' | '_'))
        };
        match values.iter().find(|v| !v.chars().all(valid)) {
            Some(bad) => Err(format!("{bad:?} is not a valid name")),
            None => Ok(Some(values)),
        }
    }
}

const MAX_LOG_LINES: u32 = 10_000;

/// Custom values of one context, as stored in the file.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct Custom {
    #[serde(skip_serializing_if = "Option::is_none")]
    istiod_namespace: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    istiod_deployment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    injection_labels: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    root_namespace: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gateway_namespaces: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    log_lines: Option<u32>,
}

impl Custom {
    pub fn get(&self, setting: Setting) -> Option<Vec<String>> {
        let one = |v: &Option<String>| v.clone().map(|v| vec![v]);
        match setting {
            Setting::IstiodNamespace => one(&self.istiod_namespace),
            Setting::IstiodDeployment => one(&self.istiod_deployment),
            Setting::InjectionLabels => self.injection_labels.clone(),
            Setting::RootNamespace => one(&self.root_namespace),
            Setting::GatewayNamespaces => self.gateway_namespaces.clone(),
            Setting::LogLines => self.log_lines.map(|n| vec![n.to_string()]),
        }
    }

    /// `value` comes from [`Setting::parse`].
    pub fn set(&mut self, setting: Setting, value: Option<Vec<String>>) {
        let one = |v: Option<Vec<String>>| v.and_then(|v| v.into_iter().next());
        match setting {
            Setting::IstiodNamespace => self.istiod_namespace = one(value),
            Setting::IstiodDeployment => self.istiod_deployment = one(value),
            Setting::InjectionLabels => self.injection_labels = value,
            Setting::RootNamespace => self.root_namespace = one(value),
            Setting::GatewayNamespaces => self.gateway_namespaces = value,
            Setting::LogLines => self.log_lines = one(value).and_then(|n| n.parse().ok()),
        }
    }

    /// Hold hand-written values to the same rules as typed ones.
    fn check(&self) -> Result<(), String> {
        for setting in Setting::ALL {
            if let Some(values) = self.get(setting) {
                let valid = setting.parse(&values.join(","))?;
                if valid != Some(values) {
                    return Err(format!("invalid value for {}", setting.name()));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct File {
    contexts: BTreeMap<String, Custom>,
}

/// `$XDG_CONFIG_HOME/lazyistio/config.yaml`, or the one under `~/.config`.
pub fn default_path() -> Option<PathBuf> {
    let dir = |name: &str| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    let base = dir("XDG_CONFIG_HOME").or_else(|| Some(dir("HOME")?.join(".config")))?;
    Some(base.join("lazyistio").join("config.yaml"))
}

fn read(path: &Path) -> Result<File, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(File::default()),
        Err(e) => return Err(e.to_string()),
    };
    if text
        .lines()
        .all(|l| l.trim().is_empty() || l.trim_start().starts_with('#'))
    {
        return Ok(File::default());
    }
    let file: File = serde_saphyr::from_str(&text).map_err(|e| {
        // The first line says it all; the rest is a source excerpt.
        e.to_string().lines().next().unwrap_or_default().to_string()
    })?;
    for (context, custom) in &file.contexts {
        custom.check().map_err(|e| format!("{context}: {e}"))?;
    }
    Ok(file)
}

/// Custom values of a context. A missing file is an empty one.
pub fn load(path: &Path, context: &str) -> Result<Custom, String> {
    Ok(read(path)?.contexts.remove(context).unwrap_or_default())
}

/// Replace the values of a context, leaving the other contexts alone. A file
/// that cannot be understood is never overwritten.
pub fn save(path: &Path, context: &str, custom: &Custom) -> Result<(), String> {
    let mut file = read(path)?;
    if *custom == Custom::default() {
        file.contexts.remove(context);
    } else {
        file.contexts.insert(context.to_string(), custom.clone());
    }
    let text = serde_saphyr::to_string(&file).map_err(|e| e.to_string())?;
    // Follow links: the file may live in a dotfiles repository.
    let target = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let write = || {
        if let Some(dir) = target.parent() {
            std::fs::create_dir_all(dir)?;
        }
        // Written aside and renamed, so that a crash leaves the old one.
        let aside = target.with_extension("yaml.tmp");
        std::fs::write(&aside, &text)?;
        std::fs::rename(&aside, &target)
    };
    write().map_err(|e: std::io::Error| e.to_string())
}

/// What the cluster said about a setting.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Finding {
    pub value: Option<Vec<String>>,
    /// What else there is to know: other candidates, or why there is no value.
    pub note: Option<String>,
    /// The cluster could not be asked: `note` has the error.
    pub failed: bool,
}

impl Finding {
    pub fn found(values: Vec<String>) -> Self {
        Self {
            value: Some(values),
            ..Default::default()
        }
    }

    pub fn nothing(note: impl Into<String>) -> Self {
        Self {
            note: Some(note.into()),
            ..Default::default()
        }
    }

    pub fn failed(error: impl Into<String>) -> Self {
        Self {
            note: Some(error.into()),
            failed: true,
            ..Default::default()
        }
    }
}

pub type Detected = BTreeMap<Setting, Finding>;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Source {
    Custom,
    Detected,
    Default,
}

impl Source {
    pub fn name(self) -> &'static str {
        match self {
            Source::Custom => "custom",
            Source::Detected => "detected",
            Source::Default => "default",
        }
    }
}

pub fn resolve(setting: Setting, custom: &Custom, detected: &Detected) -> (Vec<String>, Source) {
    if let Some(value) = custom.get(setting) {
        return (value, Source::Custom);
    }
    match detected.get(&setting).and_then(|f| f.value.clone()) {
        Some(value) => (value, Source::Detected),
        None => (setting.default_value(), Source::Default),
    }
}

/// Every setting in effect, in the form the fetches use.
#[derive(Debug, Clone, PartialEq)]
pub struct MeshProfile {
    pub istiod_namespace: String,
    pub istiod_name: String,
    /// Namespace label keys that signal injection.
    pub injection_label_keys: Vec<String>,
    pub root_namespace: String,
    pub gateway_namespaces: Vec<String>,
    pub log_lines: i64,
}

impl MeshProfile {
    pub fn new(custom: &Custom, detected: &Detected) -> Self {
        let list = |setting| resolve(setting, custom, detected).0;
        let one = |setting| list(setting).into_iter().next().unwrap_or_default();
        Self {
            istiod_namespace: one(Setting::IstiodNamespace),
            istiod_name: one(Setting::IstiodDeployment),
            injection_label_keys: list(Setting::InjectionLabels),
            root_namespace: one(Setting::RootNamespace),
            gateway_namespaces: list(Setting::GatewayNamespaces),
            log_lines: one(Setting::LogLines).parse().unwrap_or(200),
        }
    }

    /// Namespaces where a VirtualService for a service of `ns` may be.
    pub fn route_namespaces(&self, ns: &str) -> Vec<String> {
        let mut out = vec![ns.to_string()];
        for place in std::iter::once(&self.root_namespace).chain(&self.gateway_namespaces) {
            if !out.contains(place) {
                out.push(place.clone());
            }
        }
        out
    }
}

impl Default for MeshProfile {
    fn default() -> Self {
        Self::new(&Custom::default(), &Detected::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn values(v: &[&str]) -> Vec<String> {
        v.iter().map(|v| v.to_string()).collect()
    }

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("lazyistio-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("lazyistio").join("config.yaml")
    }

    #[test]
    fn custom_wins_over_detected_over_default() {
        let setting = Setting::IstiodDeployment;
        let mut custom = Custom::default();
        let mut detected = Detected::new();
        let get = |c: &Custom, d: &Detected| {
            let (value, source) = resolve(setting, c, d);
            (value[0].clone(), source)
        };
        assert_eq!(get(&custom, &detected), ("istiod".into(), Source::Default));
        detected.insert(setting, Finding::failed("forbidden"));
        assert_eq!(get(&custom, &detected), ("istiod".into(), Source::Default));
        detected.insert(setting, Finding::found(values(&["istiod-1-29"])));
        assert_eq!(
            get(&custom, &detected),
            ("istiod-1-29".into(), Source::Detected)
        );
        custom.set(setting, Some(values(&["mine"])));
        assert_eq!(get(&custom, &detected), ("mine".into(), Source::Custom));
        custom.set(setting, None);
        assert_eq!(custom, Custom::default());
    }

    #[rstest]
    #[case(Setting::RootNamespace, " mesh-root ", Ok(Some(vec!["mesh-root"])))]
    #[case(Setting::RootNamespace, "", Ok(None))]
    #[case(Setting::RootNamespace, "a, b", Err(()))]
    #[case(Setting::RootNamespace, "Not_Valid", Err(()))]
    #[case(Setting::GatewayNamespaces, "a, b,a c", Ok(Some(vec!["a", "b", "c"])))]
    #[case(Setting::InjectionLabels, "istio.io/rev", Ok(Some(vec!["istio.io/rev"])))]
    #[case(Setting::LogLines, "500", Ok(Some(vec!["500"])))]
    #[case(Setting::LogLines, "0", Err(()))]
    #[case(Setting::LogLines, "many", Err(()))]
    fn typed_values(
        #[case] setting: Setting,
        #[case] input: &str,
        #[case] expected: Result<Option<Vec<&str>>, ()>,
    ) {
        let expected = expected.map(|v| v.map(|v| values(&v)));
        assert_eq!(setting.parse(input).map_err(|_| ()), expected);
    }

    #[test]
    fn file_keeps_the_other_contexts() {
        let path = temp("contexts");
        assert_eq!(load(&path, "lab"), Ok(Custom::default()));
        let mut lab = Custom::default();
        for (setting, value) in [
            (Setting::IstiodNamespace, vec!["mesh"]),
            (Setting::GatewayNamespaces, vec!["edge", "edge-2"]),
            (Setting::LogLines, vec!["500"]),
        ] {
            lab.set(setting, Some(values(&value)));
        }
        save(&path, "lab", &lab).unwrap();
        let mut prod = Custom::default();
        prod.set(Setting::RootNamespace, Some(values(&["root"])));
        save(&path, "arn:aws:eks:x:1:cluster/prod", &prod).unwrap();
        assert_eq!(load(&path, "lab"), Ok(lab));
        assert_eq!(load(&path, "arn:aws:eks:x:1:cluster/prod"), Ok(prod));
        // Back to nothing custom: the context leaves the file.
        save(&path, "lab", &Custom::default()).unwrap();
        assert!(!std::fs::read_to_string(&path).unwrap().contains("lab"));
    }

    #[rstest]
    #[case("contexts: [")]
    #[case("contexts:\n  lab:\n    istiodNamspace: typo\n")]
    #[case("contexts:\n  lab:\n    logLines: 0\n")]
    #[case("contexts:\n  lab:\n    rootNamespace: \"a b\"\n")]
    fn a_file_with_mistakes_is_reported_and_left_alone(#[case] text: &str) {
        let path = temp(&format!("broken-{}", text.len()));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        assert!(load(&path, "lab").is_err());
        assert!(save(&path, "lab", &Custom::default()).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    }

    #[test]
    #[cfg(unix)]
    fn a_linked_file_stays_a_link() {
        let path = temp("link");
        let real = path.parent().unwrap().join("dotfiles.yaml");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&real, "# nothing yet\n").unwrap();
        std::os::unix::fs::symlink(&real, &path).unwrap();
        let mut custom = Custom::default();
        custom.set(Setting::LogLines, Some(values(&["50"])));
        save(&path, "lab", &custom).unwrap();
        assert!(std::fs::symlink_metadata(&path).unwrap().is_symlink());
        assert_eq!(load(&real, "lab"), Ok(custom));
    }

    #[test]
    fn places_to_look_for_routes() {
        let mut custom = Custom::default();
        custom.set(Setting::GatewayNamespaces, Some(values(&["edge", "shop"])));
        let profile = MeshProfile::new(&custom, &Detected::new());
        assert_eq!(
            profile.route_namespaces("shop"),
            ["shop", "istio-system", "edge"]
        );
    }
}
