//! Settings of the current cluster.

use super::App;
use crate::config::{self, MeshProfile, Setting};
use std::path::PathBuf;

impl App {
    pub(super) fn apply_settings(&mut self) {
        self.profile = MeshProfile::new(&self.custom, &self.detected);
    }

    pub fn load_config(&mut self, path: PathBuf) {
        match config::load(&path, &self.context_name()) {
            Ok(custom) => {
                self.custom = custom;
                self.config_err = None;
            }
            Err(e) => {
                self.notice = Some(Err(format!("config file ignored, see :config — {e}")));
                self.config_err = Some(e);
            }
        }
        self.config_path = Some(path);
        self.apply_settings();
    }

    pub fn selected_setting(&self) -> Option<Setting> {
        Setting::ALL.get(self.config_cursor?).copied()
    }

    /// Change a setting (`None`: back to automatic), store it, and read the
    /// mesh again with it.
    pub(super) fn change_setting(&mut self, setting: Setting, value: Option<Vec<String>>) {
        let mut custom = self.custom.clone();
        custom.set(setting, value);
        let saved = match &self.config_path {
            Some(path) => config::save(path, &self.context_name(), &custom),
            None => Err("no home directory".to_string()),
        };
        self.notice = Some(match saved {
            Ok(()) => {
                self.config_err = None;
                Ok(format!("saved: {}", setting.name()))
            }
            Err(e) => Err(format!("not saved, applied to this session only: {e}")),
        });
        self.custom = custom;
        self.apply_settings();
        self.spawn_discover();
    }
}
