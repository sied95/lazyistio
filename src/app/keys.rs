//! What the keys and the `:` commands do.

use super::{App, Filters, Focus, Prompt, PromptKind, ROUTES_TAB, XDS_TAB};
use crate::config::{self, Setting};
use crate::mesh::proxy_log;
use crate::palette::{self, Command, Names, Suggestion};
use anyhow::Result;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::widgets::ListState;

const PAGE: i32 = 15;

/// Move a list selection by `delta`, clamped to the list. The first move on a
/// list with no selection lands on the first item.
pub(super) fn step(state: &mut ListState, len: usize, delta: i32) {
    if len == 0 {
        return;
    }
    let next = match state.selected() {
        Some(i) => (i as i32 + delta).clamp(0, len as i32 - 1) as usize,
        None => 0,
    };
    state.select(Some(next));
}

/// The row `delta` away from `at`, in a list of `rows`.
fn moved(at: usize, delta: i32, rows: usize) -> usize {
    let last = rows.saturating_sub(1) as i64;
    (at as i64 + i64::from(delta)).clamp(0, last) as usize
}

impl App {
    /// Show one kind of resource, or all. True if that changes anything.
    pub(super) fn show_kind(&mut self, kind: Option<&'static str>) -> bool {
        let changed = self.resource_kind != kind;
        self.resource_kind = kind;
        if changed {
            self.resources_list = ListState::default().with_selected(Some(0));
        }
        changed
    }

    /// Next/previous kind among the ones present, with "all" in between.
    pub(super) fn cycle_kind(&mut self, delta: isize) {
        let mut options = vec![None];
        options.extend(self.resource_counts().iter().map(|(kind, _)| Some(*kind)));
        let current = options
            .iter()
            .position(|k| *k == self.resource_kind)
            .unwrap_or(0);
        let next = (current as isize + delta).rem_euclid(options.len() as isize);
        self.show_kind(options[next as usize]);
    }

    /// The text filter of the focused list, if it has one.
    pub(super) fn filter_mut(&mut self) -> Option<&mut String> {
        match self.focus {
            Focus::Detail if self.help.is_some() => None,
            Focus::Namespaces => Some(&mut self.filters.namespaces),
            Focus::Workloads => Some(&mut self.filters.workloads),
            Focus::Resources => Some(&mut self.filters.resources),
            Focus::Detail if self.explain.open => {
                self.listing_topics().then_some(&mut self.filters.explain)
            }
            Focus::Detail if self.gateways.open => Some(match self.gateways.routes {
                Some(_) => &mut self.filters.gateway_routes,
                None => &mut self.filters.gateways,
            }),
            Focus::Detail if self.analysis.open => Some(&mut self.filters.analysis),
            Focus::Detail if self.on_access_tab() => Some(&mut self.filters.access),
            Focus::Detail if self.showing_logs() => Some(&mut self.filters.logs),
            Focus::Detail if self.on_routes_tab() => Some(&mut self.filters.routes),
            Focus::Detail if self.on_xds_tab() => Some(&mut self.filters.pushed),
            _ => None,
        }
    }

    /// Whether `/` does something where the focus is.
    pub fn can_filter(&mut self) -> bool {
        self.filter_mut().is_some()
    }

    pub(super) fn set_filter(&mut self, text: String) {
        let Some(filter) = self.filter_mut() else {
            return;
        };
        *filter = text;
        // Positions in the old list mean nothing in the new one. Namespaces
        // wait for Enter: moving there loads the namespace.
        match self.focus {
            Focus::Workloads => self.workloads_list.select(Some(0)),
            Focus::Resources => self.resources_list.select(Some(0)),
            Focus::Detail if self.explain.open => self.explain.cursor = 0,
            Focus::Detail if self.gateways.open => match &mut self.gateways.routes {
                Some(open) => open.cursor = 0,
                None => self.gateways.cursor = 0,
            },
            Focus::Detail if self.analysis.open => self.analysis.cursor = 0,
            Focus::Detail => {
                let (access, logs) = (self.on_access_tab(), self.showing_logs());
                let Some(open) = &mut self.open else {
                    return;
                };
                if access {
                    open.access_cursor = 0;
                } else if logs {
                    open.logs_cursor = None;
                } else {
                    open.routes_cursor = 0;
                    open.inbound_cursor = 0;
                    open.pushed_cursor = 0;
                }
            }
            _ => {}
        }
    }

    pub(super) fn names(&self) -> Names {
        Names {
            namespaces: self.namespaces.iter().map(|n| n.name.clone()).collect(),
            services: self.known_services(),
            workloads: self.ns_workloads().iter().map(|w| w.name.clone()).collect(),
            resources: self
                .resources()
                .iter()
                .map(|r| (r.kind.clone(), r.name.clone()))
                .collect(),
        }
    }

    /// Services the sidecar of the open workload knows, as `name.namespace`.
    fn known_services(&self) -> Vec<String> {
        let clusters = self.envoy().into_iter().flat_map(|e| &e.clusters);
        let mut out: Vec<String> = clusters
            .filter_map(|c| crate::mesh::envoy::parse_cluster_name(&c.name))
            .filter(|c| c.direction == "outbound" && !c.fqdn.is_empty())
            .map(|c| crate::mesh::envoy::short_service(&c.fqdn, ""))
            .collect();
        out.sort();
        out.dedup();
        out
    }

    pub fn suggestions(&self) -> Vec<Suggestion> {
        match &self.prompt {
            Some(Prompt {
                kind: PromptKind::Command,
                text,
                ..
            }) => palette::suggest(text, &self.names()),
            Some(Prompt {
                kind: PromptKind::LogLevel,
                text,
                ..
            }) => proxy_log::CHOICES
                .iter()
                .filter(|(level, _)| level.starts_with(text.trim()))
                .map(|(level, hint)| Suggestion {
                    text: level.to_string(),
                    hint: hint.to_string(),
                })
                .collect(),
            _ => Vec::new(),
        }
    }

    /// Select a namespace by name and start from its first workload.
    pub(super) fn go_to_namespace(&mut self, name: &str) {
        let Some(index) = self.namespaces.iter().position(|n| n.name == name) else {
            return;
        };
        self.filters = Filters {
            // These are about the open workload, not the namespace.
            logs: std::mem::take(&mut self.filters.logs),
            routes: std::mem::take(&mut self.filters.routes),
            pushed: std::mem::take(&mut self.filters.pushed),
            gateways: std::mem::take(&mut self.filters.gateways),
            gateway_routes: std::mem::take(&mut self.filters.gateway_routes),
            explain: std::mem::take(&mut self.filters.explain),
            access: std::mem::take(&mut self.filters.access),
            ..Default::default()
        };
        self.namespaces_list.select(Some(index));
        self.workloads_list.select(Some(0));
        self.resources_list.select(Some(0));
        self.selected_resource = None;
    }

    /// Run a command of the `:` prompt. `Ok(true)` quits the app.
    pub(super) fn run_command(&mut self, command: Command) -> Result<bool, String> {
        self.close_help();
        match command {
            Command::Quit => return Ok(true),
            Command::Refresh => self.refresh(),
            Command::Update => self.open_update(),
            Command::Log => self.focus = Focus::Commands,
            Command::Config => {
                self.uncover();
                self.config_cursor = Some(0);
                self.detail_scroll = 0;
                self.focus = Focus::Detail;
            }
            Command::Analyze => self.open_analysis(),
            Command::Istiod => self.open_istiod(),
            Command::Where(host) => self.open_where(host)?,
            Command::Explain(code) => self.open_explain(code.as_deref()),
            Command::Gateways => self.open_gateways(),
            Command::Namespace(None) => self.focus = Focus::Namespaces,
            Command::Namespace(Some(ns)) => {
                self.go_to_namespace(&ns);
                self.focus = Focus::Workloads;
            }
            Command::Workloads { namespace } => {
                if let Some(ns) = namespace {
                    self.go_to_namespace(&ns);
                }
                self.focus = Focus::Workloads;
            }
            Command::OpenWorkload(name) => {
                self.filters.workloads.clear();
                let index = self.ns_workloads().iter().position(|w| w.name == name);
                self.workloads_list.select(index);
                self.select_highlighted_workload();
            }
            Command::Resources { kind, namespace } => {
                if let Some(ns) = namespace {
                    self.go_to_namespace(&ns);
                }
                self.filters.resources.clear();
                self.show_kind(kind);
                self.focus = Focus::Resources;
            }
            Command::OpenResource { kind, name } => {
                self.filters.resources.clear();
                self.show_kind(Some(kind));
                let index = self.visible_resources().iter().position(|r| r.name == name);
                self.resources_list.select(index);
                self.open_highlighted_resource();
                self.focus = Focus::Detail;
            }
            Command::Routes { inbound } => {
                self.run_command(Command::Tab(ROUTES_TAB))?;
                self.show_inbound = inbound;
            }
            Command::Simulate => {
                if self.open.is_none() {
                    self.run_command(Command::Tab(self.detail_tab))?;
                }
                self.ask_request();
            }
            Command::Tab(tab) => {
                if self.open.is_none() {
                    self.select_highlighted_workload();
                }
                let Some(open) = &mut self.open else {
                    return Err("open a workload first (:pods)".to_string());
                };
                open.back_to_tabs();
                self.selected_resource = None;
                self.uncover();
                self.detail_tab = tab;
                self.detail_scroll = 0;
                self.focus = Focus::Detail;
            }
        }
        Ok(false)
    }

    /// Handle a key while the prompt is open. True quits the app.
    pub(super) fn on_prompt_key(&mut self, key: KeyEvent) -> bool {
        let suggestions = self.suggestions();
        let Some(prompt) = &mut self.prompt else {
            return false;
        };
        let is_command = matches!(prompt.kind, PromptKind::Command);
        let is_request = matches!(prompt.kind, PromptKind::Request);
        let is_level = matches!(prompt.kind, PromptKind::LogLevel);
        let has_choices = is_command || is_level;
        // Answered as a whole, and empty is an answer too.
        let is_value = is_request || matches!(prompt.kind, PromptKind::Setting(_));
        let mut edited = false;
        match key.code {
            KeyCode::Esc => {
                if let Some(Prompt {
                    kind: PromptKind::Filter { before },
                    ..
                }) = self.prompt.take()
                {
                    self.set_filter(before);
                }
                return false;
            }
            KeyCode::Enter if is_level => {
                let Some(level) = suggestions.get(prompt.picked.unwrap_or(0)) else {
                    prompt.error = Some("not a level of Envoy".to_string());
                    return false;
                };
                self.prompt = None;
                self.command_to_copy = self.pod().map(|w| {
                    let context = self.kube_context.as_deref();
                    proxy_log::level_command(&level.text, &w.namespace, &w.name, context)
                });
                self.copy_requested = true;
                return false;
            }
            KeyCode::Enter if is_request => {
                let text = prompt.text.clone();
                match self.start_simulation(&text) {
                    Ok(()) => self.prompt = None,
                    Err(e) => {
                        if let Some(prompt) = &mut self.prompt {
                            prompt.error = Some(e);
                        }
                    }
                }
                return false;
            }
            KeyCode::Enter if is_value => {
                let PromptKind::Setting(setting) = prompt.kind else {
                    return false;
                };
                match setting.parse(&prompt.text) {
                    Ok(value) => {
                        self.prompt = None;
                        // Accepting the value on screen does not pin it.
                        let current = config::resolve(setting, &self.custom, &self.detected).0;
                        if value != Some(current) {
                            self.change_setting(setting, value);
                        }
                    }
                    Err(e) => prompt.error = Some(e),
                }
                return false;
            }
            KeyCode::Enter if is_command => {
                // What was picked, else what was typed, else the best match.
                let picked = prompt.picked.and_then(|i| suggestions.get(i));
                let typed = prompt.text.clone();
                let names = self.names();
                let command = match picked {
                    Some(s) => palette::parse(&s.text, &names),
                    None => palette::parse(&typed, &names).or_else(|e| {
                        match suggestions.first().filter(|_| !typed.trim().is_empty()) {
                            Some(s) => palette::parse(&s.text, &names),
                            None => Err(e),
                        }
                    }),
                };
                match command.and_then(|c| self.run_command(c)) {
                    Ok(quit) => {
                        // Unless the command asked for something else.
                        if matches!(&self.prompt, Some(p) if matches!(p.kind, PromptKind::Command))
                        {
                            self.prompt = None;
                        }
                        return quit;
                    }
                    Err(e) => {
                        if let Some(prompt) = &mut self.prompt {
                            prompt.error = Some(e);
                        }
                    }
                }
                return false;
            }
            KeyCode::Enter => {
                self.prompt = None;
                let visible = self.visible_namespaces();
                if self.focus == Focus::Namespaces
                    && !visible
                        .iter()
                        .any(|i| self.namespaces_list.selected() == Some(*i))
                    && let Some(first) = visible.first()
                {
                    self.namespaces_list.select(Some(*first));
                    self.workloads_list.select(Some(0));
                }
                return false;
            }
            KeyCode::Tab if is_command => {
                if let Some(s) = suggestions.get(prompt.picked.unwrap_or(0)) {
                    // A space invites the next word where one is possible.
                    let more = !s.text.contains(' ')
                        && !palette::suggest(&format!("{} ", s.text), &self.names()).is_empty();
                    if let Some(prompt) = &mut self.prompt {
                        prompt.text = s.text.clone() + if more { " " } else { "" };
                        prompt.picked = None;
                        prompt.error = None;
                    }
                }
                return false;
            }
            KeyCode::Down if has_choices && !suggestions.is_empty() => {
                let next = prompt
                    .picked
                    .map_or(0, |i| (i + 1).min(suggestions.len() - 1));
                prompt.picked = Some(next);
            }
            KeyCode::Up if has_choices => {
                prompt.picked = prompt.picked.and_then(|i| i.checked_sub(1));
            }
            KeyCode::Backspace => {
                // Backspace on an empty prompt leaves it, like in vim.
                if prompt.text.pop().is_none() && !is_value {
                    self.prompt = None;
                    return false;
                }
                edited = true;
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                prompt.text.clear();
                edited = true;
            }
            KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                prompt.text.push(c);
                edited = true;
            }
            _ => {}
        }
        if edited && let Some(prompt) = &mut self.prompt {
            prompt.picked = None;
            prompt.error = None;
            if !has_choices && !is_value {
                let text = prompt.text.clone();
                self.set_filter(text);
            }
        }
        false
    }

    /// Handle a key press. True quits the app.
    pub fn on_key(&mut self, key: KeyEvent) -> bool {
        self.notice = None;
        if self.update.stage.is_some() {
            return self.on_update_key(key);
        }
        if self.prompt.is_some() {
            return self.on_prompt_key(key);
        }
        // The splash has nothing to navigate yet.
        let ready = !self.starting() || self.config_cursor.is_some();
        if !ready && !matches!(key.code, KeyCode::Char('q') | KeyCode::Esc) {
            return false;
        }
        match key.code {
            KeyCode::Char('q') => return true,
            KeyCode::Esc => return !self.close_top(),
            KeyCode::Char('?') if self.help.is_some() => {
                self.close_help();
            }
            KeyCode::Char('?') => self.open_help(),
            KeyCode::Char('x') if !self.explain.open => {
                self.close_help();
                self.open_explain(None);
            }
            KeyCode::Char(c @ ('1' | '2')) if self.help.is_some() => self.show_help_tab(c == '2'),
            KeyCode::Char('0'..='9' | 'd' | 't' | 'T') | KeyCode::Enter
                if self.focus == Focus::Detail && self.help.is_some() => {}
            KeyCode::Enter if self.focus == Focus::Detail && self.explain.open => {
                self.open_listed_topic()
            }
            KeyCode::Char('1'..='9' | 'd' | 't' | 'T')
                if self.focus == Focus::Detail && self.explain.open => {}
            KeyCode::Char('r') if self.explain.open => self.refresh(),
            // The settings view shows the file and the cluster: read both.
            KeyCode::Char('r') if self.config_cursor.is_some() => {
                if let Some(path) = self.config_path.clone() {
                    self.load_config(path);
                }
                self.istioctl = crate::k8s::has_istioctl();
                self.spawn_discover();
            }
            KeyCode::Char('r') if self.gateways.open => self.refresh_gateways(),
            KeyCode::Char('r') if self.whereis.open => self.spawn_where_fetch(),
            KeyCode::Char('r') if self.istiod.open => self.spawn_istiod_fetch(),
            KeyCode::Char('r') => self.refresh(),
            KeyCode::Char(':') => {
                self.prompt = Some(Prompt {
                    kind: PromptKind::Command,
                    text: String::new(),
                    picked: None,
                    error: None,
                });
            }
            KeyCode::Char('/') if self.can_filter() => {
                let before = self.filter_mut().map(|f| f.clone()).unwrap_or_default();
                self.prompt = Some(Prompt {
                    text: before.clone(),
                    kind: PromptKind::Filter { before },
                    picked: None,
                    error: None,
                });
            }
            KeyCode::Char('y') => self.copy_requested = true,
            KeyCode::Char('L') if self.focus == Focus::Detail && self.showing_logs() => {
                self.prompt = Some(Prompt {
                    kind: PromptKind::LogLevel,
                    text: String::new(),
                    picked: Some(0),
                    error: None,
                });
            }
            KeyCode::Char('t') if self.focus == Focus::Resources => self.cycle_kind(1),
            KeyCode::Char('T') if self.focus == Focus::Resources => self.cycle_kind(-1),
            KeyCode::Char('t') if self.focus == Focus::Detail && self.on_xds_tab() => {
                self.cycle_pushed_kind(1)
            }
            KeyCode::Char('T') if self.focus == Focus::Detail && self.on_xds_tab() => {
                self.cycle_pushed_kind(-1)
            }
            KeyCode::PageUp => self.move_selection(-PAGE),
            KeyCode::PageDown => self.move_selection(PAGE),
            KeyCode::Tab | KeyCode::Right => self.move_focus(1),
            KeyCode::BackTab | KeyCode::Left => self.move_focus(-1),
            KeyCode::Up | KeyCode::Down => {
                let delta = if key.code == KeyCode::Up { -1 } else { 1 };
                self.move_selection(delta);
            }
            KeyCode::Char('d') if self.focus == Focus::Detail && self.config_cursor.is_some() => {
                if let Some(setting) = self.selected_setting()
                    && self.custom.get(setting).is_some()
                {
                    self.change_setting(setting, None);
                }
            }
            KeyCode::Enter if self.focus == Focus::Detail && self.config_cursor.is_some() => {
                if self.config_err.is_some() {
                    // Saving would fail, and the change would not last.
                    self.notice = Some(Err(
                        "fix the config file before changing settings".to_string()
                    ));
                } else if let Some(setting) = self.selected_setting() {
                    let (value, _) = config::resolve(setting, &self.custom, &self.detected);
                    self.prompt = Some(Prompt {
                        kind: PromptKind::Setting(setting),
                        text: value.join(", "),
                        picked: None,
                        error: None,
                    });
                }
            }
            KeyCode::Enter if self.focus == Focus::Detail && self.simulating() => {
                self.ask_request()
            }
            KeyCode::Enter => {
                if self.focus == Focus::Cluster {
                    self.open_istiod();
                } else if self.focus == Focus::Detail && self.gateways.open {
                    self.open_gateway_routes();
                } else if self.focus == Focus::Detail && self.analysis.open {
                    self.open_analyzed();
                } else if self.focus == Focus::Detail && self.on_access_tab() {
                    self.open_policy();
                } else if self.focus == Focus::Workloads {
                    self.select_highlighted_workload();
                } else if self.focus == Focus::Resources {
                    self.open_highlighted_resource();
                    if self.selected_resource.is_some() {
                        self.focus = Focus::Detail;
                    }
                } else if self.focus == Focus::Detail && self.showing_logs() {
                    self.open_request();
                } else if self.focus == Focus::Detail && self.on_xds_tab() {
                    self.open_pushed();
                } else if self.focus == Focus::Detail
                    && self.selected_resource.is_none()
                    && !self.covered()
                {
                    self.open_blamed_resource();
                }
            }
            KeyCode::Char('1') if self.gateways.open => {
                self.close_gateway_routes();
            }
            KeyCode::Char('2') if self.gateways.open => self.open_gateway_routes(),
            // The keys below act on a view that is covered.
            KeyCode::Char(_) if self.covered() => {}
            KeyCode::Char('s') if self.simulating() || self.on_routes_tab() => self.ask_request(),
            KeyCode::Char('w') if self.simulating() || self.on_routes_tab() => {
                if let Err(e) = self.open_where(None) {
                    self.notice = Some(Err(e));
                }
            }
            KeyCode::Char('e') if self.simulating() => self.switch_simulation(),
            KeyCode::Char(c @ ('1' | '2')) if self.simulating() => {
                if self.simulating_gateway() != (c == '2') {
                    self.switch_simulation();
                }
            }
            KeyCode::Char(_) if self.simulating() => {}
            KeyCode::Char(c) if self.selected_resource.is_some() => {
                if let '1' | '2' = c {
                    self.resource_tab = if c == '1' { 0 } else { 1 };
                    self.detail_scroll = 0;
                }
            }
            KeyCode::Char(c) if self.request().is_some() => {
                let has_diagnosis = self.request().is_some_and(|r| r.entry.is_some());
                if let ('1' | '2', true) = (c, has_diagnosis) {
                    if let Some(open) = &mut self.open {
                        open.request_tab = if c == '1' { 0 } else { 1 };
                    }
                    self.detail_scroll = 0;
                }
            }
            KeyCode::Char(_) if self.detail_tab == XDS_TAB && self.showing_pushed() => {}
            KeyCode::Char('e') if self.on_routes_tab() => {
                self.show_inbound = !self.show_inbound;
                self.detail_scroll = 0;
            }
            KeyCode::Char(c @ '1'..='7') => {
                self.detail_tab = (c.to_digit(10).unwrap_or(1) - 1) as usize;
                self.detail_scroll = 0;
            }
            _ => {}
        }
        false
    }

    /// Move focus to the next (`1`) or previous (`-1`) panel, wrapping.
    pub fn move_focus(&mut self, delta: isize) {
        const ORDER: [Focus; 6] = [
            Focus::Cluster,
            Focus::Namespaces,
            Focus::Workloads,
            Focus::Resources,
            Focus::Commands,
            Focus::Detail,
        ];
        let current = ORDER.iter().position(|f| *f == self.focus).unwrap_or(0) as isize;
        self.focus = ORDER[(current + delta).rem_euclid(ORDER.len() as isize) as usize];
    }

    pub fn move_selection(&mut self, delta: i32) {
        match self.focus {
            Focus::Namespaces => {
                // Step over the visible ones, but keep the real index: the
                // selection says which namespace is loaded.
                let visible = self.visible_namespaces();
                let current = self.namespaces_list.selected();
                let position = visible.iter().position(|i| Some(*i) == current);
                let mut state = ListState::default().with_selected(position);
                step(&mut state, visible.len(), delta);
                if let Some(next) = state.selected().and_then(|p| visible.get(p)) {
                    self.namespaces_list.select(Some(*next));
                }
            }
            Focus::Workloads => {
                let len = self.selected_ns_workloads().len();
                step(&mut self.workloads_list, len, delta);
            }
            Focus::Resources => {
                let len = self.visible_resources().len();
                step(&mut self.resources_list, len, delta);
                // With a resource open, the detail view follows the cursor.
                if self.selected_resource.is_some() {
                    self.open_highlighted_resource();
                }
            }
            Focus::Detail if self.help.is_some() => {
                self.detail_scroll = (self.detail_scroll as i32 + delta).max(0) as u16;
            }
            Focus::Detail if self.listing_topics() => {
                let last = self.listed_topics().len().saturating_sub(1) as i64;
                self.explain.cursor =
                    (self.explain.cursor as i64 + delta as i64).clamp(0, last) as usize;
            }
            Focus::Detail if self.config_cursor.is_some() && !self.explain.open => {
                let row = self.config_cursor.unwrap_or(0);
                let last = Setting::ALL.len() as i64 - 1;
                self.config_cursor = Some((row as i64 + delta as i64).clamp(0, last) as usize);
            }
            Focus::Detail if self.gateways.open && !self.explain.open => {
                self.move_gateway_cursor(delta)
            }
            Focus::Detail if self.analysis.open && !self.explain.open => {
                let last = self.visible_messages().len().saturating_sub(1) as i64;
                self.analysis.cursor =
                    (self.analysis.cursor as i64 + delta as i64).clamp(0, last) as usize;
            }
            Focus::Detail if self.on_access_tab() => {
                let rows = self
                    .access_report()
                    .map_or(0, |(report, _)| report.rows.len());
                if let Some(open) = &mut self.open {
                    open.access_cursor = moved(open.access_cursor, delta, rows);
                }
            }
            Focus::Detail if self.showing_logs() => {
                let lines = self.log_lines().len();
                if let (Some(current), Some(open)) = (self.log_cursor(), &mut self.open) {
                    let next = moved(current, delta, lines);
                    open.logs_cursor = (next + 1 < lines).then_some(next);
                }
            }
            Focus::Detail if self.showing_inbound() => {
                let (rows, cursor) = self.table_rows();
                let next = moved(cursor, delta, rows.len());
                if let Some(open) = &mut self.open {
                    open.inbound_cursor = next;
                }
            }
            Focus::Detail if self.on_xds_tab() => {
                let rows = self.visible_pushed().len();
                if let Some(open) = &mut self.open {
                    open.pushed_cursor = moved(open.pushed_cursor, delta, rows);
                }
            }
            Focus::Detail if self.showing_routes() => {
                let rows = self.visible_routes().len();
                if let Some(open) = &mut self.open {
                    open.routes_cursor = moved(open.routes_cursor, delta, rows);
                }
            }
            Focus::Detail => {
                self.detail_scroll = (self.detail_scroll as i32 + delta).max(0) as u16;
            }
            Focus::Commands => self.commands.move_cursor(delta),
            Focus::Cluster => {}
        }
    }
}
