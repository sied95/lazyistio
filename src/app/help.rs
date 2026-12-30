//! What each screen is and which keys it takes (`?`). The texts are in
//! `src/explain/help.md`.

use super::{ACCESS_TAB, App, Focus, LOGS_TAB, MTLS_TAB, ROUTES_TAB, XDS_TAB};
use std::sync::LazyLock;

#[derive(Debug, PartialEq)]
pub struct Page {
    pub id: &'static str,
    pub title: &'static str,
    pub text: Vec<&'static str>,
    /// `(key, what it does)`.
    pub keys: Vec<(&'static str, &'static str)>,
    /// `(symbol, meaning)`.
    pub symbols: Vec<(&'static str, &'static str)>,
}

pub static PAGES: LazyLock<Vec<Page>> = LazyLock::new(|| {
    include_str!("../explain/help.md")
        .split("\n# ")
        .skip(1)
        .filter_map(page)
        .collect()
});

fn page(entry: &'static str) -> Option<Page> {
    let mut lines = entry.lines().map(str::trim).filter(|l| !l.is_empty());
    let (id, title) = lines.next()?.split_once('|')?;
    let mut out = Page {
        id: id.trim(),
        title: title.trim(),
        text: Vec::new(),
        keys: Vec::new(),
        symbols: Vec::new(),
    };
    let mut section = "";
    for line in lines {
        if let Some(name) = line.strip_prefix("## ") {
            section = name;
        } else if let Some(item) = line.strip_prefix("- ").and_then(|i| i.split_once(" | ")) {
            if section == "Keys" {
                &mut out.keys
            } else {
                &mut out.symbols
            }
            .push(item);
        } else {
            out.text.push(line);
        }
    }
    Some(out)
}

pub fn page_of(id: &str) -> Option<&'static Page> {
    PAGES.iter().find(|p| p.id == id)
}

pub struct Help {
    pub page: &'static Page,
    /// Codes that `x` explains there.
    pub codes: Vec<&'static str>,
    /// The second tab: what works everywhere.
    pub everywhere: bool,
    focus: Focus,
    scroll: u16,
}

impl App {
    /// The screen the user is looking at, as an id of `help.md`.
    pub fn screen(&self) -> &'static str {
        match self.focus {
            Focus::Cluster => return "cluster",
            Focus::Namespaces => return "namespaces",
            Focus::Workloads => return "workloads",
            Focus::Resources => return "resources",
            Focus::Commands => return "commands",
            Focus::Detail => {}
        }
        if self.explain.open {
            if self.listing_topics() {
                "explain-list"
            } else {
                "explain"
            }
        } else if self.config_cursor.is_some() {
            "settings"
        } else if self.istiod.open {
            "istiod"
        } else if self.analysis.open && self.analysis.migration {
            "migrate"
        } else if self.analysis.open {
            "analyze"
        } else if self.whereis.open {
            "where"
        } else if self.gateways.open {
            if self.gateways.routes.is_some() {
                "gateway-routes"
            } else {
                "gateways"
            }
        } else if self.selected_resource.is_some() {
            "resource"
        } else if self.selected_workload.is_none() {
            "empty"
        } else if self.simulation.is_some() {
            "simulation"
        } else if self.request.is_some() {
            "request"
        } else {
            match self.detail_tab {
                ROUTES_TAB if self.show_inbound => "inbound",
                ROUTES_TAB => "outbound",
                1 => "clusters",
                LOGS_TAB => "logs",
                ACCESS_TAB => "access",
                MTLS_TAB => "mtls",
                XDS_TAB if self.open_pushed.is_some() => "pushed",
                XDS_TAB => "xds",
                _ => "endpoints",
            }
        }
    }

    pub(super) fn open_help(&mut self) {
        let Some(page) = page_of(self.screen()) else {
            return;
        };
        let codes = if self.focus == Focus::Detail {
            self.codes_in_sight()
        } else {
            Vec::new()
        };
        self.help = Some(Help {
            page,
            codes: codes.iter().map(|t| t.code).collect(),
            everywhere: false,
            focus: self.focus,
            scroll: self.detail_scroll,
        });
        self.detail_scroll = 0;
        self.focus = Focus::Detail;
    }

    /// Back to the screen it is about, as it was. True if it was open.
    pub(super) fn close_help(&mut self) -> bool {
        let Some(help) = self.help.take() else {
            return false;
        };
        self.detail_scroll = help.scroll;
        if self.focus == Focus::Detail {
            self.focus = help.focus;
        }
        true
    }

    pub(super) fn show_help_tab(&mut self, everywhere: bool) {
        if let Some(help) = &mut self.help {
            help.everywhere = everywhere;
            self.detail_scroll = 0;
        }
    }
}
