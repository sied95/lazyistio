//! The bottom line: key hints, notices, and the `:` and `/` prompts.

use super::panels::kind_tag;
use super::text::{bold, cell, fg, panel, position, render_list, row_width, width};
use super::theme;
use crate::app::{App, Focus, Prompt, PromptKind, XDS_TAB};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, ListItem, ListState, Paragraph};

/// The `:` or `/` line at the bottom, with the completions of `:` above it.
pub(super) fn render_prompt(frame: &mut Frame, app: &App, prompt: &Prompt, main: Rect, line: Rect) {
    let mark = match prompt.kind {
        PromptKind::Command => ":".to_string(),
        PromptKind::Filter { .. } => "/".to_string(),
        PromptKind::Setting(setting) => format!("{}: ", setting.name()),
        PromptKind::Request => "simulate: ".to_string(),
        PromptKind::LogLevel => "log level: ".to_string(),
    };
    let keys = match prompt.kind {
        PromptKind::Command => "   enter go  tab complete  esc cancel",
        PromptKind::Filter { .. } => "   enter apply  esc revert",
        PromptKind::Setting(s) if s.is_list() => "   enter save  esc cancel  (comma-separated)",
        PromptKind::Setting(_) => "   enter save  esc cancel",
        PromptKind::LogLevel => "   ↑↓ choose  enter copy the command  esc cancel",
        PromptKind::Request => "   enter run  esc cancel  (METHOD host:port/path header=value)",
    };
    let hint = match &prompt.error {
        Some(e) => fg(format!("   ✗ {e}"), theme::RED),
        None => fg(keys, theme::GRAY),
    };
    // Too long for the line: what is being typed is at the end.
    let room = (line.width as usize).saturating_sub(width(&mark) + 1);
    let mut shown = prompt.text.as_str();
    while width(shown) > room {
        let mut chars = shown.chars();
        chars.next();
        shown = chars.as_str();
    }
    let cursor = line.x + (width(&mark) + width(shown)) as u16;
    let input = Line::from(vec![
        bold(mark, theme::BLUE),
        Span::raw(shown.to_string()),
        hint,
    ]);
    frame.render_widget(Paragraph::new(input), line);
    frame.set_cursor_position((cursor.min(line.right().saturating_sub(1)), line.y));

    let suggestions = app.suggestions();
    if suggestions.is_empty() {
        return;
    }
    let height = (suggestions.len() as u16 + 2).min(14).min(main.height);
    let popup = Rect {
        x: main.x,
        y: main.bottom() - height,
        width: main.width.min(64),
        height,
    };
    let text_width = suggestions
        .iter()
        .map(|s| width(&s.text))
        .max()
        .unwrap_or(0);
    let max = row_width(popup);
    let text_width = text_width.min(max.saturating_sub(18));
    let items = suggestions
        .iter()
        .map(|s| {
            ListItem::new(Line::from(vec![
                Span::raw(cell(&s.text, text_width)),
                fg(format!("  {}", s.hint), theme::GRAY),
            ]))
        })
        .collect();
    let mut state = ListState::default().with_selected(prompt.picked);
    frame.render_widget(Clear, popup);
    frame
        .buffer_mut()
        .set_style(popup, Style::default().fg(theme::TEXT).bg(theme::BG));
    let title = match prompt.kind {
        PromptKind::LogLevel => "Level of this proxy",
        _ => "Go to",
    };
    let block = panel(title, position(&state, suggestions.len()), true);
    render_list(frame, popup, block, items, &mut state, true);
}

/// Key hints for what the focused panel can do right now.
pub(super) fn render_hints(frame: &mut Frame, app: &mut App, area: Rect) {
    if let Some(notice) = &app.notice {
        let line = match notice {
            Ok(text) => fg(format!(" ✓ {text}"), theme::GREEN),
            Err(text) => fg(format!(" ▲ {text}"), theme::YELLOW),
        };
        frame.render_widget(Paragraph::new(Line::from(line)), area);
        return;
    }
    let mut keys = hints(app);
    // Too long for the screen: leave out the hints that work everywhere rather
    // than cutting the line in the middle.
    for general in ["r", "tab", "1-7", "/", "w", "x", ":", "y"] {
        let needed: usize = keys.iter().map(|(k, a)| width(k) + width(a) + 3).sum();
        if needed > area.width as usize {
            keys.retain(|(key, _)| key != general);
        }
    }

    let mut spans = Vec::new();
    for (key, action) in keys {
        spans.push(bold(format!(" {key}"), theme::BLUE));
        spans.push(fg(format!(" {action} "), theme::GRAY));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

/// `(key, action)` for what is in focus.
pub(super) fn hints(app: &mut App) -> Vec<(String, String)> {
    let can_filter = app.can_filter();
    let blamed_name;
    let mut keys: Vec<(&str, &str)> = Vec::new();
    match app.focus {
        Focus::Cluster => keys.push(("enter", "istiod health")),
        Focus::Detail if app.help.is_none() && app.screen() == "empty" => {}
        Focus::Detail
            if app.help.is_some()
                || !app.listing_topics()
                    && app.config_cursor.is_none()
                    && !app.gateways.open
                    && !app.analysis.open
                    && !app.on_access_tab()
                    && !app.showing_logs()
                    && !app.on_routes_tab()
                    && !app.on_xds_tab() =>
        {
            keys.push(("↑↓", "scroll"))
        }
        _ => keys.push(("↑↓", "navigate")),
    }
    if matches!(app.focus, Focus::Workloads | Focus::Resources) {
        keys.push(("enter", "open"));
    }
    if app.help.is_some() {
        keys.extend([("1-2", "tabs"), ("esc", "back")]);
    } else if app.explain.open {
        if app.listing_topics() && app.focus == Focus::Detail {
            keys.push(("enter", "read"));
        }
        keys.push((
            "esc",
            if app.listing_topics() {
                "close"
            } else {
                "back"
            },
        ));
    } else if app.config_cursor.is_some() {
        if app.focus == Focus::Detail {
            keys.push(("enter", "edit"));
            if app
                .selected_setting()
                .is_some_and(|s| app.custom.get(s).is_some())
            {
                keys.push(("d", "reset"));
            }
        }
        keys.push(("esc", "close"));
    } else if app.analysis.open {
        if app.focus == Focus::Detail {
            keys.push(("enter", "resource"));
        }
        keys.push(("esc", "close"));
    } else if app.whereis.open {
        keys.push(("esc", "close"));
    } else if app.gateways.open {
        if app.gateways.routes.is_some() {
            keys.push(("esc", "back"));
        } else {
            keys.extend([("enter", "routes"), ("esc", "close")]);
        }
    } else if app.istiod.open {
        keys.push(("esc", "close"));
    } else if app.selected_resource.is_some() {
        keys.extend([("1-2", "tabs"), ("esc", "close")]);
    } else if let Some(s) = &app.simulation {
        let other = if s.through_gateway {
            "from workload"
        } else {
            "via gateway"
        };
        keys.extend([
            ("s", "edit"),
            ("e", other),
            ("w", "where"),
            ("x", "explain"),
            ("esc", "close"),
        ]);
    } else if let Some(request) = &app.request {
        let blamed = request.diagnosis.as_ref().and_then(|d| d.resource.as_ref());
        if let Some(r) = blamed.filter(|_| app.focus == Focus::Detail) {
            let tag = kind_tag(r["kind"].as_str().unwrap_or("")).0;
            blamed_name = format!("{tag} {}", r["metadata"]["name"].as_str().unwrap_or(""));
            keys.push(("enter", &blamed_name));
        }
        if request.entry.is_some() {
            keys.extend([("1-2", "tabs"), ("x", "explain")]);
        }
        keys.push(("esc", "back"));
    } else if app.detail_tab == XDS_TAB && app.open_pushed.is_some() {
        keys.push(("esc", "back"));
    } else if app.selected_workload.is_some() {
        if app.focus == Focus::Detail && app.on_access_tab() {
            keys.push(("enter", "policy"));
        }
        if app.focus == Focus::Detail && app.showing_logs() {
            keys.extend([("enter", "diagnose"), ("x", "explain"), ("L", "level")]);
        }
        if app.focus == Focus::Detail && app.on_xds_tab() {
            keys.extend([("enter", "YAML"), ("t", "type")]);
        }
        if app.showing_routes() {
            keys.extend([("e", "inbound"), ("s", "simulate"), ("w", "where")]);
        } else if app.showing_inbound() {
            keys.extend([("e", "outbound"), ("s", "simulate"), ("w", "where")]);
        }
        keys.push(("1-7", "tabs"));
    }
    if app.focus == Focus::Resources && app.resource_counts().len() > 1 {
        keys.push(("t", "kind"));
    }
    keys.push(("y", "copy"));
    keys.push((":", "go to"));
    if can_filter {
        keys.push(("/", "filter"));
    }
    keys.extend([
        ("tab", "panel"),
        ("r", "refresh"),
        ("?", "help"),
        ("q", "quit"),
    ]);
    keys.into_iter()
        .map(|(k, a)| (k.to_string(), a.to_string()))
        .collect()
}
