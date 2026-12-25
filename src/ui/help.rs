//! Help about the screen (`?`).

use super::text::{Lines, bold, cell, fg, heading, hint, width, wrap_line};
use super::theme;
use crate::app::{Help, page_of};
use ratatui::style::Color;
use ratatui::text::{Line, Span};

pub(super) fn help_body(help: &Help, max: usize) -> Lines {
    let page = if help.everywhere {
        page_of("everywhere")
    } else {
        Some(help.page)
    };
    let Some(page) = page else {
        return Vec::new();
    };
    let mut text: Lines = page.text.iter().map(|t| Line::from(*t)).collect();
    let mut list = |title: &str, items: Vec<(Span<'static>, String)>| {
        if !items.is_empty() {
            text.extend([Line::default(), heading(title)]);
        }
        for (name, about) in items {
            // The meaning stays in its own column, however many rows it takes.
            let left = name.width() + 2;
            let mut name = Some(name);
            for row in wrap_line(Line::from(about), max.saturating_sub(left).max(12)) {
                let words = row.to_string();
                let mut spans = match name.take() {
                    Some(name) => vec![name, Span::raw("  ")],
                    None => vec![Span::raw(" ".repeat(left))],
                };
                spans.push(Span::raw(words.trim_start().to_string()));
                text.push(Line::from(spans));
            }
        }
    };
    let keys = page.keys.iter().map(|(k, _)| width(k)).max().unwrap_or(0);
    list(
        "Keys",
        page.keys
            .iter()
            .map(|(key, about)| {
                let mut about = about.to_string();
                if *key == "x" && !help.codes.is_empty() {
                    about = format!("explain {}", help.codes.join(" and "));
                }
                (bold(cell(key, keys), theme::BLUE), about)
            })
            .collect(),
    );
    let symbols = page
        .symbols
        .iter()
        .map(|(s, _)| width(s))
        .max()
        .unwrap_or(0);
    list(
        "Symbols",
        page.symbols
            .iter()
            .map(|(s, about)| (fg(cell(s, symbols), color(s)), about.to_string()))
            .collect(),
    );
    if help.everywhere {
        text.extend([Line::default(), heading("Colors")]);
        for (color, name, about) in [
            (theme::GREEN, "green", "healthy"),
            (theme::YELLOW, "yellow", "needs attention"),
            (theme::RED, "red", "broken"),
            (theme::BLUE, "blue", "focus, keys and titles; never a state"),
            (theme::PURPLE, "purple", "names of Istio resources"),
        ] {
            text.push(Line::from(vec![
                fg(cell(name, 6), color),
                Span::raw(format!("  {about}")),
            ]));
        }
    } else {
        text.extend([Line::default(), hint("2 for what works everywhere")]);
    }
    text
}

/// Color of a symbol on the screens it is from.
fn color(symbol: &str) -> Color {
    match symbol.chars().next() {
        // The one symbol whose color is not a state.
        _ if symbol == "● ambient" => theme::PURPLE,
        Some('●' | '✓') => theme::GREEN,
        Some('▲' | '?') => theme::YELLOW,
        Some('✗') => theme::RED,
        Some('⇄' | '·' | '◀' | '$') => theme::BLUE,
        Some('○' | '≈' | '–') => theme::GRAY,
        _ => theme::TEXT,
    }
}
