//! Text building blocks: colors, widths, wrapping, panels.

use super::theme;
use crate::mesh::envoy::Source;
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, HighlightSpacing, List, ListItem, ListState};
use std::ops::Range;

pub(super) fn fg(text: impl Into<String>, color: Color) -> Span<'static> {
    Span::styled(text.into(), Style::default().fg(color))
}

pub(super) fn bold(text: impl Into<String>, color: Color) -> Span<'static> {
    Span::styled(
        text.into(),
        Style::default().fg(color).add_modifier(Modifier::BOLD),
    )
}

pub(super) fn heading(text: impl Into<String>) -> Line<'static> {
    Line::from(bold(text, theme::BLUE))
}

pub(super) fn width(text: &str) -> usize {
    Span::raw(text).width()
}

/// Cut `text` to `max` columns, ending in `…` when something was removed.
pub(super) fn truncate(text: &str, max: usize) -> String {
    if width(text) <= max {
        return text.to_string();
    }
    let mut out = String::new();
    for c in text.chars() {
        if width(&out) + char_width(c) + 1 > max {
            break;
        }
        out.push(c);
    }
    if max > 0 {
        out.push('…');
    }
    out
}

/// Like [`truncate`], but keeps the last 5 characters: pods of one deployment
/// only differ in that suffix.
pub(super) fn truncate_pod(name: &str, max: usize) -> String {
    const SUFFIX: usize = 5;
    let len = name.chars().count();
    if len <= max || max < SUFFIX * 2 {
        return truncate(name, max);
    }
    let head: String = name.chars().take(max - SUFFIX - 1).collect();
    let tail: String = name.chars().skip(len - SUFFIX).collect();
    format!("{head}…{tail}")
}

/// `text` cut or padded to exactly `w` columns.
pub(super) fn cell(text: &str, w: usize) -> String {
    let text = truncate(text, w);
    let pad = w.saturating_sub(width(&text));
    text + &" ".repeat(pad)
}

pub(super) fn char_width(c: char) -> usize {
    if c.is_ascii() {
        1
    } else {
        width(c.encode_utf8(&mut [0; 4]))
    }
}

/// A bordered panel. `right` goes on the right end of the top border.
pub(super) fn panel(title: &str, right: impl Into<Line<'static>>, focused: bool) -> Block<'static> {
    let (border, title_color) = if focused {
        (theme::BLUE, theme::BLUE)
    } else {
        (theme::DIM, theme::TEXT)
    };
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border))
        .title_top(Line::from(bold(format!(" {title} "), title_color)))
        .title_top(right.into().right_aligned())
}

/// `Workloads /rev` while the list is filtered by text.
pub(super) fn with_filter(title: &str, filter: &str) -> String {
    if filter.is_empty() {
        title.to_string()
    } else {
        format!("{title} /{filter}")
    }
}

/// ` 3/7 ` for the panel corner, or empty when there is nothing to count.
pub(super) fn position(state: &ListState, len: usize) -> Line<'static> {
    match state.selected() {
        _ if len == 0 => Line::default(),
        Some(i) => Line::from(fg(format!(" {}/{len} ", i.min(len - 1) + 1), theme::GRAY)),
        None => Line::from(fg(format!(" {len} "), theme::GRAY)),
    }
}

pub(super) fn render_list(
    frame: &mut Frame,
    area: Rect,
    block: Block<'static>,
    items: Vec<ListItem<'static>>,
    state: &mut ListState,
    focused: bool,
) {
    let highlight = if focused {
        Style::default()
            .bg(theme::SELECTED)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().bg(theme::SELECTED_DIM)
    };
    let list = List::new(items)
        .block(block)
        .highlight_style(highlight)
        .highlight_symbol("▸ ")
        .highlight_spacing(HighlightSpacing::Always);
    frame.render_stateful_widget(list, area, state);
}

/// Columns a list row can use: the panel minus borders and the `▸ ` marker.
pub(super) fn row_width(area: Rect) -> usize {
    area.width.saturating_sub(4) as usize
}

/// Word-wrap to `max` columns. Continuation rows are indented past the first
/// row's own indentation, so wrapped tree nodes still read as one node. Those of
/// a check (`✓ route    VS reviews`) go under its value.
/// Doing it here (not in `Paragraph`) also gives the exact row count that
/// scrolling needs.
pub(super) fn wrap_line(line: Line<'static>, max: usize) -> Vec<Line<'static>> {
    if line.width() <= max || max == 0 {
        return vec![line];
    }
    let chars: Vec<(char, Style)> = line
        .spans
        .iter()
        .flat_map(|s| s.content.chars().map(|c| (c, s.style)))
        .collect();
    let lead = chars
        .iter()
        .take_while(|(c, _)| matches!(c, ' ' | '│' | '├' | '└' | '─'))
        .count();
    let indent = value_column(&chars, lead)
        .filter(|&column| column <= max / 2)
        .unwrap_or((lead + 2).min(max / 2));

    let mut rows = Vec::new();
    let mut start = 0;
    while start < chars.len() {
        let pad = if rows.is_empty() { 0 } else { indent };
        let (mut end, mut used) = (start, pad);
        while end < chars.len() && used + char_width(chars[end].0) <= max {
            used += char_width(chars[end].0);
            end += 1;
        }
        end = end.max(start + 1);
        let mut next = end;
        if end < chars.len() {
            // Prefer breaking at the last space, unless it is only leading
            // indentation.
            let floor = if rows.is_empty() { lead } else { start };
            if let Some(space) = (floor + 1..=end).rev().find(|&i| chars[i].0 == ' ') {
                end = space;
                next = space;
            }
            while next < chars.len() && chars[next].0 == ' ' {
                next += 1;
            }
        }
        let mut spans = vec![Span::raw(" ".repeat(pad))];
        for run in chars[start..end].chunk_by(|a, b| a.1 == b.1) {
            let text: String = run.iter().map(|(c, _)| c).collect();
            spans.push(Span::styled(text, run[0].1));
        }
        rows.push(Line::from(spans));
        start = next;
    }
    rows
}

/// Where the value of a check starts: after its mark, its label and the gap.
fn value_column(chars: &[(char, Style)], lead: usize) -> Option<usize> {
    let at = |i: usize| chars.get(i).map(|(c, _)| *c);
    if !matches!(at(lead)?, '✓' | '✗' | '?' | '▲' | '○') || at(lead + 1)? != ' ' {
        return None;
    }
    let gap = (lead + 2..chars.len()).find(|&i| at(i) == Some(' ') && at(i + 1) == Some(' '))?;
    let value = (gap..chars.len()).find(|&i| at(i) != Some(' '))?;
    Some(chars[..value].iter().map(|(c, _)| char_width(*c)).sum())
}

pub(super) fn error_line(err: &str) -> Line<'static> {
    Line::from(fg(format!("✗ {err}"), theme::RED))
}

pub(super) fn hint(text: impl Into<String>) -> Line<'static> {
    Line::from(fg(text, theme::GRAY))
}

/// `VS/reviews`, or `HR/shop/web` from another namespace.
pub(super) fn source_label(s: &Source, home: &str) -> String {
    format!("{}/{}", s.tag(), short_resource(&s.id, home))
}

/// `name`, or `ns/name` when the resource lives in another namespace.
pub(super) fn short_resource((ns, name): &(String, String), home: &str) -> String {
    if ns == home {
        name.clone()
    } else {
        format!("{ns}/{name}")
    }
}

pub(super) type Lines = Vec<Line<'static>>;

/// A blank line, then `text` in a dashed box.
pub(super) fn dashed_box(text: Lines, max: usize) -> Lines {
    let inner = max.saturating_sub(4);
    let edge = |left: &str, right: &str| {
        Line::from(fg(
            format!("{left}{}{right}", "╌".repeat(max.saturating_sub(2))),
            theme::DIM,
        ))
    };
    let mut out = vec![Line::default(), edge("╭", "╮")];
    for line in text.into_iter().flat_map(|l| wrap_line(l, inner)) {
        let pad = " ".repeat(inner.saturating_sub(line.width()));
        let mut spans = vec![fg("┆ ", theme::DIM)];
        spans.extend(line.spans);
        spans.extend([Span::raw(pad), fg(" ┆", theme::DIM)]);
        out.push(Line::from(spans));
    }
    out.push(edge("╰", "╯"));
    out
}

/// One of several to choose from, underlined while it is the one in effect.
pub(super) fn option(label: String, chosen: bool) -> Span<'static> {
    if chosen {
        let mut span = bold(label, theme::BLUE);
        span.style = span.style.add_modifier(Modifier::UNDERLINED);
        span
    } else {
        fg(label, theme::GRAY)
    }
}

/// Fixed head, the table, the row under the cursor, and versions of the box
/// below it.
pub(super) type TableView = (Lines, Lines, Option<Range<usize>>, Vec<Lines>);

/// `(branch, trunk)`: the connector of a tree node and the prefix its
/// children inherit.
pub(super) fn tree(last: bool) -> (&'static str, &'static str) {
    if last {
        ("└─ ", "   ")
    } else {
        ("├─ ", "│  ")
    }
}
