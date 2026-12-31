//! The `:update` window.

use super::text::{Lines, bold, error_line, fg, heading, hint, panel, truncate, width, wrap_line};
use super::theme;
use crate::app::{App, Stage, percent};
use crate::update::{How, News, Offer, Step, Version};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Padding, Paragraph};

const WIDTH: u16 = 64;

pub(super) fn render_update(frame: &mut Frame, stage: &Stage, area: Rect) {
    let max = WIDTH.min(area.width).saturating_sub(4) as usize;
    // Without the borders and the keys.
    let room = area.height.saturating_sub(4) as usize;
    let mut lines: Lines = body(stage, max, room)
        .into_iter()
        .flat_map(|line| wrap_line(line, max))
        .collect();
    lines.push(Line::default());
    lines.push(keys(stage));
    let height = (lines.len() as u16 + 2).min(area.height);
    let window = Rect {
        x: area.x + (area.width - WIDTH.min(area.width)) / 2,
        y: area.y + (area.height - height) / 2,
        width: WIDTH.min(area.width),
        height,
    };
    frame.render_widget(Clear, window);
    frame
        .buffer_mut()
        .set_style(window, Style::default().fg(theme::TEXT).bg(theme::BG));
    let block = panel("Update", "", true).padding(Padding::horizontal(1));
    frame.render_widget(Paragraph::new(lines).block(block), window);
}

fn body(stage: &Stage, max: usize, room: usize) -> Lines {
    match stage {
        Stage::Looking => vec![Line::from(fg("Looking for a new version…", theme::GRAY))],
        Stage::UpToDate => vec![Line::from(vec![
            fg("✓ ", theme::GREEN),
            Span::raw(format!("lazyistio is up to date ({})", Version::current())),
        ])],
        Stage::Offered(offer) => {
            let mut lines = head(offer, max);
            lines.push(Line::default());
            match &offer.how {
                How::Here { .. } => {
                    lines.push(Line::from(fg(offer.version.notes(), theme::GRAY)));
                }
                How::ByHand(by_hand) => {
                    lines.push(Line::from(format!("{} To update it:", by_hand.why)));
                    lines.push(Line::from(bold(
                        format!("  {}", by_hand.command),
                        theme::BLUE,
                    )));
                }
            }
            lines
        }
        Stage::Installing(offer, step) => {
            let mut lines = head(offer, max);
            lines.push(Line::default());
            lines.extend(steps(*step, false, max));
            lines
        }
        Stage::Installed(version, news) => {
            let mut lines = vec![Line::from(vec![
                fg("✓ ", theme::GREEN),
                bold(format!("Updated to {version}"), theme::TEXT),
                fg("   start lazyistio again to use it", theme::GRAY),
            ])];
            if !news.is_empty() {
                lines.extend([Line::default(), heading("What's new")]);
                lines.extend(what_is_new(news, max, room));
            }
            lines
        }
        Stage::Failed(None, error) => vec![error_line(error)],
        Stage::Failed(Some((offer, step)), error) => {
            let mut lines = head(offer, max);
            lines.push(Line::default());
            lines.extend(steps(*step, true, max));
            lines.push(Line::default());
            lines.push(error_line(error));
            lines.push(Line::from(fg(
                format!("Nothing was changed: {} stays.", Version::current()),
                theme::GRAY,
            )));
            lines
        }
    }
}

/// The entries that fit in a window of `room` lines, whole.
fn what_is_new(news: &[News], max: usize, room: usize) -> Lines {
    // The version, a blank and the heading; and how many are left out.
    let room = room.saturating_sub(3 + 1);
    let mut lines = Lines::new();
    for (i, entry) in news.iter().enumerate() {
        let mut spans = vec![fg("● ", theme::BLUE)];
        if let Some(title) = &entry.title {
            spans.push(bold(title.clone(), theme::TEXT));
            spans.push(Span::raw("  "));
        }
        spans.push(fg(entry.text.clone(), theme::GRAY));
        let wrapped = wrap_line(Line::from(spans), max);
        if lines.len() + wrapped.len() > room {
            lines.push(hint(format!(
                "  {} more in the release notes",
                news.len() - i
            )));
            break;
        }
        lines.extend(wrapped);
    }
    lines
}

fn head(offer: &Offer, max: usize) -> Lines {
    let mut versions = vec![
        fg(format!("{} → ", Version::current()), theme::GRAY),
        bold(offer.version.to_string(), theme::BLUE),
    ];
    if let How::Here { size: Some(size) } = offer.how {
        versions.push(fg(format!("   {}", megabytes(size)), theme::GRAY));
    }
    let path = offer.path.display().to_string();
    vec![
        Line::from(versions),
        Line::from(fg(truncate(&path, max), theme::GRAY)),
    ]
}

fn steps(now: Step, failed: bool, max: usize) -> Lines {
    const NAMES: [&str; 3] = ["download", "checksum", "install"];
    let at = match now {
        Step::Download { .. } => 0,
        Step::Verify => 1,
        Step::Install => 2,
    };
    let row = |(i, name): (usize, &&str)| {
        let (mark, color) = match i.cmp(&at) {
            std::cmp::Ordering::Less => ("✓", theme::GREEN),
            std::cmp::Ordering::Equal if failed => ("✗", theme::RED),
            std::cmp::Ordering::Equal => ("●", theme::BLUE),
            std::cmp::Ordering::Greater => ("○", theme::GRAY),
        };
        let label = format!("{mark} {name:<10}");
        let room = max.saturating_sub(width(&label));
        let mut spans = vec![fg(label, color)];
        if i == at {
            spans.extend(progress(now, room));
        }
        Line::from(spans)
    };
    NAMES.iter().enumerate().map(row).collect()
}

fn progress(step: Step, room: usize) -> Vec<Span<'static>> {
    let Step::Download { done, .. } = step else {
        return Vec::new();
    };
    let Some(percent) = percent(step) else {
        return vec![fg(megabytes(done), theme::GRAY)];
    };
    let bar = room.saturating_sub(5);
    let full = bar * percent as usize / 100;
    vec![
        fg("█".repeat(full), theme::BLUE),
        fg("░".repeat(bar - full), theme::DIM),
        Span::raw(format!(" {percent:>3}%")),
    ]
}

fn megabytes(bytes: u64) -> String {
    format!("{:.1} MB", bytes as f64 / 1e6)
}

fn keys(stage: &Stage) -> Line<'static> {
    let keys: &[(&str, &str)] = match stage {
        Stage::Looking => &[("esc", "cancel")],
        Stage::UpToDate => &[("esc", "close"), ("q", "quit")],
        Stage::Installed(..) => &[("o", "release notes"), ("esc", "close"), ("q", "quit")],
        Stage::Offered(offer) => match offer.how {
            How::Here { .. } => &[
                ("enter", "install"),
                ("o", "release notes"),
                ("esc", "close"),
            ],
            How::ByHand(_) => &[
                ("y", "copy the command"),
                ("o", "release notes"),
                ("esc", "close"),
            ],
        },
        Stage::Installing(_, Step::Download { .. }) => &[("esc", "cancel")],
        Stage::Installing(..) => &[],
        Stage::Failed(..) => &[("enter", "try again"), ("esc", "close")],
    };
    let mut spans = Vec::new();
    for (key, action) in keys {
        spans.push(bold(key.to_string(), theme::BLUE));
        spans.push(fg(format!(" {action}   "), theme::GRAY));
    }
    Line::from(spans)
}

/// For the corner of a panel; empty when there is nothing new.
pub(super) fn new_version(app: &App) -> Line<'static> {
    if let Some((version, _)) = &app.update.installed {
        Line::from(vec![
            fg(format!(" ✓ {version}"), theme::GREEN),
            fg(" on restart ", theme::GRAY),
        ])
    } else if let Some(version) = app.update.available {
        Line::from(vec![
            fg(format!(" ↑ {version} "), theme::TEXT),
            bold(":update ", theme::BLUE),
        ])
    } else {
        Line::default()
    }
}
