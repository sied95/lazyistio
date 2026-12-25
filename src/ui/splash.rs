//! What is on screen until the first load is done.

use super::theme;
use crate::app::App;
use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

pub(super) const BANNER: &str = r#"█       ███   █████  █   █  █████   ████  █████  █████   ███
█      █   █      █  █   █    █    █        █      █    █   █
█      █   █     █   █   █    █    █        █      █    █   █
█      █████    █     ███     █     ███     █      █    █   █
█      █   █   █       █      █        █    █      █    █   █
█      █   █  █        █      █        █    █      █    █   █
█████  █   █  █████    █    █████  ████     █    █████   ███"#;

pub(super) fn render_splash(frame: &mut Frame, app: &App, area: Rect) {
    const SPINNER: &str = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏";

    let lines: Vec<&str> = BANNER.lines().collect();
    let banner_height = lines.len() as u16;
    let max_width = lines.iter().map(|l| l.chars().count()).max().unwrap_or(0) as u64;
    let reveal = (app.tick * 6).min(max_width) as usize;

    let vpad = area.height.saturating_sub(banner_height + 6) / 2;
    let [_, banner_area, _, status_area, _] = Layout::vertical([
        Constraint::Length(vpad),
        Constraint::Length(banner_height),
        Constraint::Length(2),
        Constraint::Length(1),
        Constraint::Min(0),
    ])
    .areas(area);

    // Centered at full width, so that it grows from a fixed left edge.
    let max_width_u16 = max_width.min(area.width as u64) as u16;
    let hpad = area.width.saturating_sub(max_width_u16) / 2;
    let banner_row = Layout::horizontal([
        Constraint::Length(hpad),
        Constraint::Length(max_width_u16),
        Constraint::Min(0),
    ])
    .split(banner_area);

    let banner_text: String = lines
        .iter()
        .map(|l| l.chars().take(reveal).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n");
    frame.render_widget(
        Paragraph::new(banner_text).style(
            Style::default()
                .fg(theme::BLUE)
                .add_modifier(Modifier::BOLD),
        ),
        banner_row[1],
    );

    let spinner = SPINNER
        .chars()
        .nth((app.tick as usize) % SPINNER.chars().count())
        .unwrap_or('⠋');
    let status = Line::from(vec![
        Span::styled(
            format!("{spinner} "),
            Style::default()
                .fg(theme::BLUE)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(&app.discover_status, Style::default().fg(theme::GRAY)),
    ]);
    frame.render_widget(
        Paragraph::new(status).alignment(Alignment::Center),
        status_area,
    );
}
