//! Settings view (`:config`).

use super::text::{Lines, bold, cell, dashed_box, error_line, fg, heading, hint, width};
use super::theme;
use crate::app::App;
use crate::config::{self, Setting, Source};
use ratatui::text::{Line, Span};

pub(super) fn config_view(app: &App, row: usize, max: usize) -> (Lines, Lines, Vec<Lines>) {
    let gap = if max < 60 { " " } else { "  " };
    let name_width = Setting::ALL
        .iter()
        .map(|s| width(s.name()))
        .max()
        .unwrap_or(0);
    const SOURCE: usize = 10;
    let values: Vec<(String, Source)> = Setting::ALL
        .iter()
        .map(|s| {
            let (value, source) = config::resolve(*s, &app.custom, &app.detected);
            (
                if value.is_empty() {
                    "–".to_string()
                } else {
                    value.join(", ")
                },
                source,
            )
        })
        .collect();
    let widest = values
        .iter()
        .map(|(v, _)| width(v))
        .max()
        .unwrap_or(0)
        .max(5);
    let value_width = widest.min(max.saturating_sub(name_width + SOURCE + 2 * gap.len()));
    let head = vec![heading(format!(
        "{}{gap}{}{gap}SOURCE",
        cell("SETTING", name_width),
        cell("VALUE", value_width)
    ))];
    let mut body: Lines = Vec::new();
    for (setting, (value, source)) in Setting::ALL.iter().zip(&values) {
        let failed = app.detected.get(setting).is_some_and(|f| f.failed);
        let (mark, color) = match source {
            Source::Custom => ("", theme::BLUE),
            // A default because the cluster could not be asked is a guess.
            Source::Default if failed => (" ▲", theme::YELLOW),
            _ => ("", theme::GRAY),
        };
        body.push(Line::from(vec![
            Span::raw(format!("{}{gap}", cell(setting.name(), name_width))),
            Span::raw(format!("{}{gap}", cell(value, value_width))),
            fg(format!("{}{mark}", source.name()), color),
        ]));
    }
    if let Some(e) = &app.config_err {
        body.push(Line::default());
        body.push(error_line(&format!("config file ignored: {e}")));
        body.push(hint(
            "  fix the file and press r; it is left untouched until then",
        ));
    }

    let setting = Setting::ALL[row.min(Setting::ALL.len() - 1)];
    let (value, _) = &values[row.min(Setting::ALL.len() - 1)];
    let fact = |label: &str, value: String, color| {
        Line::from(vec![fg(cell(label, 10), theme::GRAY), fg(value, color)])
    };
    let mut text = vec![
        Line::from(bold(setting.name(), theme::YELLOW)),
        Line::from(setting.about()),
        Line::default(),
        fact("value", value.clone(), theme::TEXT),
    ];
    if setting.is_detected() {
        let finding = app.detected.get(&setting).cloned().unwrap_or_default();
        let (found, color) = match &finding.value {
            Some(v) => (v.join(", "), theme::TEXT),
            None if finding.failed => ("detection failed".to_string(), theme::YELLOW),
            None => ("nothing found".to_string(), theme::GRAY),
        };
        text.push(fact("detected", found, color));
        if let Some(note) = finding.note {
            text.push(fact("", note, theme::GRAY));
        }
    }
    let full = dashed_box(text.clone(), max);
    if let Some(path) = &app.config_path {
        text.extend([
            Line::default(),
            hint(format!("stored in {}", path.display())),
        ]);
    }
    (head, body, vec![dashed_box(text, max), full])
}
