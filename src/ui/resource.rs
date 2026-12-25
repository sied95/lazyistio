//! Resource view: Details and YAML.

use super::text::{bold, cell, error_line, fg, heading, hint, tree, width};
use super::theme;
use crate::k8s::IstioResource;
use crate::mesh::describe::{self, Node};
use ratatui::text::{Line, Span};

/// Plain fields come as aligned `label  value` rows, nested ones as a titled
/// tree.
pub(super) fn resource_body(r: &IstioResource) -> Vec<Line<'static>> {
    let nodes = describe::describe(&r.kind, &r.manifest);
    let label_width = nodes
        .iter()
        .filter(|n| n.children.is_empty())
        .map(|n| width(&n.label))
        .max()
        .unwrap_or(0);
    let mut text = Vec::new();
    for n in nodes.iter().filter(|n| n.children.is_empty()) {
        text.push(Line::from(vec![
            fg(cell(&n.label, label_width), theme::GRAY),
            Span::raw("  "),
            Span::raw(n.value.clone()),
        ]));
    }
    for n in nodes.iter().filter(|n| !n.children.is_empty()) {
        text.push(Line::default());
        text.push(heading(n.label.clone()));
        push_tree(&mut text, &n.children, "");
    }
    text
}

pub(super) fn push_tree(text: &mut Vec<Line<'static>>, nodes: &[Node], prefix: &str) {
    for (i, n) in nodes.iter().enumerate() {
        let (connector, trunk) = tree(i + 1 == nodes.len());
        let mut spans = vec![fg(format!("{prefix}{connector}"), theme::GRAY)];
        if n.children.is_empty() {
            spans.push(fg(n.label.clone(), theme::GRAY));
            spans.push(Span::raw(format!("  {}", n.value)));
        } else {
            spans.push(bold(n.label.clone(), theme::TEXT));
            spans.push(fg(format!("  {}", n.value), theme::GRAY));
        }
        text.push(Line::from(spans));
        push_tree(text, &n.children, &format!("{prefix}{trunk}"));
    }
}

pub(super) fn yaml_body(r: &IstioResource) -> Vec<Line<'static>> {
    match describe::to_yaml(&r.manifest) {
        Err(e) => vec![error_line(&format!("unable to render YAML: {e}"))],
        Ok((yaml, trimmed)) => {
            let mut text: Vec<Line> = yaml.lines().map(yaml_line).collect();
            if trimmed {
                text.push(Line::default());
                text.push(hint(
                    "# omitted: managedFields and last-applied-configuration",
                ));
            }
            text
        }
    }
}

/// Color the key of a `key: value` line (after any `- ` markers).
pub(super) fn yaml_line(line: &str) -> Line<'static> {
    let start = line.len() - line.trim_start_matches([' ', '-']).len();
    let (lead, rest) = line.split_at(start);
    let key_end = rest
        .find(": ")
        .or_else(|| rest.ends_with(':').then(|| rest.len() - 1));
    match key_end {
        Some(end) => Line::from(vec![
            fg(lead, theme::GRAY),
            fg(&rest[..end], theme::BLUE),
            fg(":", theme::GRAY),
            Span::raw(rest[end + 1..].to_string()),
        ]),
        None => Line::from(vec![fg(lead, theme::GRAY), Span::raw(rest.to_string())]),
    }
}
