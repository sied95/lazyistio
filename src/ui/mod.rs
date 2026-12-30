//! Renders the app. Reads the state and draws it; decides nothing.

mod access;
mod analyze;
mod command_log;
mod copy;
mod detail;
mod explain;
mod gateways;
mod help;
mod istiod;
mod logs;
mod mtls;
mod panels;
mod prompt;
mod proxy;
mod request;
mod resource;
mod routes;
mod settings;
mod simulation;
mod splash;
mod text;
mod theme;
mod update;
mod whereis;
mod xds;

pub use copy::{Copyable, copyable};

use self::command_log::render_commands;
use self::detail::render_detail;
use self::panels::{cluster_lines, render_namespaces, render_resources, render_workloads};
use self::prompt::{render_hints, render_prompt};
use self::splash::render_splash;
use self::text::panel;
use self::update::{new_version, render_update};
use crate::app::{App, Focus};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout};
use ratatui::style::Style;
use ratatui::widgets::Paragraph;

pub fn render(frame: &mut Frame, app: &mut App) {
    let area = frame.area();

    // On every cell, so that it reads dark on light terminals too.
    frame
        .buffer_mut()
        .set_style(area, Style::default().fg(theme::TEXT).bg(theme::BG));

    if app.starting() && app.config_cursor.is_none() {
        render_splash(frame, app, area);
        return;
    }

    let [main, help] = Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).areas(area);
    let [left, detail_area] =
        Layout::horizontal([Constraint::Percentage(45), Constraint::Percentage(55)]).areas(main);

    let cluster = cluster_lines(app, left.width.saturating_sub(2) as usize);
    let heights = left_heights(
        left.height,
        cluster.len(),
        app.visible_namespaces().len(),
        app.selected_ns_workloads().len(),
        // One more row for the kinds.
        app.visible_resources().len() + 1,
        app.commands.entries().len(),
        app.focus,
    );
    let [
        cluster_area,
        ns_area,
        workloads_area,
        resources_area,
        commands_area,
    ] = Layout::vertical(heights.map(Constraint::Length)).areas(left);

    let block = panel("Cluster", new_version(app), app.focus == Focus::Cluster);
    frame.render_widget(Paragraph::new(cluster).block(block), cluster_area);
    render_namespaces(frame, app, ns_area);
    render_workloads(frame, app, workloads_area);
    render_resources(frame, app, resources_area);
    render_commands(frame, app, commands_area);
    render_detail(frame, app, detail_area);
    match &app.prompt {
        Some(prompt) => render_prompt(frame, app, prompt, main, help),
        None => render_hints(frame, app, help),
    }
    if let Some(stage) = &app.update.stage {
        render_update(frame, stage, main);
    }
}

/// Heights of the left column: Cluster, Namespaces, Workloads, Resources,
/// Commands.
/// Cluster takes what it needs and Namespaces is capped, leaving the rest to
/// Workloads and Resources. The focused panel gets extra room. The command log
/// is the first to give up its place: on short screens it only shows up while
/// focused.
fn left_heights(
    total: u16,
    cluster_rows: usize,
    namespaces: usize,
    workloads: usize,
    resources: usize,
    commands: usize,
    focus: Focus,
) -> [u16; 5] {
    // Rows plus borders; an empty panel still has one line to explain itself.
    let want = |rows: usize| (rows.clamp(1, 1000) + 2) as u16;

    let cluster = want(cluster_rows).min(total / 3).max(3);
    let rest = total.saturating_sub(cluster);
    let ns_cap = if focus == Focus::Namespaces {
        rest / 2
    } else {
        (rest / 4).min(10)
    };
    let ns = want(namespaces).min(ns_cap.max(3));
    let rest = rest.saturating_sub(ns);

    let log = match focus {
        // The selected entry unfolds, so it needs room beyond one row each.
        // On short screens the panels above shrink to one row each.
        Focus::Commands => (rest / 2).max(rest.saturating_sub(6).min(12)).max(3),
        _ if total < 30 => 0,
        _ => want(commands).min(if total < 45 { 5 } else { 8 }),
    };
    let rest = rest.saturating_sub(log);

    let (wl_want, res_want) = (want(workloads), want(resources));
    let res = if wl_want + res_want <= rest {
        res_want
    } else {
        let share = match focus {
            Focus::Workloads => 30,
            Focus::Resources => 70,
            _ => 45,
        };
        let fair = (rest as u32 * share / 100) as u16;
        // Neither panel keeps rows it cannot fill while the other is cut.
        fair.max(rest.saturating_sub(wl_want)).min(res_want).max(3)
    };
    let res = res.min(rest);
    [cluster, ns, rest - res, res, log]
}

#[cfg(test)]
mod tests;
