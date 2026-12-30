//! The event loop: draws, takes in what the background tasks sent, and hands
//! keys to the app.

use crate::app::App;
use crate::clipboard::{self, Sent};
use crate::config;
use crate::k8s::{self, Connection};
use crate::ui::{self, Copyable};
use crate::update;
use crossterm::event::{self, Event, KeyEventKind};
use ratatui::DefaultTerminal;
use std::time::{Duration, Instant};

/// `cluster` is resolved once: the client, `istioctl` and the screen never mix
/// two clusters.
pub async fn run(terminal: &mut DefaultTerminal, cluster: Connection) -> anyhow::Result<()> {
    let mut app = App::new(cluster.client, cluster.config);
    app.kube_context = cluster.context;
    app.istioctl = k8s::has_istioctl();
    if let Some(path) = config::default_path() {
        app.load_config(path);
    }
    app.spawn_discover();
    if update::may_look() {
        app.look_for_update();
    }

    let mut dirty = true;

    loop {
        if dirty {
            terminal.draw(|frame| ui::render(frame, &mut app))?;
            dirty = false;
        }

        while let Some(event) = app.next_event() {
            dirty = true;
            app.apply(event);
        }

        // Also the frame rate of the splash.
        if event::poll(Duration::from_millis(100))? {
            let key = match event::read()? {
                Event::Key(key) => key,
                // The new size only shows up on the next draw.
                Event::Resize(..) => {
                    dirty = true;
                    continue;
                }
                _ => continue,
            };
            // Holding an arrow key repeats it.
            if !matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) {
                continue;
            }
            if app.on_key(key) {
                break;
            }
            if std::mem::take(&mut app.copy_requested) {
                app.notice = Some(copy(&app).await);
                app.command_to_copy = None;
            }
            dirty = true;
        }

        dirty |= app.sync_namespace(Instant::now());

        app.fetch_what_shows();

        if app.starting() {
            app.tick += 1;
            dirty = true;
        }
    }

    Ok(())
}

async fn copy(app: &App) -> Result<String, String> {
    let Some(Copyable { what, text }) = ui::copyable(app) else {
        return Err("nothing to copy here".to_string());
    };
    match clipboard::copy(&text).await {
        Ok(Sent::Copied) => Ok(format!("copied: {what}")),
        Ok(Sent::ToTerminal) => Ok(format!("sent to the terminal clipboard: {what}")),
        Ok(Sent::WithoutTool(package)) => Ok(format!(
            "sent to the terminal (install {package} to be sure): {what}"
        )),
        Err(e) => Err(format!("unable to copy: {e:#}")),
    }
}
