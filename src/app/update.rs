//! The `:update` window, on top of everything.

use super::loaded::Ticket;
use super::{App, AppEvent};
use crate::update::{self, How, News, Offer, Step, Version};
use crossterm::event::{KeyCode, KeyEvent};
use std::process::Stdio;
use tokio::task::AbortHandle;

#[derive(Default)]
pub struct Update {
    /// A newer version, once one was found.
    pub available: Option<Version>,
    /// The one that runs the next time, and what is new in it.
    pub installed: Option<(Version, Vec<News>)>,
    /// What the window shows; `None` while it is closed.
    pub stage: Option<Stage>,
    /// What the window waits for.
    waiting: Option<(Ticket, AbortHandle)>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Stage {
    Looking,
    UpToDate,
    Offered(Offer),
    Installing(Offer, Step),
    Installed(Version, Vec<News>),
    /// With the step that failed, unless it was looking for a version.
    Failed(Option<(Offer, Step)>, String),
}

impl App {
    /// Once, at the start. Not being able to tell is not worth a word.
    pub fn look_for_update(&self) {
        let tx = self.tx.clone();
        tokio::spawn(async move {
            if let Ok(Some(version)) = update::newer().await {
                let _ = tx.send(AppEvent::NewVersion(version));
            }
        });
    }

    pub(super) fn open_update(&mut self) {
        if let Some((version, news)) = self.update.installed.clone() {
            self.update.stage = Some(Stage::Installed(version, news));
            return;
        }
        self.update.stage = Some(Stage::Looking);
        self.spawn_update(|_| async {
            match update::offer().await {
                Ok(Some(offer)) => Stage::Offered(offer),
                Ok(None) => Stage::UpToDate,
                Err(e) => Stage::Failed(None, format!("{e:#}")),
            }
        });
    }

    fn install_update(&mut self, offer: Offer) {
        let total = match offer.how {
            How::Here { size } => size,
            How::ByHand(_) => None,
        };
        let start = Step::Download { done: 0, total };
        self.update.stage = Some(Stage::Installing(offer.clone(), start));
        self.spawn_update(|tell| async move {
            let last = std::sync::Mutex::new(start);
            let result = update::install(&offer, |step| {
                let mut last = last.lock().unwrap_or_else(|e| e.into_inner());
                // One for each packet would be thousands.
                if percent(step) != percent(*last) || !same_kind(step, *last) {
                    tell(Stage::Installing(offer.clone(), step));
                }
                *last = step;
            })
            .await;
            match result {
                Ok(news) => Stage::Installed(offer.version, news),
                Err(e) => {
                    let step = last.into_inner().unwrap_or(start);
                    Stage::Failed(Some((offer, step)), format!("{e:#}"))
                }
            }
        });
    }

    /// Run `work`, which ends in a stage and can tell others on the way.
    fn spawn_update<F>(&mut self, work: impl FnOnce(Box<dyn Fn(Stage) + Send + Sync>) -> F)
    where
        F: Future<Output = Stage> + Send + 'static,
    {
        self.cancel_update();
        let ticket = Ticket::next();
        let tx = self.tx.clone();
        let work = work(Box::new(move |stage| {
            let _ = tx.send(AppEvent::Update(ticket, stage));
        }));
        let tx = self.tx.clone();
        let task = tokio::spawn(async move {
            let _ = tx.send(AppEvent::Update(ticket, work.await));
        });
        self.update.waiting = Some((ticket, task.abort_handle()));
    }

    fn cancel_update(&mut self) {
        if let Some((_, task)) = self.update.waiting.take() {
            task.abort();
        }
    }

    pub(super) fn receive_update(&mut self, ticket: Ticket, stage: Stage) {
        if self.update.waiting.as_ref().is_none_or(|w| w.0 != ticket) {
            return;
        }
        match &stage {
            Stage::Offered(offer) => self.update.available = Some(offer.version),
            Stage::UpToDate => self.update.available = None,
            Stage::Installed(version, news) => {
                self.update.available = None;
                self.update.installed = Some((*version, news.clone()));
            }
            _ => {}
        }
        self.update.stage = Some(stage);
    }

    /// Handle a key while the window is open. True quits the app.
    pub(super) fn on_update_key(&mut self, key: KeyEvent) -> bool {
        let Some(stage) = self.update.stage.clone() else {
            return false;
        };
        // The file is being replaced, which takes a moment and is not undone.
        if matches!(stage, Stage::Installing(_, Step::Verify | Step::Install)) {
            return false;
        }
        match (key.code, stage) {
            (KeyCode::Char('q'), _) => return true,
            (KeyCode::Esc, _) => {
                self.cancel_update();
                self.update.stage = None;
            }
            (KeyCode::Enter, Stage::UpToDate | Stage::Installed(..)) => self.update.stage = None,
            (KeyCode::Enter, Stage::Offered(offer)) => {
                if matches!(offer.how, How::Here { .. }) {
                    self.install_update(offer);
                }
            }
            (KeyCode::Enter | KeyCode::Char('r'), Stage::Failed(..)) => self.open_update(),
            (KeyCode::Char('y'), Stage::Offered(offer)) => {
                if let How::ByHand(by_hand) = offer.how {
                    self.command_to_copy = Some(by_hand.command);
                    self.copy_requested = true;
                }
            }
            (
                KeyCode::Char('o'),
                Stage::Offered(Offer { version, .. }) | Stage::Installed(version, _),
            ) => {
                let page = version.notes();
                self.notice = Some(match open_page(&page) {
                    Ok(()) => Ok(format!("opened {page}")),
                    Err(_) => Err(format!("no browser here: {page}")),
                });
            }
            _ => {}
        }
        false
    }
}

fn open_page(page: &str) -> std::io::Result<()> {
    let tool = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    tokio::process::Command::new(tool)
        .arg(page)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| ())
}

/// Of the download, when its size is known.
pub fn percent(step: Step) -> Option<u64> {
    match step {
        Step::Download {
            done,
            total: Some(total),
        } if total > 0 => Some((done * 100 / total).min(100)),
        _ => None,
    }
}

fn same_kind(a: Step, b: Step) -> bool {
    std::mem::discriminant(&a) == std::mem::discriminant(&b)
}

#[cfg(test)]
impl App {
    /// As if the window had been opened and got here.
    pub fn show_update(&mut self, stage: Stage) {
        self.spawn_update(|_| std::future::pending());
        let ticket = self.update.waiting.as_ref().map(|w| w.0);
        self.receive_update(ticket.unwrap(), stage);
    }
}
