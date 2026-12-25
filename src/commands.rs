//! Log of what the app asked the cluster (pure), shown in the "Command
//! log" panel.

use std::time::Duration;

/// Entries kept; older ones are dropped.
const CAPACITY: usize = 200;

#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    Running,
    /// A watch: it stays open while its namespace is on screen.
    Live,
    Done(Duration),
    /// Finished, but part of the answer is missing.
    Partial(Duration, String),
    Failed(Duration, String),
    /// Given up because the user moved on.
    Cancelled,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    id: u64,
    pub text: String,
    /// True when `text` is the process that ran. False when the app used the
    /// Kubernetes API directly and `text` is the equivalent command.
    pub executed: bool,
    pub outcome: Outcome,
}

#[derive(Debug, Default)]
pub struct CommandLog {
    entries: Vec<Entry>,
    next_id: u64,
    /// Selected entry; `None` follows the newest one.
    cursor: Option<usize>,
}

impl CommandLog {
    pub fn start(&mut self, text: String, executed: bool) -> u64 {
        self.push(text, executed, Outcome::Running)
    }

    /// Mark a command as given up, unless it already finished.
    pub fn cancel(&mut self, id: u64) {
        if let Some(e) = self.entries.iter_mut().find(|e| e.id == id)
            && matches!(e.outcome, Outcome::Running | Outcome::Live)
        {
            e.outcome = Outcome::Cancelled;
        }
    }

    fn push(&mut self, text: String, executed: bool, outcome: Outcome) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.entries.push(Entry {
            id,
            text,
            executed,
            outcome,
        });
        if self.entries.len() > CAPACITY {
            // Watches are still open: drop the oldest finished command.
            let oldest = self
                .entries
                .iter()
                .position(|e| e.outcome != Outcome::Live)
                .unwrap_or(0);
            self.entries.remove(oldest);
            self.cursor = self.cursor.map(|c| if c > oldest { c - 1 } else { c });
        }
        id
    }

    /// Set the outcome of command `id` (ignored once it left the log).
    pub fn finish(&mut self, id: u64, outcome: Outcome) {
        if let Some(e) = self.entries.iter_mut().find(|e| e.id == id) {
            e.outcome = outcome;
        }
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn failures(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| matches!(e.outcome, Outcome::Failed(..) | Outcome::Partial(..)))
            .count()
    }

    /// Index of the selected entry (the newest when following).
    pub fn selected(&self) -> Option<usize> {
        let last = self.entries.len().checked_sub(1)?;
        Some(self.cursor.map_or(last, |c| c.min(last)))
    }

    /// Move the selection; reaching the newest entry resumes following.
    pub fn move_cursor(&mut self, delta: i32) {
        let Some(current) = self.selected() else {
            return;
        };
        let last = self.entries.len() - 1;
        let next = (current as i64 + delta as i64).clamp(0, last as i64) as usize;
        self.cursor = (next < last).then_some(next);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outcome_goes_to_the_right_entry() {
        let mut log = CommandLog::default();
        let a = log.start("a".into(), true);
        let b = log.start("b".into(), false);
        log.finish(a, Outcome::Failed(Duration::ZERO, "x".into()));
        log.finish(99, Outcome::Running);
        assert_eq!(
            log.entries()[0].outcome,
            Outcome::Failed(Duration::ZERO, "x".into())
        );
        assert_eq!(log.entries()[1].outcome, Outcome::Running);
        assert_eq!(log.failures(), 1);
        log.finish(b, Outcome::Partial(Duration::ZERO, "y".into()));
        assert_eq!(log.failures(), 2);
    }

    #[test]
    fn cursor_follows_the_newest_until_moved() {
        let mut log = CommandLog::default();
        assert_eq!(log.selected(), None);
        log.move_cursor(-1);
        for i in 0..3 {
            log.start(i.to_string(), true);
        }
        assert_eq!(log.selected(), Some(2));
        log.move_cursor(-1);
        log.start("new".into(), true);
        assert_eq!(log.selected(), Some(1));
        log.move_cursor(9);
        log.start("newer".into(), true);
        assert_eq!(log.selected(), Some(4));
    }

    #[test]
    fn old_entries_are_dropped_but_watches_stay() {
        let mut log = CommandLog::default();
        let watch = log.start("watch".into(), false);
        log.finish(watch, Outcome::Live);
        for i in 0..CAPACITY {
            log.start(i.to_string(), true);
        }
        log.move_cursor(-10);
        let chosen = log.entries()[log.selected().unwrap()].text.clone();
        log.start("last".into(), true);
        assert_eq!(log.entries().len(), CAPACITY);
        assert_eq!(log.entries()[0].text, "watch");
        assert_eq!(log.entries()[log.selected().unwrap()].text, chosen);

        log.cancel(watch);
        assert_eq!(log.entries()[0].outcome, Outcome::Cancelled);
    }
}
