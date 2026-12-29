//! Data that is read from the cluster, about one pod or namespace at a time.

use std::sync::atomic::{AtomicU64, Ordering};

/// What is known of it. The answer to a request other than the last one is
/// ignored, whatever the order they come in.
#[derive(Debug)]
pub struct Loaded<T> {
    /// The pod or namespace it is about.
    of: Option<String>,
    /// To be read again, though it is still worth showing.
    expired: bool,
    /// The one that is being waited for, if any.
    waiting: Option<Ticket>,
    state: State<T>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum State<T> {
    Idle,
    Loading,
    Ready(T),
    /// Why it could not be read.
    Failed(String),
    /// What it was, and why it could not be read again.
    Outdated(T, String),
}

/// Tells which request an answer is for. No two are the same: a late answer may
/// find another `Loaded` in the place of the one that asked.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Ticket(u64);

impl Ticket {
    fn next() -> Self {
        static LAST: AtomicU64 = AtomicU64::new(0);
        Self(LAST.fetch_add(1, Ordering::Relaxed))
    }
}

impl<T> Default for Loaded<T> {
    fn default() -> Self {
        Self {
            of: None,
            expired: false,
            waiting: None,
            state: State::Idle,
        }
    }
}

impl<T> Loaded<T> {
    /// The ticket for reading it, unless it is already there or on its way.
    pub(super) fn start(&mut self, of: &str) -> Option<Ticket> {
        let same = self.of.as_deref() == Some(of);
        if same && !self.expired {
            return None;
        }
        self.state = match std::mem::replace(&mut self.state, State::Loading) {
            // The same thing stays on screen until the new one lands.
            State::Ready(value) | State::Outdated(value, _) if same => State::Ready(value),
            _ => State::Loading,
        };
        self.of = Some(of.to_string());
        self.expired = false;
        self.waiting = Some(Ticket::next());
        self.waiting
    }

    /// Whether the answer was the one it was waiting for.
    pub(super) fn receive(&mut self, ticket: Ticket, answer: anyhow::Result<T>) -> bool {
        if !self.is_waiting_for(ticket) {
            return false;
        }
        self.waiting = None;
        self.state = match answer {
            Ok(value) => State::Ready(value),
            Err(e) => State::Failed(format!("{e:#}")),
        };
        true
    }

    /// Same, but what was there is kept when there is nothing new.
    pub(super) fn receive_or_keep(&mut self, ticket: Ticket, answer: anyhow::Result<T>) -> bool {
        if !self.is_waiting_for(ticket) {
            return false;
        }
        let before = std::mem::replace(&mut self.state, State::Idle);
        self.receive(ticket, answer);
        self.state = match (before, std::mem::replace(&mut self.state, State::Idle)) {
            (State::Ready(value), State::Failed(error)) => State::Outdated(value, error),
            (_, now) => now,
        };
        true
    }

    pub(super) fn is_waiting_for(&self, ticket: Ticket) -> bool {
        !self.expired && self.waiting == Some(ticket)
    }

    /// Read it again, showing it in the meantime. Whether there was anything.
    pub(super) fn expire(&mut self) -> bool {
        self.expired = true;
        self.of.is_some()
    }

    pub(super) fn clear(&mut self) {
        *self = Self::default();
    }

    pub(super) fn of(&self) -> Option<&str> {
        self.of.as_deref()
    }

    pub fn state(&self) -> &State<T> {
        &self.state
    }

    pub fn value(&self) -> Option<&T> {
        match &self.state {
            State::Ready(value) | State::Outdated(value, _) => Some(value),
            _ => None,
        }
    }

    pub fn error(&self) -> Option<&str> {
        match &self.state {
            State::Failed(error) | State::Outdated(_, error) => Some(error),
            _ => None,
        }
    }
}

#[cfg(test)]
impl<T> Loaded<T> {
    pub fn ready(of: &str, value: T) -> Self {
        Self::with(of, State::Ready(value))
    }

    pub fn with(of: &str, state: State<T>) -> Self {
        Self {
            of: Some(of.to_string()),
            state,
            ..Self::default()
        }
    }

    pub fn value_mut(&mut self) -> Option<&mut T> {
        match &mut self.state {
            State::Ready(value) | State::Outdated(value, _) => Some(value),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::anyhow;

    #[test]
    fn it_is_read_once() {
        let mut logs = Loaded::default();
        let ticket = logs.start("a").unwrap();
        assert_eq!(logs.state(), &State::Loading);
        assert_eq!(logs.start("a"), None);
        assert!(logs.receive(ticket, Ok("line")));
        assert_eq!(logs.start("a"), None);
        assert_eq!(logs.value(), Some(&"line"));
    }

    #[test]
    fn nothing_of_the_previous_one_is_left() {
        let mut logs = Loaded::default();
        let ticket = logs.start("a").unwrap();
        logs.receive(ticket, Ok("line"));
        let late = logs.start("b").unwrap();
        assert_eq!(logs.state(), &State::Loading);
        logs.start("a").unwrap();
        assert!(!logs.receive(late, Ok("of b")));
        assert_eq!(logs.state(), &State::Loading);
    }

    #[test]
    fn a_slow_answer_does_not_replace_a_newer_one() {
        let mut logs = Loaded::default();
        let slow = logs.start("a").unwrap();
        logs.expire();
        let newer = logs.start("a").unwrap();
        assert!(logs.receive(newer, Ok("new")));
        assert!(!logs.receive(slow, Ok("old")));
        assert_eq!(logs.value(), Some(&"new"));
    }

    #[test]
    fn a_refresh_keeps_the_value_but_not_the_error() {
        let mut logs = Loaded::default();
        let ticket = logs.start("a").unwrap();
        logs.receive(ticket, Ok("line"));
        assert!(logs.expire());
        let ticket = logs.start("a").unwrap();
        assert_eq!(logs.value(), Some(&"line"));
        logs.receive(ticket, Err(anyhow!("forbidden")));
        assert_eq!(logs.error(), Some("forbidden"));
        logs.expire();
        logs.start("a").unwrap();
        assert_eq!(logs.state(), &State::Loading);
    }

    #[test]
    fn a_failure_can_leave_what_was_there() {
        let mut envoy = Loaded::default();
        let ticket = envoy.start("a").unwrap();
        envoy.receive_or_keep(ticket, Err(anyhow!("refused")));
        assert_eq!(envoy.state(), &State::Failed("refused".into()));
        envoy.expire();
        let ticket = envoy.start("a").unwrap();
        envoy.receive_or_keep(ticket, Ok("config"));
        envoy.expire();
        let ticket = envoy.start("a").unwrap();
        envoy.receive_or_keep(ticket, Err(anyhow!("refused")));
        assert_eq!(
            (envoy.value(), envoy.error()),
            (Some(&"config"), Some("refused"))
        );
        // Trying again: the error is over, not the value.
        envoy.expire();
        envoy.start("a").unwrap();
        assert_eq!(envoy.state(), &State::Ready("config"));
    }

    #[test]
    fn an_answer_is_only_for_who_asked() {
        let mut before: Loaded<&str> = Loaded::default();
        let mut now = Loaded::default();
        let late = before.start("a").unwrap();
        now.start("b").unwrap();
        assert!(!now.receive(late, Ok("of a")));
    }

    #[test]
    fn what_was_cleared_does_not_come_back() {
        let mut logs = Loaded::default();
        let ticket = logs.start("a").unwrap();
        logs.clear();
        assert!(!logs.receive(ticket, Ok("line")));
        assert_eq!(logs.state(), &State::Idle);
        assert!(!logs.expire());
    }
}
