// SPDX-License-Identifier: GPL-3.0-only

use crate::event::Fetch;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    InFlight { stale: bool },
    Answered { stale: bool },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Fetches(Vec<(Fetch, State)>);

impl Fetches {
    pub fn clear(&mut self) {
        self.0.clear();
    }

    pub fn stale_all(&mut self) {
        for (_, state) in &mut self.0 {
            *state = match *state {
                State::InFlight { .. } => State::InFlight { stale: true },
                State::Answered { .. } => State::Answered { stale: true },
            };
        }
    }

    pub fn answered(&mut self, fetch: &Fetch) {
        match self.state(fetch) {
            Some(state) => {
                if let State::InFlight { stale } = *state {
                    *state = State::Answered { stale };
                }
            }
            None => self
                .0
                .push((fetch.clone(), State::Answered { stale: false })),
        }
    }

    pub fn start(&mut self, needed: &[Fetch]) -> Vec<Fetch> {
        let mut started = Vec::new();
        for fetch in needed {
            match self.state(fetch) {
                Some(State::InFlight { .. } | State::Answered { stale: false }) => continue,
                Some(state @ State::Answered { stale: true }) => {
                    *state = State::InFlight { stale: false };
                }
                None => self
                    .0
                    .push((fetch.clone(), State::InFlight { stale: false })),
            }
            started.push(fetch.clone());
        }
        started
    }

    #[must_use]
    pub fn in_flight(&self) -> bool {
        self.0
            .iter()
            .any(|(_, state)| matches!(state, State::InFlight { .. }))
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&Fetch) -> bool) {
        self.0.retain(|(fetch, _)| keep(fetch));
    }

    fn state(&mut self, fetch: &Fetch) -> Option<&mut State> {
        self.0
            .iter_mut()
            .find_map(|(stored, state)| (stored == fetch).then_some(state))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesces_in_flight_fetches_and_refetches_when_staled() {
        let mut fetches = Fetches::default();
        assert!(!fetches.in_flight());
        assert_eq!(fetches.start(&[Fetch::Sessions]), vec![Fetch::Sessions]);
        assert!(fetches.in_flight());
        assert_eq!(fetches.start(&[Fetch::Sessions]), Vec::new());

        fetches.stale_all();
        assert_eq!(fetches.start(&[Fetch::Sessions]), Vec::new());

        fetches.answered(&Fetch::Sessions);
        assert!(!fetches.in_flight());
        assert_eq!(fetches.start(&[Fetch::Sessions]), vec![Fetch::Sessions]);

        fetches.answered(&Fetch::Sessions);
        assert_eq!(fetches.start(&[Fetch::Sessions]), Vec::new());
    }

    #[test]
    fn retain_drops_unneeded_views() {
        let mut fetches = Fetches::default();
        assert_eq!(
            fetches.start(&[Fetch::ServerInfo, Fetch::Sessions]),
            vec![Fetch::ServerInfo, Fetch::Sessions]
        );
        fetches.answered(&Fetch::ServerInfo);
        fetches.retain(|fetch| *fetch == Fetch::ServerInfo);
        assert!(!fetches.in_flight());
        assert_eq!(fetches.start(&[Fetch::Sessions]), vec![Fetch::Sessions]);
    }
}
