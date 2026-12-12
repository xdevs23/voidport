#[derive(Debug)]
enum FillingKind<C, E> {
    Caller { left: E },
    Callerless(C),
    Abandoned,
}

#[derive(Debug)]
enum State<L, O, C, E> {
    Waiting {
        landing: L,
        orphan: Option<O>,
        cleanup: Option<C>,
    },
    Filling {
        kind: FillingKind<C, E>,
        orphan: Option<O>,
    },
    Delivered {
        landing: L,
        orphan: Option<O>,
    },
    Failed {
        landing: L,
        orphan: Option<O>,
    },
    Abandoned {
        landing: L,
        orphan: Option<O>,
    },
    Unsettled {
        landing: L,
        orphan: Option<O>,
        cleanup: Option<C>,
    },
    Done,
}

#[derive(Debug)]
pub struct ReplyState<L, O, C, E>(State<L, O, C, E>);

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum WaitPoll<L, O> {
    Answered { landing: L, orphan: Option<O> },
    Lost { landing: L, orphan: Option<O> },
    Pending,
    Closed,
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum AbandonOutcome<L, O, E> {
    Answered { landing: L, orphan: Option<O> },
    Lost { landing: L, orphan: Option<O> },
    Left(E),
    Closed(E),
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum EndFill<L, O, C> {
    Delivered,
    Abandoned { landing: L, orphan: Option<O> },
    Callerless { landing: L, completion: C },
    Unexpected(L),
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum AbortFill<L> {
    Waiting,
    Abandoned,
    Unexpected(L),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Fail {
    Wake,
    Unsettled,
    Unchanged,
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum Unsettled<L, O, C> {
    Admitting { landing: L, orphan: O },
    Callerless { landing: L, completion: C },
    Other(L),
}

impl<L, O, C, E> ReplyState<L, O, C, E> {
    #[must_use]
    pub fn new(landing: L, orphan: Option<O>) -> Self {
        Self(State::Waiting {
            landing,
            orphan,
            cleanup: None,
        })
    }

    #[must_use]
    pub fn is_active(&self) -> bool {
        matches!(self.0, State::Waiting { .. } | State::Filling { .. })
    }

    #[must_use]
    pub fn waiting_landing(&self) -> Option<&L> {
        match &self.0 {
            State::Waiting { landing, .. } => Some(landing),
            _ => None,
        }
    }

    #[must_use]
    pub fn callerless(&self) -> Option<&C> {
        match &self.0 {
            State::Waiting { cleanup, .. } | State::Unsettled { cleanup, .. } => cleanup.as_ref(),
            State::Filling {
                kind: FillingKind::Callerless(completion),
                ..
            } => Some(completion),
            _ => None,
        }
    }

    pub fn set_callerless(&mut self, completion: C) -> Result<(), C> {
        match &mut self.0 {
            State::Waiting {
                cleanup: slot @ None,
                ..
            } => {
                *slot = Some(completion);
                Ok(())
            }
            _ => Err(completion),
        }
    }

    #[must_use]
    pub fn withdraw_callerless(&mut self) -> Option<C> {
        match &mut self.0 {
            State::Waiting { cleanup, .. } | State::Unsettled { cleanup, .. } => cleanup.take(),
            _ => None,
        }
    }

    #[must_use]
    pub fn begin_fill(&mut self, left: impl FnOnce(&L) -> E) -> Option<L> {
        match core::mem::replace(&mut self.0, State::Done) {
            State::Waiting {
                landing,
                orphan,
                cleanup: None,
            } => {
                let left = left(&landing);
                self.0 = State::Filling {
                    kind: FillingKind::Caller { left },
                    orphan,
                };
                Some(landing)
            }
            State::Waiting {
                landing,
                orphan,
                cleanup: Some(completion),
            } => {
                self.0 = State::Filling {
                    kind: FillingKind::Callerless(completion),
                    orphan,
                };
                Some(landing)
            }
            State::Abandoned { landing, orphan } => {
                self.0 = State::Filling {
                    kind: FillingKind::Abandoned,
                    orphan,
                };
                Some(landing)
            }
            other => {
                self.0 = other;
                None
            }
        }
    }

    pub fn end_fill(&mut self, landing: L) -> EndFill<L, O, C> {
        match core::mem::replace(&mut self.0, State::Done) {
            State::Filling {
                kind: FillingKind::Caller { .. },
                orphan,
            } => {
                self.0 = State::Delivered { landing, orphan };
                EndFill::Delivered
            }
            State::Filling {
                kind: FillingKind::Callerless(completion),
                ..
            } => EndFill::Callerless {
                landing,
                completion,
            },
            State::Filling {
                kind: FillingKind::Abandoned,
                orphan,
            } => EndFill::Abandoned { landing, orphan },
            other => {
                self.0 = other;
                EndFill::Unexpected(landing)
            }
        }
    }

    pub fn abort_fill(
        &mut self,
        mut landing: L,
        on_abandoned: impl FnOnce(&mut L),
    ) -> AbortFill<L> {
        match core::mem::replace(&mut self.0, State::Done) {
            State::Filling {
                kind: FillingKind::Caller { .. },
                orphan,
            } => {
                self.0 = State::Waiting {
                    landing,
                    orphan,
                    cleanup: None,
                };
                AbortFill::Waiting
            }
            State::Filling {
                kind: FillingKind::Callerless(completion),
                orphan,
            } => {
                self.0 = State::Waiting {
                    landing,
                    orphan,
                    cleanup: Some(completion),
                };
                AbortFill::Waiting
            }
            State::Filling {
                kind: FillingKind::Abandoned,
                orphan,
            } => {
                on_abandoned(&mut landing);
                self.0 = State::Abandoned { landing, orphan };
                AbortFill::Abandoned
            }
            other => {
                self.0 = other;
                AbortFill::Unexpected(landing)
            }
        }
    }

    pub fn fail(&mut self) -> Fail {
        match core::mem::replace(&mut self.0, State::Done) {
            State::Waiting {
                landing,
                orphan,
                cleanup: Some(completion),
            } => {
                self.0 = State::Unsettled {
                    landing,
                    orphan,
                    cleanup: Some(completion),
                };
                Fail::Unsettled
            }
            State::Waiting {
                landing,
                orphan,
                cleanup: None,
            } => {
                self.0 = State::Failed { landing, orphan };
                Fail::Wake
            }
            State::Abandoned { landing, orphan } => {
                self.0 = State::Unsettled {
                    landing,
                    orphan,
                    cleanup: None,
                };
                Fail::Unsettled
            }
            other => {
                self.0 = other;
                Fail::Unchanged
            }
        }
    }

    pub fn poll_wait(&mut self) -> WaitPoll<L, O> {
        match core::mem::replace(&mut self.0, State::Done) {
            State::Delivered { landing, orphan } => WaitPoll::Answered { landing, orphan },
            State::Failed { landing, orphan } => WaitPoll::Lost { landing, orphan },
            other @ (State::Waiting { .. } | State::Filling { .. }) => {
                self.0 = other;
                WaitPoll::Pending
            }
            other @ (State::Abandoned { .. } | State::Unsettled { .. } | State::Done) => {
                self.0 = other;
                WaitPoll::Closed
            }
        }
    }

    pub fn abandon(
        &mut self,
        error: E,
        on_waiting: impl FnOnce(&mut L),
    ) -> AbandonOutcome<L, O, E> {
        match core::mem::replace(&mut self.0, State::Done) {
            State::Delivered { landing, orphan } => AbandonOutcome::Answered { landing, orphan },
            State::Failed { landing, orphan } => AbandonOutcome::Lost { landing, orphan },
            State::Waiting {
                mut landing,
                orphan,
                cleanup: None,
            } => {
                on_waiting(&mut landing);
                self.0 = State::Abandoned { landing, orphan };
                AbandonOutcome::Left(error)
            }
            State::Filling {
                kind: FillingKind::Caller { left },
                orphan,
            } => {
                self.0 = State::Filling {
                    kind: FillingKind::Abandoned,
                    orphan,
                };
                AbandonOutcome::Left(left)
            }
            other => {
                self.0 = other;
                AbandonOutcome::Closed(error)
            }
        }
    }

    pub fn leave_unsettled(&mut self, landing: L, orphan: Option<O>) {
        self.0 = State::Unsettled {
            landing,
            orphan,
            cleanup: None,
        };
    }

    #[must_use]
    pub fn take_unsettled(&mut self) -> Option<Unsettled<L, O, C>> {
        let (landing, orphan, cleanup) = match core::mem::replace(&mut self.0, State::Done) {
            State::Unsettled {
                landing,
                orphan,
                cleanup,
            } => (landing, orphan, cleanup),
            other => {
                self.0 = other;
                return None;
            }
        };
        Some(match (cleanup, orphan) {
            (Some(completion), _) => Unsettled::Callerless {
                landing,
                completion,
            },
            (None, Some(orphan)) => Unsettled::Admitting { landing, orphan },
            (None, None) => Unsettled::Other(landing),
        })
    }

    #[must_use]
    pub fn rearm(&mut self, landing: L, orphan: Option<O>, cleanup: Option<C>) -> Option<C> {
        match core::mem::replace(
            &mut self.0,
            State::Waiting {
                landing,
                orphan,
                cleanup,
            },
        ) {
            State::Waiting { cleanup, .. } | State::Unsettled { cleanup, .. } => cleanup,
            State::Filling {
                kind: FillingKind::Callerless(completion),
                ..
            } => Some(completion),
            State::Filling { .. }
            | State::Delivered { .. }
            | State::Failed { .. }
            | State::Abandoned { .. }
            | State::Done => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Landing {
        area: usize,
        drained: bool,
        folio_ended: bool,
        handed_on_fill_abandon: bool,
    }

    impl Landing {
        fn plain(area: usize) -> Self {
            Self {
                area,
                drained: false,
                folio_ended: false,
                handed_on_fill_abandon: false,
            }
        }

        fn folio(area: usize) -> Self {
            Self {
                area,
                drained: false,
                folio_ended: false,
                handed_on_fill_abandon: true,
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum ErrKind {
        Restart,
        Handed,
    }

    fn left_error(landing: &Landing) -> ErrKind {
        if landing.handed_on_fill_abandon {
            ErrKind::Handed
        } else {
            ErrKind::Restart
        }
    }

    type TestReply = ReplyState<Landing, &'static str, &'static str, ErrKind>;

    #[test]
    fn normal_delivery_wakes_and_answers_once() {
        let mut reply = TestReply::new(Landing::plain(64), Some("orphan"));
        assert!(reply.is_active());
        assert_eq!(reply.waiting_landing().map(|l| l.area), Some(64));
        assert_eq!(reply.poll_wait(), WaitPoll::Pending);

        let landing = reply.begin_fill(left_error).expect("waiting landing");
        assert!(reply.is_active());
        assert_eq!(reply.waiting_landing(), None);
        assert_eq!(reply.poll_wait(), WaitPoll::Pending);
        assert_eq!(reply.begin_fill(left_error), None);

        assert_eq!(reply.end_fill(landing), EndFill::Delivered);
        assert!(!reply.is_active());
        assert_eq!(
            reply.poll_wait(),
            WaitPoll::Answered {
                landing,
                orphan: Some("orphan"),
            }
        );
        assert_eq!(reply.poll_wait(), WaitPoll::Closed);
    }

    #[test]
    fn fail_while_waiting_wakes_caller_with_lost() {
        let landing = Landing::plain(32);
        let mut reply = TestReply::new(landing, None);
        assert_eq!(reply.fail(), Fail::Wake);
        assert!(!reply.is_active());
        assert_eq!(reply.fail(), Fail::Unchanged);
        assert_eq!(
            reply.poll_wait(),
            WaitPoll::Lost {
                landing,
                orphan: None,
            }
        );
        assert_eq!(reply.poll_wait(), WaitPoll::Closed);
    }

    #[test]
    fn fail_while_filling_leaves_state_unchanged_until_abort_fill() {
        let landing = Landing::plain(16);
        let mut reply = TestReply::new(landing, Some("orphan"));
        let taken = reply.begin_fill(left_error).expect("waiting");
        assert_eq!(reply.fail(), Fail::Unchanged);
        assert!(reply.is_active());

        let mut abandoned_hook_ran = false;
        assert_eq!(
            reply.abort_fill(taken, |_| abandoned_hook_ran = true),
            AbortFill::Waiting
        );
        assert!(!abandoned_hook_ran);
        assert_eq!(reply.fail(), Fail::Wake);
        assert_eq!(
            reply.poll_wait(),
            WaitPoll::Lost {
                landing: taken,
                orphan: Some("orphan"),
            }
        );
    }

    #[test]
    fn abandon_while_waiting_drains_and_receives_orphaned_delivery() {
        let mut reply = TestReply::new(Landing::folio(128), Some("admitting"));
        assert_eq!(
            reply.abandon(ErrKind::Restart, |landing| landing.drained = true),
            AbandonOutcome::Left(ErrKind::Restart)
        );
        assert!(!reply.is_active());
        assert_eq!(reply.poll_wait(), WaitPoll::Closed);
        assert_eq!(reply.take_unsettled(), None);

        let taken = reply.begin_fill(left_error).expect("abandoned landing");
        assert!(taken.drained);
        assert_eq!(
            reply.end_fill(taken),
            EndFill::Abandoned {
                landing: taken,
                orphan: Some("admitting"),
            }
        );
    }

    #[test]
    fn abandon_while_waiting_then_fail_yields_unsettled_admitting() {
        let mut reply = TestReply::new(Landing::folio(128), Some("admitting"));
        assert_eq!(
            reply.abandon(ErrKind::Restart, |landing| landing.drained = true),
            AbandonOutcome::Left(ErrKind::Restart)
        );
        assert_eq!(reply.fail(), Fail::Unsettled);
        assert_eq!(reply.fail(), Fail::Unchanged);
        assert_eq!(
            reply.take_unsettled(),
            Some(Unsettled::Admitting {
                landing: Landing {
                    drained: true,
                    ..Landing::folio(128)
                },
                orphan: "admitting",
            })
        );
        assert_eq!(reply.take_unsettled(), None);
    }

    #[test]
    fn abandon_while_filling_returns_recorded_left_error_and_handles_end_or_abort() {
        let mut reply = TestReply::new(Landing::folio(256), None);
        let taken = reply.begin_fill(left_error).expect("waiting");
        let mut waiting_hook_ran = false;
        assert_eq!(
            reply.abandon(ErrKind::Restart, |_| waiting_hook_ran = true),
            AbandonOutcome::Left(ErrKind::Handed)
        );
        assert!(!waiting_hook_ran);
        assert_eq!(
            reply.end_fill(taken),
            EndFill::Abandoned {
                landing: taken,
                orphan: None,
            }
        );

        let mut aborted = TestReply::new(Landing::folio(256), Some("orphan"));
        let taken = aborted.begin_fill(left_error).expect("waiting");
        assert_eq!(
            aborted.abandon(ErrKind::Restart, |_| {}),
            AbandonOutcome::Left(ErrKind::Handed)
        );
        assert_eq!(aborted.fail(), Fail::Unchanged);
        assert_eq!(
            aborted.abort_fill(taken, |landing| landing.folio_ended = true),
            AbortFill::Abandoned
        );
        assert_eq!(aborted.fail(), Fail::Unsettled);
        assert_eq!(
            aborted.take_unsettled(),
            Some(Unsettled::Admitting {
                landing: Landing {
                    folio_ended: true,
                    ..taken
                },
                orphan: "orphan",
            })
        );
    }

    #[test]
    fn abandon_after_delivered_or_failed_returns_arrived_outcome() {
        let landing = Landing::plain(8);
        let mut delivered = TestReply::new(landing, None);
        let taken = delivered.begin_fill(left_error).expect("waiting");
        assert_eq!(delivered.end_fill(taken), EndFill::Delivered);
        assert_eq!(
            delivered.abandon(ErrKind::Restart, |_| {}),
            AbandonOutcome::Answered {
                landing: taken,
                orphan: None,
            }
        );
        assert_eq!(
            delivered.abandon(ErrKind::Restart, |_| {}),
            AbandonOutcome::Closed(ErrKind::Restart)
        );

        let mut failed = TestReply::new(landing, Some("orphan"));
        assert_eq!(failed.fail(), Fail::Wake);
        assert_eq!(
            failed.abandon(ErrKind::Restart, |_| {}),
            AbandonOutcome::Lost {
                landing,
                orphan: Some("orphan"),
            }
        );
    }

    #[test]
    fn callerless_lifecycle_delivery_failure_rearm_and_withdrawal() {
        let landing = Landing::plain(40);
        let mut reply = TestReply::new(landing, None);
        assert_eq!(reply.set_callerless("cleanup"), Ok(()));
        assert_eq!(reply.set_callerless("duplicate"), Err("duplicate"));
        assert_eq!(reply.callerless(), Some(&"cleanup"));
        assert_eq!(
            reply.abandon(ErrKind::Restart, |_| {}),
            AbandonOutcome::Closed(ErrKind::Restart)
        );

        let taken = reply.begin_fill(left_error).expect("waiting");
        assert_eq!(reply.callerless(), Some(&"cleanup"));
        assert_eq!(reply.withdraw_callerless(), None);
        assert_eq!(reply.abort_fill(taken, |_| {}), AbortFill::Waiting);
        assert_eq!(reply.callerless(), Some(&"cleanup"));

        assert_eq!(reply.fail(), Fail::Unsettled);
        assert_eq!(reply.callerless(), Some(&"cleanup"));
        assert_eq!(
            reply.take_unsettled(),
            Some(Unsettled::Callerless {
                landing: taken,
                completion: "cleanup",
            })
        );
        assert_eq!(reply.callerless(), None);

        assert_eq!(reply.rearm(taken, None, Some("retry")), None);
        assert_eq!(reply.callerless(), Some(&"retry"));
        assert_eq!(reply.withdraw_callerless(), Some("retry"));
        assert_eq!(reply.callerless(), None);
        assert_eq!(reply.set_callerless("final"), Ok(()));

        let taken = reply.begin_fill(left_error).expect("rearmed");
        assert_eq!(
            reply.end_fill(taken),
            EndFill::Callerless {
                landing: taken,
                completion: "final",
            }
        );
        assert_eq!(reply.callerless(), None);
        assert_eq!(reply.set_callerless("late"), Err("late"));
    }

    #[test]
    fn leave_unsettled_and_unexpected_fill_transitions_preserve_values() {
        let landing = Landing::plain(12);
        let mut reply = TestReply::new(landing, None);
        assert_eq!(reply.end_fill(landing), EndFill::Unexpected(landing));
        assert_eq!(
            reply.abort_fill(landing, |_| {}),
            AbortFill::Unexpected(landing)
        );
        assert_eq!(reply.fail(), Fail::Wake);
        assert_eq!(
            reply.poll_wait(),
            WaitPoll::Lost {
                landing,
                orphan: None,
            }
        );
        reply.leave_unsettled(landing, None);
        assert_eq!(reply.take_unsettled(), Some(Unsettled::Other(landing)));
    }
}
