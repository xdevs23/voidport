//! Two sessions of the server that have one file open block each other's
//! lease, so a session whose requests wait for the lease makes the others give
//! way instead of waiting for them to close the file: a lease that excludes
//! its own is recalled, and a description that one of them holds without a
//! lease is closed ([`FileCache::give_way`]). The session it belongs to opens
//! it again for its next request, and keeps it open after that request only
//! while no other session claims a lease it would block ([`FileCache::keep`]),
//! so its close is the change the claimant waits for.
//!
//! The waiting requests claim the lease first ([`FileCache::claim`]): one of
//! two sessions whose leases exclude each other claims at a time, and the other
//! waits until that claim ends, with its own description closed. A claim is
//! not stopped by a lease that excludes it, which it recalls, so the lease
//! goes to the session whose requests wait next, and two sessions that both
//! wait take turns. The requests waiting when a lease is gained go on during
//! its recall, and the guest replies to the recall only after they are done.
//!
//! A claimant that still finds the lease blocked once every other session gave
//! way tries again after pauses that double ([`Retry::Blocked`]), and a change
//! of the file starts them again ([`Watcher::opener_changed`]). Without
//! waiting requests, a session only tries the lease again that nobody else
//! holds or claims, and makes no other session give way.
//!
//! A known limitation: a description that gave way is closed only once nothing
//! of the session uses it, and the POSIX locks of the session use it, so two
//! sessions that both lock the file each wait until the other unlocks.

use std::os::fd::AsFd;
use std::sync::{Arc, MutexGuard};
use std::time::Duration;

use rustix::io::Errno;

use super::grant::{Postponed, Until};
use super::lease::{Kept, Lease, Then};
use super::{FileCache, State};
use crate::data::leases::{LeaseFile, Watcher};
use crate::data::recall::Delivery;
use crate::host::Description;
use crate::host::lease::{Kind, LeaseError};

const FIRST_PAUSE: Duration = Duration::from_millis(1);

/// What a session has of the file, as the other caches of the file see it
/// without locking its cache.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Presence {
    /// The kind of the description the session has open
    /// ([`Lease::holds`]).
    pub(super) holds: Option<Kind>,
    leased: Option<Kind>,
    claimed: Option<(Kind, Claim)>,
    /// The session waits for the lease ([`Lease::Waiting`] or
    /// [`Lease::Wanted`]).
    pub(super) waits: bool,
}

impl Presence {
    pub(super) fn of(state: &State) -> Self {
        Self {
            holds: state.lease.holds(),
            leased: state.lease.leased(),
            claimed: state
                .lease
                .claimed()
                .map(|kind| (kind, Claim::of(state.waiters))),
            waits: state.lease.waits(),
        }
    }

    /// Whether this session stops a `claim` of a lease of `kind`.
    pub(super) fn stops(self, kind: Kind, claim: Claim) -> bool {
        let excludes = |held: Kind| held.excludes(kind);
        match claim {
            Claim::Contending => {
                matches!(self.claimed, Some((held, Claim::Contending)) if excludes(held))
            }
            Claim::Yielding => {
                self.leased.is_some_and(excludes)
                    || self.claimed.is_some_and(|(held, _)| excludes(held))
            }
        }
    }
}

/// How a claim of the lease yields to the other sessions of the file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Claim {
    /// Requests of the session wait for the lease: the claim yields only to
    /// another such claim that excludes it, and recalls a lease that excludes
    /// it.
    Contending,
    /// No request waits for the lease: the claim yields to every lease and
    /// claim that excludes it.
    Yielding,
}

impl Claim {
    fn of(waiters: usize) -> Self {
        if waiters > 0 {
            Self::Contending
        } else {
            Self::Yielding
        }
    }
}

/// What the session that asks the other sessions of the file to give way is
/// about to do.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Need {
    /// Open the file: a lease that excludes the open is recalled first, and a
    /// description that excludes it is closed where every request of its
    /// session waits for the lease ([`Lease::Waiting`]).
    Open,
    /// Take a lease: a description held without a lease that excludes it is
    /// closed too.
    Lease,
}

/// What a try for the lease leaves the tries to do.
#[derive(Debug)]
pub(super) enum Retry {
    /// The lease is gained, or nothing waits for it any more.
    Never,
    /// An opener the session cannot ask to give way blocks the lease. The
    /// kernel reports the change of the file that ends it before it stops
    /// counting as one (`__fput` and `vfs_truncate`), and reports no end of a
    /// lease of another process that blocks the open at all, so the tries go
    /// on after pauses that double each time. An opener that stays open costs
    /// one try per doubling.
    Blocked,
    /// Another session gives way or ends its claim first.
    After(Postponed),
    /// The claim ended before the lease was taken on it, while requests still
    /// wait for the lease, and the session claims it again.
    Reclaim,
}

impl Retry {
    fn while_waiting(lease: &Lease) -> Self {
        if lease.waits_for_change() {
            Self::Blocked
        } else {
            Self::Never
        }
    }

    /// After the take of a lease of `kind` that the session claimed for its
    /// waiting requests.
    fn after_take(state: &State, kind: Kind) -> Self {
        if state.waiters > 0
            && state.lease.waits_for_change()
            && state.lease.claimed() != Some(kind)
        {
            Self::Reclaim
        } else {
            Self::while_waiting(&state.lease)
        }
    }
}

impl FileCache {
    /// Starts the tries for the lease the session waits for. `pause` is `None`
    /// for tries started by a waiting request, whose first try is at once, and
    /// the first pause of tries started by a change of the file.
    pub(super) fn try_for_lease(self: &Arc<Self>, state: &mut State, pause: Option<Duration>) {
        let (Lease::Waiting { retrying, .. } | Lease::Wanted { retrying, .. }) = &mut state.lease
        else {
            return;
        };
        let cache = Arc::downgrade(self);
        // The tries under way end with the task that replaces them.
        *retrying = Some(self.leases.spawn(retry(
            move || {
                cache
                    .upgrade()
                    .map_or(Retry::Never, |cache| cache.try_again())
            },
            pause,
        )));
    }

    /// Starts the tries unless they run already, and always for the first
    /// waiting request, which the tries under way may have missed.
    pub(super) fn try_for_waiting(self: &Arc<Self>, state: &mut State) {
        let (Lease::Waiting { retrying, .. } | Lease::Wanted { retrying, .. }) = &state.lease
        else {
            return;
        };
        if state.waiters == 1
            || retrying
                .as_ref()
                .is_none_or(super::super::leases::LeaseTask::is_finished)
        {
            self.try_for_lease(state, None);
        }
    }

    fn try_again(self: &Arc<Self>) -> Retry {
        let kind = {
            let mut state = self.locked();
            if state.waiters == 0 {
                self.retake(&mut state);
                return Retry::while_waiting(&state.lease);
            }
            match self.claim_lease(&mut state) {
                Ok(kind) => kind,
                Err(Some(first)) => return Retry::After(first),
                Err(None) => return Retry::Never,
            }
        };
        if let Err(giving_way) = self.make_way(kind, Need::Lease) {
            return Retry::After(giving_way);
        }
        let mut state = self.locked();
        self.take_claimed(&mut state);
        Retry::after_take(&state, kind)
    }

    /// Tries the lease without asking any other session to give way: on every
    /// request, at an open and after a widening open.
    pub(super) fn retake(self: &Arc<Self>, state: &mut State) {
        if matches!(state.lease, Lease::Waiting { .. }) && self.claim_lease(state).is_ok() {
            self.take_claimed(state);
        }
    }

    /// The claim of the lease the session waits for. Fails with what the
    /// waiting requests wait for before they claim it again, if anything.
    fn claim_lease(self: &Arc<Self>, state: &mut State) -> Result<Kind, Option<Postponed>> {
        let claim = Claim::of(state.waiters);
        let (kept, claimed) = match &mut state.lease {
            Lease::Waiting { .. } if state.widening > 0 => {
                // The new lease would be on the description that the widening
                // open replaces.
                return Err(Some(self.wait_until(Until::Widened)));
            }
            Lease::Waiting { .. } if !self.recalls.granted() => return Err(None),
            Lease::Wanted { watch: Err(_), .. } => return Err(None),
            Lease::Wanted { .. } if self.recalls.delivery() != Delivery::Possible => {
                // The reads that wait try again, and fail unless the guest can
                // be recalled.
                state.lease.unwant();
                self.changed.notify_waiters();
                return Err(None);
            }
            Lease::Waiting { kept, claimed, .. } | Lease::Wanted { kept, claimed, .. } => {
                (kept, claimed)
            }
            _ => return Err(None),
        };
        let kind = kept.kind();
        match self.claim(kind, claim) {
            Ok(()) => {
                *claimed = true;
                Ok(kind)
            }
            Err(first) => {
                kept.close();
                *claimed = false;
                Err(match claim {
                    Claim::Contending => Some(first.wait_until(Until::Unclaimed { kind })),
                    Claim::Yielding => None,
                })
            }
        }
    }

    /// Takes the lease claimed on the description of the session, which is
    /// opened again if it was closed. A description that the lease fails on
    /// remains open, and the session keeps its claim: the opener is another
    /// process, and closing the description would be a change that tries
    /// again. An open that the lease of another process blocks starts the
    /// break of that lease, and the session keeps its claim the same way
    /// ([`Retry::Blocked`]). Where the file cannot be opened again at all, the
    /// waiting requests give up the lease, and those through the handles that
    /// cache the pages fail with the error of that open
    /// ([`Lease::give_up_waiting`]).
    fn take_claimed(self: &Arc<Self>, state: &mut State) {
        let reopened = {
            let State { lease, pin, .. } = &mut *state;
            let (Lease::Waiting {
                kept,
                claimed: true,
                ..
            }
            | Lease::Wanted {
                kept,
                claimed: true,
                ..
            }) = lease
            else {
                return;
            };
            let reopened = match kept.description() {
                Some(description) => Ok(description),
                None => pin
                    .as_ref()
                    .ok_or(Errno::BADF)
                    .and_then(|pin| Description::open_without_waiting(pin.as_fd(), kept.access())),
            };
            if let Ok(description) = &reopened {
                *kept = Kept::Open(Arc::clone(description));
            }
            reopened
        };
        let description = match reopened {
            Ok(description) => description,
            Err(Errno::WOULDBLOCK) => return,
            Err(failure) => {
                state.lease.give_up_waiting(failure);
                self.changed.notify_waiters();
                return;
            }
        };
        match std::mem::take(&mut state.lease) {
            Lease::Waiting {
                kept,
                watch,
                retrying,
                ..
            } => {
                let file = LeaseFile::new(&self.leases, description, None, self);
                if self.leases.take(file.fd(), file.kind()).is_err() {
                    state.lease = Lease::Waiting {
                        kept,
                        claimed: true,
                        watch,
                        retrying,
                    };
                    return;
                }
                state.epoch += 1;
                self.recall_on(state, file, Then::Settle);
            }
            Lease::Wanted {
                kept,
                watch,
                retrying,
                ..
            } => {
                let file = LeaseFile::new(&self.leases, description, None, self);
                match self.leases.take(file.fd(), file.kind()) {
                    Ok(()) => state.lease_taken(file),
                    Err(LeaseError::Blocked) => {
                        state.lease = Lease::Wanted {
                            kept,
                            claimed: true,
                            watch,
                            retrying,
                        };
                        return;
                    }
                    Err(LeaseError::Unavailable(_)) => state.lease = Lease::Open(kept),
                }
            }
            lease => {
                state.lease = lease;
                return;
            }
        }
        self.changed.notify_waiters();
    }

    /// No other cache of the file decides meanwhile, and a claim that succeeds
    /// shows in the presence of the session before the decision ends. Fails
    /// with the session that stops the claim.
    pub(super) fn claim(&self, kind: Kind, claim: Claim) -> Result<(), Arc<FileCache>> {
        self.leases.arbitrate(self.identity, self, |others| {
            if let Some(first) = others
                .iter()
                .find(|other| other.presence().stops(kind, claim))
            {
                return Err(Arc::clone(first));
            }
            self.published_presence().claimed = Some((kind, claim));
            Ok(())
        })
    }

    /// `description` as the session keeps it: closed while another session
    /// claims a lease for its waiting requests that `description` would block,
    /// so that it lives only while the caller, a request or the locks of the
    /// session use it.
    pub(super) fn keep(&self, description: Arc<Description>) -> Kept {
        let kind = Kind::of(description.access());
        let claimed = self.leases.arbitrate(self.identity, self, |others| {
            others
                .iter()
                .any(|other| other.presence().stops(kind, Claim::Contending))
        });
        let mut kept = Kept::Open(description);
        if claimed {
            kept.close();
        }
        kept
    }

    pub(super) fn presence(&self) -> Presence {
        *self.published_presence()
    }

    /// Ignores poisoning: every holder of the lock replaces the presence
    /// whole or a field of it.
    pub(super) fn published_presence(&self) -> MutexGuard<'_, Presence> {
        self.presence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Watcher for FileCache {
    /// The tries start again from the first pause, since the opener that the
    /// kernel reports as a change of the file may still count as one after it
    /// ([`Retry::Blocked`]).
    fn opener_changed(self: Arc<Self>) {
        self.try_for_lease(&mut self.locked(), Some(FIRST_PAUSE));
    }

    /// The reads that wait for [`Lease::Wanted`] try again, and fail unless
    /// the file can be watched again.
    fn unwatched(&self) {
        let mut state = self.locked();
        match &mut state.lease {
            Lease::Recalling {
                then: Then::Break(watch),
                ..
            } => *watch = None,
            lease => lease.give_up_waiting(Errno::IO),
        }
        drop(state);
        self.changed.notify_waiters();
    }
}

/// Tries until `try_again` returns [`Retry::Never`]. With `pause` set, the
/// first try follows that pause. A try that finds the lease blocked is followed
/// by a pause twice as long as the one before it, or by [`FIRST_PAUSE`].
async fn retry(mut try_again: impl FnMut() -> Retry, mut pause: Option<Duration>) {
    loop {
        if let Some(pause) = pause {
            tokio::time::sleep(pause).await;
        }
        match try_again() {
            Retry::Never => return,
            Retry::After(first) => {
                if first.ended().await.is_err() {
                    return;
                }
                pause = pause.map(|_| FIRST_PAUSE);
            }
            Retry::Reclaim => {
                // No tries run in a loop that never lets the other tasks of
                // the runtime run.
                tokio::task::yield_now().await;
                pause = None;
            }
            Retry::Blocked => {
                pause = Some(pause.map_or(FIRST_PAUSE, |pause| pause.saturating_mul(2)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use rustix::fs::{Mode, OFlags};
    use tokio::time::Instant;
    use voidport_test_host::TempDir;

    use super::super::tests::{ServedLeases, Session, ends, postponed};
    use super::*;
    use crate::data::descriptor_budget::DescriptorBudget;

    /// The instants of the tries since the start, while each try but the last
    /// returns what `blocked` returns for its number.
    async fn tries(
        mut blocked: impl FnMut(usize) -> Retry,
        last: usize,
        pause: Option<Duration>,
    ) -> Vec<Duration> {
        let started = Instant::now();
        let mut tried = Vec::new();
        retry(
            || {
                tried.push(Instant::now() - started);
                if tried.len() < last {
                    blocked(tried.len())
                } else {
                    Retry::Never
                }
            },
            pause,
        )
        .await;
        tried
    }

    /// The instants of tries, each after its pause from the one before.
    fn after(pauses: impl IntoIterator<Item = Duration>) -> Vec<Duration> {
        pauses
            .into_iter()
            .scan(Duration::ZERO, |at, pause| {
                *at += pause;
                Some(*at)
            })
            .collect()
    }

    /// Pauses that double from [`FIRST_PAUSE`].
    fn doubling(pauses: u32) -> impl Iterator<Item = Duration> {
        (0..pauses).map(|before| FIRST_PAUSE * (1 << before))
    }

    #[tokio::test(start_paused = true)]
    async fn the_pauses_between_the_tries_after_a_change_double_until_nothing_waits_any_more() {
        let tried = tries(|_| Retry::Blocked, 31, Some(FIRST_PAUSE)).await;
        assert_eq!(
            tried,
            after(doubling(31)),
            "every pause is twice the one before, and the tries end with the first that gains the lease"
        );
    }

    /// A waiting request restarts the tries started by a change, and the
    /// opener the change reported may still count: the tries of the request
    /// would otherwise end, and no other change comes.
    #[tokio::test(start_paused = true)]
    async fn the_tries_of_a_waiting_request_go_on_after_pauses_that_double_while_an_opener_blocks_the_lease()
     {
        let tried = tries(|_| Retry::Blocked, 31, None).await;
        assert_eq!(
            tried,
            after(std::iter::once(Duration::ZERO).chain(doubling(30))),
            "the first try is at once"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_claim_that_ended_before_its_lease_was_taken_is_made_again_at_once() {
        let blocked = 2;
        let reclaimed = 3;
        let tried = tries(
            |tried| {
                if tried <= blocked {
                    Retry::Blocked
                } else {
                    Retry::Reclaim
                }
            },
            blocked + reclaimed + 1,
            Some(FIRST_PAUSE),
        )
        .await;
        let pauses = doubling(3).chain(std::iter::repeat_n(Duration::ZERO, reclaimed));
        assert_eq!(tried, after(pauses));
    }

    /// The host writer, opened without waiting, so that its first open starts
    /// the break of the read lease and the test answers the recall.
    fn host_writer(path: &std::path::Path) -> rustix::io::Result<rustix::fd::OwnedFd> {
        rustix::fs::open(path, OFlags::WRONLY | OFlags::NONBLOCK, Mode::empty())
    }

    /// The other session opens the file meanwhile, as a request of it that
    /// opens its closed description again does, which asks the reading
    /// session to give way for the open. The tries of the reading session
    /// would otherwise end with no lease taken, and no change of the file
    /// would start them again.
    #[tokio::test(start_paused = true)]
    async fn an_open_by_another_session_between_the_claim_and_the_take_leaves_the_claim() {
        let leases = ServedLeases::start(DescriptorBudget::new(2));
        let scratch = TempDir::new("claim-open");
        let path = scratch.write("file", b"data");
        let reading = Session::start(&leases.leases, &path, 1).await;
        let opening = Session::start(&leases.leases, &path, 2).await;
        let Ok(cached) = reading.open(OFlags::RDONLY) else {
            panic!("the file opens");
        };
        assert!(reading.cache.leased(), "the read lease is taken");
        assert_eq!(
            host_writer(&path).err(),
            Some(Errno::WOULDBLOCK),
            "the read lease blocks the host writer"
        );
        reading.answer_recall().await;
        let writer = host_writer(&path).expect("the read lease is given up");
        let waiting = postponed(cached.io());

        let cache = &reading.cache;
        let kind = cache
            .claim_lease(&mut cache.locked())
            .expect("no other session claims the lease");
        cache
            .make_way(kind, Need::Lease)
            .expect("the other session has nothing to give way with");
        opening
            .cache
            .make_way(Kind::Write, Need::Open)
            .expect("the reading session holds no lease");
        drop(writer);
        let mut state = cache.locked();
        cache.take_claimed(&mut state);
        assert!(matches!(Retry::after_take(&state, kind), Retry::Never));
        drop(state);

        assert!(cache.leased(), "the claim was kept for the take");
        reading.answer_recall().await;
        ends(&waiting).await.expect("the lease is taken");
    }
}
