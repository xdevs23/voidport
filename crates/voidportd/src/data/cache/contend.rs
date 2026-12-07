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
//! way tries again after pauses that grow ([`Retry::Blocked`]), and a change of
//! the file starts the tries again at once ([`Watcher::opener_changed`]). Where
//! the lease of another process blocks the open of its description, the tries
//! wait until the kernel ends the break of that lease ([`Retry::After`]). No
//! change of the file ends that wait sooner, such as the writes that the holder
//! of that lease flushes before it gives the lease up, so a change meanwhile
//! leaves the tries in it, and they go on at once after it ([`BreakWait`]).
//! Without waiting requests, a session only tries the lease again that nobody
//! else holds or claims, and makes no other session give way.
//!
//! A known limitation: a description that gave way is closed only once nothing
//! of the session uses it, and the POSIX locks of the session use it, so two
//! sessions that both lock the file each wait until the other unlocks.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rustix::io::Errno;

use super::breaking::BreakEnded;
use super::grant::{Postponed, Unserved, Until};
use super::lease::{Kept, Lease, Then};
use super::pause::Pause;
use super::{Access, FileCache, State};
use crate::data::leases::{LeaseFile, LeaseNotPlaced, LeaseTask, Watcher};
use crate::data::recall::Delivery;
use crate::host::Description;
use crate::host::lease::{Kind, LeaseError};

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
    /// The lease is gained, nothing waits for it any more, or the server
    /// stops and takes no lease any more.
    Never,
    /// An opener the session cannot ask to give way blocks the lease. The
    /// kernel reports the change of the file that ends it before it stops
    /// counting as one (`__fput` and `vfs_truncate`), so the tries go on after
    /// pauses that grow ([`Pause`]).
    Blocked,
    /// Another session gives way or ends its claim first, or the kernel ends
    /// the break of the lease of another process that blocks the open of the
    /// description of the session ([`FileCache::wait_for_break`]).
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

/// The tries under way for the lease the session waits for ([`retry`]).
#[derive(Debug)]
pub(super) struct Tries {
    task: LeaseTask,
    break_wait: Arc<Mutex<BreakWait>>,
}

/// Whether the tries wait for the kernel to end the break of the lease of
/// another process that blocks the open of the description of the session.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum BreakWait {
    /// A change of the file starts the tries again at once.
    #[default]
    NotWaiting,
    /// The tries wait until the kernel ends the break, which no change of the
    /// file ends sooner.
    Waiting,
    /// The tries were started again during the wait, so the try after it
    /// starts the pauses over also where the wait failed.
    Restarted,
}

impl Tries {
    /// The first try is at once.
    fn start(cache: &Arc<FileCache>) -> Self {
        let break_wait = Arc::new(Mutex::new(BreakWait::default()));
        let tried_cache = Arc::downgrade(cache);
        let task = cache
            .leases
            .spawn_for_requests(retry(Arc::clone(&break_wait), move || {
                tried_cache
                    .upgrade()
                    .map_or(Retry::Never, |cache| cache.try_again())
            }));
        Self { task, break_wait }
    }

    fn runs(&self) -> bool {
        !self.task.is_finished()
    }

    /// Starts the tries again within the wait for a break that they are in,
    /// which a change of the file cannot end. False where they wait for no
    /// break.
    fn restart_within_break(&self) -> bool {
        if !self.runs() {
            return false;
        }
        let mut break_wait = locked_break_wait(&self.break_wait);
        if *break_wait == BreakWait::NotWaiting {
            return false;
        }
        *break_wait = BreakWait::Restarted;
        true
    }
}

/// Ignores poisoning: every holder of the lock replaces the value whole.
fn locked_break_wait(break_wait: &Mutex<BreakWait>) -> MutexGuard<'_, BreakWait> {
    break_wait.lock().unwrap_or_else(PoisonError::into_inner)
}

impl FileCache {
    /// Starts the tries for the lease the session waits for, whose first try
    /// is at once. Tries that wait for the kernel to end a break stay in that
    /// wait, and go on at once after it ([`BreakWait`]).
    pub(super) fn try_for_lease(self: &Arc<Self>, state: &mut State) {
        let (Lease::Waiting { retrying, .. } | Lease::Wanted { retrying, .. }) = &mut state.lease
        else {
            return;
        };
        if retrying.as_ref().is_some_and(Tries::restart_within_break) {
            return;
        }
        // The tries under way end with the task that replaces them.
        *retrying = Some(Tries::start(self));
    }

    /// Starts the tries unless they run already, and always for the first
    /// waiting request, which the tries under way may have missed. Tries that
    /// wait for a break see that request once it ends ([`BreakWait`]).
    pub(super) fn try_for_waiting(self: &Arc<Self>, state: &mut State) {
        if state.waiters == 1 || !tries_run(&state.lease) {
            self.try_for_lease(state);
        }
    }

    fn try_again(self: &Arc<Self>) -> Retry {
        if self.leases.is_stopping() {
            return Retry::Never;
        }
        let kind = {
            let mut state = self.locked();
            if state.waiters == 0 {
                if self.recalls.delivery() != Delivery::Possible {
                    state.lease.stop_retrying();
                    return Retry::Never;
                }
                return match self.take_unasked(&mut state) {
                    Ok(()) => Retry::while_waiting(&state.lease),
                    Err(breaking) => Retry::After(breaking),
                };
            }
            match self.claim_lease(&mut state) {
                Ok(kind) => kind,
                Err(Some(first)) => return Retry::After(first),
                Err(None) => return Retry::Never,
            }
        };
        let writer = match self.make_way(kind, Need::Lease) {
            Ok(writer) => writer,
            Err(giving_way) => return Retry::After(giving_way),
        };
        let mut state = self.locked();
        let retry = match self.take_claimed(&mut state) {
            Ok(()) => Retry::after_take(&state, kind),
            Err(breaking) => Retry::After(breaking),
        };
        drop(state);
        drop(writer);
        retry
    }

    /// Tries the lease without asking any other session to give way: on every
    /// request, at an open and after a widening open. Where the lease of
    /// another process blocks the open of the description, the tries wait for
    /// its break, and start for it unless they run already.
    pub(super) fn retake(self: &Arc<Self>, state: &mut State) {
        if self.take_unasked(state).is_err() && !tries_run(&state.lease) {
            self.try_for_lease(state);
        }
    }

    /// [`Self::retake`] within the tries. Fails with the break of the lease of
    /// another process that the tries wait for.
    fn take_unasked(self: &Arc<Self>, state: &mut State) -> Result<(), Postponed> {
        if matches!(state.lease, Lease::Waiting { .. }) && self.claim_lease(state).is_ok() {
            return self.take_claimed(state);
        }
        Ok(())
    }

    /// The claim of the lease the session waits for. On failure, clears
    /// `claimed` and returns the wait the waiting requests need before the
    /// next claim, if any.
    fn claim_lease(self: &Arc<Self>, state: &mut State) -> Result<Kind, Option<Postponed>> {
        let claim = Claim::of(state.waiters);
        let delivery = self.recalls.delivery();
        let (kept, claimed) = match &mut state.lease {
            Lease::Waiting { claimed, .. } if state.widening > 0 => {
                *claimed = false;
                // The new lease would be on the description that the widening
                // open replaces.
                return Err(Some(self.wait_until(Until::Widened)));
            }
            Lease::Waiting { claimed, .. } if delivery != Delivery::Possible => {
                *claimed = false;
                return Err(self.wait_for_delivery(delivery, claim));
            }
            Lease::Wanted { watch: Err(_), .. } => return Err(None),
            Lease::Wanted { .. } if delivery != Delivery::Possible => {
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

    /// Returns the wait for the requests in `Lease::Waiting` while
    /// `Recalls::delivery` returns anything but `Delivery::Possible`. Returns
    /// `None` when zero requests wait or `Recalls::delivery_lost` returns true,
    /// which ends the tries. A lapsed session waits for `Until::Deliverable`,
    /// and a session with a stale window waits for `Until::Renewed`, so the
    /// next recall gets a full window.
    fn wait_for_delivery(self: &Arc<Self>, delivery: Delivery, claim: Claim) -> Option<Postponed> {
        match (claim, delivery) {
            (Claim::Yielding, _) | (_, Delivery::Possible) => None,
            (Claim::Contending, Delivery::Pending) => Some(self.wait_until(Until::Renewed)),
            (Claim::Contending, Delivery::Impossible) if self.recalls.delivery_lost() => None,
            (Claim::Contending, Delivery::Impossible) => Some(self.wait_until(Until::Deliverable)),
        }
    }

    /// Takes the lease claimed on the description of the session, which is
    /// opened again if it was closed. A description that the lease fails on
    /// remains open, and the session keeps its claim: the opener is another
    /// process, and closing the description would be a change that tries
    /// again. An open that the lease of another process blocks starts the
    /// break of that lease, the session keeps its claim the same way, and the
    /// take fails with the wait for that break, which the kernel ends. Where
    /// the file cannot be opened again at all, the waiting requests give up
    /// the lease, and those through the handles that cache the pages fail with
    /// the error of that open ([`Lease::give_up_waiting`]). When
    /// `Recalls::delivery` stopped returning `Delivery::Possible` after the
    /// claim, `take_claimed` clears `claimed` and places zero leases.
    fn take_claimed(self: &Arc<Self>, state: &mut State) -> Result<(), Postponed> {
        let reopened = {
            let State { lease, pin, .. } = &mut *state;
            let (Lease::Waiting {
                kept,
                claimed: claimed @ true,
                ..
            }
            | Lease::Wanted {
                kept,
                claimed: claimed @ true,
                ..
            }) = lease
            else {
                return Ok(());
            };
            if self.recalls.delivery() != Delivery::Possible {
                *claimed = false;
                return Ok(());
            }
            let reopened = match kept.description() {
                Some(description) => Ok(description),
                None => pin
                    .as_ref()
                    .ok_or(Unserved::Failed(Errno::BADF))
                    .and_then(|pin| self.open_for(pin, Access::of(kept.access()))),
            };
            if let Ok(description) = &reopened {
                *kept = Kept::Open(Arc::clone(description));
            }
            reopened
        };
        let description = match reopened {
            Ok(description) => description,
            Err(Unserved::Postponed(breaking)) => return Err(breaking),
            Err(Unserved::Failed(failure)) => {
                state.lease.give_up_waiting(failure);
                self.changed.notify_waiters();
                return Ok(());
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
                if self.place(&file).is_err() {
                    state.lease = Lease::Waiting {
                        kept,
                        claimed: true,
                        watch,
                        retrying,
                    };
                    return Ok(());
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
                match self.place(&file) {
                    Ok(()) => state.lease_taken(file, self.coverage),
                    Err(LeaseNotPlaced::Host(LeaseError::Blocked)) => {
                        state.lease = Lease::Wanted {
                            kept,
                            claimed: true,
                            watch,
                            retrying,
                        };
                        return Ok(());
                    }
                    Err(
                        LeaseNotPlaced::Host(LeaseError::Unavailable(_)) | LeaseNotPlaced::Stopping,
                    ) => state.lease = Lease::Open(kept),
                }
            }
            lease => {
                state.lease = lease;
                return Ok(());
            }
        }
        self.changed.notify_waiters();
        Ok(())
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
    /// The tries start again at once, and from the first pause, since the
    /// opener that the kernel reports as a change of the file may still count
    /// as one after it ([`Retry::Blocked`]). Tries that wait for the kernel to
    /// end a break go on at once after it instead ([`BreakWait`]).
    fn opener_changed(self: Arc<Self>) {
        self.try_for_lease(&mut self.locked());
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

/// Whether the tries that [`FileCache::try_for_lease`] started still run.
fn tries_run(lease: &Lease) -> bool {
    match lease {
        Lease::Waiting { retrying, .. } | Lease::Wanted { retrying, .. } => {
            retrying.as_ref().is_some_and(Tries::runs)
        }
        _ => false,
    }
}

/// Tries until `try_again` returns [`Retry::Never`], the first time at once. A
/// try that finds the lease blocked is followed by a [`Pause`] longer than the
/// one before it, and any other try starts the pauses over. A wait that fails
/// counts as a try that found the lease blocked: the try after it meets the
/// failure again, such as the error of the open that waited for the break of
/// a lease, and fails the waiting requests with it. A wait for a break is
/// recorded in `break_wait` while it lasts, and a wait for a break during
/// which the tries were started again counts as any other try. A wait for a
/// break that no open shows, as the server stops, ends the tries, which take
/// no lease any more.
async fn retry(break_wait: Arc<Mutex<BreakWait>>, mut try_again: impl FnMut() -> Retry) {
    let mut pause = Pause::default();
    loop {
        let blocked = match try_again() {
            Retry::Never => return,
            Retry::After(first) => match first.break_ending() {
                Some(break_ending) => {
                    *locked_break_wait(&break_wait) = BreakWait::Waiting;
                    let ended = break_ending.await;
                    let waited = std::mem::take(&mut *locked_break_wait(&break_wait));
                    match ended {
                        BreakEnded::Opened(opened) => {
                            opened.is_err() && waited == BreakWait::Waiting
                        }
                        BreakEnded::ServerStops => return,
                    }
                }
                None => first.ended().await.is_err(),
            },
            Retry::Reclaim => {
                // No tries run in a loop that never lets the other tasks of
                // the runtime run.
                tokio::task::yield_now().await;
                false
            }
            Retry::Blocked => true,
        };
        if blocked {
            pause.wait().await;
            pause = pause.longer();
        } else {
            pause = Pause::default();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rustix::fs::{Mode, OFlags};
    use tokio::sync::watch;
    use tokio::time::Instant;
    use voidport_test_host::TempDir;

    use super::super::breaking::OpenOutcome;
    use super::super::tests::{ServedLeases, Session, ends, postponed, uncached};
    use super::*;
    use crate::data::descriptor_budget::DescriptorBudget;
    use crate::data::leases::{Coverage, LeaseThread};
    use crate::data::recall::Recalls;
    use crate::data::rig::pinned_file;
    use crate::data::tests::pending;

    /// The instants of the tries since the start, while each try but the last
    /// returns what `blocked` returns for its number.
    async fn tries(mut blocked: impl FnMut(usize) -> Retry, last: usize) -> Vec<Duration> {
        let started = Instant::now();
        let mut tried = Vec::new();
        retry(Arc::default(), || {
            tried.push(Instant::now() - started);
            if tried.len() < last {
                blocked(tried.len())
            } else {
                Retry::Never
            }
        })
        .await;
        tried
    }

    /// `count` pauses from the first, each longer than the one before.
    fn growing(count: usize) -> Vec<Pause> {
        std::iter::successors(Some(Pause::default()), |pause| Some(pause.longer()))
            .take(count)
            .collect()
    }

    /// Asserts that the tries `tried` followed each other after `expected`: a
    /// yield takes no time on the clock, and a sleep exactly its pause.
    fn assert_paused(tried: &[Duration], expected: &[Pause]) {
        assert_eq!(
            tried.len(),
            expected.len() + 1,
            "a pause comes between each two tries"
        );
        for ((before, after), pause) in tried.iter().zip(tried.iter().skip(1)).zip(expected) {
            let waited = (*after)
                .checked_sub(*before)
                .expect("try times never move backwards");
            let fits = match *pause {
                Pause::Yield => waited.is_zero(),
                Pause::Sleep(sleep) => waited == sleep,
            };
            assert!(fits, "{waited:?} passed for {pause:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_tries_that_find_the_lease_blocked_go_on_after_pauses_that_grow() {
        let tried = tries(|_| Retry::Blocked, 31).await;
        assert_eq!(
            tried.first(),
            Some(&Duration::ZERO),
            "the first try is at once"
        );
        assert_paused(&tried, &growing(30));
    }

    #[tokio::test(start_paused = true)]
    async fn a_claim_made_again_at_once_starts_the_pauses_over() {
        let reclaimed = 3..=5;
        let tried = tries(
            |tried| {
                if reclaimed.contains(&tried) {
                    Retry::Reclaim
                } else {
                    Retry::Blocked
                }
            },
            8,
        )
        .await;
        let first = Pause::default();
        let second = first.longer();
        let at_once = Pause::Yield;
        assert_paused(
            &tried,
            &[first, second, at_once, at_once, at_once, first, second],
        );
    }

    /// Nothing cancels the tries, so a wait for the break that lasted until the
    /// drain, as the wait of a request does, would keep the cache, and with it
    /// the description of the session, for as long as the server runs.
    #[tokio::test]
    async fn tries_that_wait_for_a_break_end_once_the_server_stops_and_starts_no_open_for_it() {
        let leases =
            LeaseThread::start(DescriptorBudget::new(1), tokio::runtime::Handle::current())
                .expect("the lease thread starts");
        let scratch = TempDir::new("tries-stopping");
        let (pinned, identity) = pinned_file(&scratch, "file");
        let cache = FileCache::new(
            1,
            identity,
            Coverage::HostLease,
            &Recalls::new(),
            leases.leases(),
        );
        leases.leases().recall_all().await;

        let reading = Access {
            read: true,
            write: false,
        };
        let mut attempts = 0;
        let mut tries = Box::pin(retry(Arc::default(), || {
            attempts += 1;
            Retry::After(cache.wait_for_break(&pinned, reading))
        }));
        assert!(!pending(&mut tries).await, "the tries end");
        drop(tries);
        assert_eq!(attempts, 1, "no try follows the stop");
        assert!(
            cache.locked().breaking.is_none(),
            "no open starts once the server stops"
        );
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
        let reading_writer = cache
            .make_way(kind, Need::Lease)
            .expect("the other session has nothing to give way with");
        let opening_writer = opening
            .cache
            .make_way(Kind::Write, Need::Open)
            .expect("the reading session holds no lease");
        drop((reading_writer, opening_writer));
        drop(writer);
        let mut state = cache.locked();
        cache
            .take_claimed(&mut state)
            .expect("no lease of another process blocks the open");
        assert!(matches!(Retry::after_take(&state, kind), Retry::Never));
        drop(state);

        assert!(cache.leased(), "the claim was kept for the take");
        reading.answer_recall().await;
        ends(&waiting).await.expect("the lease is taken");
    }

    #[tokio::test(start_paused = true)]
    async fn a_claim_made_before_delivery_stopped_places_no_lease() {
        let leases = ServedLeases::start(DescriptorBudget::new(2));
        let scratch = TempDir::new("claim-undeliverable");
        let path = scratch.write("file", b"data");
        let reading = Session::start(&leases.leases, &path, 1).await;
        let Ok(cached) = reading.open(OFlags::RDONLY) else {
            panic!("the file opens");
        };
        assert_eq!(
            host_writer(&path).err(),
            Some(Errno::WOULDBLOCK),
            "the read lease blocks the host writer"
        );
        reading.answer_recall().await;
        drop(host_writer(&path).expect("the host writer opens after the recall"));
        let cache = &reading.cache;
        let kind = cache
            .claim_lease(&mut cache.locked())
            .expect("zero other sessions claim the lease");
        assert_eq!(cache.locked().lease.claimed(), Some(kind));

        reading.recalls.withhold();
        cache
            .take_claimed(&mut cache.locked())
            .expect("`take_claimed` finishes without a break wait");
        assert!(!cache.leased());
        assert_eq!(cache.locked().lease.claimed(), None);
        drop(cached);
    }

    /// The state of the tries of the session for a break.
    fn tries_for_break(cache: &FileCache) -> Arc<Mutex<BreakWait>> {
        let state = cache.locked();
        let (Lease::Waiting {
            retrying: Some(tries),
            ..
        }
        | Lease::Wanted {
            retrying: Some(tries),
            ..
        }) = &state.lease
        else {
            panic!("the session tries for the lease");
        };
        Arc::clone(&tries.break_wait)
    }

    /// The outcome of the open that waits for the break in the session.
    fn open_for_break(cache: &FileCache) -> watch::Receiver<Option<OpenOutcome>> {
        let state = cache.locked();
        let Some(breaking) = &state.breaking else {
            panic!("an open waits for the break");
        };
        breaking.ended.clone()
    }

    /// The writing session claimed the write lease, and closed its description
    /// meanwhile, as one that gave way does. The read lease of the other
    /// server blocks the open of that description again, which starts its
    /// break, and the tries wait until the kernel ends that break, from the
    /// run of their task that starts it, so before the recall it sends arrives.
    /// A change of the file meanwhile, as the reader of the other server
    /// flushes its writes before it gives the lease up, leaves them in that
    /// wait, and starts no other open that waits for the break: every wait of
    /// the session for a break joins the open in flight.
    #[tokio::test]
    async fn tries_that_wait_for_the_break_of_the_lease_of_another_server_stay_in_that_wait() {
        let leases = ServedLeases::start(DescriptorBudget::new(2));
        let other_server =
            LeaseThread::start(DescriptorBudget::new(2), tokio::runtime::Handle::current())
                .expect("the lease thread starts");
        let scratch = TempDir::new("tries-blocked");
        let path = scratch.write("file", b"data");
        let writing = Session::start(&leases.leases, &path, 1).await;
        let leasing = Session::start(other_server.leases(), &path, 2).await;
        let host_writer =
            rustix::fs::open(&path, OFlags::WRONLY, Mode::empty()).expect("the host writer opens");
        let written = uncached(writing.open(OFlags::RDWR));
        let pending = postponed(written.filling());
        let mut state = writing.cache.locked();
        let Lease::Wanted { kept, .. } = &mut state.lease else {
            panic!("the read waits for the write lease that the host writer blocks");
        };
        kept.close();
        drop(state);
        drop(host_writer);
        let Ok(leased_open) = leasing.open(OFlags::RDONLY) else {
            panic!("the file opens");
        };
        assert!(leasing.cache.leased(), "the read lease is taken");

        let recall = leasing.recalled().await;
        let tries = tries_for_break(&writing.cache);
        let opening = open_for_break(&writing.cache);
        assert_ne!(
            *locked_break_wait(&tries),
            BreakWait::NotWaiting,
            "the tries wait for the break"
        );
        Arc::clone(&writing.cache).opener_changed();
        tokio::task::yield_now().await;
        assert!(
            Arc::ptr_eq(&tries, &tries_for_break(&writing.cache)),
            "the change leaves the tries under way"
        );
        assert_eq!(*locked_break_wait(&tries), BreakWait::Restarted);
        assert!(
            opening.same_channel(&open_for_break(&writing.cache)),
            "one open waits for the break"
        );

        drop(leased_open);
        leasing.reply(recall).await;
        ends(&pending)
            .await
            .expect("the write lease is taken once the break ends");
        assert!(writing.cache.leased());
        assert!(
            writing.cache.locked().breaking.is_none(),
            "the open that waited for the break is done"
        );
        drop(written);
    }
}
