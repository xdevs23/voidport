//! The [`Outage`] windows, in which the harness took the server away, are
//! exempt from the throughput check, because a mount completes nothing while
//! its server is away. The exemption covers only the stretch an outage
//! covered: a judged window is ten seconds of clean time, stitched from the
//! stretches no outage overlapped. Standing a whole window down because an
//! outage touched it would switch the check off for the whole run at any
//! restart cadence shorter than the window. A request waits for the server
//! instead of failing, so a transport errno met in an outage counts as one met
//! anywhere else, with one exception: `EIO` for an operation in flight at a
//! hard kill, one that started before the kill and ended after it. The kill
//! lasts from the `SIGKILL` until the process is gone. Whether the killed
//! server applied a request the mount sends only once is unknown, and `EIO` is
//! the answer of the mount for such a request. The watchdog of each class, the
//! resource bounds and the findings filed by workers stay armed throughout.

use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use rustix::io::Errno;
use serde::Serialize;

use crate::metrics::{Class, ClassSnapshot, Metrics};
use crate::reference::Reference;
use crate::resource::Sample;

/// The errnos that mean the mount itself failed, not the operation. Everything
/// else a torture worker meets is a legitimate answer under concurrent churn,
/// such as `ENOENT` for a name another worker just unlinked.
const TRANSPORT_ERRNOS: [(i32, &str); 4] = [
    (5, "EIO"),
    (19, "ENODEV"),
    (107, "ENOTCONN"),
    (110, "ETIMEDOUT"),
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "violation", rename_all = "kebab-case")]
pub enum Violation {
    ThroughputCollapse {
        window_ms: u64,
        elapsed_ms: u64,
    },
    Stalled {
        class: Class,
        elapsed_ms: u64,
    },
    NoProgress {
        class: Class,
        stalled_ms: u64,
        elapsed_ms: u64,
    },
    Resource {
        quantity: &'static str,
        observed: u64,
        ceiling: u64,
        elapsed_ms: u64,
    },
    Transport {
        class: Class,
        errno: &'static str,
        count: u64,
        elapsed_ms: u64,
    },
    LeakedMount {
        path: String,
    },
    LeakedLoopDevice {
        device: String,
        backing: String,
    },
    Retained {
        quantity: &'static str,
        observed: u64,
        ceiling: u64,
    },
    WorkerPanicked {
        class: Class,
        detail: String,
        elapsed_ms: u64,
    },
    WatcherPanicked {
        detail: String,
        elapsed_ms: u64,
    },
    MountUnhealed {
        mountpoint: String,
        detail: String,
    },
    ServerExited {
        elapsed_ms: u64,
    },
    ShutdownStalled {
        elapsed_ms: u64,
    },
    CrashInconsistent {
        stop: &'static str,
        detail: String,
    },
    Contract {
        class: Class,
        detail: String,
        elapsed_ms: u64,
    },
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ThroughputCollapse {
                window_ms,
                elapsed_ms,
            } => write!(
                f,
                "throughput collapsed to zero: nothing completed in {window_ms} ms, \
                 at {elapsed_ms} ms into the run"
            ),
            Self::Stalled { class, elapsed_ms } => write!(
                f,
                "{}: an operation in flight when the load ended did not complete, \
                 at {elapsed_ms} ms into the run",
                class.name()
            ),
            Self::NoProgress {
                class,
                stalled_ms,
                elapsed_ms,
            } => write!(
                f,
                "{}: nothing completed for {stalled_ms} ms, at {elapsed_ms} ms into the run",
                class.name()
            ),
            Self::Resource {
                quantity,
                observed,
                ceiling,
                elapsed_ms,
            } => write!(
                f,
                "the server holds {observed} {quantity}, past its bound of {ceiling}, \
                 at {elapsed_ms} ms into the run"
            ),
            Self::Transport {
                class,
                errno,
                count,
                elapsed_ms,
            } => write!(
                f,
                "{}: {count} operations failed {errno}, at {elapsed_ms} ms into the run",
                class.name()
            ),
            Self::Retained {
                quantity,
                observed,
                ceiling,
            } => write!(
                f,
                "the server still holds {observed} {quantity} with every mount down, \
                 past the {ceiling} it may keep"
            ),
            Self::LeakedMount { path } => write!(f, "{path} is still mounted after the teardown"),
            Self::LeakedLoopDevice { device, backing } => {
                write!(
                    f,
                    "{device} is still backed by {backing} after the teardown"
                )
            }
            Self::WorkerPanicked {
                class,
                detail,
                elapsed_ms,
            } => write!(
                f,
                "a {} worker panicked {elapsed_ms} ms into the run: {detail}",
                class.name()
            ),
            Self::WatcherPanicked { detail, elapsed_ms } => write!(
                f,
                "the watcher panicked and checked nothing after {elapsed_ms} ms into the \
                 run: {detail}"
            ),
            Self::MountUnhealed { mountpoint, detail } => write!(
                f,
                "{mountpoint} failed to recover after server restart while server remained running: \
                 {detail}"
            ),
            Self::ServerExited { elapsed_ms } => write!(
                f,
                "server exited unexpectedly at {elapsed_ms} ms into the run"
            ),
            Self::ShutdownStalled { elapsed_ms } => write!(
                f,
                "server did not exit on SIGTERM at {elapsed_ms} ms into the run and was killed"
            ),
            Self::CrashInconsistent { .. } | Self::Contract { .. } => self.fmt_contract(f),
        }
    }
}

impl Violation {
    fn fmt_contract(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CrashInconsistent { stop, detail } => write!(
                f,
                "after a {stop} stop the state file was not what the last persisted \
                 mutation left: {detail}"
            ),
            Self::Contract {
                class,
                detail,
                elapsed_ms,
            } => write!(
                f,
                "{}: {detail}, at {elapsed_ms} ms into the run",
                class.name()
            ),
            _ => unreachable!("only CrashInconsistent and Contract dispatch here"),
        }
    }
}

/// An outage opens when the restart arm is about to signal and closes only
/// when it has proven every mount serving again, so the checks stand down for
/// exactly the interval the harness caused, and the healing that ends it is
/// itself asserted.
#[derive(Debug, Default)]
pub struct Outage {
    /// More than one at a time cannot happen, because the restart class is a
    /// single worker.
    open: AtomicU64,
    /// The intervals and not a single last closed mark, because the checks ask
    /// whether an outage covered a given stretch of the run.
    windows: Mutex<VecDeque<(u64, u64)>>,
    /// A worker that took an answer before the restart and compares it after
    /// reads this to know whether both answers are about the same server
    /// lifetime.
    generation: AtomicU64,
    hard_kills_begun: AtomicU64,
    hard_kills_ended: AtomicU64,
}

/// What an operation knows of the hard kills when it starts.
#[derive(Clone, Copy, Debug)]
pub struct OperationStart {
    hard_kills_ended: u64,
}

impl OperationStart {
    /// Asked when the operation ends: whether `errno` is `EIO` and a hard kill
    /// that had not ended when the operation started has begun since.
    #[must_use]
    pub fn excuses(self, outage: &Outage, errno: Option<i32>) -> bool {
        errno == Some(Errno::IO.raw_os_error())
            && outage.hard_kills_begun.load(Ordering::SeqCst) > self.hard_kills_ended
    }
}

/// The checks only ask about the last few seconds of a run. The bound keeps
/// the record of an hours-long soak from growing with its restart count.
const REMEMBERED_OUTAGES: usize = 64;

impl Outage {
    pub fn open(&self, elapsed_ms: u64) {
        let mut windows = self.windows.lock().unwrap_or_else(PoisonError::into_inner);
        if windows.len() == REMEMBERED_OUTAGES {
            let _evicted = windows.pop_front();
        }
        windows.push_back((elapsed_ms, u64::MAX));
        let _previous_open = self.open.fetch_add(1, Ordering::SeqCst);
    }

    pub fn close(&self, elapsed_ms: u64) {
        if let Some(window) = self
            .windows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .back_mut()
        {
            window.1 = elapsed_ms;
        }
        let _previous_generation = self.generation.fetch_add(1, Ordering::SeqCst);
        let _previous_open = self.open.fetch_sub(1, Ordering::SeqCst);
    }

    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    /// `kill` sends the `SIGKILL` and returns once the process is gone.
    pub fn record_hard_kill<T>(&self, kill: impl FnOnce() -> T) -> T {
        let _previous_begun = self.hard_kills_begun.fetch_add(1, Ordering::SeqCst);
        let killed = kill();
        let _previous_ended = self.hard_kills_ended.fetch_add(1, Ordering::SeqCst);
        killed
    }

    #[must_use]
    pub fn operation_start(&self) -> OperationStart {
        OperationStart {
            hard_kills_ended: self.hard_kills_ended.load(Ordering::SeqCst),
        }
    }

    #[must_use]
    pub fn open_now(&self) -> bool {
        self.open.load(Ordering::SeqCst) > 0
    }

    #[must_use]
    pub fn overlaps(&self, from_ms: u64, to_ms: u64) -> bool {
        self.windows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|(opened, closed)| *opened <= to_ms && *closed >= from_ms)
    }
}

/// The invariants of the watcher are read off counters. These cannot be: only
/// the worker that added a hidden rule knows the name it is about, and only
/// the arm that restarted the server knows which mounts owed it a recovery.
#[derive(Debug, Default)]
pub struct Findings {
    filed: Mutex<Vec<Violation>>,
}

impl Findings {
    pub fn file(&self, violation: Violation) {
        eprintln!("!!! voidport-torture: {violation}");
        self.filed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(violation);
    }

    #[must_use]
    pub fn drain(&self) -> Vec<Violation> {
        std::mem::take(&mut *self.filed.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// The reference does filesystem work on a plain directory of the host,
/// outside every mount, so a busy machine slows it as much as the mounts and
/// a server that sends no replies does not slow it. An operation is stalled
/// once the reference has completed as many operations again as during the
/// whole load, and at least one. No clock is involved, so every wait for a
/// verdict ends.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Ending {
    during_the_load: u64,
}

impl Ending {
    pub(crate) fn now(reference: &Reference) -> Self {
        Self {
            during_the_load: reference.completed(),
        }
    }

    pub(crate) fn stalled(self, reference: &Reference) -> bool {
        reference.completed() >= self.stalled_at()
    }

    /// The count of reference operations at which the operations still in
    /// flight are judged stalled.
    pub(crate) fn stalled_at(self) -> u64 {
        self.during_the_load
            .saturating_add(self.during_the_load.max(1))
    }
}

/// The listeners, the control socket and its connections, the state file, the
/// descriptors held open on graft targets and the ones being opened again.
/// Generous on purpose: this is a leak check, not an audit.
const DESCRIPTOR_SLACK: u64 = 2048;

/// The bounds are computed from the shape of the run, because an absolute
/// number would mean something different at every intensity. The budget of
/// the node descriptor cache moves while the server runs, so each sample is
/// held to the budget it publishes itself.
#[derive(Clone, Copy, Debug)]
pub struct Ceilings {
    /// The bound at the start of the run: [`Self::beside_the_cache`] and the
    /// budget published then. `None` where the server published none.
    pub fds: Option<u64>,
    /// The budget published at the start of the run, for a sample that
    /// publishes none. `None` where the server published none either: nothing
    /// but the host bounds that cache then.
    pub node_descriptors: Option<u64>,
    /// The descriptors of the server besides its node cache: those of the
    /// baseline, the handles and [`DESCRIPTOR_SLACK`].
    pub beside_the_cache: u64,
    pub nodes: u64,
    pub handles: u64,
    pub rss_kib: u64,
    pub window: Duration,
    pub watchdog: Duration,
    pub grace: Duration,
}

impl Ceilings {
    /// A node per entry per mount, a handle per open file per worker, and a
    /// resident set that may double. The descriptor term does not depend on the
    /// working set: it is the budget of the node cache plus the handles plus
    /// [`DESCRIPTOR_SLACK`]. A server with a budget below its working set that
    /// goes back to a descriptor per node fails this within seconds of the
    /// walk starting.
    #[must_use]
    pub fn for_run(baseline: &Sample, entries: u64, mounts: u64, workers: u64) -> Self {
        let nodes = entries * mounts * 4 + 4096;
        let handles = workers * 64 + 1024;
        let node_descriptors = baseline.node_descriptor_budget;
        let beside_the_cache = baseline.fds.unwrap_or(0) + handles + DESCRIPTOR_SLACK;
        Self {
            fds: node_descriptors.map(|budget| beside_the_cache.saturating_add(budget)),
            node_descriptors,
            beside_the_cache,
            nodes,
            handles,
            rss_kib: baseline.rss_kib.unwrap_or(0).max(65_536) * 4 + 1_048_576,
            window: Duration::from_secs(10),
            watchdog: Duration::from_secs(120),
            grace: Duration::from_secs(15),
        }
    }
}

#[derive(Debug, Default)]
struct WindowCounts {
    errnos: Vec<(Class, [u64; TRANSPORT_ERRNOS.len()])>,
    clean_ms: u64,
}

impl WindowCounts {
    fn add(&mut self, errnos: &[(Class, [u64; TRANSPORT_ERRNOS.len()])], clean_ms: u64) {
        for (class, met) in errnos {
            match self
                .errnos
                .iter_mut()
                .find(|(candidate, _)| candidate == class)
            {
                Some((_, held)) => {
                    for (index, count) in met.iter().enumerate() {
                        held[index] = held[index].saturating_add(*count);
                    }
                }
                None => self.errnos.push((*class, *met)),
            }
        }
        self.clean_ms = self.clean_ms.saturating_add(clean_ms);
    }

    fn clear(&mut self) {
        self.errnos.clear();
        self.clean_ms = 0;
    }
}

#[derive(Debug)]
pub struct Watch {
    ceilings: Ceilings,
    classes: Vec<Class>,
    last_errnos: Vec<(Class, [u64; TRANSPORT_ERRNOS.len()])>,
    last_observed_ms: u64,
    window: WindowCounts,
    clean_ms: u64,
    progress_ms: u64,
    completed: u64,
}

impl Watch {
    #[must_use]
    pub fn new(ceilings: Ceilings, classes: &[Class], metrics: &Metrics) -> Self {
        Self {
            ceilings,
            classes: classes.to_vec(),
            last_errnos: transport_errnos(classes, metrics),
            last_observed_ms: 0,
            window: WindowCounts::default(),
            clean_ms: 0,
            progress_ms: 0,
            completed: 0,
        }
    }

    /// The window-based checks fire only when a window has elapsed. The stretch
    /// between two observations that an outage overlapped contributes its
    /// transport errnos and not its time, so a window is ten seconds of clean
    /// time stitched across as many outages as it takes.
    #[must_use]
    pub fn observe(
        &mut self,
        elapsed: Duration,
        metrics: &Metrics,
        sample: &Sample,
        outage: &Outage,
    ) -> Vec<Violation> {
        let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        let mut violations = Vec::new();
        let snapshot = metrics.snapshot();
        let errnos = transport_errnos(&self.classes, metrics);
        let created = created_names(&snapshot);
        let total: u64 = snapshot.iter().map(|(_, class)| class.completed).sum();

        let clean_ms = if outage.overlaps(self.last_observed_ms, elapsed_ms) {
            0
        } else {
            elapsed_ms.saturating_sub(self.last_observed_ms)
        };
        self.clean_ms = self.clean_ms.saturating_add(clean_ms);
        self.window
            .add(&errno_deltas(&errnos, &self.last_errnos), clean_ms);
        if total > self.completed {
            self.completed = total;
            self.progress_ms = self.clean_ms;
        }
        self.last_errnos = errnos;
        self.last_observed_ms = elapsed_ms;

        if elapsed < self.ceilings.grace {
            self.window.clear();
            return violations;
        }

        violations.extend(self.throughput(elapsed_ms));
        violations.extend(self.progress(elapsed_ms, metrics));
        violations.extend(self.resources(elapsed_ms, sample, created));
        if self.window.clean_ms
            >= u64::try_from(self.ceilings.window.as_millis()).unwrap_or(u64::MAX)
        {
            violations.extend(self.transport(elapsed_ms));
            self.window.clear();
        }
        violations
    }

    /// A run measured in operations has no clock to stitch windows from, so it
    /// is judged once, at the end of its load: by the resource bounds against
    /// the sample taken then, and by every transport errno met since the watch
    /// was made. An errno met in an outage counts, as it does in a window.
    #[must_use]
    pub fn conclude(
        mut self,
        elapsed_ms: u64,
        metrics: &Metrics,
        sample: &Sample,
    ) -> Vec<Violation> {
        let errnos = transport_errnos(&self.classes, metrics);
        self.window
            .add(&errno_deltas(&errnos, &self.last_errnos), 0);
        let created = created_names(&metrics.snapshot());
        let mut violations = self.resources(elapsed_ms, sample, created);
        violations.extend(self.transport(elapsed_ms));
        violations
    }

    /// Measured on the clean clock. A completion is progress whenever it
    /// happened, outage or not. What is forbidden is a whole clean window in
    /// which nothing completed.
    fn throughput(&self, elapsed_ms: u64) -> Option<Violation> {
        let window_ms = u64::try_from(self.ceilings.window.as_millis()).unwrap_or(u64::MAX);
        (self.clean_ms.saturating_sub(self.progress_ms) >= window_ms).then_some(
            Violation::ThroughputCollapse {
                window_ms,
                elapsed_ms,
            },
        )
    }

    fn progress(&self, elapsed_ms: u64, metrics: &Metrics) -> Vec<Violation> {
        let watchdog = u64::try_from(self.ceilings.watchdog.as_millis()).unwrap_or(u64::MAX);
        self.classes
            .iter()
            .filter_map(|class| {
                let stalled = elapsed_ms.saturating_sub(metrics.class(*class).last_completion_ms());
                (stalled > watchdog).then_some(Violation::NoProgress {
                    class: *class,
                    stalled_ms: stalled,
                    elapsed_ms,
                })
            })
            .collect()
    }

    /// `created` is how many names the run has made. It is added to the node
    /// bound, because a node lives as long as the guest kernel holds its lookup
    /// and a guest without memory pressure holds unused dentries indefinitely, so
    /// one node per name ever named is the honest ceiling. It is not added to the
    /// descriptor bounds: a bound that grew with the names could never notice
    /// descriptors following names again. The descriptors of nodes whose last
    /// name a guest removed are added to the descriptor bound of the same sample,
    /// since each one belongs to a node the guest still uses.
    ///
    /// The node cache is held to the budget the same sample publishes, which
    /// the server moves while it runs, or else to the one of the baseline.
    /// Without either, nothing but the host bounds the cache and the
    /// descriptors of the server.
    fn resources(&self, elapsed_ms: u64, sample: &Sample, created: u64) -> Vec<Violation> {
        let unnamed = sample.unnamed_node_descriptors.unwrap_or(0);
        let budget = sample
            .node_descriptor_budget
            .or(self.ceilings.node_descriptors);
        [
            (
                "fds",
                sample.fds,
                budget.map(|budget| {
                    self.ceilings
                        .beside_the_cache
                        .saturating_add(budget)
                        .saturating_add(unnamed)
                }),
            ),
            (
                "unnamed_node_descriptors",
                sample.unnamed_node_descriptors,
                Some(self.ceilings.nodes + created),
            ),
            ("node_descriptors", sample.node_descriptors, budget),
            ("nodes", sample.nodes, Some(self.ceilings.nodes + created)),
            ("handles", sample.handles, Some(self.ceilings.handles)),
            ("rss_kib", sample.rss_kib, Some(self.ceilings.rss_kib)),
        ]
        .into_iter()
        .filter_map(|(quantity, observed, ceiling)| {
            let (observed, ceiling) = (observed?, ceiling?);
            (observed > ceiling).then_some(Violation::Resource {
                quantity,
                observed,
                ceiling,
                elapsed_ms,
            })
        })
        .collect()
    }

    /// [`Class::Remount`] is exempt: its operation is taking a transport down,
    /// and the kernel reporting a channel that has gone away is that operation
    /// working.
    fn transport(&self, elapsed_ms: u64) -> Vec<Violation> {
        let mut violations = Vec::new();
        for (class, counts) in self
            .window
            .errnos
            .iter()
            .filter(|(class, _)| *class != Class::Remount)
        {
            for (index, (_, name)) in TRANSPORT_ERRNOS.iter().enumerate() {
                let count = counts[index];
                if count > 0 {
                    violations.push(Violation::Transport {
                        class: *class,
                        errno: name,
                        count,
                        elapsed_ms,
                    });
                }
            }
        }
        violations
    }
}

fn errno_deltas(
    now: &[(Class, [u64; TRANSPORT_ERRNOS.len()])],
    before: &[(Class, [u64; TRANSPORT_ERRNOS.len()])],
) -> Vec<(Class, [u64; TRANSPORT_ERRNOS.len()])> {
    now.iter()
        .map(|(class, counts)| {
            let earlier = before
                .iter()
                .find(|(candidate, _)| candidate == class)
                .map_or([0; TRANSPORT_ERRNOS.len()], |(_, counts)| *counts);
            (
                *class,
                std::array::from_fn(|index| counts[index].saturating_sub(earlier[index])),
            )
        })
        .collect()
}

/// Only the classes that make new names count: everything else works over
/// names whose nodes the base bound covers.
fn created_names(snapshot: &[(Class, ClassSnapshot)]) -> u64 {
    snapshot
        .iter()
        .filter(|(class, _)| {
            matches!(
                class,
                Class::Churn | Class::Rename | Class::Special | Class::Rules
            )
        })
        .map(|(_, counts)| counts.completed)
        .sum()
}

/// Threads are not checked here: the pool of the server keeps its idle
/// threads, so comparing the pool after a storm against a baseline taken
/// before the load compares a warm pool with a fresh one.
#[must_use]
pub fn retained(baseline: &Sample, after: &Sample) -> Vec<Violation> {
    [
        ("sessions", after.sessions, 0),
        ("nodes", after.nodes, 0),
        ("handles", after.handles, 0),
        (
            "unnamed_node_descriptors",
            after.unnamed_node_descriptors,
            0,
        ),
        ("fds", after.fds, baseline.fds.unwrap_or(0) + 64),
    ]
    .into_iter()
    .filter_map(|(quantity, observed, ceiling)| {
        let observed = observed?;
        (observed > ceiling).then_some(Violation::Retained {
            quantity,
            observed,
            ceiling,
        })
    })
    .collect()
}

fn transport_errnos(
    classes: &[Class],
    metrics: &Metrics,
) -> Vec<(Class, [u64; TRANSPORT_ERRNOS.len()])> {
    classes
        .iter()
        .map(|class| {
            let met = metrics.class(*class).errnos();
            let counts = std::array::from_fn(|index| {
                met.iter()
                    .find(|(errno, _)| *errno == TRANSPORT_ERRNOS[index].0)
                    .map_or(0, |(_, count)| *count)
            });
            (*class, counts)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ceilings() -> Ceilings {
        Ceilings {
            fds: Some(100),
            node_descriptors: Some(100),
            beside_the_cache: 0,
            nodes: 100,
            handles: 100,
            rss_kib: 100,
            window: Duration::from_secs(10),
            watchdog: Duration::from_secs(120),
            grace: Duration::from_secs(15),
        }
    }

    fn sample() -> Sample {
        Sample::default()
    }

    #[test]
    fn the_grace_period_asserts_nothing() {
        let metrics = Metrics::default();
        let mut watch = Watch::new(ceilings(), &Class::ALL, &metrics);
        for second in 0..15 {
            assert!(
                watch
                    .observe(
                        Duration::from_secs(second),
                        &metrics,
                        &sample(),
                        &Outage::default()
                    )
                    .is_empty(),
                "second {second} judged the warmup"
            );
        }
    }

    #[test]
    fn a_run_that_stops_completing_anything_is_caught() {
        let metrics = Metrics::default();
        let mut watch = Watch::new(ceilings(), &[Class::Walk], &metrics);
        for second in 0..40 {
            metrics.class(Class::Walk).record(
                Duration::from_millis(1),
                None,
                Duration::from_secs(second),
            );
            let found = watch.observe(
                Duration::from_secs(second),
                &metrics,
                &sample(),
                &Outage::default(),
            );
            assert!(found.is_empty(), "second {second}: {found:?}");
        }
        let found = watch.observe(
            Duration::from_secs(60),
            &metrics,
            &sample(),
            &Outage::default(),
        );
        assert!(
            found
                .iter()
                .any(|violation| matches!(violation, Violation::ThroughputCollapse { .. })),
            "{found:?}"
        );
        let found = watch.observe(
            Duration::from_secs(200),
            &metrics,
            &sample(),
            &Outage::default(),
        );
        assert!(
            found
                .iter()
                .any(|violation| matches!(violation, Violation::NoProgress { .. })),
            "{found:?}"
        );
    }

    #[test]
    fn holdings_past_their_bound_are_reported_per_quantity() {
        let metrics = Metrics::default();
        let mut watch = Watch::new(ceilings(), &[Class::Walk], &metrics);
        metrics
            .class(Class::Walk)
            .record(Duration::from_millis(1), None, Duration::from_secs(20));
        let leaking = Sample {
            elapsed_ms: 20_000,
            fds: Some(1_000),
            threads: Some(1_000),
            rss_kib: Some(1_000),
            nodes: Some(1_000),
            handles: Some(1_000),
            sessions: Some(1),
            node_descriptors: Some(1_000),
            unnamed_node_descriptors: None,
            node_descriptor_budget: Some(100),
        };
        let found = watch.observe(
            Duration::from_secs(20),
            &metrics,
            &leaking,
            &Outage::default(),
        );
        let quantities: Vec<&str> = found
            .iter()
            .filter_map(|violation| match violation {
                Violation::Resource { quantity, .. } => Some(*quantity),
                _ => None,
            })
            .collect();
        assert_eq!(
            quantities,
            ["fds", "node_descriptors", "nodes", "handles", "rss_kib"]
        );
    }

    #[test]
    fn the_descriptor_bound_is_the_budget_and_not_the_names_resolved() {
        let baseline = Sample {
            fds: Some(64),
            node_descriptor_budget: Some(512),
            ..Sample::default()
        };
        let ceilings = Ceilings::for_run(&baseline, 1_000, 2, 8);
        assert_eq!(ceilings.node_descriptors, Some(512));
        assert_eq!(
            ceilings.beside_the_cache,
            64 + ceilings.handles + DESCRIPTOR_SLACK
        );
        assert_eq!(ceilings.fds, Some(ceilings.beside_the_cache + 512));
        assert!(
            ceilings.fds.is_some_and(|fds| fds < ceilings.nodes),
            "a node does not cost a descriptor, so the descriptor bound must \
             be far below the node bound of a large working set"
        );
    }

    fn watching(ceilings: Ceilings, metrics: &Metrics) -> Watch {
        metrics
            .class(Class::Walk)
            .record(Duration::from_millis(1), None, Duration::from_secs(20));
        Watch::new(ceilings, &[Class::Walk], metrics)
    }

    fn resource_violations(
        watch: &mut Watch,
        metrics: &Metrics,
        sample: &Sample,
    ) -> Vec<&'static str> {
        watch
            .observe(Duration::from_secs(20), metrics, sample, &Outage::default())
            .into_iter()
            .filter_map(|violation| match violation {
                Violation::Resource { quantity, .. } => Some(quantity),
                _ => None,
            })
            .collect()
    }

    /// The server lowers its budget under pressure, so a sample past the
    /// budget it publishes leaks even below the budget the run started with.
    #[test]
    fn a_sample_is_held_to_the_budget_it_publishes_and_not_the_one_at_the_start() {
        let baseline = Sample {
            fds: Some(64),
            node_descriptor_budget: Some(512),
            ..Sample::default()
        };
        let ceilings = Ceilings::for_run(&baseline, 1_000, 2, 8);
        let metrics = Metrics::default();
        let mut watch = watching(ceilings, &metrics);
        let shrunk = Sample {
            elapsed_ms: 20_000,
            fds: Some(ceilings.beside_the_cache + 64),
            node_descriptors: Some(64),
            node_descriptor_budget: Some(64),
            ..Sample::default()
        };
        assert_eq!(
            resource_violations(&mut watch, &metrics, &shrunk),
            Vec::<&str>::new()
        );

        let past = Sample {
            fds: Some(ceilings.beside_the_cache + 65),
            node_descriptors: Some(65),
            ..shrunk
        };
        assert_eq!(
            resource_violations(&mut watch, &metrics, &past),
            ["fds", "node_descriptors"]
        );
    }

    #[test]
    fn a_server_that_published_no_budget_at_the_start_is_held_to_the_budget_of_each_sample() {
        let ceilings = Ceilings::for_run(&Sample::default(), 1_000, 2, 8);
        let metrics = Metrics::default();
        let mut watch = watching(ceilings, &metrics);
        let unpublished = Sample {
            elapsed_ms: 20_000,
            fds: Some(1_000_000),
            ..Sample::default()
        };
        assert!(
            resource_violations(&mut watch, &metrics, &unpublished).is_empty(),
            "nothing but the host bounds a cache whose budget is unknown"
        );

        let published = Sample {
            node_descriptors: Some(9),
            node_descriptor_budget: Some(8),
            ..unpublished
        };
        assert_eq!(
            resource_violations(&mut watch, &metrics, &published),
            ["fds", "node_descriptors"]
        );
    }

    #[test]
    fn the_resident_pin_counter_is_held_to_the_budget_the_server_publishes() {
        let metrics = Metrics::default();
        let mut watch = Watch::new(ceilings(), &[Class::Walk], &metrics);
        metrics
            .class(Class::Walk)
            .record(Duration::from_millis(1), None, Duration::from_secs(20));
        let full = Sample {
            elapsed_ms: 20_000,
            node_descriptors: Some(64),
            node_descriptor_budget: Some(64),
            ..Sample::default()
        };
        assert!(
            watch
                .observe(Duration::from_secs(20), &metrics, &full, &Outage::default())
                .is_empty(),
            "a cache filled exactly to its budget is the cache working"
        );

        let over = Sample {
            node_descriptors: Some(65),
            ..full
        };
        let found = watch.observe(Duration::from_secs(21), &metrics, &over, &Outage::default());
        assert!(
            found.iter().any(|violation| matches!(
                violation,
                Violation::Resource {
                    quantity: "node_descriptors",
                    observed: 65,
                    ceiling: 64,
                    ..
                }
            )),
            "{found:?}"
        );
    }

    #[test]
    fn the_descriptors_of_unnamed_nodes_widen_the_descriptor_bound_of_their_sample() {
        let metrics = Metrics::default();
        let mut watch = Watch::new(ceilings(), &[Class::Walk], &metrics);
        metrics
            .class(Class::Walk)
            .record(Duration::from_millis(1), None, Duration::from_secs(20));
        let unnamed = Sample {
            elapsed_ms: 20_000,
            fds: Some(150),
            unnamed_node_descriptors: Some(50),
            ..Sample::default()
        };
        assert!(
            watch
                .observe(
                    Duration::from_secs(20),
                    &metrics,
                    &unnamed,
                    &Outage::default()
                )
                .is_empty(),
            "a descriptor of a node the guest still uses is within the bound"
        );

        let leaking = Sample {
            fds: Some(151),
            ..unnamed
        };
        let found = watch.observe(
            Duration::from_secs(21),
            &metrics,
            &leaking,
            &Outage::default(),
        );
        assert!(
            found.iter().any(|violation| matches!(
                violation,
                Violation::Resource {
                    quantity: "fds",
                    observed: 151,
                    ceiling: 150,
                    ..
                }
            )),
            "{found:?}"
        );
    }

    #[test]
    fn only_transport_errnos_are_violations() {
        let metrics = Metrics::default();
        let mut watch = Watch::new(ceilings(), &[Class::Churn], &metrics);
        let churn = metrics.class(Class::Churn);
        for second in 0..16 {
            churn.record(
                Duration::from_millis(1),
                Some(2),
                Duration::from_secs(second),
            );
            drop(watch.observe(
                Duration::from_secs(second),
                &metrics,
                &sample(),
                &Outage::default(),
            ));
        }
        assert!(
            watch
                .observe(
                    Duration::from_secs(30),
                    &metrics,
                    &sample(),
                    &Outage::default()
                )
                .iter()
                .all(|violation| !matches!(violation, Violation::Transport { .. })),
            "a racing ENOENT is not a violation"
        );

        churn.record(Duration::from_millis(1), Some(5), Duration::from_secs(40));
        let found = watch.observe(
            Duration::from_secs(45),
            &metrics,
            &sample(),
            &Outage::default(),
        );
        assert!(
            found.iter().any(|violation| matches!(
                violation,
                Violation::Transport {
                    class: Class::Churn,
                    errno: "EIO",
                    count: 1,
                    ..
                }
            )),
            "{found:?}"
        );
    }

    /// No grace and no window: the errnos of the first operation count as much
    /// as those of the last.
    #[test]
    fn a_run_measured_in_operations_judges_every_transport_errno_at_its_end() {
        let metrics = Metrics::default();
        let watch = Watch::new(ceilings(), &[Class::Churn, Class::Walk], &metrics);
        let churn = metrics.class(Class::Churn);
        churn.record(Duration::from_millis(1), Some(2), Duration::ZERO);
        churn.record(Duration::from_millis(1), Some(5), Duration::ZERO);
        churn.record_excused_eio(Duration::from_millis(1), Duration::ZERO);
        metrics
            .class(Class::Walk)
            .record(Duration::from_millis(1), None, Duration::ZERO);

        let found = watch.conclude(1, &metrics, &sample());
        assert_eq!(
            found,
            [Violation::Transport {
                class: Class::Churn,
                errno: "EIO",
                count: 1,
                elapsed_ms: 1,
            }]
        );
    }

    #[test]
    fn a_run_measured_in_operations_is_held_to_its_bounds_at_its_end() {
        let metrics = Metrics::default();
        let watch = Watch::new(ceilings(), &[Class::Walk], &metrics);
        let leaking = Sample {
            handles: Some(101),
            ..Sample::default()
        };
        assert_eq!(
            watch.conclude(1, &metrics, &leaking),
            [Violation::Resource {
                quantity: "handles",
                observed: 101,
                ceiling: 100,
                elapsed_ms: 1,
            }]
        );
    }

    #[test]
    fn nothing_may_be_held_once_the_mounts_are_down() {
        let baseline = Sample {
            fds: Some(3310),
            threads: Some(35),
            ..Sample::default()
        };
        let released = Sample {
            fds: Some(15),
            threads: Some(160),
            sessions: Some(0),
            nodes: Some(0),
            handles: Some(0),
            ..Sample::default()
        };
        assert!(
            retained(&baseline, &released).is_empty(),
            "a warm thread pool is not a holding"
        );

        let leaking = Sample {
            fds: Some(70_000),
            nodes: Some(12),
            handles: Some(1),
            sessions: Some(1),
            ..released
        };
        let quantities: Vec<&str> = retained(&baseline, &leaking)
            .iter()
            .map(|violation| match violation {
                Violation::Retained { quantity, .. } => *quantity,
                other => unreachable!("{other:?}"),
            })
            .collect();
        assert_eq!(quantities, ["sessions", "nodes", "handles", "fds"]);
    }

    #[test]
    fn an_outage_is_remembered_as_the_interval_it_covered() {
        let outage = Outage::default();
        outage.open(1_000);
        outage.close(2_000);
        outage.open(9_000);
        outage.close(9_500);
        assert_eq!(outage.generation(), 2);

        assert!(outage.overlaps(1_500, 1_800), "inside the first");
        assert!(outage.overlaps(0, 20_000), "spanning both");
        assert!(outage.overlaps(9_400, 12_000), "half of the second");
        assert!(
            !outage.overlaps(3_000, 8_000),
            "between them, which a record of the last close alone could not say"
        );
        assert!(!outage.overlaps(9_600, 10_000), "after both");

        outage.open(11_000);
        assert!(outage.open_now());
        assert!(outage.overlaps(50_000, 60_000));
    }

    /// The window fills at the 26th second and not at the 25th, since the
    /// second that the outage overlapped is not clean time.
    #[test]
    fn an_errno_met_in_an_outage_counts_and_its_time_does_not() {
        let metrics = Metrics::default();
        let outage = Outage::default();
        let mut watch = Watch::new(ceilings(), &[Class::Churn], &metrics);
        let churn = metrics.class(Class::Churn);
        for second in 0..16 {
            churn.record(Duration::from_millis(1), None, Duration::from_secs(second));
            drop(watch.observe(Duration::from_secs(second), &metrics, &sample(), &outage));
        }

        outage.open(16_200);
        churn.record(
            Duration::from_secs(30),
            Some(5),
            Duration::from_millis(16_500),
        );
        outage.close(16_800);
        assert_eq!(outage.generation(), 1);

        for second in 17..=25 {
            let found = watch.observe(Duration::from_secs(second), &metrics, &sample(), &outage);
            assert!(found.is_empty(), "second {second}: {found:?}");
        }

        let found = watch.observe(Duration::from_secs(26), &metrics, &sample(), &outage);
        assert!(
            found.iter().any(|violation| matches!(
                violation,
                Violation::Transport {
                    class: Class::Churn,
                    errno: "EIO",
                    count: 1,
                    ..
                }
            )),
            "{found:?}"
        );
    }

    #[test]
    fn an_eio_is_excused_only_in_flight_at_a_hard_kill() {
        let eio = Some(Errno::IO.raw_os_error());
        let outage = Outage::default();
        let graceful = outage.operation_start();
        outage.open(1_000);
        outage.close(2_000);
        assert!(
            !graceful.excuses(&outage, eio),
            "a graceful restart answers what it received"
        );

        let across = outage.operation_start();
        let during = outage.record_hard_kill(|| outage.operation_start());
        let after = outage.operation_start();
        assert!(across.excuses(&outage, eio));
        assert!(
            during.excuses(&outage, eio),
            "the kill lasts until the process is gone"
        );
        assert!(!across.excuses(&outage, Some(Errno::NOTCONN.raw_os_error())));
        assert!(!across.excuses(&outage, None));
        assert!(!after.excuses(&outage, eio), "it started after the kill");
    }

    #[test]
    fn an_excused_eio_is_not_judged() {
        let metrics = Metrics::default();
        let mut watch = Watch::new(ceilings(), &[Class::Churn], &metrics);
        let churn = metrics.class(Class::Churn);
        for second in 0..16 {
            churn.record(Duration::from_millis(1), None, Duration::from_secs(second));
            drop(watch.observe(
                Duration::from_secs(second),
                &metrics,
                &sample(),
                &Outage::default(),
            ));
        }
        churn.record_excused_eio(Duration::from_millis(1), Duration::from_secs(16));
        churn.record(
            Duration::from_millis(1),
            Some(Errno::NOTCONN.raw_os_error()),
            Duration::from_secs(16),
        );
        let judged: Vec<&str> = watch
            .observe(
                Duration::from_secs(30),
                &metrics,
                &sample(),
                &Outage::default(),
            )
            .iter()
            .filter_map(|violation| match violation {
                Violation::Transport { errno, .. } => Some(*errno),
                _ => None,
            })
            .collect();
        assert_eq!(judged, ["ENOTCONN"]);
        assert_eq!(churn.snapshot().failed, 2);
        assert_eq!(churn.excused_eio(), 1);
    }

    /// At a heavy intensity every ten-second stretch of the run has an outage in
    /// it, so a check that stood a whole window down for one would stand down for
    /// the entire run.
    #[test]
    fn a_run_that_restarts_faster_than_its_window_is_still_judged() {
        let metrics = Metrics::default();
        let outage = Outage::default();
        let mut watch = Watch::new(ceilings(), &[Class::Churn], &metrics);
        let churn = metrics.class(Class::Churn);

        let mut found = Vec::new();
        for second in 0..60u64 {
            if second.is_multiple_of(5) {
                outage.open(second * 1_000 + 100);
                outage.close(second * 1_000 + 400);
            }
            churn.record(
                Duration::from_millis(1),
                Some(5),
                Duration::from_secs(second),
            );
            found.extend(watch.observe(Duration::from_secs(second), &metrics, &sample(), &outage));
        }
        assert!(
            found
                .iter()
                .any(|violation| matches!(violation, Violation::Transport { .. })),
            "a run whose every window holds an outage is judged on its clean \
             seconds: {found:?}"
        );
    }

    /// An outage lasts seconds and the watchdog waits minutes, so exempting the
    /// watchdog would exempt a real deadlock.
    #[test]
    fn the_progress_watchdog_is_not_exempted_by_an_outage() {
        let metrics = Metrics::default();
        let outage = Outage::default();
        let mut watch = Watch::new(ceilings(), &[Class::Walk], &metrics);
        metrics
            .class(Class::Walk)
            .record(Duration::from_millis(1), None, Duration::from_secs(1));
        outage.open(1_000);
        let found = watch.observe(Duration::from_secs(200), &metrics, &sample(), &outage);
        assert!(
            found
                .iter()
                .any(|violation| matches!(violation, Violation::NoProgress { .. })),
            "{found:?}"
        );
    }

    #[test]
    fn a_stall_is_judged_by_the_work_of_the_reference() {
        let reference = Reference::new(std::path::PathBuf::new());
        for _ in 0..10 {
            reference.record();
        }
        let ending = Ending::now(&reference);
        assert!(
            !ending.stalled(&reference),
            "nothing happened since the end"
        );
        for _ in 0..9 {
            reference.record();
        }
        assert!(!ending.stalled(&reference), "nine of ten again");
        reference.record();
        assert!(
            ending.stalled(&reference),
            "as much again as during the load"
        );
    }

    #[test]
    fn a_stall_after_a_load_without_reference_work_needs_one_operation() {
        let reference = Reference::new(std::path::PathBuf::new());
        let ending = Ending::now(&reference);
        assert!(!ending.stalled(&reference));
        reference.record();
        assert!(ending.stalled(&reference));
    }

    #[test]
    fn findings_are_drained_and_not_repeated() {
        let findings = Findings::default();
        assert_eq!(findings.drain(), Vec::new());

        let leaked = |path: &str| Violation::LeakedMount {
            path: path.to_owned(),
        };
        findings.file(leaked("/a"));
        findings.file(leaked("/b"));
        assert_eq!(findings.drain(), [leaked("/a"), leaked("/b")]);
        assert_eq!(findings.drain(), Vec::new());
    }

    #[test]
    fn the_remount_class_is_exempt_from_the_transport_check() {
        let metrics = Metrics::default();
        let mut watch = Watch::new(ceilings(), &[Class::Remount], &metrics);
        let remount = metrics.class(Class::Remount);
        for second in 0..16 {
            remount.record(Duration::from_millis(1), None, Duration::from_secs(second));
            drop(watch.observe(
                Duration::from_secs(second),
                &metrics,
                &sample(),
                &Outage::default(),
            ));
        }
        remount.record(Duration::from_millis(1), Some(19), Duration::from_secs(20));
        assert!(
            watch
                .observe(
                    Duration::from_secs(30),
                    &metrics,
                    &sample(),
                    &Outage::default()
                )
                .iter()
                .all(|violation| !matches!(violation, Violation::Transport { .. })),
            "an unmounted channel is not a broken one"
        );
    }
}
