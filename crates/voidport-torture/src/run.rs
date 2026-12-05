use std::any::Any;
use std::fmt;
use std::io::{self, Write as _};
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::ScopedJoinHandle;
use std::time::{Duration, Instant};

use rustix::event::{EventfdFlags, eventfd};
use serde::Serialize;
use voidport::guardian::Launch;

use crate::connections::Connections;
use crate::invariant::{Ceilings, Ending, Findings, Outage, Violation, Watch};
use crate::metrics::{Class, ClassSnapshot, Metrics};
use crate::mounts::{Fleet, TortureMount, loop_devices_under, mounted_under};
use crate::reference::Reference;
use crate::resource::{Probe, Sample};
use crate::server::{Restarts, Shutdown, Supervisor};
use crate::workload::{self, Cadence, Seed, Site, State};

const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);

/// It bounds a spin: a class whose every operation fails at once would
/// otherwise record millions of failures a second.
const FAILURE_PAUSE: Duration = Duration::from_millis(1);

const RESTART_CADENCE: Duration = Duration::from_secs(60);

const RESTART_SCALING: u32 = 6;

const RESTART_FLOOR: Duration = Duration::from_secs(5);

/// The restart cadence is capped at a quarter of the duration, so a short run
/// still restarts several times.
const RESTART_SHARE: u32 = 4;

/// How long a run keeps its load on.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Length {
    /// A soak keeps the load on for this long. The watcher judges it as it
    /// goes, and the restart worker restarts on a cadence.
    Lasting(Duration),
    /// The load ends once every worker has completed this many operations,
    /// the restart worker as many restarts, each after an operation of every
    /// other worker, or once an operation stays in flight for good. The run
    /// is judged once, at the end of its load.
    Iterations(u64),
}

#[derive(Clone, Debug)]
pub struct Plan {
    pub urls: Vec<String>,
    pub work_dir: PathBuf,
    pub length: Length,
    pub intensity: u64,
    pub classes: Vec<Class>,
    pub mounts: u64,
    pub probe: Probe,
    pub log: Option<PathBuf>,
    pub seed: Seed,
    /// It must already be started, before anything was mounted. A plan without
    /// one cannot run the restart class.
    pub server: Option<Arc<Supervisor>>,
    pub guardian: Launch,
}

#[derive(Debug)]
struct Worker {
    class: Class,
    index: u64,
    begun: AtomicU64,
    finished: AtomicU64,
    /// Set when the thread of the worker ends, however it ends.
    ended: AtomicBool,
}

struct Operation<'a> {
    worker: &'a Worker,
    progress: &'a Progress,
}

impl Drop for Operation<'_> {
    fn drop(&mut self) {
        let _previous = self.worker.finished.fetch_add(1, Ordering::SeqCst);
        self.progress.ring();
    }
}

/// Held for the life of the thread of a worker, so a wait for the operations
/// of the workers also ends when a worker panics.
struct WorkerEnd<'a> {
    worker: &'a Worker,
    progress: &'a Progress,
}

impl Drop for WorkerEnd<'_> {
    fn drop(&mut self) {
        self.worker.ended.store(true, Ordering::SeqCst);
        self.progress.ring();
    }
}

impl Worker {
    fn new(class: Class, index: u64) -> Self {
        Self {
            class,
            index,
            begun: AtomicU64::new(0),
            finished: AtomicU64::new(0),
            ended: AtomicBool::new(false),
        }
    }

    fn operation<'a>(&'a self, progress: &'a Progress) -> Operation<'a> {
        let _previous = self.begun.fetch_add(1, Ordering::SeqCst);
        Operation {
            worker: self,
            progress,
        }
    }

    fn ending<'a>(&'a self, progress: &'a Progress) -> WorkerEnd<'a> {
        WorkerEnd {
            worker: self,
            progress,
        }
    }

    /// A worker that ended short of `target` operations never reaches it.
    fn reached(&self, target: u64) -> bool {
        self.ended.load(Ordering::SeqCst) || self.has_finished(target)
    }

    fn in_flight(&self) -> Option<u64> {
        let begun = self.begun.load(Ordering::SeqCst);
        (self.finished() < begun).then_some(begun)
    }

    fn has_finished(&self, operation: u64) -> bool {
        self.finished() >= operation
    }

    fn finished(&self) -> u64 {
        self.finished.load(Ordering::SeqCst)
    }
}

/// The restarts of a run measured in operations. Each one waits until every
/// other worker has finished an operation since the one before it, so every
/// restart has the load of every class around it, and the restarts do not
/// spend the load one after the other.
struct RestartPacing<'a> {
    target: u64,
    /// The operations each other worker had finished at the last restart.
    since: Vec<(&'a Worker, u64)>,
}

impl<'a> RestartPacing<'a> {
    /// Only the restart worker of a run measured in operations is paced. A
    /// soak restarts on its cadence.
    fn of(worker: &Worker, crew: &'a [Worker], length: Length) -> Option<Self> {
        match (worker.class, length) {
            (Class::Restart, Length::Iterations(target)) => Some(Self {
                target,
                since: finished_by_the_others(crew),
            }),
            _ => None,
        }
    }

    /// Returns whether the next restart is due, which it never is once
    /// `worker` has restarted `target` times or the load stops.
    fn next_is_due(&self, worker: &Worker, progress: &Progress, stop: &AtomicBool) -> bool {
        if worker.has_finished(self.target) {
            return false;
        }
        progress.wait_until(|| {
            stop.load(Ordering::SeqCst)
                || self
                    .since
                    .iter()
                    .all(|(other, finished)| other.reached(finished + 1))
        });
        !stop.load(Ordering::SeqCst)
    }

    fn restarted(&mut self, crew: &'a [Worker]) {
        self.since = finished_by_the_others(crew);
    }
}

fn finished_by_the_others(crew: &[Worker]) -> Vec<(&Worker, u64)> {
    crew.iter()
        .filter(|other| other.class != Class::Restart)
        .map(|other| (other, other.finished()))
        .collect()
}

/// Wakes a wait on the workers when an operation or the thread of a worker
/// ends, and a wait for a verdict when the reference has done the work after
/// which the operations still in flight are judged stalled.
#[derive(Debug, Default)]
struct Progress {
    clock: Mutex<Clock>,
    rung: Condvar,
}

#[derive(Debug, Default)]
struct Clock {
    /// Set once anything waits on the progress.
    awaited: bool,
    stalled_at: Option<u64>,
    stall_alarm: Option<StallAlarm>,
    /// Set once the run has no verdict left to reach, which ends the
    /// reference work.
    concluded: bool,
}

/// For a wait that polls descriptors, and so cannot wait on the progress: the
/// eventfd becomes readable once the reference has completed `at` operations.
#[derive(Debug)]
struct StallAlarm {
    at: u64,
    eventfd: Arc<OwnedFd>,
}

impl StallAlarm {
    fn ring(&self) {
        if let Err(error) = rustix::io::write(&*self.eventfd, &1_u64.to_ne_bytes()) {
            eprintln!(
                "!!! voidport-torture: failed to signal shutdown stall, waiting for server to \
                 exit: {error}"
            );
        }
    }
}

impl Progress {
    /// Wakes nobody before anything waits. Taking the lock orders the wake-up
    /// after a check that is under way.
    fn ring(&self) {
        let awaited = self.lock().awaited;
        if awaited {
            self.rung.notify_all();
        }
    }

    /// `reached` is checked again whenever an operation or the thread of a
    /// worker ends, and whenever the load is told to stop.
    fn wait_until(&self, reached: impl Fn() -> bool) {
        let mut clock = self.lock();
        clock.awaited = true;
        let clock = self
            .rung
            .wait_while(clock, |_| !reached())
            .unwrap_or_else(PoisonError::into_inner);
        drop(clock);
    }

    /// Returns whether the reference works on.
    fn measured(&self, completed: u64) -> bool {
        let mut clock = self.lock();
        if clock.stalled_at == Some(completed) {
            self.rung.notify_all();
        }
        if let Some(alarm) = clock.stall_alarm.take_if(|alarm| completed >= alarm.at) {
            alarm.ring();
        }
        !clock.concluded
    }

    /// Returns an eventfd that becomes readable once the reference has done
    /// the work after which `ending` judges what still runs stalled. The
    /// reference is looked at under the lock, so a measure either comes after
    /// the alarm is set or is seen here.
    fn stall_alarm(&self, ending: Ending, reference: &Reference) -> io::Result<Arc<OwnedFd>> {
        let stalled = Arc::new(eventfd(0, EventfdFlags::CLOEXEC)?);
        let alarm = StallAlarm {
            at: ending.stalled_at(),
            eventfd: Arc::clone(&stalled),
        };
        let mut clock = self.lock();
        if ending.stalled(reference) {
            alarm.ring();
        } else {
            clock.stall_alarm = Some(alarm);
        }
        Ok(stalled)
    }

    /// `decided` is checked again whenever an operation ends and once the
    /// reference has completed `stalled_at` operations.
    fn wait_for_a_verdict(&self, stalled_at: u64, decided: impl Fn() -> bool) {
        let mut clock = self.lock();
        clock.awaited = true;
        clock.stalled_at = Some(stalled_at);
        let clock = self
            .rung
            .wait_while(clock, |_| !decided())
            .unwrap_or_else(PoisonError::into_inner);
        drop(clock);
    }

    fn end_the_reference(&self) {
        self.lock().concluded = true;
    }

    fn lock(&self) -> MutexGuard<'_, Clock> {
        self.clock.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Ends the reference work once dropped, so the scope that runs the
/// reference ends however the run ends, also when it fails or panics.
struct ReferenceWork<'a>(&'a Progress);

impl Drop for ReferenceWork<'_> {
    fn drop(&mut self) {
        self.0.end_the_reference();
    }
}

fn restart_interval(intensity: u64, duration: Duration) -> Duration {
    let scaling = u32::try_from(intensity.clamp(1, u64::from(RESTART_SCALING))).unwrap_or(1);
    (RESTART_CADENCE / scaling)
        .min(duration / RESTART_SHARE)
        .max(RESTART_FLOOR)
}

#[derive(Clone, Debug, Serialize)]
pub struct ClassReport {
    pub class: Class,
    pub workers: u64,
    pub completed: u64,
    pub failed: u64,
    pub p50_ms: u64,
    pub p90_ms: u64,
    pub p99_ms: u64,
    pub max_ms: u64,
    pub errnos: Vec<(i32, String, u64)>,
    pub excused_eio: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub duration_ms: u64,
    pub intensity: u64,
    pub mounts: u64,
    pub classes: Vec<ClassReport>,
    pub samples: Vec<Sample>,
    pub violations: Vec<Violation>,
    pub bounds: Bounds,
    pub restarts: Restarts,
}

/// `None` where the server published no budget for its node cache, which
/// nothing but the host bounds then.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct Bounds {
    pub fds: Option<u64>,
    pub node_descriptors: Option<u64>,
    pub nodes: u64,
    pub handles: u64,
    pub rss_kib: u64,
}

impl Report {
    #[must_use]
    pub fn passed(&self) -> bool {
        self.violations.is_empty()
    }
}

/// A bound of [`Bounds`], which the host alone sets where it is `None`.
struct HostBounded(Option<u64>);

impl fmt::Display for HostBounded {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(bound) => write!(out, "{bound}"),
            None => out.write_str("host"),
        }
    }
}

impl fmt::Display for Report {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            out,
            "voidport-torture: {} s, intensity {}, {} mounts",
            self.duration_ms / 1000,
            self.intensity,
            self.mounts
        )?;
        writeln!(
            out,
            "{:<12} {:>10} {:>10} {:>10} {:>8} {:>8} {:>8} {:>9}",
            "class", "ops", "ops/s", "failed", "p50 ms", "p90 ms", "p99 ms", "max ms"
        )?;
        for class in &self.classes {
            writeln!(
                out,
                "{:<12} {:>10} {:>10} {:>10} {:>8} {:>8} {:>8} {:>9}",
                class.class.name(),
                class.completed,
                per_second(class.completed, self.duration_ms),
                class.failed,
                class.p50_ms,
                class.p90_ms,
                class.p99_ms,
                class.max_ms
            )?;
            for (errno, meaning, count) in &class.errnos {
                writeln!(out, "{:<12}   {count} x errno {errno} ({meaning})", "")?;
            }
            if class.excused_eio > 0 {
                writeln!(
                    out,
                    "{:<12}   {} x EIO in flight at a hard kill, excused",
                    "", class.excused_eio
                )?;
            }
        }
        writeln!(
            out,
            "restarts: {} graceful, {} hard, {} of the hard ones inside a control mutation",
            self.restarts.graceful, self.restarts.hard, self.restarts.inside_mutation
        )?;
        writeln!(
            out,
            "bounds: fds<={} node_fds<={} nodes<={} handles<={} rss<={} KiB",
            HostBounded(self.bounds.fds),
            HostBounded(self.bounds.node_descriptors),
            self.bounds.nodes,
            self.bounds.handles,
            self.bounds.rss_kib
        )?;
        for quantity in [
            "fds",
            "node_descriptors",
            "threads",
            "nodes",
            "handles",
            "rss_kib",
        ] {
            let series: Vec<u64> = self
                .samples
                .iter()
                .filter_map(|sample| match quantity {
                    "fds" => sample.fds,
                    "node_descriptors" => sample.node_descriptors,
                    "threads" => sample.threads,
                    "nodes" => sample.nodes,
                    "handles" => sample.handles,
                    _ => sample.rss_kib,
                })
                .collect();
            if let (Some(first), Some(last), Some(peak)) =
                (series.first(), series.last(), series.iter().max())
            {
                writeln!(
                    out,
                    "{quantity:>8}: first {first}, peak {peak}, last {last}"
                )?;
            }
        }
        if self.violations.is_empty() {
            writeln!(out, "no invariant violations")?;
        } else {
            writeln!(out, "{} INVARIANT VIOLATIONS:", self.violations.len())?;
            for violation in &self.violations {
                writeln!(out, "  !!! {violation}")?;
            }
        }
        Ok(())
    }
}

#[derive(Serialize)]
#[serde(tag = "record", rename_all = "kebab-case")]
enum LogLine<'a> {
    Plan {
        urls: &'a [String],
        length: Length,
        intensity: u64,
        mounts: u64,
        classes: Vec<&'static str>,
        bounds: Bounds,
    },
    Sample(Sample),
    Violation(Violation),
    Report(&'a Report),
}

struct Log {
    file: Option<Mutex<std::fs::File>>,
}

impl Log {
    fn open(path: Option<&PathBuf>) -> anyhow::Result<Self> {
        let Some(path) = path else {
            return Ok(Self { file: None });
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        Ok(Self {
            file: Some(Mutex::new(file)),
        })
    }

    /// Reports a line that cannot be written and goes on: losing a log line
    /// must not end the run.
    fn write(&self, line: &LogLine<'_>) {
        let Some(file) = self.file.as_ref() else {
            return;
        };
        let mut file = file.lock().unwrap_or_else(PoisonError::into_inner);
        let written = serde_json::to_vec(line)
            .map_err(std::io::Error::from)
            .and_then(|mut encoded| {
                encoded.push(b'\n');
                file.write_all(&encoded)?;
                file.flush()
            });
        if let Err(error) = written {
            eprintln!("voidport-torture: a line of the log was not written: {error}");
        }
    }
}

struct Verdicts<'a> {
    log: &'a Log,
    found: Mutex<Vec<Violation>>,
}

impl<'a> Verdicts<'a> {
    fn new(log: &'a Log) -> Self {
        Self {
            log,
            found: Mutex::new(Vec::new()),
        }
    }

    fn report(&self, violation: Violation) {
        eprintln!("!!! voidport-torture: {violation}");
        self.keep(violation);
    }

    fn keep(&self, violation: Violation) {
        self.log.write(&LogLine::Violation(violation.clone()));
        self.found
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(violation);
    }

    fn into_found(self) -> Vec<Violation> {
        self.found
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// Returns only the failures that make a run impossible. Everything that
/// happens during the run is a violation in the report, not an error.
///
/// The reference works from before the mounts are made, so the first
/// operations of the load are judged against the work of a whole preparation.
///
/// # Errors
///
/// Returns why the plan cannot run: it asks for no worker, no mount or no
/// class, asks for a class without the server or the control socket the class
/// needs, or its work directory, log, reference file or mounts cannot be made.
pub fn run(plan: &Plan) -> anyhow::Result<Report> {
    check(plan)?;
    std::fs::create_dir_all(&plan.work_dir)?;
    let log = Log::open(plan.log.as_ref())?;
    let reference = Reference::prepare(&plan.work_dir)?;
    let progress = Progress::default();
    let report: anyhow::Result<Report> = std::thread::scope(|scope| {
        drop(scope.spawn(|| {
            reference.work_while(|completed| progress.measured(completed));
        }));
        let measuring = ReferenceWork(&progress);
        let running = Running::prepare(plan, &log, &reference, &progress)?;
        running.load();
        let concluded = running.conclude();
        drop(measuring);
        Ok(concluded)
    });
    reference.remove();
    report
}

fn check(plan: &Plan) -> anyhow::Result<()> {
    anyhow::ensure!(plan.intensity > 0, "intensity must be at least one worker");
    anyhow::ensure!(plan.mounts > 0, "a run needs at least one mount");
    anyhow::ensure!(!plan.classes.is_empty(), "a run needs at least one class");
    anyhow::ensure!(
        !plan.classes.contains(&Class::Restart) || plan.server.is_some(),
        "the restart class restarts a server the run owns; start one for the plan"
    );
    anyhow::ensure!(
        !plan
            .classes
            .iter()
            .any(|class| matches!(class, Class::Rules | Class::Listeners | Class::Restart))
            || plan.probe.control_socket.is_some(),
        "the rules and listeners classes mutate the server's own state, and the \
         restart class kills it inside a mutation of its own; \
         give the plan its control socket"
    );
    anyhow::ensure!(
        !matches!(plan.length, Length::Iterations(0)),
        "operation count must be at least 1"
    );
    Ok(())
}

/// What the threads of a run share. The threads of the load borrow it for the
/// length of a scope.
struct Running<'a> {
    plan: &'a Plan,
    log: &'a Log,
    reference: &'a Reference,
    progress: &'a Progress,
    connections: Arc<Connections>,
    /// The sampler has a registry of its own, so ending a sample never fails an
    /// operation of a worker.
    sampler_connections: Arc<Connections>,
    fleet: Fleet,
    mounts: Vec<TortureMount>,
    crew: Vec<Worker>,
    baseline: Sample,
    ceilings: Ceilings,
    bounds: Bounds,
    cadence: Cadence,
    metrics: Metrics,
    stop: AtomicBool,
    samples: Mutex<Vec<Sample>>,
    findings: Findings,
    outage: Outage,
    verdicts: Verdicts<'a>,
    started: Instant,
}

impl<'a> Running<'a> {
    fn prepare(
        plan: &'a Plan,
        log: &'a Log,
        reference: &'a Reference,
        progress: &'a Progress,
    ) -> anyhow::Result<Self> {
        let connections = Arc::new(Connections::default());
        let fleet = Fleet::new(
            &plan.urls,
            &plan.work_dir,
            plan.guardian.clone(),
            Arc::clone(&connections),
        )?;

        let mounts: Vec<TortureMount> = (0..plan.mounts)
            .map(|index| fleet.mount(&format!("base-{index}"), fleet.url(index)))
            .collect::<anyhow::Result<_>>()?;
        plan.seed.build(mounts[0].root())?;

        let crew: Vec<Worker> = plan
            .classes
            .iter()
            .flat_map(|class| {
                (0..class.workers(plan.intensity)).map(|index| Worker::new(*class, index))
            })
            .collect();
        let baseline = plan.probe.sample(0, &connections);
        let ceilings = Ceilings::for_run(
            &baseline,
            plan.seed.entries(),
            plan.mounts,
            u64::try_from(crew.len())?,
        );
        let bounds = Bounds {
            fds: ceilings.fds,
            node_descriptors: ceilings.node_descriptors,
            nodes: ceilings.nodes,
            handles: ceilings.handles,
            rss_kib: ceilings.rss_kib,
        };
        log.write(&LogLine::Plan {
            urls: &plan.urls,
            length: plan.length,
            intensity: plan.intensity,
            mounts: plan.mounts,
            classes: plan.classes.iter().map(|class| class.name()).collect(),
            bounds,
        });

        Ok(Self {
            plan,
            log,
            reference,
            progress,
            connections,
            sampler_connections: Arc::new(Connections::default()),
            fleet,
            mounts,
            crew,
            baseline,
            ceilings,
            bounds,
            cadence: match plan.length {
                Length::Lasting(duration) => {
                    Cadence::Every(restart_interval(plan.intensity, duration))
                }
                Length::Iterations(_) => Cadence::EachOperation,
            },
            metrics: Metrics::default(),
            stop: AtomicBool::new(false),
            samples: Mutex::new(Vec::new()),
            findings: Findings::default(),
            outage: Outage::default(),
            verdicts: Verdicts::new(log),
            started: Instant::now(),
        })
    }

    /// Keeps the load on for the planned length, and returns once every thread
    /// of it has ended.
    fn load(&self) {
        // Made before any worker runs, so every errno of the load is its to
        // judge.
        let watch = Watch::new(self.ceilings, &self.plan.classes, &self.metrics);
        std::thread::scope(|scope| {
            let workers = self
                .crew
                .iter()
                .map(|worker| (worker.class, scope.spawn(move || self.work(worker))))
                .collect();
            let watcher = match self.plan.length {
                Length::Lasting(duration) => {
                    let watcher = scope.spawn(move || self.watch(watch));
                    std::thread::sleep(duration);
                    Some(watcher)
                }
                // A load that stalled is not sampled, since the server the
                // sample asks may be what stalled it.
                Length::Iterations(target) => {
                    if wait_for_the_targets(&self.crew, target, self.reference, self.progress) {
                        self.observe_the_end(watch);
                    }
                    None
                }
            };
            self.end_load(watcher, workers);
        });
    }

    fn work(&self, worker: &Worker) {
        let ending = worker.ending(self.progress);
        self.operate(worker);
        drop(ending);
    }

    fn operate(&self, worker: &Worker) {
        let site = Site {
            mounts: &self.mounts,
            fleet: &self.fleet,
            index: worker.index,
            seed: self.plan.seed,
            server: self.plan.server.as_deref(),
            control: self.plan.probe.control_socket.as_deref(),
            findings: &self.findings,
            connections: &self.connections,
            outage: &self.outage,
            reference: self.reference,
            started: self.started,
            cadence: self.cadence,
            stop: &self.stop,
        };
        let mut state = State::for_class(worker.class);
        let mut pacing = RestartPacing::of(worker, &self.crew, self.plan.length);
        loop {
            if let Some(pacing) = &pacing
                && !pacing.next_is_due(worker, self.progress, &self.stop)
            {
                return;
            }
            let outcome = {
                // Begun before the stop is read, so that the end of the load,
                // which reads the operations in flight after it sets the stop,
                // sees every operation that runs.
                let _operation = worker.operation(self.progress);
                if self.stop.load(Ordering::SeqCst) {
                    return;
                }
                let operation = Instant::now();
                let start = self.outage.operation_start();
                let outcome = workload::step(worker.class, &site, &mut state);
                let errno = outcome
                    .as_ref()
                    .err()
                    .map(|error| error.raw_os_error().unwrap_or(0));
                let metrics = self.metrics.class(worker.class);
                if start.excuses(&self.outage, errno) {
                    metrics.record_excused_eio(operation.elapsed(), self.started.elapsed());
                } else {
                    metrics.record(operation.elapsed(), errno, self.started.elapsed());
                }
                outcome
            };
            if let Some(pacing) = &mut pacing {
                pacing.restarted(&self.crew);
            }
            if outcome.is_err() {
                std::thread::sleep(FAILURE_PAUSE);
            }
        }
    }

    fn watch(&self, mut watch: Watch) {
        while !self.stop.load(Ordering::Relaxed) {
            std::thread::sleep(SAMPLE_INTERVAL);
            let elapsed = self.started.elapsed();
            let sample = self.plan.probe.sample(
                u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
                &self.sampler_connections,
            );
            self.keep_sample(sample);
            // Loud and on stderr at once: a run of hours must report a defect when it
            // happens.
            for violation in watch.observe(elapsed, &self.metrics, &sample, &self.outage) {
                self.verdicts.report(violation);
            }
            for violation in self.findings.drain() {
                self.verdicts.keep(violation);
            }
        }
    }

    /// A run measured in operations samples once, at the end of its load, and
    /// is judged on the whole run at once.
    fn observe_the_end(&self, watch: Watch) {
        let sample = self
            .plan
            .probe
            .sample(self.elapsed_ms(), &self.sampler_connections);
        self.keep_sample(sample);
        for violation in watch.conclude(self.elapsed_ms(), &self.metrics, &sample) {
            self.verdicts.report(violation);
        }
    }

    fn keep_sample(&self, sample: Sample) {
        self.log.write(&LogLine::Sample(sample));
        self.samples
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(sample);
    }

    fn end_load(
        &self,
        watcher: Option<ScopedJoinHandle<'_, ()>>,
        workers: Vec<(Class, ScopedJoinHandle<'_, ()>)>,
    ) {
        self.stop.store(true, Ordering::SeqCst);
        self.progress.ring();
        let stalled = wait_for_the_operations_in_flight(&self.crew, self.reference, self.progress);
        for class in &stalled {
            self.verdicts.report(Violation::Stalled {
                class: *class,
                elapsed_ms: self.elapsed_ms(),
            });
        }
        if !stalled.is_empty() {
            // A stalled worker is inside a request without a reply, or waits for
            // the server in a stop or a start, and the scope cannot end before it
            // returns, so ending every kernel and control connection and the
            // server fails what it waits for.
            self.connections.end_all();
            if let Some(server) = &self.plan.server
                && let Err(error) = server.abort()
            {
                eprintln!(
                    "!!! voidport-torture: failed to kill stalled server; workers waiting on it \
                     may hang: {error}"
                );
            }
        }
        self.sampler_connections.end_all();
        if let Some(detail) = watcher.and_then(panic_of) {
            self.verdicts.report(Violation::WatcherPanicked {
                detail,
                elapsed_ms: self.elapsed_ms(),
            });
        }
        for (class, worker) in workers {
            if let Some(detail) = panic_of(worker) {
                self.verdicts.report(Violation::WorkerPanicked {
                    class,
                    detail,
                    elapsed_ms: self.elapsed_ms(),
                });
            }
        }
    }

    fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// A `SIGTERM` leaves the state file as the last mutation wrote it, so the
    /// run ends its server that way, while the reference still works. A
    /// server that has not exited once the reference has done as much work
    /// again as during the whole run, judged as [`Ending`] judges an
    /// operation, is killed and reported.
    fn shut_down(&self, server: &Supervisor) {
        let ending = Ending::now(self.reference);
        let shutdown = self
            .progress
            .stall_alarm(ending, self.reference)
            .map_err(anyhow::Error::from)
            .and_then(|stalled| server.shut_down(stalled));
        match shutdown {
            Ok(Shutdown::Stopped) => {}
            Ok(Shutdown::Killed) => {
                self.verdicts.report(Violation::ShutdownStalled {
                    elapsed_ms: self.elapsed_ms(),
                });
            }
            Ok(Shutdown::Exited) => {
                self.verdicts.report(Violation::ServerExited {
                    elapsed_ms: self.elapsed_ms(),
                });
            }
            Err(error) => {
                eprintln!("!!! voidport-torture: failed to stop server at end of run: {error:#}");
            }
        }
    }

    /// The reference works until the report is made, so the end of the server
    /// is judged by it too.
    fn conclude(mut self) -> Report {
        let ran = self.started.elapsed();
        drop(std::mem::take(&mut self.mounts));
        for violation in self.findings.drain() {
            self.verdicts.keep(violation);
        }
        for path in mounted_under(&self.plan.work_dir) {
            self.verdicts.report(Violation::LeakedMount { path });
        }
        for (device, backing) in loop_devices_under(&self.plan.work_dir) {
            self.verdicts
                .report(Violation::LeakedLoopDevice { device, backing });
        }
        // After a stalled run the connections are ended, so the sample returns
        // at once without the quantities of the control socket.
        let after = self.plan.probe.sample_once_disconnected(
            u64::try_from(ran.as_millis()).unwrap_or(u64::MAX),
            &self.connections,
        );
        self.log.write(&LogLine::Sample(after));
        for violation in crate::invariant::retained(&self.baseline, &after) {
            self.verdicts.report(violation);
        }
        if let Some(server) = &self.plan.server {
            self.shut_down(server);
        }

        let restarts = self
            .plan
            .server
            .as_ref()
            .map(|server| server.restarts())
            .unwrap_or_default();
        let report = Report {
            duration_ms: u64::try_from(ran.as_millis()).unwrap_or(u64::MAX),
            intensity: self.plan.intensity,
            mounts: self.plan.mounts,
            classes: self
                .plan
                .classes
                .iter()
                .map(|class| {
                    class_report(*class, class.workers(self.plan.intensity), &self.metrics)
                })
                .collect(),
            samples: self
                .samples
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            violations: self.verdicts.into_found(),
            bounds: self.bounds,
            restarts,
        };
        self.log.write(&LogLine::Report(&report));
        report
    }
}

/// Joins `thread`, and returns the message of its panic.
fn panic_of(thread: ScopedJoinHandle<'_, ()>) -> Option<String> {
    let panic = thread.join().err()?;
    Some(panic_message(panic.as_ref()))
}

/// Returns the classes whose operations still run once the reference has done
/// the work that judges them stalled, and nothing once every operation in
/// flight has ended.
fn wait_for_the_operations_in_flight(
    crew: &[Worker],
    reference: &Reference,
    progress: &Progress,
) -> Vec<Class> {
    let ending = Ending::now(reference);
    let in_flight: Vec<(&Worker, u64)> = crew
        .iter()
        .filter_map(|worker| Some((worker, worker.in_flight()?)))
        .collect();
    let waiting = || {
        let mut waiting: Vec<Class> = in_flight
            .iter()
            .filter(|(worker, operation)| !worker.has_finished(*operation))
            .map(|(worker, _)| worker.class)
            .collect();
        waiting.sort_unstable();
        waiting.dedup();
        waiting
    };
    progress.wait_for_a_verdict(ending.stalled_at(), || {
        waiting().is_empty() || ending.stalled(reference)
    });
    waiting()
}

/// Returns `true` once every worker has reached `target`, and `false` once an
/// operation stayed in flight through two spans of [`Ending`] one after the
/// other. The load ends either way, and its end judges the operations still in
/// flight. A span is as long as the whole run before it, so two of them pass
/// only an operation that is slow, never one that waits for the server
/// forever.
fn wait_for_the_targets(
    crew: &[Worker],
    target: u64,
    reference: &Reference,
    progress: &Progress,
) -> bool {
    let reached = || crew.iter().all(|worker| worker.reached(target));
    let mut suspected: Vec<(usize, u64)> = Vec::new();
    loop {
        let ending = Ending::now(reference);
        let in_flight: Vec<(usize, u64)> = crew
            .iter()
            .enumerate()
            .filter_map(|(index, worker)| Some((index, worker.in_flight()?)))
            .collect();
        let still_in_flight = || -> Vec<(usize, u64)> {
            in_flight
                .iter()
                .filter(|(index, operation)| !crew[*index].has_finished(*operation))
                .copied()
                .collect()
        };
        progress.wait_for_a_verdict(ending.stalled_at(), || {
            reached()
                || (!in_flight.is_empty() && still_in_flight().is_empty())
                || ending.stalled(reference)
        });
        if reached() {
            return true;
        }
        let stuck = still_in_flight();
        if stuck.iter().any(|operation| suspected.contains(operation)) {
            return false;
        }
        suspected = stuck;
    }
}

fn class_report(class: Class, workers: u64, metrics: &Metrics) -> ClassReport {
    let counts = metrics.class(class).snapshot();
    let percentile = |percent| {
        counts.percentile(percent).map_or(0, |latency| {
            u64::try_from(latency.as_millis()).unwrap_or(u64::MAX)
        })
    };
    ClassReport {
        class,
        workers,
        completed: counts.completed,
        failed: counts.failed,
        p50_ms: percentile(50),
        p90_ms: percentile(90),
        p99_ms: percentile(99),
        max_ms: max_bucket_ms(&counts),
        errnos: metrics
            .class(class)
            .errnos()
            .into_iter()
            .map(|(errno, count)| {
                (
                    errno,
                    std::io::Error::from_raw_os_error(errno).to_string(),
                    count,
                )
            })
            .collect(),
        excused_eio: metrics.class(class).excused_eio(),
    }
}

fn per_second(operations: u64, duration_ms: u64) -> String {
    let duration_ms = u128::from(duration_ms.max(1));
    let tenths = (u128::from(operations) * 10_000 + duration_ms / 2) / duration_ms;
    format!("{}.{}", tenths / 10, tenths % 10)
}

fn max_bucket_ms(counts: &ClassSnapshot) -> u64 {
    counts
        .buckets
        .iter()
        .rposition(|count| *count > 0)
        .map_or(0, |index| (1u64 << index.min(63)) / 1000)
}

/// `panic!` with a literal message carries a `&str`, and with a formatted one
/// a `String`.
fn panic_message(panic: &(dyn Any + Send)) -> String {
    panic
        .downcast_ref::<&str>()
        .map(|message| (*message).to_owned())
        .or_else(|| panic.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "a panic without a message".to_owned())
}

#[cfg(test)]
mod tests {
    use voidport_test_host::readable;

    use super::*;

    #[test]
    fn a_panic_is_told_by_its_message() {
        let literal = std::thread::spawn(|| panic!("literal")).join();
        let formatted = std::thread::spawn(|| panic!("{}", "formatted")).join();
        let silent = std::thread::spawn(|| std::panic::panic_any(7_u8)).join();
        let message = |joined: std::thread::Result<()>| {
            panic_message(joined.expect_err("the thread panicked").as_ref())
        };
        assert_eq!(message(literal), "literal");
        assert_eq!(message(formatted), "formatted");
        assert_eq!(message(silent), "a panic without a message");
    }

    #[test]
    fn a_joined_thread_tells_the_message_of_its_panic() {
        std::thread::scope(|scope| {
            assert_eq!(panic_of(scope.spawn(|| {})), None);
            assert_eq!(
                panic_of(scope.spawn(|| panic!("a worker panicked"))),
                Some("a worker panicked".to_owned())
            );
        });
    }

    #[test]
    fn the_restart_cadence_scales_and_stays_inside_its_bounds() {
        let hour = Duration::from_secs(3600);
        assert_eq!(restart_interval(1, hour), RESTART_CADENCE);
        assert_eq!(restart_interval(2, hour), RESTART_CADENCE / 2);
        assert_eq!(
            restart_interval(600, hour),
            RESTART_CADENCE / RESTART_SCALING
        );

        let short = Duration::from_secs(90);
        assert_eq!(restart_interval(1, short), short / RESTART_SHARE);
        assert!(short.as_secs_f64() / restart_interval(1, short).as_secs_f64() >= 3.0);

        assert_eq!(restart_interval(600, Duration::from_secs(1)), RESTART_FLOOR);
    }

    #[test]
    fn a_rate_is_rounded_to_the_nearest_tenth() {
        assert_eq!(per_second(1, 3000), "0.3");
        assert_eq!(per_second(2, 3000), "0.7");
        assert_eq!(per_second(12_345, 1000), "12345.0");
        assert_eq!(per_second(5, 0), "5000.0");
        assert_eq!(per_second(u64::MAX, 1000), format!("{}.0", u64::MAX));
    }

    fn working_reference(during_the_load: u64) -> Reference {
        let reference = Reference::new(PathBuf::new());
        for _ in 0..during_the_load {
            reference.record();
        }
        reference
    }

    /// Measures each operation of the reference as the reference thread of a
    /// run does, while `wait` runs, and ends the reference work after it.
    fn while_the_reference_works<T>(
        reference: &Reference,
        progress: &Progress,
        wait: impl FnOnce() -> T,
    ) -> T {
        std::thread::scope(|scope| {
            drop(scope.spawn(|| {
                while {
                    reference.record();
                    progress.measured(reference.completed())
                } {}
            }));
            let measuring = ReferenceWork(progress);
            let waited = wait();
            drop(measuring);
            waited
        })
    }

    fn judged_while_the_reference_works(
        crew: &[Worker],
        reference: &Reference,
        progress: &Progress,
    ) -> Vec<Class> {
        while_the_reference_works(reference, progress, || {
            wait_for_the_operations_in_flight(crew, reference, progress)
        })
    }

    /// The measure that reaches the span of [`Ending`] rings the alarm, and an
    /// alarm set once the reference is already past the span rings at once.
    #[test]
    fn the_stall_alarm_becomes_readable_once_the_reference_reaches_the_span() {
        let reference = working_reference(5);
        let progress = Progress::default();
        let ending = Ending::now(&reference);
        let stalled = progress
            .stall_alarm(ending, &reference)
            .expect("an alarm is set");
        while reference.completed() + 1 < ending.stalled_at() {
            reference.record();
            assert!(progress.measured(reference.completed()));
            assert!(
                !readable(&stalled).expect("the alarm is polled"),
                "rung at {} of {}",
                reference.completed(),
                ending.stalled_at()
            );
        }
        reference.record();
        assert!(progress.measured(reference.completed()));
        assert!(readable(&stalled).expect("the alarm is polled"));

        let ending = Ending::now(&reference);
        while !ending.stalled(&reference) {
            reference.record();
        }
        let stalled = progress
            .stall_alarm(ending, &reference)
            .expect("an alarm is set");
        assert!(readable(&stalled).expect("the alarm is polled"));
    }

    #[test]
    fn nothing_in_flight_is_judged_at_once() {
        let crew = [Worker::new(Class::Walk, 0), Worker::new(Class::Xattr, 0)];
        let reference = Reference::new(PathBuf::new());
        assert_eq!(
            wait_for_the_operations_in_flight(&crew, &reference, &Progress::default()),
            Vec::new()
        );
    }

    #[test]
    fn an_operation_that_finishes_is_not_stalled() {
        let crew = [Worker::new(Class::Walk, 0)];
        let reference = working_reference(5);
        let progress = Progress::default();
        let operation = crew[0].operation(&progress);
        let judged = std::thread::scope(|scope| {
            let _finishing = scope.spawn(move || drop(operation));
            wait_for_the_operations_in_flight(&crew, &reference, &progress)
        });
        assert!(judged.is_empty(), "{judged:?}");
    }

    #[test]
    fn a_class_whose_operations_never_finish_is_reported_once() {
        let crew = [
            Worker::new(Class::Xattr, 0),
            Worker::new(Class::Xattr, 1),
            Worker::new(Class::Walk, 0),
        ];
        let reference = working_reference(5);
        let progress = Progress::default();
        let _first = crew[0].operation(&progress);
        let _second = crew[1].operation(&progress);
        assert_eq!(
            judged_while_the_reference_works(&crew, &reference, &progress),
            [Class::Xattr]
        );
        assert!(reference.completed() >= 10, "judged before the measure");
    }

    /// A run in which every class waits on an operation still reaches a verdict,
    /// because the reference works outside every mount.
    #[test]
    fn every_class_waiting_is_still_judged() {
        let crew = [Worker::new(Class::Walk, 0), Worker::new(Class::Xattr, 0)];
        let reference = working_reference(0);
        let progress = Progress::default();
        let _walk = crew[0].operation(&progress);
        let _xattr = crew[1].operation(&progress);
        assert_eq!(
            judged_while_the_reference_works(&crew, &reference, &progress),
            [Class::Walk, Class::Xattr]
        );
    }

    #[test]
    fn an_operation_is_in_flight_until_it_is_dropped() {
        let worker = Worker::new(Class::Walk, 0);
        assert_eq!(worker.in_flight(), None);
        let progress = Progress::default();
        let operation = worker.operation(&progress);
        assert_eq!(worker.in_flight(), Some(1));
        assert!(!worker.has_finished(1));
        drop(operation);
        assert_eq!(worker.in_flight(), None);
        assert!(worker.has_finished(1));
    }

    /// The reference does no work, so only the targets end the wait.
    #[test]
    fn the_load_of_a_run_measured_in_operations_ends_once_every_worker_reached_its_target() {
        let crew = [Worker::new(Class::Walk, 0), Worker::new(Class::Xattr, 0)];
        let reference = Reference::new(PathBuf::new());
        let progress = Progress::default();
        let reached = std::thread::scope(|scope| {
            for worker in &crew {
                let progress = &progress;
                drop(scope.spawn(move || {
                    for _ in 0..3 {
                        drop(worker.operation(progress));
                    }
                }));
            }
            wait_for_the_targets(&crew, 3, &reference, &progress)
        });
        assert!(reached);
        assert!(crew.iter().all(|worker| worker.has_finished(3)));
    }

    /// Without the end of its thread, a worker that panicked would hold the
    /// end of the load forever.
    #[test]
    fn a_worker_that_ends_short_of_its_target_ends_the_wait_for_the_targets() {
        let crew = [Worker::new(Class::Walk, 0), Worker::new(Class::Xattr, 0)];
        let reference = Reference::new(PathBuf::new());
        let progress = Progress::default();
        let reached = std::thread::scope(|scope| {
            drop(scope.spawn(|| {
                for _ in 0..3 {
                    drop(crew[0].operation(&progress));
                }
            }));
            drop(scope.spawn(|| drop(crew[1].ending(&progress))));
            wait_for_the_targets(&crew, 3, &reference, &progress)
        });
        assert!(reached);
        assert!(crew[0].has_finished(3));
        assert!(
            !crew[1].has_finished(1),
            "the worker that ended ran nothing"
        );
    }

    /// The operation stays in flight however long the reference works, so
    /// the load would never reach its targets.
    #[test]
    fn an_operation_that_never_ends_ends_the_load_short_of_its_targets() {
        let crew = [Worker::new(Class::Walk, 0), Worker::new(Class::Xattr, 0)];
        let reference = working_reference(5);
        let progress = Progress::default();
        let stuck = crew[1].operation(&progress);
        let reached = while_the_reference_works(&reference, &progress, || {
            wait_for_the_targets(&crew, 1, &reference, &progress)
        });
        assert!(!reached);
        assert!(
            reference.completed() >= 20,
            "the operation was suspected through only one span"
        );
        drop(stuck);
    }

    /// Each other worker finishes its operation on a thread of its own, so
    /// the restart can only be due once both have.
    #[test]
    fn a_restart_waits_for_an_operation_of_every_other_worker() {
        let crew = [
            Worker::new(Class::Restart, 0),
            Worker::new(Class::Walk, 0),
            Worker::new(Class::Xattr, 0),
        ];
        let progress = Progress::default();
        let stop = AtomicBool::new(false);
        let mut pacing = RestartPacing::of(&crew[0], &crew, Length::Iterations(2))
            .expect("the restart worker of a run measured in operations is paced");
        for round in 1..=2 {
            std::thread::scope(|scope| {
                for other in &crew[1..] {
                    let progress = &progress;
                    drop(scope.spawn(move || drop(other.operation(progress))));
                }
                assert!(pacing.next_is_due(&crew[0], &progress, &stop));
                assert!(
                    crew[1..].iter().all(|other| other.has_finished(round)),
                    "restart {round} came before an operation of every other worker"
                );
            });
            drop(crew[0].operation(&progress));
            pacing.restarted(&crew);
        }
        assert!(
            !pacing.next_is_due(&crew[0], &progress, &stop),
            "the restart worker restarted its target"
        );
    }

    #[test]
    fn no_restart_is_due_once_the_load_stops() {
        let crew = [Worker::new(Class::Restart, 0), Worker::new(Class::Walk, 0)];
        let progress = Progress::default();
        let pacing = RestartPacing::of(&crew[0], &crew, Length::Iterations(1))
            .expect("the restart worker of a run measured in operations is paced");
        assert!(!pacing.next_is_due(&crew[0], &progress, &AtomicBool::new(true)));
    }

    #[test]
    fn only_the_restart_worker_of_a_run_measured_in_operations_is_paced() {
        let crew = [Worker::new(Class::Restart, 0), Worker::new(Class::Walk, 0)];
        assert!(RestartPacing::of(&crew[1], &crew, Length::Iterations(1)).is_none());
        assert!(
            RestartPacing::of(&crew[0], &crew, Length::Lasting(Duration::from_secs(1))).is_none()
        );
    }
}
