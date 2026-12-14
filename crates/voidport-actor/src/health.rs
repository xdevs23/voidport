// SPDX-License-Identifier: AGPL-3.0-only

use std::ffi::OsString;
use std::fmt;
use std::fs::File;
use std::future;
use std::io::{self, Read};
use std::num::NonZeroUsize;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::thread;

use rustix::process::{Resource, getrlimit};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

use crate::oom::{MemoryHandle, MemoryPressureWatch};
use crate::pressure::{PressureLevel, PsiKind, PsiStep, PsiTriggerThreshold, PsiWatcher};

const LOADAVG_PATH: &str = "/proc/loadavg";
const SELF_STATUS_PATH: &str = "/proc/self/status";
const SELF_MAPS_PATH: &str = "/proc/self/maps";
const SELF_CGROUP_PATH: &str = "/proc/self/cgroup";
const SELF_MOUNTINFO_PATH: &str = "/proc/self/mountinfo";
const CPU_ONLINE_PATH: &str = "/sys/devices/system/cpu/online";
const THREADS_MAX_PATH: &str = "/proc/sys/kernel/threads-max";
const PID_MAX_PATH: &str = "/proc/sys/kernel/pid_max";
const MAX_MAP_COUNT_PATH: &str = "/proc/sys/vm/max_map_count";
const PSI_CPU_PATH: &str = "/proc/pressure/cpu";
const PSI_IO_PATH: &str = "/proc/pressure/io";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HealthSnapshot {
    pub online_cpus: usize,
    pub cpu_pressure: PressureLevel,
    pub memory_pressure: PressureLevel,
    pub io_pressure: PressureLevel,
    pub runnable_tasks: Option<usize>,
    pub system_threads: Option<usize>,
    pub process_threads: Option<usize>,
    pub task_headroom: Option<usize>,
}

impl HealthSnapshot {
    #[must_use]
    pub fn scheduler_saturated(&self) -> bool {
        let runqueue_threshold = self.online_cpus.max(1).saturating_mul(2);
        self.cpu_pressure > PressureLevel::Normal
            || self.runnable_tasks.is_some_and(|r| r > runqueue_threshold)
    }

    #[must_use]
    pub fn is_pressured(&self) -> bool {
        self.cpu_pressure > PressureLevel::Normal
            || self.memory_pressure > PressureLevel::Normal
            || self.io_pressure == PressureLevel::Critical
            || self.scheduler_saturated()
    }

    #[must_use]
    pub fn may_grow_threads(&self, live_threads: usize) -> bool {
        if live_threads == 0 {
            return true;
        }
        if self.memory_pressure == PressureLevel::Critical
            || self.cpu_pressure == PressureLevel::Critical
        {
            return false;
        }
        if self.task_headroom.is_some_and(|free| free <= 1) {
            return false;
        }
        if live_threads < self.online_cpus {
            return true;
        }
        self.cpu_pressure == PressureLevel::Normal
            && self.memory_pressure == PressureLevel::Normal
            && self.io_pressure < PressureLevel::Critical
            && !self.scheduler_saturated()
            && self.task_headroom.is_none_or(|free| live_threads < free)
    }

    #[must_use]
    pub fn may_grow_blocking_waiters(&self, live_threads: usize) -> bool {
        if live_threads == 0 {
            return true;
        }
        if self.memory_pressure == PressureLevel::Critical {
            return false;
        }
        self.task_headroom
            .is_none_or(|free| free > 1 && live_threads < free)
    }

    #[must_use]
    pub fn target_idle_threads(&self, live_threads: usize) -> usize {
        if self.memory_pressure == PressureLevel::Critical
            || self.cpu_pressure == PressureLevel::Critical
        {
            return 1;
        }
        if self.is_pressured() || self.task_headroom.is_some_and(|free| live_threads > free) {
            let cpu_limit = self.online_cpus.max(1);
            let limit = match self.task_headroom {
                Some(free) => cpu_limit.min(free.max(1)),
                None => cpu_limit,
            };
            return limit.min(live_threads).max(1);
        }
        live_threads
    }

    #[must_use]
    pub fn io_wq_max_workers(&self) -> [u32; 2] {
        if self.cpu_pressure == PressureLevel::Critical
            || self.memory_pressure == PressureLevel::Critical
        {
            return [1, 1];
        }
        let cpus = self.online_cpus.max(1);
        let cap = self
            .task_headroom
            .map_or(usize::MAX, |free| (free / 4).max(1));
        let workers = if self.is_pressured() {
            cpus.div_ceil(2).min(cap).max(1)
        } else {
            cpus.min(cap).max(1)
        };
        let clamped = u32::try_from(workers).unwrap_or(u32::MAX);
        [clamped, clamped]
    }

    #[must_use]
    pub fn may_spawn_worker_process(&self, active_workers: usize) -> bool {
        if self.is_pressured() || active_workers >= self.online_cpus {
            return false;
        }
        if self.task_headroom.is_some_and(|free| free <= 1) {
            return false;
        }
        if let (Some(free), Some(self_threads)) = (self.task_headroom, self.process_threads) {
            return free > self_threads.saturating_mul(2).max(self.online_cpus);
        }
        true
    }

    #[must_use]
    pub fn may_spawn_fd_overflow_worker(&self, active_workers: usize) -> bool {
        if self.cpu_pressure == PressureLevel::Critical
            || self.memory_pressure > PressureLevel::Normal
            || self.io_pressure == PressureLevel::Critical
        {
            return false;
        }
        if self.task_headroom.is_some_and(|free| free <= 1) {
            return false;
        }
        let footprint = self.process_threads.unwrap_or(self.online_cpus).max(1);
        if let Some(free) = self.task_headroom {
            return free > footprint.saturating_mul(2).max(self.online_cpus)
                && active_workers < free / footprint;
        }
        true
    }
}

pub(crate) trait HealthListener: Send + Sync {
    fn on_health_change(&self);
}

#[derive(Debug)]
enum HealthBackend {
    Live {
        cgroup_pids: Box<[(PathBuf, PathBuf)]>,
    },
    Manual,
}

struct HealthInner {
    backend: HealthBackend,
    snapshot_tx: watch::Sender<HealthSnapshot>,
    listeners: Mutex<Vec<Weak<dyn HealthListener>>>,
}

impl fmt::Debug for HealthInner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HealthInner")
            .field("backend", &self.backend)
            .field("snapshot", &*self.snapshot_tx.borrow())
            .finish_non_exhaustive()
    }
}

impl HealthInner {
    fn notify_listeners(&self) {
        let active: Vec<Arc<dyn HealthListener>> = {
            let mut guard = self
                .listeners
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mut upgraded = Vec::with_capacity(guard.len());
            guard.retain(|weak| {
                if let Some(strong) = weak.upgrade() {
                    upgraded.push(strong);
                    true
                } else {
                    false
                }
            });
            upgraded
        };
        for listener in active {
            listener.on_health_change();
        }
    }

    fn publish(&self, snapshot: HealthSnapshot) {
        self.snapshot_tx.send_modify(|current| *current = snapshot);
        self.notify_listeners();
    }
}

#[derive(Clone, Debug)]
pub struct HostHealthHandle {
    inner: Arc<HealthInner>,
}

impl HostHealthHandle {
    #[must_use]
    pub fn local_host() -> Self {
        let cgroup_pids = discover_cgroup_pids_paths().into_boxed_slice();
        let initial = sample_host(
            &cgroup_pids,
            PressureLevel::Normal,
            PressureLevel::Normal,
            PressureLevel::Normal,
        );
        Self::live_with_initial(cgroup_pids, initial)
    }

    fn live_with_initial(cgroup_pids: Box<[(PathBuf, PathBuf)]>, initial: HealthSnapshot) -> Self {
        let (snapshot_tx, snapshot_rx) = watch::channel(initial);
        drop(snapshot_rx);
        Self {
            inner: Arc::new(HealthInner {
                backend: HealthBackend::Live { cgroup_pids },
                snapshot_tx,
                listeners: Mutex::new(Vec::new()),
            }),
        }
    }

    fn manual(initial: HealthSnapshot) -> Self {
        let (snapshot_tx, snapshot_rx) = watch::channel(initial);
        drop(snapshot_rx);
        Self {
            inner: Arc::new(HealthInner {
                backend: HealthBackend::Manual,
                snapshot_tx,
                listeners: Mutex::new(Vec::new()),
            }),
        }
    }

    #[must_use]
    pub fn latest(&self) -> HealthSnapshot {
        *self.inner.snapshot_tx.borrow()
    }

    #[must_use]
    pub fn sample_now(&self) -> HealthSnapshot {
        let current = *self.inner.snapshot_tx.borrow();
        match &self.inner.backend {
            HealthBackend::Manual => current,
            HealthBackend::Live { cgroup_pids } => sample_host(
                cgroup_pids,
                current.cpu_pressure,
                current.memory_pressure,
                current.io_pressure,
            ),
        }
    }

    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<HealthSnapshot> {
        self.inner.snapshot_tx.subscribe()
    }

    pub(crate) fn register_listener(&self, listener: Weak<dyn HealthListener>) {
        let mut guard = self
            .inner
            .listeners
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.retain(|weak| weak.strong_count() > 0);
        guard.push(listener);
    }

    fn refresh_and_publish(
        &self,
        cpu_pressure: PressureLevel,
        memory_pressure: PressureLevel,
        io_pressure: PressureLevel,
    ) {
        if let HealthBackend::Live { cgroup_pids } = &self.inner.backend {
            let snapshot = sample_host(cgroup_pids, cpu_pressure, memory_pressure, io_pressure);
            self.inner.publish(snapshot);
        }
    }
}

#[derive(Clone, Debug)]
pub struct ManualHealth {
    handle: HostHealthHandle,
}

impl ManualHealth {
    #[must_use]
    pub fn new(initial: HealthSnapshot) -> (HostHealthHandle, Self) {
        let handle = HostHealthHandle::manual(initial);
        (handle.clone(), Self { handle })
    }

    pub fn set(&self, snapshot: HealthSnapshot) {
        self.handle.inner.publish(snapshot);
    }

    pub fn update(&self, f: impl FnOnce(&mut HealthSnapshot)) {
        self.handle.inner.snapshot_tx.send_modify(f);
        self.handle.inner.notify_listeners();
    }
}

pub struct HostHealthMonitor {
    stop_tx: Option<oneshot::Sender<()>>,
    join: JoinHandle<()>,
}

impl HostHealthMonitor {
    #[must_use]
    pub fn start(memory: &MemoryHandle) -> (HostHealthHandle, Self) {
        let cgroup_pids = discover_cgroup_pids_paths().into_boxed_slice();
        let mem_watch = memory.watch_pressure();
        let initial = sample_host(
            &cgroup_pids,
            PressureLevel::Normal,
            mem_watch.current(),
            PressureLevel::Normal,
        );
        let handle = HostHealthHandle::live_with_initial(cgroup_pids, initial);
        let (stop_tx, stop_rx) = oneshot::channel();
        let join = tokio::spawn(run_health_monitor(handle.clone(), mem_watch, stop_rx));
        (
            handle,
            Self {
                stop_tx: Some(stop_tx),
                join,
            },
        )
    }

    pub async fn stop(mut self) {
        drop(self.stop_tx.take());
        if let Err(err) = self.join.await {
            tracing::error!(error = %err, "host health monitor task terminated abnormally");
        }
    }
}

fn open_cpu_psi_watcher() -> Option<PsiWatcher> {
    let path = PathBuf::from(PSI_CPU_PATH);
    match PsiWatcher::open(path.clone(), PsiKind::Some, PsiTriggerThreshold::Sustained) {
        Ok(watcher) => Some(watcher),
        Err(err) => {
            tracing::info!(
                path = %path.display(),
                error = %err,
                "PSI CPU trigger unavailable, disabling watcher"
            );
            None
        }
    }
}

fn open_io_psi_watcher() -> Option<PsiWatcher> {
    let path = PathBuf::from(PSI_IO_PATH);
    match PsiWatcher::open(path.clone(), PsiKind::Full, PsiTriggerThreshold::Sustained) {
        Ok(watcher) => Some(watcher),
        Err(full_err) => {
            match PsiWatcher::open(path.clone(), PsiKind::Some, PsiTriggerThreshold::Sustained) {
                Ok(watcher) => Some(watcher),
                Err(some_err) => {
                    tracing::info!(
                        path = %path.display(),
                        full_error = %full_err,
                        some_error = %some_err,
                        "PSI I/O trigger unavailable, disabling watcher"
                    );
                    None
                }
            }
        }
    }
}

async fn next_watcher_step(watcher: &mut Option<PsiWatcher>) -> PsiStep {
    match watcher.as_mut() {
        Some(active) => active.next_step().await,
        None => future::pending().await,
    }
}

async fn next_memory_change(watch: &mut Option<MemoryPressureWatch>) -> Option<PressureLevel> {
    match watch.as_mut() {
        Some(active) => active.next_change().await,
        None => future::pending().await,
    }
}

async fn run_health_monitor(
    handle: HostHealthHandle,
    mem_watch: MemoryPressureWatch,
    mut stop_rx: oneshot::Receiver<()>,
) {
    let mut cpu_watcher = open_cpu_psi_watcher();
    let mut io_watcher = open_io_psi_watcher();
    let mut cpu_level = PressureLevel::Normal;
    let mut io_level = PressureLevel::Normal;
    let mut mem_level = mem_watch.current();
    let mut mem_watch = Some(mem_watch);

    loop {
        tokio::select! {
            biased;
            _ = &mut stop_rx => break,
            step = next_watcher_step(&mut cpu_watcher) => match step {
                PsiStep::Emit(level) => {
                    if level != cpu_level {
                        cpu_level = level;
                        handle.refresh_and_publish(cpu_level, mem_level, io_level);
                    }
                }
                PsiStep::Disable(final_level) => {
                    cpu_watcher = None;
                    if let Some(level) = final_level
                        && level != cpu_level
                    {
                        cpu_level = level;
                        handle.refresh_and_publish(cpu_level, mem_level, io_level);
                    }
                }
            },
            step = next_watcher_step(&mut io_watcher) => match step {
                PsiStep::Emit(level) => {
                    if level != io_level {
                        io_level = level;
                        handle.refresh_and_publish(cpu_level, mem_level, io_level);
                    }
                }
                PsiStep::Disable(final_level) => {
                    io_watcher = None;
                    if let Some(level) = final_level
                        && level != io_level
                    {
                        io_level = level;
                        handle.refresh_and_publish(cpu_level, mem_level, io_level);
                    }
                }
            },
            maybe_mem = next_memory_change(&mut mem_watch) => match maybe_mem {
                Some(level) => {
                    if level != mem_level {
                        mem_level = level;
                        handle.refresh_and_publish(cpu_level, mem_level, io_level);
                    }
                }
                None => {
                    mem_watch = None;
                }
            },
        }
    }
}

fn sample_host(
    cgroup_pids: &[(PathBuf, PathBuf)],
    cpu_pressure: PressureLevel,
    memory_pressure: PressureLevel,
    io_pressure: PressureLevel,
) -> HealthSnapshot {
    let online_cpus = thread::available_parallelism().map_or(1, NonZeroUsize::get);
    let host_cpus = std::fs::read_to_string(CPU_ONLINE_PATH)
        .ok()
        .and_then(|content| parse_cpu_list(&content))
        .unwrap_or(online_cpus);
    let (raw_runnable, system_threads) = std::fs::read_to_string(LOADAVG_PATH)
        .ok()
        .map_or((None, None), |content| parse_loadavg(&content));
    let runnable_tasks = scale_runnable_tasks(raw_runnable, online_cpus, host_cpus);
    let process_threads = std::fs::read_to_string(SELF_STATUS_PATH)
        .ok()
        .and_then(|content| parse_status_threads(&content));
    let process_maps = count_file_lines(Path::new(SELF_MAPS_PATH));

    let cgroup_headroom = read_cgroup_pids_headroom(cgroup_pids);
    let threads_max = read_usize_file(Path::new(THREADS_MAX_PATH));
    let pid_max = read_usize_file(Path::new(PID_MAX_PATH));
    let max_map_count = read_usize_file(Path::new(MAX_MAP_COUNT_PATH));
    let rlimit_nproc = getrlimit(Resource::Nproc)
        .current
        .map(|limit| usize::try_from(limit).unwrap_or(usize::MAX));

    let task_headroom = compute_task_headroom(TaskHeadroomInputs {
        cgroup_headroom,
        threads_max,
        pid_max,
        rlimit_nproc,
        max_map_count,
        system_threads,
        process_threads,
        process_maps,
    });

    HealthSnapshot {
        online_cpus,
        cpu_pressure,
        memory_pressure,
        io_pressure,
        runnable_tasks,
        system_threads,
        process_threads,
        task_headroom,
    }
}

fn scale_runnable_tasks(
    runnable_tasks: Option<usize>,
    online_cpus: usize,
    host_cpus: usize,
) -> Option<usize> {
    runnable_tasks.map(|runnable| {
        if host_cpus > online_cpus {
            runnable.saturating_mul(online_cpus) / host_cpus
        } else {
            runnable
        }
    })
}

fn count_file_lines(path: &Path) -> Option<usize> {
    let mut file = File::open(path).ok()?;
    let mut buf = [0u8; 8192];
    let mut lines = 0usize;
    loop {
        match file.read(&mut buf) {
            Ok(0) => return Some(lines),
            Ok(read) => {
                for &byte in &buf[..read] {
                    if byte == b'\n' {
                        lines = lines.saturating_add(1);
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
}

fn parse_cpu_list(content: &str) -> Option<usize> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut total = 0usize;
    for part in trimmed.split(',') {
        let entry = part.trim();
        if let Some((start_raw, end_raw)) = entry.split_once('-') {
            let start = start_raw.parse::<usize>().ok()?;
            let end = end_raw.parse::<usize>().ok()?;
            if end < start {
                return None;
            }
            let span = end.checked_sub(start)?.checked_add(1)?;
            total = total.checked_add(span)?;
        } else {
            if entry.parse::<usize>().is_err() {
                return None;
            }
            total = total.checked_add(1)?;
        }
    }
    (total > 0).then_some(total)
}

#[derive(Clone, Copy, Default)]
struct TaskHeadroomInputs {
    cgroup_headroom: Option<usize>,
    threads_max: Option<usize>,
    pid_max: Option<usize>,
    rlimit_nproc: Option<usize>,
    max_map_count: Option<usize>,
    system_threads: Option<usize>,
    process_threads: Option<usize>,
    process_maps: Option<usize>,
}

fn compute_task_headroom(inputs: TaskHeadroomInputs) -> Option<usize> {
    let threads_max_headroom = inputs
        .threads_max
        .zip(inputs.system_threads)
        .map(|(limit, cur)| limit.saturating_sub(cur));
    let pid_max_headroom = inputs
        .pid_max
        .zip(inputs.system_threads)
        .map(|(limit, cur)| limit.saturating_sub(cur));
    let nproc_headroom = inputs
        .rlimit_nproc
        .zip(inputs.process_threads)
        .map(|(limit, cur)| limit.saturating_sub(cur));
    let vma_headroom = inputs
        .max_map_count
        .zip(inputs.process_maps)
        .map(|(limit, cur)| limit.saturating_sub(cur) / 2);

    [
        inputs.cgroup_headroom,
        threads_max_headroom,
        pid_max_headroom,
        nproc_headroom,
        vma_headroom,
    ]
    .into_iter()
    .flatten()
    .min()
}

fn read_cgroup_pids_headroom(cgroup_pids: &[(PathBuf, PathBuf)]) -> Option<usize> {
    cgroup_pids
        .iter()
        .filter_map(|(max_path, current_path)| {
            let max = read_usize_file(max_path)?;
            let current = read_usize_file(current_path)?;
            Some(max.saturating_sub(current))
        })
        .min()
}

fn read_usize_file(path: &Path) -> Option<usize> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| raw.trim().parse::<usize>().ok())
}

fn parse_loadavg(content: &str) -> (Option<usize>, Option<usize>) {
    let Some(tasks_field) = content.split_whitespace().nth(3) else {
        return (None, None);
    };
    let Some((runnable_raw, total_raw)) = tasks_field.split_once('/') else {
        return (None, None);
    };
    (
        runnable_raw.parse::<usize>().ok(),
        total_raw.parse::<usize>().ok(),
    )
}

fn parse_status_threads(content: &str) -> Option<usize> {
    content.lines().find_map(|line| {
        line.strip_prefix("Threads:")
            .and_then(|rest| rest.trim().parse::<usize>().ok())
    })
}

fn discover_cgroup_pids_paths() -> Vec<(PathBuf, PathBuf)> {
    let Ok(cgroup_content) = std::fs::read_to_string(SELF_CGROUP_PATH) else {
        return Vec::new();
    };
    let Ok(mountinfo_content) = std::fs::read_to_string(SELF_MOUNTINFO_PATH) else {
        return Vec::new();
    };
    resolve_cgroup_pids_paths(&cgroup_content, &mountinfo_content)
}

fn parse_unified_cgroup(content: &str) -> Option<&str> {
    content.lines().find_map(|line| {
        let (hierarchy, rest) = line.split_once(':')?;
        let (controllers, path) = rest.split_once(':')?;
        (hierarchy == "0" && controllers.is_empty()).then_some(path)
    })
}

fn parse_v1_pids_cgroup(content: &str) -> Option<&str> {
    content.lines().find_map(|line| {
        let (hierarchy, rest) = line.split_once(':')?;
        let (controllers, path) = rest.split_once(':')?;
        (hierarchy != "0" && controllers.split(',').any(|ctrl| ctrl == "pids")).then_some(path)
    })
}

fn unescape_mountinfo_path(raw: &str) -> PathBuf {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && let (Some(d0), Some(d1), Some(d2)) = (
                octal_digit(bytes[i + 1]),
                octal_digit(bytes[i + 2]),
                octal_digit(bytes[i + 3]),
            )
            && let Some(decoded) = d0
                .checked_mul(64)
                .and_then(|v| v.checked_add(d1 * 8))
                .and_then(|v| v.checked_add(d2))
        {
            out.push(decoded);
            i += 4;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    PathBuf::from(OsString::from_vec(out))
}

const fn octal_digit(byte: u8) -> Option<u8> {
    if byte >= b'0' && byte <= b'7' {
        Some(byte - b'0')
    } else {
        None
    }
}

fn parse_cgroup2_mount(line: &str) -> Option<(PathBuf, PathBuf)> {
    let mut fields = line.split_whitespace();
    let root_raw = fields.nth(3)?;
    let mount_point_raw = fields.next()?;
    let fs_type = fields.skip_while(|&tok| tok != "-").nth(1)?;
    if fs_type != "cgroup2" {
        return None;
    }
    Some((
        unescape_mountinfo_path(root_raw),
        unescape_mountinfo_path(mount_point_raw),
    ))
}

fn parse_cgroup1_pids_mount(line: &str) -> Option<(PathBuf, PathBuf)> {
    let mut fields = line.split_whitespace();
    let root_raw = fields.nth(3)?;
    let mount_point_raw = fields.next()?;
    let mut after_sep = fields.skip_while(|&tok| tok != "-");
    let fs_type = after_sep.nth(1)?;
    if fs_type != "cgroup" {
        return None;
    }
    let super_opts = after_sep.nth(1)?;
    if !super_opts.split(',').any(|opt| opt == "pids") {
        return None;
    }
    Some((
        unescape_mountinfo_path(root_raw),
        unescape_mountinfo_path(mount_point_raw),
    ))
}

fn resolve_mount_pids_paths(
    cgroup_path: &str,
    mounts: impl Iterator<Item = (PathBuf, PathBuf)>,
) -> Vec<(PathBuf, PathBuf)> {
    let cgroup = Path::new(cgroup_path);
    mounts
        .filter_map(|(root, mount_point)| {
            let inside = cgroup.strip_prefix(&root).ok()?.to_path_buf();
            Some((root, mount_point, inside))
        })
        .min_by_key(|(root, _, _)| root.components().count())
        .map(|(_, mount_point, inside)| {
            inside
                .ancestors()
                .map(|rel| {
                    let dir = mount_point.join(rel);
                    (dir.join("pids.max"), dir.join("pids.current"))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn resolve_cgroup_pids_paths(
    cgroup_content: &str,
    mountinfo_content: &str,
) -> Vec<(PathBuf, PathBuf)> {
    let mut paths = Vec::new();
    if let Some(cgroup_path) = parse_unified_cgroup(cgroup_content) {
        paths.extend(resolve_mount_pids_paths(
            cgroup_path,
            mountinfo_content.lines().filter_map(parse_cgroup2_mount),
        ));
    }
    if let Some(cgroup_path) = parse_v1_pids_cgroup(cgroup_content) {
        paths.extend(resolve_mount_pids_paths(
            cgroup_path,
            mountinfo_content
                .lines()
                .filter_map(parse_cgroup1_pids_mount),
        ));
    }
    paths
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{
        SELF_MAPS_PATH, TaskHeadroomInputs, compute_task_headroom, count_file_lines,
        parse_cpu_list, parse_loadavg, parse_status_threads, resolve_cgroup_pids_paths,
        scale_runnable_tasks, unescape_mountinfo_path,
    };

    #[test]
    fn parse_loadavg_extracts_runnable_and_system_threads() {
        assert_eq!(
            parse_loadavg("0.18 0.14 0.07 2/523 6929\n"),
            (Some(2), Some(523))
        );
        assert_eq!(parse_loadavg("malformed"), (None, None));
        assert_eq!(parse_loadavg("0.1 0.2 0.3 bad 1"), (None, None));
    }

    #[test]
    fn parse_cpu_list_handles_single_ranges_and_malformed_inputs() {
        assert_eq!(parse_cpu_list("0-31\n"), Some(32));
        assert_eq!(parse_cpu_list("0,2-3,7"), Some(4));
        assert_eq!(parse_cpu_list("0"), Some(1));
        assert_eq!(parse_cpu_list("0-3,8-11"), Some(8));
        assert_eq!(parse_cpu_list(""), None);
        assert_eq!(parse_cpu_list("3-1"), None);
        assert_eq!(parse_cpu_list("abc"), None);
        assert_eq!(parse_cpu_list("0,"), None);

        assert_eq!(scale_runnable_tasks(Some(32), 2, 32), Some(2));
        assert_eq!(scale_runnable_tasks(Some(80), 2, 32), Some(5));
        assert_eq!(scale_runnable_tasks(Some(5), 4, 4), Some(5));
        assert_eq!(scale_runnable_tasks(None, 2, 32), None);
    }

    #[test]
    fn count_file_lines_counts_proc_self_maps() {
        let count = count_file_lines(Path::new(SELF_MAPS_PATH));
        assert!(count.is_some_and(|n| n > 0));
        assert_eq!(
            count_file_lines(Path::new("/proc/nonexistent_voidport_maps")),
            None
        );
    }

    #[test]
    fn parse_status_threads_extracts_thread_count() {
        let status = "Name:\tvoidportd\nState:\tS (sleeping)\nThreads:\t42\nVmRSS:\t1024 kB\n";
        assert_eq!(parse_status_threads(status), Some(42));
        assert_eq!(parse_status_threads("Name:\tvoidportd\n"), None);
    }

    #[test]
    fn resolve_cgroup_pids_paths_walks_ancestors_and_unescapes_mount_paths() {
        let mounts = "\
24 1 0:22 / /sys rw,nosuid - sysfs sysfs rw
35 24 0:30 /user.slice /srv/user rw,nosuid - cgroup2 cgroup2 rw
36 24 0:30 / /sys/fs/cgroup rw,nosuid - cgroup2 cgroup2 rw,nsdelegate
";
        let resolved =
            resolve_cgroup_pids_paths("1:name=systemd:/legacy\n0::/user.slice/app.scope\n", mounts);
        assert_eq!(
            resolved,
            vec![
                (
                    PathBuf::from("/sys/fs/cgroup/user.slice/app.scope/pids.max"),
                    PathBuf::from("/sys/fs/cgroup/user.slice/app.scope/pids.current"),
                ),
                (
                    PathBuf::from("/sys/fs/cgroup/user.slice/pids.max"),
                    PathBuf::from("/sys/fs/cgroup/user.slice/pids.current"),
                ),
                (
                    PathBuf::from("/sys/fs/cgroup/pids.max"),
                    PathBuf::from("/sys/fs/cgroup/pids.current"),
                ),
            ]
        );
        assert_eq!(
            unescape_mountinfo_path(r"/mnt/my\040cgroup\134v2"),
            PathBuf::from(r"/mnt/my cgroup\v2")
        );
    }

    #[test]
    fn resolve_cgroup_pids_paths_supports_cgroup_v1_and_hybrid() {
        let v1_mounts = "\
24 1 0:22 / /sys rw,nosuid - sysfs sysfs rw
30 24 0:26 / /sys/fs/cgroup/memory rw,nosuid - cgroup cgroup rw,memory
31 24 0:27 / /sys/fs/cgroup/pids rw,nosuid,nodev - cgroup cgroup rw,pids
32 24 0:30 / /sys/fs/cgroup/unified rw,nosuid - cgroup2 cgroup2 rw
";
        let v1_only =
            resolve_cgroup_pids_paths("6:memory:/docker/abc\n5:cpu,pids:/docker/abc\n", v1_mounts);
        assert_eq!(
            v1_only,
            vec![
                (
                    PathBuf::from("/sys/fs/cgroup/pids/docker/abc/pids.max"),
                    PathBuf::from("/sys/fs/cgroup/pids/docker/abc/pids.current"),
                ),
                (
                    PathBuf::from("/sys/fs/cgroup/pids/docker/pids.max"),
                    PathBuf::from("/sys/fs/cgroup/pids/docker/pids.current"),
                ),
                (
                    PathBuf::from("/sys/fs/cgroup/pids/pids.max"),
                    PathBuf::from("/sys/fs/cgroup/pids/pids.current"),
                ),
            ]
        );

        let hybrid = resolve_cgroup_pids_paths("5:pids:/pod\n0::/init.scope\n", v1_mounts);
        assert_eq!(
            hybrid,
            vec![
                (
                    PathBuf::from("/sys/fs/cgroup/unified/init.scope/pids.max"),
                    PathBuf::from("/sys/fs/cgroup/unified/init.scope/pids.current"),
                ),
                (
                    PathBuf::from("/sys/fs/cgroup/unified/pids.max"),
                    PathBuf::from("/sys/fs/cgroup/unified/pids.current"),
                ),
                (
                    PathBuf::from("/sys/fs/cgroup/pids/pod/pids.max"),
                    PathBuf::from("/sys/fs/cgroup/pids/pod/pids.current"),
                ),
                (
                    PathBuf::from("/sys/fs/cgroup/pids/pids.max"),
                    PathBuf::from("/sys/fs/cgroup/pids/pids.current"),
                ),
            ]
        );
    }

    #[test]
    fn compute_task_headroom_picks_minimum_across_all_readable_limits() {
        assert_eq!(
            compute_task_headroom(TaskHeadroomInputs {
                cgroup_headroom: Some(500),
                threads_max: Some(10_000),
                pid_max: Some(32_768),
                rlimit_nproc: Some(4_096),
                max_map_count: Some(65_536),
                system_threads: Some(1_000),
                process_threads: Some(200),
                process_maps: Some(400),
            }),
            Some(500)
        );
        assert_eq!(
            compute_task_headroom(TaskHeadroomInputs {
                cgroup_headroom: None,
                threads_max: Some(1_200),
                pid_max: Some(32_768),
                rlimit_nproc: Some(4_096),
                max_map_count: Some(65_536),
                system_threads: Some(1_000),
                process_threads: Some(200),
                process_maps: Some(400),
            }),
            Some(200)
        );
        assert_eq!(
            compute_task_headroom(TaskHeadroomInputs {
                rlimit_nproc: Some(250),
                max_map_count: Some(1_000),
                process_threads: Some(200),
                process_maps: Some(100),
                ..TaskHeadroomInputs::default()
            }),
            Some(50)
        );
        assert_eq!(
            compute_task_headroom(TaskHeadroomInputs {
                max_map_count: Some(300),
                process_maps: Some(200),
                ..TaskHeadroomInputs::default()
            }),
            Some(50)
        );
        assert_eq!(compute_task_headroom(TaskHeadroomInputs::default()), None);
    }
}
