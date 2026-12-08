//! glibc retains freed memory in its arenas, so a drained node table gives no
//! memory back to the host without help. The binary confines the allocation
//! arenas through [`confine_arenas`] before it starts any thread, because
//! entries scattered across many arenas leave live fragments that keep whole
//! heaps in use. [`reclaim`] calls `malloc_trim` once the requests that engaged
//! the request pool when a node was released have ended, without waiting for
//! later requests, and at each memory pressure. It also unmaps the buffer
//! mappings kept since before the previous trim. It never runs on the request
//! path or once per `FORGET`.

use std::sync::Arc;

use tokio::sync::watch;
use voidport_memory::Memory;

use crate::data::pool::Idle;

/// Scales the glibc arena cap to the machine's actual parallelism instead of
/// glibc's 8x-CPU default or a fixed constant, so memory stays compact without
/// serializing concurrent threads across cores.
#[cfg(target_env = "gnu")]
fn arena_limit() -> Option<libc::c_int> {
    let cpus = std::thread::available_parallelism().ok()?.get();
    Some(libc::c_int::try_from(cpus).unwrap_or(libc::c_int::MAX))
}

/// Made once per data plane for its node tables and its reclaimer.
#[derive(Debug)]
pub struct Releases {
    freed: watch::Sender<()>,
    /// Has seen no release, so a reclaimer that starts later still sees the
    /// releases made before it.
    none_seen: watch::Receiver<()>,
}

impl Releases {
    pub(crate) fn new() -> Self {
        let (freed, none_seen) = watch::channel(());
        Self { freed, none_seen }
    }

    /// Called once the memory is freed: the trim it owes can start at once.
    pub(crate) fn released(&self) {
        self.freed.send_modify(|()| {});
    }
}

/// Runs until the task is aborted.
pub(crate) async fn reclaim(idle: Idle, memory: Arc<Memory>, releases: Arc<Releases>) {
    trim_on_events(
        &releases,
        || idle.passed(),
        &memory,
        || async {
            let unmapping = Arc::clone(&memory);
            let trimmed = tokio::task::spawn_blocking(move || {
                unmapping.release_unused_mappings();
                trim();
            });
            if let Err(error) = trimmed.await {
                tracing::error!(
                    %error,
                    "Returning unused memory to the operating system failed. The memory remains \
                     allocated to voidportd until the next attempt when memory is freed or the \
                     system reports memory pressure. File serving is unaffected."
                );
            }
        },
    )
    .await;
}

async fn trim_on_events<I: Future<Output = ()>, T: Future<Output = ()>>(
    releases: &Releases,
    settled: impl Fn() -> I,
    memory: &Memory,
    mut trim: impl FnMut() -> T,
) {
    let mut pressure = std::pin::pin!(memory.pressure());
    let mut freed = releases.none_seen.clone();
    loop {
        tokio::select! {
            () = &mut pressure => {}
            () = async {
                let _sender_borrowed_with_releases = freed.changed().await;
                settled().await;
            } => {}
        }
        // Both before the trim: a pressure or a release during it owes one
        // more trim, and one that came earlier is covered by this one.
        pressure.set(memory.pressure());
        freed.mark_unchanged();
        trim().await;
        memory.wake();
    }
}

/// glibc fixes its arena limit the first time the process needs more arenas
/// than its initial allowance, and ignores a bound set after that.
#[cfg(target_env = "gnu")]
pub fn confine_arenas() {
    match threads_started() {
        Ok(false) => {}
        Ok(true) => tracing::warn!(
            "the arena bound comes after the process started other threads and may have no effect"
        ),
        Err(error) => tracing::warn!(
            %error,
            "cannot count the threads of the process; the arena bound may come too late"
        ),
    }
    let Some(arenas) = arena_limit() else {
        tracing::warn!("cannot query available parallelism; leaving glibc arena limit at default");
        return;
    };
    // SAFETY: Unavoidable: neither std nor rustix binds the allocator of the C
    // library, so there is no safe form. `mallopt` is thread-safe and takes no
    // pointers.
    let accepted = unsafe { libc::mallopt(libc::M_ARENA_MAX, arenas) };
    if accepted == 0 {
        tracing::warn!(
            "the allocator refused an arena bound; freed entry memory may not return to the OS"
        );
        return;
    }
    tracing::debug!(arenas, "confined the allocator's arenas");
}

#[cfg(target_env = "gnu")]
fn threads_started() -> std::io::Result<bool> {
    Ok(std::fs::read_dir("/proc/self/task")?.count() > 1)
}

#[cfg(target_env = "gnu")]
fn trim() {
    // SAFETY: Unavoidable: neither std nor rustix binds the allocator of the C
    // library, so there is no safe form. `malloc_trim` is thread-safe and takes
    // no pointers. A pad of 0 asks for everything: the server has no
    // allocation burst to keep headroom for.
    let returned = unsafe { libc::malloc_trim(0) } == 1;
    tracing::debug!(returned, "trimmed the allocator");
}

/// The arena controls belong to glibc; another libc returns what it returns.
#[cfg(not(target_env = "gnu"))]
pub fn confine_arenas() {}

#[cfg(not(target_env = "gnu"))]
fn trim() {}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::pin::pin;

    use tokio::sync::watch;
    use voidport_memory::Refused;

    use super::*;
    use crate::data::tests::pending;

    #[cfg(target_env = "gnu")]
    #[test]
    fn a_second_thread_makes_the_arena_bound_too_late() {
        let (release, released) = std::sync::mpsc::channel::<()>();
        std::thread::scope(|scope| {
            drop(scope.spawn(move || released.recv()));
            assert!(threads_started().expect("/proc/self/task can be listed"));
            release.send(()).expect("the second thread waits");
        });
    }

    async fn until_idle(pool_idle: &watch::Sender<bool>) {
        pool_idle
            .subscribe()
            .wait_for(|idle| *idle)
            .await
            .map(drop)
            .expect("the test still has the sender");
    }

    fn count_trim(trims: &Cell<usize>) -> std::future::Ready<()> {
        trims.set(trims.get() + 1);
        std::future::ready(())
    }

    #[tokio::test]
    async fn a_release_trims_once_when_the_pool_goes_idle() {
        let (releases, memory, trims) = (Releases::new(), Memory::host(), Cell::new(0));
        let pool_idle = watch::Sender::new(false);
        let mut reclaiming = pin!(trim_on_events(
            &releases,
            || until_idle(&pool_idle),
            &memory,
            || count_trim(&trims),
        ));
        releases.released();
        releases.released();
        assert!(pending(&mut reclaiming).await);
        assert_eq!(trims.get(), 0, "the pool is busy");
        let _idle_before = pool_idle.send_replace(true);
        assert!(pending(&mut reclaiming).await);
        assert_eq!(trims.get(), 1);
    }

    #[tokio::test]
    async fn an_idle_pool_with_nothing_released_is_not_trimmed() {
        let (releases, memory, trims) = (Releases::new(), Memory::host(), Cell::new(0));
        let pool_idle = watch::Sender::new(true);
        let mut reclaiming = pin!(trim_on_events(
            &releases,
            || until_idle(&pool_idle),
            &memory,
            || count_trim(&trims),
        ));
        assert!(pending(&mut reclaiming).await);
        let _idle_before = pool_idle.send_replace(false);
        let _busy_before = pool_idle.send_replace(true);
        assert!(pending(&mut reclaiming).await);
        assert_eq!(trims.get(), 0);
    }

    #[tokio::test]
    async fn a_release_during_a_trim_owes_exactly_one_more() {
        let (releases, memory, trims) = (Releases::new(), Memory::host(), Cell::new(0));
        let pool_idle = watch::Sender::new(true);
        let mut reclaiming = pin!(trim_on_events(
            &releases,
            || until_idle(&pool_idle),
            &memory,
            || {
                if trims.get() == 0 {
                    releases.released();
                }
                count_trim(&trims)
            },
        ));
        releases.released();
        assert!(pending(&mut reclaiming).await);
        assert_eq!(trims.get(), 2);
    }

    #[tokio::test]
    async fn a_pressure_trims_once_and_the_parked_allocation_is_tried_again() {
        let (releases, memory, trims) = (Releases::new(), Memory::host(), Cell::new(0));
        let pool_idle = watch::Sender::new(false);
        let mut reclaiming = pin!(trim_on_events(
            &releases,
            || until_idle(&pool_idle),
            &memory,
            || count_trim(&trims),
        ));
        assert!(pending(&mut reclaiming).await);
        let mut parked = pin!(memory.obtain(|_| (trims.get() > 0).then_some(()).ok_or(Refused)));
        assert!(pending(&mut parked).await, "refused before any trim");
        assert!(pending(&mut reclaiming).await);
        assert_eq!(trims.get(), 1, "the refusal raised pressure");
        assert!(
            !pending(&mut parked).await,
            "the trim woke the parked allocation"
        );
        assert!(pending(&mut reclaiming).await);
        assert_eq!(trims.get(), 1);
    }
}
