use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use tokio::sync::watch;
use voidport_control::NamespaceName;
use voidport_memory::{Memory, PressuredMemory};
use voidport_tasks::Tasks;

use super::descriptor_budget::DescriptorBudget;
use super::ids::Generations;
use super::ino::InoAllocator;
use super::leases::{LeaseThread, Leases};
use super::locks::SynthesizedFlocks;
use super::open::OpenConnections;
use super::pool::Pool;
use super::session::Session;
use super::sessions::{Registered, Sessions, tell_handed_over};
use super::token::Signer;
use crate::control::service::{Published, Service};
use crate::host::SynthesizedTimes;
use crate::namespace::Namespace;
use crate::reclaim::{self, Releases};

/// Everything here is server-global: ids must be disjoint across sessions and
/// restarts, and a value kept in a namespace snapshot would change under a
/// guest on every rule mutation.
#[derive(Clone, Debug)]
pub struct Identity {
    pub ino: Arc<InoAllocator>,
    pub generations: &'static Generations,
    pub budget: Arc<DescriptorBudget>,
    pub synthesized_times: SynthesizedTimes,
    pub releases: Arc<Releases>,
}

/// The peers are weak because the registry has the strong references to the
/// sessions.
#[derive(Clone, Debug)]
pub struct Registries {
    pub namespaces: Arc<Published>,
    pub peers: Weak<Sessions>,
    pub leases: Arc<Leases>,
    pub synthesized_flocks: Arc<SynthesizedFlocks>,
}

#[derive(Debug, thiserror::Error)]
pub enum PlaneError {
    #[error("cannot start the first thread of the request pool")]
    Pool(#[source] io::Error),
    #[error("cannot catch the breaks of host leases")]
    Leases(#[source] io::Error),
    #[error("another data plane already receives the descriptors of files without a name")]
    HandedOverTaken,
    #[error("cannot read random bytes from the kernel to key the inode numbers that guests see")]
    InodeKey(#[source] io::Error),
}

#[derive(Debug)]
pub struct DataPlane {
    namespaces: Arc<Published>,
    sessions: Arc<Sessions>,
    open_connections: Arc<OpenConnections>,
    identity: Identity,
    pool: Pool,
    /// Serves the requests that give leases up, so they never wait behind the
    /// requests that ask [`Self::pool`] for a thread.
    recall_pool: Pool,
    memory: Arc<Memory>,
    signer: Signer,
    /// Declared before [`Self::leases`], so its tasks are aborted before the
    /// lease thread stops.
    _tasks: Tasks,
    leases: LeaseThread,
    synthesized_flocks: Arc<SynthesizedFlocks>,
    draining: watch::Sender<bool>,
    /// `Some` from the drain until every stream connection has ended.
    ended_in_drain: Mutex<Option<Vec<Ended>>>,
}

impl DataPlane {
    /// The start time of the server is taken here: every synthesized directory
    /// presents it. The tasks of the plane run on the runtime of the caller.
    ///
    /// # Panics
    ///
    /// Outside a Tokio runtime.
    pub fn new(
        service: &Service,
        signer: Signer,
        memory: PressuredMemory,
    ) -> Result<Arc<Self>, PlaneError> {
        let (memory, outside) = memory.into_parts();
        let budget = service.descriptor_budget();
        let handed_over = budget
            .take_unnamed_receiver()
            .ok_or(PlaneError::HandedOverTaken)?;
        let sessions = service.sessions();
        let requests = tokio::runtime::Handle::current();
        let leases = LeaseThread::start(Arc::clone(&budget), requests.clone())
            .map_err(PlaneError::Leases)?;
        let tasks = Tasks::new("the data plane");
        tasks.spawn_on(
            tell_handed_over(handed_over, Arc::downgrade(&sessions)),
            &requests,
        );
        let generations = Generations::seeded();
        let pool = Pool::new().map_err(PlaneError::Pool)?;
        let recall_pool = Pool::new().map_err(PlaneError::Pool)?;
        let releases = Arc::new(Releases::new());
        tasks.spawn_on(
            reclaim::reclaim(pool.idle(), Arc::clone(&memory), Arc::clone(&releases)),
            &requests,
        );
        tasks.spawn_on(outside, &requests);
        let ino = Arc::new(InoAllocator::new(&memory, &releases).map_err(PlaneError::InodeKey)?);
        tasks.spawn_on(
            shrink_under_pressure(Arc::clone(&memory), Arc::clone(&budget), Arc::clone(&ino)),
            &requests,
        );
        Ok(Arc::new(Self {
            namespaces: service.published(),
            sessions,
            open_connections: service.open_connections(),
            leases,
            synthesized_flocks: SynthesizedFlocks::new(&memory),
            _tasks: tasks,
            identity: Identity {
                ino,
                generations,
                budget,
                synthesized_times: SynthesizedTimes::at_startup(),
                releases,
            },
            pool,
            recall_pool,
            memory,
            signer,
            draining: watch::channel(false).0,
            ended_in_drain: Mutex::default(),
        }))
    }

    #[must_use]
    pub fn signer(&self) -> &Signer {
        &self.signer
    }

    #[must_use]
    pub fn pool(&self) -> &Pool {
        &self.pool
    }

    #[must_use]
    pub fn recall_pool(&self) -> &Pool {
        &self.recall_pool
    }

    /// Waits for the host calls in flight, so it belongs where the server
    /// stops, after every request ended.
    pub async fn close(&self) {
        self.pool.close().await;
        self.recall_pool.close().await;
    }

    #[must_use]
    pub fn memory(&self) -> &Arc<Memory> {
        &self.memory
    }

    #[must_use]
    pub fn leases(&self) -> &Arc<Leases> {
        self.leases.leases()
    }

    /// A handshake declaring a longer name can match nothing, so it is refused
    /// before a byte of the name is read.
    #[must_use]
    pub fn longest_namespace(&self) -> usize {
        self.namespaces.longest_name()
    }

    #[must_use]
    pub fn namespaces(&self) -> Arc<Published> {
        Arc::clone(&self.namespaces)
    }

    #[must_use]
    pub fn registries(&self) -> Registries {
        Registries {
            namespaces: Arc::clone(&self.namespaces),
            peers: Arc::downgrade(&self.sessions),
            leases: Arc::clone(self.leases.leases()),
            synthesized_flocks: Arc::clone(&self.synthesized_flocks),
        }
    }

    #[must_use]
    pub fn namespace(&self, name: &NamespaceName) -> Option<Arc<Namespace>> {
        self.namespaces.namespace(name)
    }

    #[must_use]
    pub fn mount_of(
        &self,
        name: &NamespaceName,
    ) -> Option<(Arc<Namespace>, Option<Arc<crate::records::RecordStore>>)> {
        self.namespaces.mount_of(name)
    }

    #[must_use]
    pub fn sessions(&self) -> Arc<Sessions> {
        Arc::clone(&self.sessions)
    }

    #[must_use]
    pub fn open_connections(&self) -> &Arc<OpenConnections> {
        &self.open_connections
    }

    #[must_use]
    pub fn identity(&self) -> Identity {
        self.identity.clone()
    }

    #[must_use]
    pub fn descriptor_budget(&self) -> &Arc<DescriptorBudget> {
        &self.identity.budget
    }

    /// A graceful stop: every stream connection stops receiving, and ends once
    /// it has answered what it received.
    pub fn drain(&self) {
        let _holding = self.ended_in_drain().get_or_insert_with(Vec::new);
        self.draining.send_modify(|draining| *draining = true);
    }

    /// A session that ends while the plane drains keeps its locks and leases
    /// until [`Self::drained`], so a request still being answered is never
    /// granted what the stop took from another client.
    pub fn end_session(&self, session: Arc<Session>, registration: Option<Registered>) {
        let ended = Ended {
            session,
            registration,
        };
        if let Some(held) = self.ended_in_drain().as_mut() {
            held.push(ended);
            return;
        }
        ended.tear_down();
    }

    /// Every stream connection has ended.
    pub fn drained(&self) {
        let held = self.ended_in_drain().take().unwrap_or_default();
        for ended in held {
            ended.tear_down();
        }
    }

    #[must_use]
    pub fn draining(&self) -> watch::Receiver<bool> {
        self.draining.subscribe()
    }

    #[must_use]
    pub fn drains(&self) -> bool {
        *self.draining.borrow()
    }

    /// Ignores poisoning: a panicking holder leaves the list well-formed.
    fn ended_in_drain(&self) -> MutexGuard<'_, Option<Vec<Ended>>> {
        self.ended_in_drain
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// Runs until the task is aborted. At every memory pressure, the descriptor
/// cache and the inos nothing holds give back what they hold; a pressure
/// raised meanwhile is answered once more. The shrink closes descriptors, so
/// it runs on a blocking thread and never holds up the lease breaks this
/// task shares its thread with.
async fn shrink_under_pressure(
    memory: Arc<Memory>,
    budget: Arc<DescriptorBudget>,
    ino: Arc<InoAllocator>,
) {
    let mut pressure = std::pin::pin!(memory.pressure());
    loop {
        pressure.as_mut().await;
        pressure.set(memory.pressure());
        let shrinking = tokio::task::spawn_blocking({
            let (budget, ino) = (Arc::clone(&budget), Arc::clone(&ino));
            move || {
                budget.shrink_under_pressure();
                ino.reclaim();
            }
        });
        if let Err(error) = shrinking.await {
            tracing::error!(%error, "descriptor cache shrink under memory pressure failed");
        }
    }
}

#[derive(Debug)]
struct Ended {
    session: Arc<Session>,
    registration: Option<Registered>,
}

impl Ended {
    /// A request still on a pool thread has a reference to the session too, so
    /// the teardown is explicit. The session leaves the registry only after it,
    /// and outside the session lock: the registry takes its lock and then the
    /// session lock.
    fn tear_down(self) {
        self.session.teardown();
        drop(self.registration);
    }
}
