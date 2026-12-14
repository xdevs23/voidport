// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::pin::Pin;
use std::sync::Arc;

use rustix::fs::{OFlags, fcntl_getfl};
use rustix::io::Errno;
use tokio::sync::watch;
use voidport_actor::{
    Actor, ActorContext, ActorHandle, ActorRunner, Control, IoPool, Reply, spawn_actor,
};
use voidport_backend::{BackendObject, StorageBackend};
use voidport_coherence::{ChannelId, DaxWindowBackend};
use voidport_host::open::dup;
use voidport_host::{FileKind, HostIdentity};
use voidport_meta::FileFingerprint;
use voidport_state::Namespace;
use voidport_transport::DaxShmemBackend;
use voidport_vhost::window_files::{FileId, WindowFiles};

use crate::data::metadata;
use crate::data::{ResultTraceExt as _, del_map};

#[derive(Clone)]
pub struct RwDaxMapping {
    pub host_id: HostIdentity,
    pub namespace: Arc<Namespace>,
    pub backend: Arc<dyn StorageBackend>,
    pub obj: Arc<dyn BackendObject>,
    pub fingerprint: FileFingerprint,
}

type RwMappingKey = (ChannelId, u64, u64);

enum DaxRouterMsg {
    Register(u64, DaxShmemBackend, Reply<()>),
    Unregister(u64, Reply<(Option<ChannelId>, Vec<RwDaxMapping>)>),
    RemoveIfUnused(ChannelId),
    RecordRwMapping(RwMappingKey, RwDaxMapping, Reply<u64>),
    DiscardRwMapping(RwMappingKey, u64, Reply<()>),
    TakeRwMappings(RwMappingKey, Reply<Vec<RwDaxMapping>>),
    ListRwMappingsForFile(HostIdentity, Reply<Vec<RwDaxMapping>>),
    AdvanceFingerprint(HostIdentity, FileFingerprint, FileFingerprint),
}

struct DaxRouterActor {
    conn_window: HashMap<u64, u64>,
    windows: HashMap<u64, (DaxShmemBackend, usize)>,
    next_rw_token: u64,
    rw_mappings: HashMap<RwMappingKey, Vec<(u64, RwDaxMapping)>>,
    published: watch::Sender<Arc<HashMap<u64, DaxShmemBackend>>>,
}

impl DaxRouterActor {
    fn publish(&self) {
        let map = self
            .windows
            .iter()
            .map(|(&id, (b, _))| (id, b.clone()))
            .collect();
        drop(self.published.send_replace(Arc::new(map)));
    }
}

impl Actor for DaxRouterActor {
    type Message = DaxRouterMsg;

    fn handle(
        &mut self,
        msg: Self::Message,
        _ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = Control<Self::Message>> + Send {
        match msg {
            DaxRouterMsg::Register(cid, backend, reply) => {
                let wid = backend.window_id();
                if self.conn_window.insert(cid, wid).is_none() {
                    self.windows.entry(wid).or_insert((backend, 0)).1 += 1;
                    self.publish();
                }
                reply.send(());
            }
            DaxRouterMsg::Unregister(cid, reply) => {
                let last_ref = self.conn_window.remove(&cid).and_then(|wid| {
                    let (_, refs) = self.windows.get_mut(&wid)?;
                    *refs = refs.saturating_sub(1);
                    (*refs == 0).then_some(ChannelId(wid))
                });
                let drained = if let Some(channel) = last_ref {
                    let keys: Vec<RwMappingKey> = self
                        .rw_mappings
                        .keys()
                        .copied()
                        .filter(|&(ch, _, _)| ch == channel)
                        .collect();
                    keys.into_iter()
                        .filter_map(|key| self.rw_mappings.remove(&key))
                        .flatten()
                        .map(|(_, mapping)| mapping)
                        .collect()
                } else {
                    Vec::new()
                };
                reply.send((last_ref, drained));
            }
            DaxRouterMsg::RemoveIfUnused(ChannelId(wid)) => {
                if self.windows.get(&wid).is_some_and(|(_, refs)| *refs == 0) {
                    del_map(&mut self.windows, &wid);
                    self.publish();
                }
            }
            DaxRouterMsg::RecordRwMapping(key, mapping, reply) => {
                self.next_rw_token = self.next_rw_token.wrapping_add(1);
                let token = self.next_rw_token;
                self.rw_mappings
                    .entry(key)
                    .or_default()
                    .push((token, mapping));
                reply.send(token);
            }
            DaxRouterMsg::DiscardRwMapping(key, token, reply) => {
                if let Some(entries) = self.rw_mappings.get_mut(&key) {
                    entries.retain(|(entry_token, _)| *entry_token != token);
                    if entries.is_empty() {
                        del_map(&mut self.rw_mappings, &key);
                    }
                }
                reply.send(());
            }
            DaxRouterMsg::TakeRwMappings(key, reply) => {
                let taken = self
                    .rw_mappings
                    .remove(&key)
                    .map(|entries| entries.into_iter().map(|(_, mapping)| mapping).collect())
                    .unwrap_or_default();
                reply.send(taken);
            }
            DaxRouterMsg::ListRwMappingsForFile(host_id, reply) => {
                let found = self
                    .rw_mappings
                    .values()
                    .flatten()
                    .filter(|(_, mapping)| mapping.host_id == host_id)
                    .map(|(_, mapping)| mapping.clone())
                    .collect();
                reply.send(found);
            }
            DaxRouterMsg::AdvanceFingerprint(host_id, previous, updated) => {
                for (_, mapping) in self.rw_mappings.values_mut().flatten() {
                    if mapping.host_id == host_id && mapping.fingerprint == previous {
                        mapping.fingerprint = updated;
                    }
                }
            }
        }
        std::future::ready(Control::Continue)
    }
}

#[derive(Clone, Debug)]
pub struct DaxRouter {
    inner: ActorHandle<DaxRouterMsg>,
    windows: watch::Receiver<Arc<HashMap<u64, DaxShmemBackend>>>,
    io_pool: IoPool,
}

impl DaxRouter {
    #[must_use]
    pub fn spawn(io_pool: IoPool) -> (Self, ActorRunner) {
        let (published, windows) = watch::channel(Arc::new(HashMap::new()));
        let (inner, runner) = spawn_actor(DaxRouterActor {
            conn_window: HashMap::new(),
            windows: HashMap::new(),
            next_rw_token: 0,
            rw_mappings: HashMap::new(),
            published,
        });
        (
            Self {
                inner,
                windows,
                io_pool,
            },
            runner,
        )
    }

    pub async fn register_channel(&self, cid: u64, backend: DaxShmemBackend) {
        self.inner
            .ask(|r| DaxRouterMsg::Register(cid, backend, r))
            .await
            .or_trace("dax router stopped before register_channel");
    }

    pub async fn unregister_channel(&self, cid: u64) -> Option<ChannelId> {
        let (last_ref, drained) = self
            .inner
            .ask(|r| DaxRouterMsg::Unregister(cid, r))
            .await
            .ok()?;
        for mapping in drained {
            self.rekey_mapping(mapping).await;
        }
        last_ref
    }

    pub fn remove_if_unused(&self, window: ChannelId) {
        self.inner
            .send(DaxRouterMsg::RemoveIfUnused(window))
            .or_trace("dax router stopped before remove_if_unused");
    }

    pub async fn record_rw_mapping(
        &self,
        channel: ChannelId,
        window_offset: u64,
        len: u64,
        mapping: RwDaxMapping,
    ) -> Option<u64> {
        match self
            .inner
            .ask(|r| DaxRouterMsg::RecordRwMapping((channel, window_offset, len), mapping, r))
            .await
        {
            Ok(token) => Some(token),
            Err(err) => {
                tracing::debug!(%err, "dax router stopped before record_rw_mapping");
                None
            }
        }
    }

    pub async fn discard_rw_mapping(
        &self,
        channel: ChannelId,
        window_offset: u64,
        len: u64,
        token: u64,
    ) {
        self.inner
            .ask(|r| DaxRouterMsg::DiscardRwMapping((channel, window_offset, len), token, r))
            .await
            .or_trace("dax router stopped before discard_rw_mapping");
    }

    pub async fn refresh_file_metadata(&self, host_id: HostIdentity) {
        let mappings = self
            .inner
            .ask(|r| DaxRouterMsg::ListRwMappingsForFile(host_id, r))
            .await
            .unwrap_or_default();
        for mapping in mappings {
            self.rekey_mapping(mapping).await;
        }
    }

    async fn rekey_mapping(&self, mapping: RwDaxMapping) {
        let RwDaxMapping {
            host_id,
            namespace,
            backend,
            obj,
            fingerprint,
        } = mapping;
        let outcome = self
            .io_pool
            .spawn(move || {
                metadata::rekey_and_read_fingerprint(
                    &namespace,
                    backend.as_ref(),
                    obj.as_ref(),
                    fingerprint,
                    metadata::PrivilegeStrip::None,
                )
            })
            .await;
        match outcome {
            Ok(Ok(updated)) if updated != fingerprint => {
                self.inner
                    .send(DaxRouterMsg::AdvanceFingerprint(
                        host_id,
                        fingerprint,
                        updated,
                    ))
                    .or_trace("dax router stopped before advance_fingerprint");
            }
            Ok(Ok(_)) => {}
            Ok(Err(errno)) => {
                tracing::debug!(
                    ?errno,
                    "failed to refresh metadata fingerprint after DAX write"
                );
            }
            Err(err) => {
                tracing::debug!(%err, "I/O pool stopped before DAX metadata refresh");
            }
        }
    }
}

impl DaxWindowBackend for DaxRouter {
    fn map_region<'a>(
        &'a self,
        channel: ChannelId,
        shm_offset: u64,
        len: u64,
        fd: BorrowedFd<'a>,
        file_offset: u64,
        writable: bool,
    ) -> Pin<Box<dyn Future<Output = Result<(), Errno>> + Send + 'a>> {
        let prepared: Result<(DaxShmemBackend, Arc<OwnedFd>, bool), Errno> = (|| {
            let backend = self
                .windows
                .borrow()
                .get(&channel.0)
                .cloned()
                .ok_or(Errno::NODEV)?;
            let owned = dup(fd)?;
            let ro = !fcntl_getfl(&owned)?.intersects(OFlags::WRONLY | OFlags::RDWR);
            Ok((backend, Arc::new(owned), ro))
        })();
        Box::pin(async move {
            let (backend, owned, ro) = prepared?;
            backend
                .map_region(shm_offset, len, owned, file_offset, writable, ro)
                .await
                .map_err(|err| Errno::from_io_error(&err).unwrap_or(Errno::IO))
        })
    }

    fn unmap_region(
        &self,
        channel: ChannelId,
        shm_offset: u64,
        len: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), Errno>> + Send + '_>> {
        let backend = self.windows.borrow().get(&channel.0).cloned();
        Box::pin(async move {
            let unmap_res = match backend {
                Some(b) => b
                    .unmap_region(shm_offset, len)
                    .await
                    .map_err(|err| Errno::from_io_error(&err).unwrap_or(Errno::IO)),
                None => Ok(()),
            };
            if unmap_res.is_ok()
                && let Ok(mappings) = self
                    .inner
                    .ask(|r| DaxRouterMsg::TakeRwMappings((channel, shm_offset, len), r))
                    .await
            {
                for mapping in mappings {
                    self.rekey_mapping(mapping).await;
                }
            }
            unmap_res
        })
    }
}

#[derive(Clone, Debug)]
pub struct CoherenceWindowFiles(watch::Receiver<Arc<HashSet<HostIdentity>>>);

impl CoherenceWindowFiles {
    #[must_use]
    pub const fn new(mapped_files: watch::Receiver<Arc<HashSet<HostIdentity>>>) -> Self {
        Self(mapped_files)
    }
}

impl WindowFiles for CoherenceWindowFiles {
    fn maps(&self, file: FileId) -> bool {
        self.0.borrow().contains(&HostIdentity {
            device: file.device(),
            inode: file.inode(),
            kind: FileKind::Regular,
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio::sync::Barrier;
    use voidport_actor::IoPool;

    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_unregister_reports_last_ref_once() -> Result<(), Box<dyn std::error::Error>>
    {
        let io_pool = IoPool::new()?;
        let (backend, backend_runner) = DaxShmemBackend::spawn(io_pool.clone());
        let expected_window = ChannelId(backend.window_id());
        let (router, router_runner) = DaxRouter::spawn(io_pool.clone());

        let count = 16u64;
        for cid in 1..=count {
            router.register_channel(cid, backend.clone()).await;
        }

        let barrier = Arc::new(Barrier::new(usize::try_from(count)?));
        let mut tasks = Vec::new();
        for cid in 1..=count {
            let r = router.clone();
            let b = Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                if b.wait().await.is_leader() {
                    tracing::trace!("dax unregister barrier released");
                }
                r.unregister_channel(cid).await
            }));
        }

        let mut last_refs = Vec::new();
        for task in tasks {
            if let Some(win) = task.await? {
                last_refs.push(win);
            }
        }
        assert_eq!(last_refs, vec![expected_window]);
        router.remove_if_unused(expected_window);

        router_runner.stop().await?;
        backend_runner.stop().await?;
        io_pool.close().await;
        Ok(())
    }
}
