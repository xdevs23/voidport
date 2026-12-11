// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::sync::Arc;

use tokio::sync::watch;
use voidport_actor::{Actor, ActorContext, Control, IoPool, PressureLevel, Reply};
use voidport_control::NamespaceName;
use voidport_host::{MetadataError, MetadataStore as _, RecordHome, SidecarMetadataStore};

use super::{
    DeferredOp, FlushOutcome, MetadataMsg, MetadataObserver, OpenOutcome, PrivilegedMap,
    SubscribeReply, VersionedSnapshotReply,
};
use crate::data::{ResultTraceExt as _, del_map, put_map};

enum SubscribeWaiter {
    Watch(SubscribeReply),
    Versioned(VersionedSnapshotReply),
}

impl SubscribeWaiter {
    fn send_err(self, err: MetadataError) {
        match self {
            Self::Watch(reply) => reply.send(Err(err)),
            Self::Versioned(reply) => reply.send(Err(err)),
        }
    }

    fn send_ready(self, published: &watch::Sender<Arc<PrivilegedMap>>, version: u64) {
        match self {
            Self::Watch(reply) => reply.send(Ok(published.subscribe())),
            Self::Versioned(reply) => reply.send(Ok((version, Arc::clone(&*published.borrow())))),
        }
    }
}

enum SlotState {
    Opening(Vec<SubscribeWaiter>),
    Ready(SidecarMetadataStore),
    Flushing,
}

struct StoreSlot {
    state: SlotState,
    version: u64,
    published: watch::Sender<Arc<PrivilegedMap>>,
    removed: bool,
    deferred: VecDeque<DeferredOp>,
    remove_waiters: Vec<Reply<()>>,
}

impl StoreSlot {
    fn opening(waiter: SubscribeWaiter) -> Self {
        Self {
            state: SlotState::Opening(vec![waiter]),
            version: 0,
            published: watch::channel(Arc::new(HashMap::new())).0,
            removed: false,
            deferred: VecDeque::new(),
            remove_waiters: Vec::new(),
        }
    }

    fn republish(&mut self) -> Option<(u64, Arc<PrivilegedMap>)> {
        if let SlotState::Ready(store) = &self.state {
            self.version = self.version.saturating_add(1);
            let version = self.version;
            let map = Arc::new(
                store
                    .records()
                    .iter()
                    .map(|(id, r)| (*id, r.bits))
                    .collect(),
            );
            drop(self.published.send_replace(Arc::clone(&map)));
            return Some((version, map));
        }
        None
    }

    fn apply_op(
        &mut self,
        name: &NamespaceName,
        op: DeferredOp,
        observer: Option<&dyn MetadataObserver>,
    ) -> bool {
        let SlotState::Ready(store) = &mut self.state else {
            self.deferred.push_back(op);
            return false;
        };
        let (bits_changed, dirty) = match op {
            DeferredOp::Set(id, locs, bits, reply) => {
                let res = store.set_privileged_bits(id, &locs, bits);
                let changed = matches!(res, Ok(true));
                let dirty = res.is_ok() && store.is_dirty();
                reply.send(res);
                (changed, dirty)
            }
            DeferredOp::Strip(id, locs, reason, guest_mode, reply) => {
                let cur = store.bits(&id);
                let next = cur.stripped_for(reason, guest_mode);
                let res = if cur.is_empty() || next == cur {
                    Ok(false)
                } else {
                    store.set_privileged_bits(id, &locs, next)
                };
                let changed = matches!(res, Ok(true));
                let dirty = changed && store.is_dirty();
                reply.send(res);
                (changed, dirty)
            }
            DeferredOp::Relocate(moves) => match store.relocate(&moves) {
                Ok(()) => (false, store.is_dirty()),
                Err(err) => {
                    tracing::warn!(namespace = name.as_str(), %err, "relocating metadata failed");
                    (false, false)
                }
            },
        };
        if bits_changed
            && let Some((version, map)) = self.republish()
            && let Some(obs) = observer
        {
            obs.on_privileged_updated(name.clone(), version, map);
        }
        dirty
    }

    fn drain_deferred(
        &mut self,
        name: &NamespaceName,
        observer: Option<&dyn MetadataObserver>,
    ) -> bool {
        let mut dirty = false;
        while let Some(op) = self.deferred.pop_front() {
            dirty |= self.apply_op(name, op, observer);
        }
        dirty
    }

    fn fail_pending(&mut self) {
        if let SlotState::Opening(waiters) = &mut self.state {
            for waiter in waiters.drain(..) {
                waiter.send_err(MetadataError::Retired);
            }
        }
        while let Some(op) = self.deferred.pop_front() {
            op.fail_retired();
        }
    }
}

pub(super) struct MetadataActor {
    home: RecordHome,
    io_pool: IoPool,
    stores: HashMap<NamespaceName, StoreSlot>,
    flush_all_waiters: Vec<Reply<()>>,
    observer: Option<Arc<dyn MetadataObserver>>,
}

impl MetadataActor {
    pub(super) fn new(home: RecordHome, io_pool: IoPool) -> Self {
        Self {
            home,
            io_pool,
            stores: HashMap::new(),
            flush_all_waiters: Vec::new(),
            observer: None,
        }
    }

    fn retire_store(
        &self,
        name: &NamespaceName,
        mut store: SidecarMetadataStore,
        waiters: Vec<Reply<()>>,
        ctx: &mut ActorContext<MetadataMsg>,
    ) {
        let (io_pool, ns) = (self.io_pool.clone(), name.clone());
        ctx.spawn(async move {
            if let Ok(Err(err)) = io_pool.spawn(move || store.retire()).await {
                tracing::warn!(namespace = ns.as_str(), %err, "failed to retire metadata sidecar");
            }
            for waiter in waiters {
                waiter.send(());
            }
        });
    }

    fn remove_unopened_sidecar(
        &self,
        name: &NamespaceName,
        waiters: Vec<Reply<()>>,
        ctx: &mut ActorContext<MetadataMsg>,
    ) {
        let (path, io_pool, ns) = (
            self.home.sidecar(name.as_str()),
            self.io_pool.clone(),
            name.clone(),
        );
        ctx.spawn(async move {
            let outcome = io_pool
                .spawn(move || match std::fs::remove_file(&path) {
                    Ok(()) => Ok(()),
                    Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                    Err(err) => Err(err),
                })
                .await;
            if let Ok(Err(err)) = outcome {
                tracing::warn!(namespace = ns.as_str(), %err, "failed to remove sidecar file");
            }
            for waiter in waiters {
                waiter.send(());
            }
        });
    }

    fn handle_ensure(
        &mut self,
        name: NamespaceName,
        waiter: SubscribeWaiter,
        ctx: &mut ActorContext<MetadataMsg>,
    ) {
        if let Some(slot) = self.stores.get_mut(&name) {
            if slot.removed {
                return waiter.send_err(MetadataError::Retired);
            }
            match &mut slot.state {
                SlotState::Opening(waiters) => waiters.push(waiter),
                SlotState::Ready(_) | SlotState::Flushing => {
                    waiter.send_ready(&slot.published, slot.version);
                }
            }
            return;
        }
        put_map(&mut self.stores, name.clone(), StoreSlot::opening(waiter));
        let (home, open_name, io_pool, weak) = (
            self.home.clone(),
            name.clone(),
            self.io_pool.clone(),
            ctx.weak_self(),
        );
        ctx.spawn(async move {
            let outcome = io_pool
                .spawn(move || SidecarMetadataStore::open(open_name.as_str(), &home))
                .await;
            if let Some(actor) = weak.upgrade() {
                actor
                    .send(MetadataMsg::NamespaceOpened(name, outcome))
                    .or_trace("NamespaceOpened");
            }
        });
    }

    fn handle_opened(
        &mut self,
        name: &NamespaceName,
        outcome: OpenOutcome,
        ctx: &mut ActorContext<MetadataMsg>,
    ) {
        let Some(slot) = self.stores.get_mut(name) else {
            if let Ok(Ok(store)) = outcome {
                self.retire_store(name, store, Vec::new(), ctx);
            }
            return;
        };
        let waiters = match &mut slot.state {
            SlotState::Opening(w) => std::mem::take(w),
            SlotState::Ready(_) | SlotState::Flushing => Vec::new(),
        };
        match outcome {
            Ok(Ok(store)) if !slot.removed => {
                slot.state = SlotState::Ready(store);
                drop(slot.republish());
                for waiter in waiters {
                    waiter.send_ready(&slot.published, slot.version);
                }
                let observer = self.observer.as_deref();
                if slot.drain_deferred(name, observer) {
                    self.schedule_flush(name, ctx);
                }
            }
            other => {
                let (mut first_err, retire) = match other {
                    Ok(Ok(store)) => (None, Some(store)),
                    Ok(Err(err)) => (Some(err), None),
                    Err(_) => (None, None),
                };
                for waiter in waiters {
                    waiter.send_err(first_err.take().unwrap_or(MetadataError::Retired));
                }
                slot.fail_pending();
                let was_removed = slot.removed;
                let remove_waiters = std::mem::take(&mut slot.remove_waiters);
                del_map(&mut self.stores, name);
                if let Some(store) = retire {
                    self.retire_store(name, store, remove_waiters, ctx);
                } else if was_removed {
                    self.remove_unopened_sidecar(name, remove_waiters, ctx);
                } else {
                    for waiter in remove_waiters {
                        waiter.send(());
                    }
                }
            }
        }
        self.complete_flush_all_if_done();
    }

    fn handle_remove(
        &mut self,
        name: &NamespaceName,
        reply: Option<Reply<()>>,
        ctx: &mut ActorContext<MetadataMsg>,
    ) {
        if let Some(slot) = self.stores.get_mut(name) {
            slot.removed = true;
            slot.fail_pending();
            if let Some(reply) = reply {
                slot.remove_waiters.push(reply);
            }
            if matches!(slot.state, SlotState::Ready(_))
                && let Some(removed) = self.stores.remove(name)
                && let SlotState::Ready(store) = removed.state
            {
                self.retire_store(name, store, removed.remove_waiters, ctx);
            }
        } else {
            self.remove_unopened_sidecar(name, reply.into_iter().collect(), ctx);
        }
        self.complete_flush_all_if_done();
    }

    fn start_flush(&mut self, name: &NamespaceName, ctx: &mut ActorContext<MetadataMsg>) -> bool {
        let Some(slot) = self.stores.get_mut(name).filter(|s| !s.removed) else {
            return false;
        };
        match &slot.state {
            SlotState::Opening(_) | SlotState::Flushing => return true,
            SlotState::Ready(store) if !store.is_dirty() || store.is_retired() => return false,
            SlotState::Ready(_) => {}
        }
        let SlotState::Ready(mut store) = std::mem::replace(&mut slot.state, SlotState::Flushing)
        else {
            return false;
        };
        let (io_pool, weak, ns) = (self.io_pool.clone(), ctx.weak_self(), name.clone());
        ctx.spawn(async move {
            let outcome = io_pool
                .spawn(move || {
                    let result = store.flush();
                    (store, result)
                })
                .await;
            if let Some(handle) = weak.upgrade() {
                handle
                    .send(MetadataMsg::FlushFinished(ns, outcome))
                    .or_trace("FlushFinished");
            }
        });
        true
    }

    fn schedule_flush(&mut self, name: &NamespaceName, ctx: &mut ActorContext<MetadataMsg>) {
        if self.start_flush(name, ctx) {
            tracing::trace!(namespace = name.as_str(), "scheduled metadata flush");
        }
    }

    fn complete_flush_all_if_done(&mut self) {
        let busy = self.stores.values().any(|slot| {
            !slot.removed
                && match &slot.state {
                    SlotState::Opening(_) | SlotState::Flushing => true,
                    SlotState::Ready(s) => s.is_dirty() && !s.is_retired(),
                }
        });
        if !busy {
            for waiter in self.flush_all_waiters.drain(..) {
                waiter.send(());
            }
        }
    }

    fn finish_flush(
        &mut self,
        name: &NamespaceName,
        outcome: FlushOutcome,
        ctx: &mut ActorContext<MetadataMsg>,
    ) {
        let (store, result) = match outcome {
            Ok(pair) => pair,
            Err(err) => {
                tracing::warn!(namespace = name.as_str(), %err, "metadata flush pool task failed");
                if let Some(mut slot) = self.stores.remove(name) {
                    slot.fail_pending();
                    for waiter in slot.remove_waiters {
                        waiter.send(());
                    }
                }
                return self.complete_flush_all_if_done();
            }
        };
        if let Err(err) = result {
            tracing::warn!(namespace = name.as_str(), %err, "metadata flush reported error");
        }
        let mut flush_again = false;
        let mut retire_now = None;
        let mut remove_waiters = Vec::new();
        let observer = self.observer.as_deref();
        if let Some(slot) = self.stores.get_mut(name) {
            if slot.removed {
                slot.fail_pending();
                remove_waiters = std::mem::take(&mut slot.remove_waiters);
                retire_now = Some(store);
            } else {
                slot.state = SlotState::Ready(store);
                flush_again = slot.drain_deferred(name, observer);
            }
        } else {
            retire_now = Some(store);
        }
        if let Some(store) = retire_now {
            del_map(&mut self.stores, name);
            self.retire_store(name, store, remove_waiters, ctx);
        } else if flush_again {
            self.schedule_flush(name, ctx);
        }
        self.complete_flush_all_if_done();
    }
}

impl Actor for MetadataActor {
    type Message = MetadataMsg;

    fn handle(
        &mut self,
        msg: Self::Message,
        ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = Control<Self::Message>> + Send {
        match msg {
            MetadataMsg::EnsureNamespace(name, reply) => {
                self.handle_ensure(name, SubscribeWaiter::Watch(reply), ctx);
            }
            MetadataMsg::EnsureNamespaceVersioned(name, reply) => {
                self.handle_ensure(name, SubscribeWaiter::Versioned(reply), ctx);
            }
            MetadataMsg::NamespaceOpened(name, outcome) => self.handle_opened(&name, outcome, ctx),
            MetadataMsg::RemoteSubscribed(..) | MetadataMsg::PushUpdate(..) => {}
            MetadataMsg::AttachObserver(observer) => self.observer = Some(observer),
            MetadataMsg::RemoveNamespace(name, reply) => self.handle_remove(&name, reply, ctx),
            MetadataMsg::Op(name, op) => {
                let observer = self.observer.as_deref();
                let dirty = match self.stores.get_mut(&name) {
                    Some(slot) if !slot.removed => slot.apply_op(&name, op, observer),
                    _ => {
                        op.fail_retired();
                        false
                    }
                };
                if dirty {
                    self.schedule_flush(&name, ctx);
                }
            }
            MetadataMsg::FlushOne(name) => self.schedule_flush(&name, ctx),
            MetadataMsg::FlushFinished(name, outcome) => self.finish_flush(&name, outcome, ctx),
            MetadataMsg::FlushAll(reply) => {
                let names: Vec<NamespaceName> = self.stores.keys().cloned().collect();
                if names
                    .iter()
                    .fold(false, |acc, n| acc | self.start_flush(n, ctx))
                {
                    self.flush_all_waiters.push(reply);
                } else {
                    reply.send(());
                }
            }
        }
        std::future::ready(Control::Continue)
    }

    fn on_reclaim(
        &mut self,
        level: PressureLevel,
        ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = bool> + Send {
        if level > PressureLevel::Normal {
            for name in self.stores.keys().cloned().collect::<Vec<_>>() {
                self.schedule_flush(&name, ctx);
            }
        }
        std::future::ready(false)
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::os::fd::AsFd as _;

    use voidport_actor::{IoPool, ManualPressure, MemoryCoordinator};
    use voidport_host::{HostAttr, HostLocator, PrivilegedBits, SidecarDocument, StripReason};
    use voidport_test_host::TempDir;

    use super::super::MetadataHandle;
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn privileged_bits_mutations_persist_to_sidecar_without_disconnect_or_stop()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new("metadata-persist-immediate");
        let file_path = dir.path().join("tool");
        drop(File::create(&file_path)?);
        let fd = File::open(&file_path)?;
        let identity = HostAttr::of(fd.as_fd())?.node_identity();
        let locator = HostLocator::from_path(file_path)?;

        let home = RecordHome::for_state_file(&dir.path().join("state.toml"))?;
        let pool = IoPool::new()?;
        let (pressure, source) = ManualPressure::new();
        let (memory, coord) = MemoryCoordinator::start(source);
        let (metadata, runner) = MetadataHandle::spawn(home.clone(), pool.clone(), &memory);

        let ns = NamespaceName::new("alpha")?;
        let rx = metadata.subscribe_namespace(ns.clone()).await?;
        let sidecar_path = home.sidecar(ns.as_str());

        assert!(
            metadata
                .set_privileged(
                    ns.clone(),
                    identity,
                    vec![locator.clone()],
                    PrivilegedBits::new(true, true),
                )
                .await?
        );
        assert!(
            !metadata
                .strip_privileged(
                    ns.clone(),
                    identity,
                    vec![locator.clone()],
                    StripReason::Chown { is_dir: true },
                    0o755,
                )
                .await?
        );

        assert_eq!(
            rx.borrow().get(&identity).copied(),
            Some(PrivilegedBits::new(true, true))
        );
        let raw = std::fs::read_to_string(&sidecar_path)?;
        let doc: SidecarDocument = toml::from_str(&raw)?;
        assert_eq!(doc.records.len(), 1);
        assert!(doc.records[0].setuid);
        assert!(doc.records[0].setgid);
        if identity.birth.is_some() {
            let reopened = SidecarMetadataStore::open(ns.as_str(), &home)?;
            assert_eq!(reopened.bits(&identity), PrivilegedBits::new(true, true));
        }

        assert!(
            metadata
                .strip_privileged(
                    ns.clone(),
                    identity,
                    vec![locator.clone()],
                    StripReason::Write,
                    0o755,
                )
                .await?
        );
        assert!(
            !metadata
                .strip_privileged(
                    ns.clone(),
                    identity,
                    vec![locator],
                    StripReason::Chown { is_dir: true },
                    0o755,
                )
                .await?
        );

        assert!(rx.borrow().get(&identity).is_none());
        let raw_after = std::fs::read_to_string(&sidecar_path)?;
        let doc_after: SidecarDocument = toml::from_str(&raw_after)?;
        assert_eq!(doc_after.records, Vec::new());
        if identity.birth.is_some() {
            let reopened = SidecarMetadataStore::open(ns.as_str(), &home)?;
            assert_eq!(reopened.bits(&identity), PrivilegedBits::NONE);
        }

        runner.stop().await?;
        coord.stop().await;
        pool.close().await;
        drop((pressure, rx));
        Ok(())
    }
}
