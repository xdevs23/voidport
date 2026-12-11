// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;

use tokio::sync::watch;
use voidport_actor::{Actor, ActorContext, Control, PressureLevel};
use voidport_control::NamespaceName;
use voidport_host::MetadataError;

use super::{DeferredOp, MetadataMsg, PrivilegedMap, RemoteMetadata, SubscribeReply};
use crate::data::{ResultTraceExt as _, del_map, put_map, shrink_map_if_sparse};

enum RemoteSlotState {
    Subscribing(Vec<SubscribeReply>),
    Ready,
}

struct RemoteSlot {
    generation: u64,
    state: RemoteSlotState,
    published: watch::Sender<Arc<PrivilegedMap>>,
    last_version: u64,
}

impl RemoteSlot {
    fn subscribing(generation: u64, waiter: SubscribeReply) -> Self {
        Self {
            generation,
            state: RemoteSlotState::Subscribing(vec![waiter]),
            published: watch::channel(Arc::new(HashMap::new())).0,
            last_version: 0,
        }
    }

    fn fail_waiters(&mut self) {
        if let RemoteSlotState::Subscribing(waiters) = &mut self.state {
            for waiter in waiters.drain(..) {
                waiter.send(Err(MetadataError::Retired));
            }
        }
    }
}

pub(super) struct RemoteMetadataActor {
    remote: Arc<dyn RemoteMetadata>,
    slots: HashMap<NamespaceName, RemoteSlot>,
    next_gen: u64,
}

impl RemoteMetadataActor {
    pub(super) fn new(remote: Arc<dyn RemoteMetadata>) -> Self {
        Self {
            remote,
            slots: HashMap::new(),
            next_gen: 0,
        }
    }

    fn alloc_gen(&mut self) -> u64 {
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        self.next_gen
    }

    fn handle_ensure(
        &mut self,
        name: NamespaceName,
        reply: SubscribeReply,
        ctx: &mut ActorContext<MetadataMsg>,
    ) {
        if let Some(slot) = self.slots.get_mut(&name) {
            match &mut slot.state {
                RemoteSlotState::Subscribing(waiters) => waiters.push(reply),
                RemoteSlotState::Ready => reply.send(Ok(slot.published.subscribe())),
            }
            return;
        }
        let generation = self.alloc_gen();
        put_map(
            &mut self.slots,
            name.clone(),
            RemoteSlot::subscribing(generation, reply),
        );
        let (remote, req_name, weak) = (Arc::clone(&self.remote), name.clone(), ctx.weak_self());
        ctx.spawn(async move {
            let outcome = remote.subscribe_namespace(req_name).await;
            if let Some(actor) = weak.upgrade() {
                actor
                    .send(MetadataMsg::RemoteSubscribed(name, generation, outcome))
                    .or_trace("RemoteSubscribed");
            }
        });
    }

    fn handle_subscribed(
        &mut self,
        name: &NamespaceName,
        generation: u64,
        outcome: Result<(u64, PrivilegedMap), MetadataError>,
    ) {
        let Some(slot) = self
            .slots
            .get_mut(name)
            .filter(|s| s.generation == generation)
        else {
            return;
        };
        let waiters = match &mut slot.state {
            RemoteSlotState::Subscribing(w) => std::mem::take(w),
            RemoteSlotState::Ready => Vec::new(),
        };
        match outcome {
            Ok((version, map)) => {
                slot.state = RemoteSlotState::Ready;
                if version >= slot.last_version {
                    slot.last_version = version;
                    drop(slot.published.send_replace(Arc::new(map)));
                }
                for waiter in waiters {
                    waiter.send(Ok(slot.published.subscribe()));
                }
            }
            Err(err) => {
                let mut first_err = Some(err);
                for waiter in waiters {
                    waiter.send(Err(first_err.take().unwrap_or(MetadataError::Retired)));
                }
                del_map(&mut self.slots, name);
            }
        }
    }

    fn handle_push_update(&mut self, name: &NamespaceName, version: u64, map: PrivilegedMap) {
        if let Some(slot) = self.slots.get_mut(name)
            && version >= slot.last_version
        {
            slot.last_version = version;
            drop(slot.published.send_replace(Arc::new(map)));
        }
    }

    fn handle_remove(&mut self, name: &NamespaceName) {
        if let Some(mut slot) = self.slots.remove(name) {
            slot.fail_waiters();
        }
    }

    fn handle_op(&self, name: NamespaceName, op: DeferredOp, ctx: &mut ActorContext<MetadataMsg>) {
        if !self.slots.contains_key(&name) {
            op.fail_retired();
            return;
        }
        match op {
            DeferredOp::Set(identity, locators, bits, reply) => {
                let remote = Arc::clone(&self.remote);
                ctx.spawn(async move {
                    let res = remote.set_privileged(name, identity, locators, bits).await;
                    reply.send(res);
                });
            }
            DeferredOp::Strip(identity, locators, reason, guest_mode, reply) => {
                let remote = Arc::clone(&self.remote);
                ctx.spawn(async move {
                    let res = remote
                        .strip_privileged(name, identity, locators, reason, guest_mode)
                        .await;
                    reply.send(res);
                });
            }
            DeferredOp::Relocate(moves) => self.remote.relocate_privileged(name, moves),
        }
    }
}

impl Actor for RemoteMetadataActor {
    type Message = MetadataMsg;

    fn handle(
        &mut self,
        msg: Self::Message,
        ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = Control<Self::Message>> + Send {
        match msg {
            MetadataMsg::EnsureNamespace(name, reply) => self.handle_ensure(name, reply, ctx),
            MetadataMsg::EnsureNamespaceVersioned(_, reply) => {
                reply.send(Err(MetadataError::Retired));
            }
            MetadataMsg::RemoteSubscribed(name, generation, outcome) => {
                self.handle_subscribed(&name, generation, outcome);
            }
            MetadataMsg::PushUpdate(name, version, map) => {
                self.handle_push_update(&name, version, map);
            }
            MetadataMsg::RemoveNamespace(name, reply) => {
                self.handle_remove(&name);
                if let Some(reply) = reply {
                    reply.send(());
                }
            }
            MetadataMsg::Op(name, op) => self.handle_op(name, op, ctx),
            MetadataMsg::FlushAll(reply) => reply.send(()),
            MetadataMsg::NamespaceOpened(..)
            | MetadataMsg::AttachObserver(_)
            | MetadataMsg::FlushOne(_)
            | MetadataMsg::FlushFinished(..) => {}
        }
        std::future::ready(Control::Continue)
    }

    fn on_reclaim(
        &mut self,
        level: PressureLevel,
        _ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = bool> + Send {
        if level > PressureLevel::Normal {
            shrink_map_if_sparse(&mut self.slots);
        }
        std::future::ready(false)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::sync::{mpsc, oneshot};
    use voidport_actor::{IoPool, ManualPressure, MemoryCoordinator};
    use voidport_host::{
        FileKind, HostIdentity, HostLocator, NodeIdentity, PrivilegedBits, RecordHome, RecordMove,
        StripReason,
    };
    use voidport_test_host::TempDir;

    use super::*;
    use crate::data::metadata::{MetadataFuture, MetadataHandle, MetadataObserver};

    struct PrimaryBridge {
        primary: MetadataHandle,
        relocate_tx: mpsc::UnboundedSender<(NamespaceName, Vec<RecordMove>)>,
    }

    impl RemoteMetadata for PrimaryBridge {
        fn subscribe_namespace(
            &self,
            name: NamespaceName,
        ) -> MetadataFuture<'_, Result<(u64, PrivilegedMap), MetadataError>> {
            Box::pin(async move {
                let (version, map) = self.primary.subscribe_namespace_versioned(name).await?;
                Ok((version, (*map).clone()))
            })
        }

        fn set_privileged(
            &self,
            name: NamespaceName,
            identity: NodeIdentity,
            locators: Vec<HostLocator>,
            bits: PrivilegedBits,
        ) -> MetadataFuture<'_, Result<bool, MetadataError>> {
            Box::pin(async move {
                self.primary
                    .set_privileged(name, identity, locators, bits)
                    .await
            })
        }

        fn strip_privileged(
            &self,
            name: NamespaceName,
            identity: NodeIdentity,
            locators: Vec<HostLocator>,
            reason: StripReason,
            guest_mode: u32,
        ) -> MetadataFuture<'_, Result<bool, MetadataError>> {
            Box::pin(async move {
                self.primary
                    .strip_privileged(name, identity, locators, reason, guest_mode)
                    .await
            })
        }

        fn relocate_privileged(&self, name: NamespaceName, moves: Vec<RecordMove>) {
            self.primary.relocate(name.clone(), moves.clone());
            self.relocate_tx
                .send((name, moves))
                .or_trace("test relocate receiver dropped");
        }
    }

    struct ForwardObserver {
        worker: MetadataHandle,
    }

    impl MetadataObserver for ForwardObserver {
        fn on_privileged_updated(
            &self,
            name: NamespaceName,
            version: u64,
            map: Arc<PrivilegedMap>,
        ) {
            self.worker.push_update(name, version, (*map).clone());
        }
    }

    struct GatedSubscribeRemote {
        calls: AtomicUsize,
        gate_tx: mpsc::UnboundedSender<oneshot::Sender<(u64, PrivilegedMap)>>,
    }

    impl RemoteMetadata for GatedSubscribeRemote {
        fn subscribe_namespace(
            &self,
            _name: NamespaceName,
        ) -> MetadataFuture<'_, Result<(u64, PrivilegedMap), MetadataError>> {
            Box::pin(async move {
                assert!(self.calls.fetch_add(1, Ordering::SeqCst) < usize::MAX);
                let (tx, rx) = oneshot::channel();
                self.gate_tx.send(tx).map_err(|_| MetadataError::Retired)?;
                rx.await.map_err(|_| MetadataError::Retired)
            })
        }

        fn set_privileged(
            &self,
            _name: NamespaceName,
            _identity: NodeIdentity,
            _locators: Vec<HostLocator>,
            _bits: PrivilegedBits,
        ) -> MetadataFuture<'_, Result<bool, MetadataError>> {
            Box::pin(std::future::ready(Ok(false)))
        }

        fn strip_privileged(
            &self,
            _name: NamespaceName,
            _identity: NodeIdentity,
            _locators: Vec<HostLocator>,
            _reason: StripReason,
            _guest_mode: u32,
        ) -> MetadataFuture<'_, Result<bool, MetadataError>> {
            Box::pin(std::future::ready(Ok(false)))
        }

        fn relocate_privileged(&self, _name: NamespaceName, _moves: Vec<RecordMove>) {}
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn remote_metadata_forwards_mutations_receives_updates_and_removes()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new("metadata-remote");
        let home = RecordHome::for_state_file(&dir.path().join("state.toml"))?;
        let pool = IoPool::new()?;
        let (_p1, s1) = ManualPressure::new();
        let (mem1, coord1) = MemoryCoordinator::start(s1);
        let (primary, run_primary) = MetadataHandle::spawn(home, pool.clone(), &mem1);

        let (relocate_tx, mut relocate_rx) = mpsc::unbounded_channel();
        let bridge = Arc::new(PrimaryBridge {
            primary: primary.clone(),
            relocate_tx,
        });

        let (_p2, s2) = ManualPressure::new();
        let (mem2, coord2) = MemoryCoordinator::start(s2);
        let (worker, run_worker) = MetadataHandle::spawn_remote(bridge, &mem2);

        primary.attach_observer(Arc::new(ForwardObserver {
            worker: worker.clone(),
        }));

        let ns = NamespaceName::new("alpha")?;
        let mut rx = worker.subscribe_namespace(ns.clone()).await?;
        assert!(rx.borrow().is_empty());

        let node = NodeIdentity {
            device: 7,
            inode: 42,
            kind: FileKind::Regular,
            birth: None,
        };
        let loc_a = HostLocator::from_path(PathBuf::from("/srv/a"))?;
        let loc_b = HostLocator::from_path(PathBuf::from("/srv/b"))?;
        let bits = PrivilegedBits::new(true, true);

        assert!(
            worker
                .set_privileged(ns.clone(), node, vec![loc_a.clone()], bits)
                .await?
        );
        rx.changed().await?;
        assert_eq!(rx.borrow().get(&node).copied(), Some(bits));

        assert!(
            worker
                .strip_privileged(
                    ns.clone(),
                    node,
                    vec![loc_a.clone()],
                    StripReason::Write,
                    0o755,
                )
                .await?
        );
        rx.changed().await?;
        assert!(rx.borrow().get(&node).is_none());

        let mv = RecordMove {
            entry: HostIdentity {
                device: 7,
                inode: 42,
                kind: FileKind::Regular,
            },
            from: Some(loc_a.clone()),
            to: loc_b,
        };
        worker.relocate(ns.clone(), vec![mv.clone()]);
        let (got_ns, got_moves) = relocate_rx.recv().await.ok_or("relocate channel closed")?;
        assert_eq!(got_ns, ns);
        assert_eq!(got_moves, vec![mv]);

        worker.flush_all().await;

        worker.remove_namespace(ns.clone());
        let err = worker
            .set_privileged(ns.clone(), node, vec![loc_a], bits)
            .await
            .err()
            .ok_or("expected retired after remove_namespace")?;
        assert!(matches!(err, MetadataError::Retired));
        worker.push_update(ns, 99, HashMap::new());

        primary.flush_all().await;
        run_worker.stop().await?;
        run_primary.stop().await?;
        coord2.stop().await;
        coord1.stop().await;
        pool.close().await;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn push_update_during_subscribe_and_older_versions_are_rejected()
    -> Result<(), Box<dyn std::error::Error>> {
        let (gate_tx, mut gate_rx) = mpsc::unbounded_channel();
        let remote = Arc::new(GatedSubscribeRemote {
            calls: AtomicUsize::new(0),
            gate_tx,
        });
        let (_p, s) = ManualPressure::new();
        let (mem, coord) = MemoryCoordinator::start(s);
        let (worker, runner) =
            MetadataHandle::spawn_remote(Arc::clone(&remote) as Arc<dyn RemoteMetadata>, &mem);

        let ns = NamespaceName::new("beta")?;
        let sub_task = tokio::spawn({
            let w = worker.clone();
            let ns = ns.clone();
            async move { w.subscribe_namespace(ns).await }
        });

        let reply_tx = gate_rx.recv().await.ok_or("subscribe gate closed")?;

        let node = NodeIdentity {
            device: 9,
            inode: 99,
            kind: FileKind::Regular,
            birth: None,
        };
        let pushed_bits = PrivilegedBits::new(true, false);
        let mut pushed = HashMap::new();
        put_map(&mut pushed, node, pushed_bits);
        worker.push_update(ns.clone(), 5, pushed);

        reply_tx
            .send((2, HashMap::new()))
            .map_err(|_| "subscribe reply receiver dropped")?;

        let rx = sub_task.await??;
        assert_eq!(rx.borrow().get(&node).copied(), Some(pushed_bits));
        assert_eq!(remote.calls.load(Ordering::SeqCst), 1);

        worker.push_update(ns.clone(), 4, HashMap::new());
        worker.flush_all().await;
        assert_eq!(rx.borrow().get(&node).copied(), Some(pushed_bits));

        let newer_bits = PrivilegedBits::new(false, true);
        let mut newer = HashMap::new();
        put_map(&mut newer, node, newer_bits);
        worker.push_update(ns, 6, newer);
        worker.flush_all().await;
        assert_eq!(rx.borrow().get(&node).copied(), Some(newer_bits));

        runner.stop().await?;
        coord.stop().await;
        Ok(())
    }
}
