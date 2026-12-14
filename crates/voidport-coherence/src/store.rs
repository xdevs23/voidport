// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::Hash;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

use tokio::sync::Notify;
use voidport_actor::{
    IoPool, OomError, WeakActorHandle, try_push_vec, try_reserve_map, try_reserve_vec,
    try_vec_with_capacity,
};
use voidport_host::HostIdentity;

use crate::msg::{CoherenceMsg, Key, send_to};
use crate::types::SessionId;

#[inline]
pub(crate) fn ignore_bool(_: bool) {}

pub(crate) fn put_map<K: Eq + Hash, V>(m: &mut HashMap<K, V>, k: K, v: V) {
    drop(m.insert(k, v));
}

pub(crate) fn del_map<K: Eq + Hash, V>(m: &mut HashMap<K, V>, k: &K) {
    drop(m.remove(k));
}

pub(crate) fn put_btree<K: Ord, V>(m: &mut BTreeMap<K, V>, k: K, v: V) {
    drop(m.insert(k, v));
}

pub(crate) fn del_btree<K: Ord, V>(m: &mut BTreeMap<K, V>, k: &K) {
    drop(m.remove(k));
}

pub(crate) fn put_set<T: Eq + Hash>(s: &mut HashSet<T>, v: T) {
    ignore_bool(s.insert(v));
}

pub(crate) fn del_set<T: Eq + Hash>(s: &mut HashSet<T>, v: &T) {
    ignore_bool(s.remove(v));
}

pub(crate) fn try_reserve_set<T: Eq + Hash>(
    set: &mut HashSet<T>,
    additional: usize,
) -> Result<(), OomError> {
    set.try_reserve(additional)
        .map_err(|_| OomError::with_size(additional.saturating_mul(std::mem::size_of::<T>())))
}

pub(crate) fn shrink_map_if_sparse<K: Eq + Hash, V>(map: &mut HashMap<K, V>) {
    let cap = map.capacity();
    if cap > 0 && map.len().saturating_mul(4) <= cap {
        map.shrink_to_fit();
    }
}

pub(crate) fn shrink_set_if_sparse<T: Eq + Hash>(set: &mut HashSet<T>) {
    let cap = set.capacity();
    if cap > 0 && set.len().saturating_mul(4) <= cap {
        set.shrink_to_fit();
    }
}

pub(crate) fn shrink_vec_if_sparse<T>(vec: &mut Vec<T>) {
    let cap = vec.capacity();
    if cap > 0 && vec.len().saturating_mul(4) <= cap {
        vec.shrink_to_fit();
    }
}

pub(crate) fn push_map_vec<K: Copy + Eq + Hash, V>(
    m: &mut HashMap<K, Vec<V>>,
    k: K,
    v: V,
) -> Result<(), OomError> {
    if !m.contains_key(&k) {
        try_reserve_map(m, 1)?;
        put_map(m, k, Vec::new());
    }
    if let Some(list) = m.get_mut(&k) {
        try_push_vec(list, v)?;
    }
    Ok(())
}

#[derive(Default)]
struct SessionList(Vec<SessionId>);

#[derive(Default)]
enum SessionSetInner {
    #[default]
    Empty,
    One(SessionId),
    Many(Box<SessionList>),
}

#[derive(Default)]
pub(crate) struct SessionSet(SessionSetInner);

impl SessionSet {
    pub(crate) const fn one(s: SessionId) -> Self {
        Self(SessionSetInner::One(s))
    }

    pub(crate) fn as_slice(&self) -> &[SessionId] {
        match &self.0 {
            SessionSetInner::Empty => &[],
            SessionSetInner::One(s) => std::slice::from_ref(s),
            SessionSetInner::Many(list) => list.0.as_slice(),
        }
    }

    pub(crate) const fn is_empty(&self) -> bool {
        matches!(self.0, SessionSetInner::Empty)
    }

    pub(crate) fn insert(&mut self, s: SessionId) -> Result<(), OomError> {
        match &mut self.0 {
            SessionSetInner::Empty => self.0 = SessionSetInner::One(s),
            SessionSetInner::One(existing) => {
                if *existing != s {
                    let mut list = try_vec_with_capacity(2)?;
                    list.push(*existing);
                    list.push(s);
                    self.0 = SessionSetInner::Many(Box::new(SessionList(list)));
                }
            }
            SessionSetInner::Many(list) => {
                if !list.0.contains(&s) {
                    try_push_vec(&mut list.0, s)?;
                }
            }
        }
        Ok(())
    }

    pub(crate) fn remove(&mut self, s: SessionId) {
        match &mut self.0 {
            SessionSetInner::Empty => {}
            SessionSetInner::One(existing) => {
                if *existing == s {
                    self.0 = SessionSetInner::Empty;
                }
            }
            SessionSetInner::Many(list) => {
                if let Some(pos) = list.0.iter().position(|&item| item == s) {
                    let removed = list.0.swap_remove(pos);
                    debug_assert_eq!(removed, s);
                }
                match list.0.as_slice() {
                    [] => self.0 = SessionSetInner::Empty,
                    &[only] => self.0 = SessionSetInner::One(only),
                    _ => {}
                }
            }
        }
    }

    pub(crate) fn next_after(&self, after: Option<SessionId>) -> Option<SessionId> {
        self.as_slice()
            .iter()
            .copied()
            .filter(|&s| after.is_none_or(|prev| s > prev))
            .min()
    }

    pub(crate) fn shrink_if_sparse(&mut self) {
        if let SessionSetInner::Many(list) = &mut self.0 {
            shrink_vec_if_sparse(&mut list.0);
        }
    }
}

pub(crate) fn insert_session_map<K: Copy + Eq + Hash>(
    m: &mut HashMap<K, SessionSet>,
    k: K,
    s: SessionId,
) -> Result<(), OomError> {
    if let Some(sessions) = m.get_mut(&k) {
        sessions.insert(s)?;
    } else {
        try_reserve_map(m, 1)?;
        put_map(m, k, SessionSet::one(s));
    }
    Ok(())
}

pub(crate) fn remove_session_map<K: Eq + Hash>(
    m: &mut HashMap<K, SessionSet>,
    k: &K,
    s: SessionId,
) {
    if let Some(sessions) = m.get_mut(k) {
        sessions.remove(s);
        if sessions.is_empty() {
            del_map(m, k);
        }
    }
}

#[derive(Default)]
pub(crate) struct IdentityStore<T> {
    pub(crate) entries: HashMap<Key, T>,
    pub(crate) by_identity: HashMap<HostIdentity, SessionSet>,
    pub(crate) by_session: HashMap<SessionId, HashSet<HostIdentity>>,
    seq: u64,
}

impl<T> IdentityStore<T> {
    pub(crate) fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    pub(crate) fn get(&self, k: Key) -> Option<&T> {
        self.entries.get(&k)
    }

    pub(crate) fn get_mut(&mut self, k: Key) -> Option<&mut T> {
        self.entries.get_mut(&k)
    }

    pub(crate) fn get_or_insert_with(
        &mut self,
        k: Key,
        build: impl FnOnce() -> T,
    ) -> Result<&mut T, OomError> {
        if !self.entries.contains_key(&k) {
            try_reserve_map(&mut self.entries, 1)?;
            let new_session_set = if let Some(set) = self.by_session.get_mut(&k.0) {
                try_reserve_set(set, 1)?;
                None
            } else {
                try_reserve_map(&mut self.by_session, 1)?;
                let mut set = HashSet::new();
                try_reserve_set(&mut set, 1)?;
                Some(set)
            };
            insert_session_map(&mut self.by_identity, k.1, k.0)?;
            if let Some(mut set) = new_session_set {
                put_set(&mut set, k.1);
                put_map(&mut self.by_session, k.0, set);
            } else if let Some(set) = self.by_session.get_mut(&k.0) {
                put_set(set, k.1);
            }
            put_map(&mut self.entries, k, build());
        }
        self.entries.get_mut(&k).ok_or_else(OomError::new)
    }

    pub(crate) fn sessions_slice(&self, id: HostIdentity) -> &[SessionId] {
        self.by_identity.get(&id).map_or(&[], SessionSet::as_slice)
    }

    pub(crate) fn siblings(&self, id: HostIdentity, except: SessionId) -> Vec<SessionId> {
        self.sessions_slice(id)
            .iter()
            .copied()
            .filter(|&sid| sid != except)
            .collect()
    }

    pub(crate) fn sessions_on(&self, id: HostIdentity) -> Vec<SessionId> {
        self.sessions_slice(id).to_vec()
    }

    pub(crate) fn identities_of(&self, s: SessionId) -> Vec<HostIdentity> {
        self.by_session
            .get(&s)
            .map(|ids| ids.iter().copied().collect())
            .unwrap_or_default()
    }

    pub(crate) fn for_each_mut(&mut self, mut f: impl FnMut(Key, &mut T)) {
        for (&k, v) in &mut self.entries {
            f(k, v);
        }
    }

    pub(crate) fn all_keys(&self) -> Result<Vec<Key>, OomError> {
        let mut out = Vec::new();
        try_reserve_vec(&mut out, self.entries.len())?;
        out.extend(self.entries.keys().copied());
        Ok(out)
    }

    pub(crate) fn prune_if(&mut self, k: Key, pred: impl FnOnce(&T) -> bool) {
        if self.entries.get(&k).is_some_and(pred) {
            del_map(&mut self.entries, &k);
            remove_session_map(&mut self.by_identity, &k.1, k.0);
            if let Some(ids) = self.by_session.get_mut(&k.0) {
                del_set(ids, &k.1);
                if ids.is_empty() {
                    del_map(&mut self.by_session, &k.0);
                }
            }
        }
    }

    pub(crate) fn shrink_if_sparse(&mut self) {
        shrink_map_if_sparse(&mut self.entries);
        let id_cap = self.by_identity.capacity();
        if id_cap > 0 && self.by_identity.len().saturating_mul(4) <= id_cap {
            self.by_identity.retain(|_, sessions| {
                sessions.shrink_if_sparse();
                !sessions.is_empty()
            });
            self.by_identity.shrink_to_fit();
        }
        self.by_session.retain(|_, ids| {
            if ids.is_empty() {
                false
            } else {
                shrink_set_if_sparse(ids);
                true
            }
        });
        shrink_map_if_sparse(&mut self.by_session);
    }
}

const NOTIFY_NONE: u8 = 0;
const NOTIFY_GIVE_WAY: u8 = 1;
const NOTIFY_WAKE_ONLY: u8 = 2;

fn close_msg(mode: u8, key: Key) -> CoherenceMsg {
    if mode == NOTIFY_GIVE_WAY {
        CoherenceMsg::GiveWayClosed(key)
    } else {
        CoherenceMsg::DeferredFdClosed(key.1)
    }
}

static NEXT_DEFERRED_FD_ID: AtomicU64 = AtomicU64::new(1);

pub(crate) struct DeferredFd {
    id: u64,
    fd: Option<OwnedFd>,
    direct: AtomicBool,
    pool: IoPool,
    hook: Option<(WeakActorHandle<CoherenceMsg>, Key)>,
    notify_on_close: AtomicU8,
    fd_released: Option<Arc<Notify>>,
}

pub(crate) type SharedFd = Arc<DeferredFd>;

impl DeferredFd {
    pub(crate) fn new(
        fd: OwnedFd,
        direct: bool,
        pool: IoPool,
        hook: Option<(WeakActorHandle<CoherenceMsg>, Key)>,
        fd_released: Option<Arc<Notify>>,
    ) -> SharedFd {
        Arc::new(Self {
            id: NEXT_DEFERRED_FD_ID.fetch_add(1, Ordering::Relaxed),
            fd: Some(fd),
            direct: AtomicBool::new(direct),
            pool,
            hook,
            notify_on_close: AtomicU8::new(NOTIFY_NONE),
            fd_released,
        })
    }

    pub(crate) const fn id(&self) -> u64 {
        self.id
    }

    pub(crate) fn is_direct(&self) -> bool {
        self.direct.load(Ordering::Acquire)
    }

    pub(crate) fn set_direct(&self, direct: bool) {
        self.direct.store(direct, Ordering::Release);
    }

    pub(crate) fn arm_give_way(&self) {
        self.notify_on_close
            .store(NOTIFY_GIVE_WAY, Ordering::Release);
    }

    pub(crate) fn disarm_wake_only(&self) {
        ignore_bool(
            self.notify_on_close
                .compare_exchange(
                    NOTIFY_WAKE_ONLY,
                    NOTIFY_NONE,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok(),
        );
    }

    pub(crate) fn as_raw_fd(&self) -> RawFd {
        self.fd.as_ref().map_or(-1, AsRawFd::as_raw_fd)
    }

    pub(crate) fn borrow(&self) -> Option<BorrowedFd<'_>> {
        self.fd.as_ref().map(AsFd::as_fd)
    }

    pub(crate) fn close_now(fd: SharedFd) -> bool {
        match Arc::try_unwrap(fd) {
            Ok(mut inner) => {
                let mode = inner.notify_on_close.swap(NOTIFY_NONE, Ordering::AcqRel);
                let hook = (mode != NOTIFY_NONE).then(|| inner.hook.take()).flatten();
                let closed = inner.fd.take().is_some();
                if closed && let Some(released) = inner.fd_released.as_ref() {
                    released.notify_waiters();
                }
                if let Some((actor, key)) = hook {
                    send_to(&actor, close_msg(mode, key));
                }
                closed
            }
            Err(shared) => {
                if shared
                    .notify_on_close
                    .compare_exchange(
                        NOTIFY_GIVE_WAY,
                        NOTIFY_WAKE_ONLY,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                    && let Some((actor, key)) = shared.hook.as_ref()
                {
                    send_to(actor, CoherenceMsg::GiveWayClosed(*key));
                }
                false
            }
        }
    }
}

impl Drop for DeferredFd {
    fn drop(&mut self) {
        let Some(owned) = self.fd.take() else { return };
        let mode = self.notify_on_close.load(Ordering::Acquire);
        let fd_released = self.fd_released.take();
        if mode != NOTIFY_NONE
            && let Some((actor, key)) = self.hook.take()
        {
            let weak = actor.clone();
            let notify_on_err = fd_released.clone();
            if let Err(err) = self.pool.submit_detached(move || {
                drop(owned);
                if let Some(released) = fd_released {
                    released.notify_waiters();
                }
                send_to(&weak, close_msg(mode, key));
            }) {
                tracing::debug!(error = %err, "io_pool closed during deferred give_way close");
                if let Some(released) = notify_on_err {
                    released.notify_waiters();
                }
                send_to(&actor, close_msg(mode, key));
            }
            return;
        }
        match fd_released {
            Some(released) => self.pool.defer_close_notify(owned, &released),
            None => self.pool.defer_close(owned),
        }
    }
}
