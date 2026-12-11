use std::collections::{HashMap, HashSet, hash_set};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use voidport_memory::{Attempt, Memory, Refused};

type Waiting = HashMap<u64, HashSet<Vec<u8>>>;

#[derive(Debug)]
pub(crate) struct RemovedNameQueue {
    waiting: Mutex<Waiting>,
    memory: Arc<Memory>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Queued {
    FirstOfDirectory,
    BehindOthers,
    AlreadyWaiting,
}

impl RemovedNameQueue {
    pub(crate) fn new(memory: Arc<Memory>) -> Self {
        Self {
            waiting: Mutex::default(),
            memory,
        }
    }

    pub(crate) fn queue(
        &self,
        parent: u64,
        name: &[u8],
        attempt: &Attempt<'_>,
    ) -> Result<Queued, Refused> {
        let mut waiting = self.lock();
        let mut first = HashSet::new();
        let queued = match waiting.get_mut(&parent) {
            Some(names) if names.contains(name) => return Ok(Queued::AlreadyWaiting),
            Some(names) => {
                attempt.reserve(names, 1)?;
                Queued::BehindOthers
            }
            None => {
                attempt.reserve(&mut *waiting, 1)?;
                attempt.reserve(&mut first, 1)?;
                Queued::FirstOfDirectory
            }
        };
        let mut copy = Vec::new();
        attempt.reserve(&mut copy, name.len())?;
        copy.extend_from_slice(name);
        let names = waiting.entry(parent).or_insert(first);
        Ok(if names.insert(copy) {
            queued
        } else {
            Queued::AlreadyWaiting
        })
    }

    pub(crate) fn task(self: &Arc<Self>, parent: u64) -> DirectoryTask {
        DirectoryTask {
            queue: Some(Arc::clone(self)),
            parent,
            taken: HashSet::new().into_iter(),
        }
    }

    fn take(&self, parent: u64) -> Option<HashSet<Vec<u8>>> {
        let mut waiting = self.lock();
        if let Some(names) = waiting.get_mut(&parent).filter(|names| !names.is_empty()) {
            return Some(std::mem::take(names));
        }
        end_directory(&mut waiting, parent);
        None
    }

    fn lock(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn end_directory(waiting: &mut Waiting, parent: u64) {
    drop(waiting.remove(&parent));
    if waiting.len().saturating_mul(4) <= waiting.capacity() {
        waiting.shrink_to(waiting.len().saturating_mul(2));
    }
}

#[derive(Debug)]
pub(crate) struct DirectoryTask {
    queue: Option<Arc<RemovedNameQueue>>,
    parent: u64,
    taken: hash_set::IntoIter<Vec<u8>>,
}

impl DirectoryTask {
    pub(crate) fn parent(&self) -> u64 {
        self.parent
    }

    pub(crate) fn next_name(&mut self) -> Option<Vec<u8>> {
        loop {
            let queue = self.queue.as_ref()?;
            queue.memory.wake();
            if let Some(name) = self.taken.next() {
                return Some(name);
            }
            if let Some(names) = queue.take(self.parent) {
                self.taken = names.into_iter();
            } else {
                self.taken = HashSet::new().into_iter();
                queue.memory.wake();
                self.queue = None;
            }
        }
    }
}

impl Drop for DirectoryTask {
    fn drop(&mut self) {
        if let Some(queue) = self.queue.take() {
            self.taken = HashSet::new().into_iter();
            end_directory(&mut queue.lock(), self.parent);
            queue.memory.wake();
        }
    }
}

#[cfg(test)]
mod tests {
    use voidport_test_alloc::Allocations;
    use voidport_test_support::until_parked;

    use super::*;
    use crate::tests::ALLOC;

    fn queue(names: &RemovedNameQueue, parent: u64, name: &[u8]) -> Queued {
        Memory::host()
            .optional(|attempt| names.queue(parent, name, attempt))
            .expect("the host gives the room")
    }

    fn removed_names() -> Arc<RemovedNameQueue> {
        Arc::new(RemovedNameQueue::new(Memory::host()))
    }

    fn every_name(task: &mut DirectoryTask) -> Vec<Vec<u8>> {
        let mut names: Vec<Vec<u8>> = std::iter::from_fn(|| task.next_name()).collect();
        names.sort();
        names
    }

    #[test]
    fn a_name_removed_again_while_it_waits_is_kept_once() {
        let names = removed_names();
        assert_eq!(queue(&names, 4, b"gone"), Queued::FirstOfDirectory);
        assert_eq!(queue(&names, 4, b"gone"), Queued::AlreadyWaiting);
        assert_eq!(queue(&names, 4, b"also"), Queued::BehindOthers);
        assert_eq!(
            queue(&names, 9, b"gone"),
            Queued::FirstOfDirectory,
            "the same name in another directory is another name"
        );
        assert_eq!(
            every_name(&mut names.task(4)),
            [b"also".to_vec(), b"gone".to_vec()]
        );
    }

    #[test]
    fn a_directory_has_one_task_dropping_its_names_until_none_waits() {
        let names = removed_names();
        assert_eq!(queue(&names, 4, b"gone"), Queued::FirstOfDirectory);
        let mut task = names.task(4);
        assert_eq!(task.next_name(), Some(b"gone".to_vec()));
        assert_eq!(
            queue(&names, 4, b"gone"),
            Queued::BehindOthers,
            "the task that handed the name out before still drops it"
        );
        assert_eq!(task.next_name(), Some(b"gone".to_vec()));
        assert_eq!(task.next_name(), None, "the task ends once none waits");
        assert_eq!(
            queue(&names, 4, b"gone"),
            Queued::FirstOfDirectory,
            "a name after the end of the task starts another"
        );
        drop(task);
        assert_eq!(
            queue(&names, 4, b"also"),
            Queued::BehindOthers,
            "an ended task leaves the names of the next one"
        );
    }

    #[test]
    fn a_task_dropped_before_its_last_name_lets_the_next_name_start_one() {
        let names = removed_names();
        assert_eq!(queue(&names, 4, b"gone"), Queued::FirstOfDirectory);
        let mut task = names.task(4);
        assert_eq!(task.next_name(), Some(b"gone".to_vec()));
        assert_eq!(queue(&names, 4, b"also"), Queued::BehindOthers);
        drop(task);
        assert_eq!(queue(&names, 4, b"also"), Queued::FirstOfDirectory);
        drop(names.task(4));
        assert_eq!(
            queue(&names, 4, b"also"),
            Queued::FirstOfDirectory,
            "a task dropped before it ran forgets its names as well"
        );
    }

    #[test]
    fn a_refused_name_leaves_its_directory_without_a_task() {
        voidport_test_host::alone(|| {
            let names = removed_names();
            let memory = Memory::host();
            let refusal = ALLOC.refusal();
            refusal.refuse(&[Allocations::tables_of::<(u64, HashSet<Vec<u8>>)>()]);
            let queued = memory.optional(|attempt| names.queue(4, b"gone", attempt));
            refusal.lift();
            assert_eq!(queued, None);
            assert_eq!(refusal.refused(), 1);
            assert_eq!(queue(&names, 4, b"gone"), Queued::FirstOfDirectory);
        });
    }

    #[test]
    fn a_task_handing_out_names_wakes_a_name_parked_for_room() {
        voidport_test_host::alone_on_a_runtime(async || {
            let memory = Memory::host();
            let names = Arc::new(RemovedNameQueue::new(Arc::clone(&memory)));
            let queued = memory.optional(|attempt| names.queue(4, b"gone", attempt));
            assert_eq!(queued, Some(Queued::FirstOfDirectory));
            let mut task = names.task(4);

            let refusal = ALLOC.refusal();
            let name_copy = refusal.layout_of(|| {
                let mut copy = Vec::<u8>::new();
                copy.try_reserve(b"also".len()).map(|()| copy)
            });
            let name_copy = name_copy.expect("a copy with room");
            refusal.refuse(&[Allocations::Exactly(name_copy)]);
            let queueing = tokio::spawn({
                let (memory, names) = (Arc::clone(&memory), Arc::clone(&names));
                async move {
                    let queue = |attempt: &Attempt<'_>| names.queue(4, b"also", attempt);
                    memory.obtain(queue).await
                }
            });
            let parked = until_parked(&memory).await;
            refusal.lift();
            assert_eq!(parked, 1);
            assert_eq!(task.next_name(), Some(b"gone".to_vec()));
            assert_eq!(task.next_name(), None, "the parked name has not come yet");
            tokio::task::yield_now().await;
            assert!(queueing.is_finished(), "the task woke the parked name");
            assert_eq!(queueing.await.expect("joined"), Queued::FirstOfDirectory);
        });
    }
}
