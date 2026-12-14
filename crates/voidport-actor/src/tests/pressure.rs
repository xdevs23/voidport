// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use rustix::process::{Resource, getrlimit};
use tokio::time::timeout;

use crate::{
    ManualPressure, MemoryCoordinator, PressureClosed, PressureLevel, PressureSource,
    PsiPressureSource, raise_nofile_to_os_maximum, try_box_slice, try_clone_slice, try_push_vec,
    try_reserve_deque, try_reserve_map, try_reserve_vec, try_vec_with_capacity,
};

#[test]
fn pressure_rank_ordering_and_manual_pressure_result() {
    assert_eq!(PressureLevel::Normal.rank(), 0);
    assert_eq!(PressureLevel::Elevated.rank(), 1);
    assert_eq!(PressureLevel::Critical.rank(), 2);
    assert!(PressureLevel::Normal < PressureLevel::Elevated);
    assert!(PressureLevel::Elevated < PressureLevel::Critical);

    let (tx, rx) = ManualPressure::new();
    assert_eq!(tx.set(PressureLevel::Elevated), Ok(()));
    drop(rx);
    assert_eq!(tx.set(PressureLevel::Normal), Err(PressureClosed));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn psi_trigger_arms_on_linux_and_disables_when_missing() {
    let mut missing = PsiPressureSource::new(PathBuf::from(
        "/proc/pressure/nonexistent_voidport_psi_file",
    ));
    assert_eq!(missing.next_pressure().await, None);

    if PathBuf::from("/proc/pressure/memory").exists() {
        let armed = PsiPressureSource::open("/proc/pressure/memory");
        assert!(armed.is_ok());
    }
}

#[test]
fn raise_nofile_to_os_maximum_reports_real_limits() -> io::Result<()> {
    let raised = raise_nofile_to_os_maximum()?;
    let current = getrlimit(Resource::Nofile);
    assert_eq!(raised.soft, current.current);
    assert_eq!(raised.hard, current.maximum);
    if let (Some(soft), Some(hard)) = (raised.soft, raised.hard) {
        assert!(soft > 0);
        assert!(hard >= soft);
    }
    Ok(())
}

#[test]
fn fallible_allocation_helpers_handle_success_and_oom() {
    let vec_res = try_vec_with_capacity::<u64>(8);
    assert!(vec_res.is_ok());
    let Ok(mut vec) = vec_res else {
        panic!("expected small vec reservation to succeed");
    };
    assert!(try_reserve_vec(&mut vec, 16).is_ok());
    assert!(try_push_vec(&mut vec, 42).is_ok());
    assert_eq!(vec, vec![42]);

    let mut deque: VecDeque<u64> = VecDeque::new();
    assert!(try_reserve_deque(&mut deque, 8).is_ok());
    deque.push_back(9);
    assert_eq!(deque.len(), 1);

    let mut map: HashMap<u64, u64> = HashMap::new();
    assert!(try_reserve_map(&mut map, 8).is_ok());
    assert_eq!(map.insert(1, 2), None);
    assert_eq!(map.get(&1), Some(&2));

    let boxed = try_box_slice(4, 7u8);
    assert!(boxed.is_ok());
    if let Ok(slice) = boxed {
        assert_eq!(&*slice, &[7, 7, 7, 7]);
    }
    let cloned = try_clone_slice(&[1u32, 2, 3]);
    assert!(cloned.is_ok());
    if let Ok(slice) = cloned {
        assert_eq!(&*slice, &[1, 2, 3]);
    }

    let huge = usize::MAX / 2;
    assert!(try_vec_with_capacity::<u64>(huge).is_err());
    assert!(try_reserve_vec(&mut vec, huge).is_err());
    assert!(try_reserve_deque(&mut deque, huge).is_err());
    assert!(try_reserve_map(&mut map, huge).is_err());
    assert!(try_box_slice::<u64>(huge, 0).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeat_elevated_pressure_does_not_spam_reclaim_gen() {
    let (pressure_tx, pressure_rx) = ManualPressure::new();
    let (memory, coord) = MemoryCoordinator::start(pressure_rx);
    let mut reclaim = memory.subscribe_reclaim();

    assert_eq!(pressure_tx.set(PressureLevel::Elevated), Ok(()));
    assert_eq!(reclaim.next_reclaim().await, Some(PressureLevel::Elevated));

    assert_eq!(pressure_tx.set(PressureLevel::Elevated), Ok(()));
    tokio::task::yield_now().await;
    {
        let mut next = std::pin::pin!(reclaim.next_reclaim());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(next.as_mut().poll(&mut cx), Poll::Pending));
    }

    assert_eq!(pressure_tx.set(PressureLevel::Critical), Ok(()));
    assert_eq!(reclaim.next_reclaim().await, Some(PressureLevel::Critical));

    assert_eq!(pressure_tx.set(PressureLevel::Critical), Ok(()));
    assert_eq!(reclaim.next_reclaim().await, Some(PressureLevel::Critical));

    assert_eq!(pressure_tx.set(PressureLevel::Normal), Ok(()));
    assert!(
        timeout(Duration::from_secs(5), async {
            while memory.pressure() != PressureLevel::Normal {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok()
    );

    assert_eq!(pressure_tx.set(PressureLevel::Elevated), Ok(()));
    assert_eq!(reclaim.next_reclaim().await, Some(PressureLevel::Elevated));

    coord.stop().await;
}
