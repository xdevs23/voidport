// SPDX-License-Identifier: AGPL-3.0-only

use std::time::Duration;

use tokio::time::timeout;

use crate::{
    HealthSnapshot, HostHealthHandle, HostHealthMonitor, ManualHealth, ManualPressure,
    MemoryCoordinator, PressureLevel,
};

const fn base_snapshot(online_cpus: usize) -> HealthSnapshot {
    HealthSnapshot {
        online_cpus,
        cpu_pressure: PressureLevel::Normal,
        memory_pressure: PressureLevel::Normal,
        io_pressure: PressureLevel::Normal,
        runnable_tasks: Some(1),
        system_threads: Some(100),
        process_threads: Some(4),
        task_headroom: Some(1000),
    }
}

#[test]
fn health_snapshot_scaling_decisions_follow_host_signals() {
    let healthy = base_snapshot(4);
    assert!(!healthy.scheduler_saturated());
    assert!(!healthy.is_pressured());
    assert!(healthy.may_grow_threads(0));
    assert!(healthy.may_grow_threads(3));
    assert!(healthy.may_grow_threads(4));
    assert!(healthy.may_grow_threads(999));
    assert!(!healthy.may_grow_threads(1000));
    assert_eq!(healthy.target_idle_threads(12), 12);
    assert_eq!(healthy.io_wq_max_workers(), [4, 4]);
    assert!(healthy.may_spawn_worker_process(0));
    assert!(healthy.may_spawn_worker_process(3));
    assert!(!healthy.may_spawn_worker_process(4));

    let busy_but_unsaturated = HealthSnapshot {
        runnable_tasks: Some(5),
        ..healthy
    };
    assert!(!busy_but_unsaturated.scheduler_saturated());
    assert!(!busy_but_unsaturated.is_pressured());
    assert!(busy_but_unsaturated.may_spawn_worker_process(0));
    assert!(
        !HealthSnapshot {
            runnable_tasks: Some(8),
            ..healthy
        }
        .scheduler_saturated()
    );

    let single_cpu = base_snapshot(1);
    assert!(
        !HealthSnapshot {
            runnable_tasks: Some(2),
            ..single_cpu
        }
        .scheduler_saturated()
    );
    assert!(
        HealthSnapshot {
            runnable_tasks: Some(3),
            ..single_cpu
        }
        .scheduler_saturated()
    );

    let saturated = HealthSnapshot {
        runnable_tasks: Some(9),
        ..healthy
    };
    assert!(saturated.scheduler_saturated());
    assert!(saturated.is_pressured());
    assert!(saturated.may_grow_threads(3));
    assert!(!saturated.may_grow_threads(4));
    assert_eq!(saturated.target_idle_threads(10), 4);
    assert_eq!(saturated.io_wq_max_workers(), [2, 2]);
    assert!(!saturated.may_spawn_worker_process(0));

    let io_elevated = HealthSnapshot {
        io_pressure: PressureLevel::Elevated,
        ..healthy
    };
    assert!(!io_elevated.is_pressured());
    assert!(io_elevated.may_grow_threads(8));

    let io_critical = HealthSnapshot {
        io_pressure: PressureLevel::Critical,
        ..healthy
    };
    assert!(io_critical.is_pressured());
    assert!(io_critical.may_grow_threads(3));
    assert!(!io_critical.may_grow_threads(4));
    assert_eq!(io_critical.target_idle_threads(10), 4);
    assert_eq!(io_critical.io_wq_max_workers(), [2, 2]);

    let mem_critical = HealthSnapshot {
        memory_pressure: PressureLevel::Critical,
        ..healthy
    };
    assert!(mem_critical.is_pressured());
    assert!(mem_critical.may_grow_threads(0));
    assert!(!mem_critical.may_grow_threads(1));
    assert!(!mem_critical.may_grow_threads(2));
    assert!(!mem_critical.may_grow_threads(4));
    assert_eq!(mem_critical.target_idle_threads(10), 1);
    assert_eq!(mem_critical.io_wq_max_workers(), [1, 1]);
    assert!(!mem_critical.may_spawn_worker_process(0));

    let cpu_critical = HealthSnapshot {
        cpu_pressure: PressureLevel::Critical,
        ..healthy
    };
    assert!(cpu_critical.scheduler_saturated());
    assert!(cpu_critical.may_grow_threads(0));
    assert!(!cpu_critical.may_grow_threads(1));
    assert!(!cpu_critical.may_grow_threads(2));
    assert_eq!(cpu_critical.target_idle_threads(10), 1);
    assert_eq!(cpu_critical.io_wq_max_workers(), [1, 1]);
}

#[test]
fn health_snapshot_headroom_blocking_waiters_and_fd_overflow_workers() {
    let healthy = base_snapshot(4);

    let mem_critical = HealthSnapshot {
        memory_pressure: PressureLevel::Critical,
        ..healthy
    };
    assert!(mem_critical.may_grow_blocking_waiters(0));
    assert!(!mem_critical.may_grow_blocking_waiters(1));
    assert!(!mem_critical.may_spawn_fd_overflow_worker(0));

    let cpu_elevated = HealthSnapshot {
        cpu_pressure: PressureLevel::Elevated,
        ..healthy
    };
    assert!(!cpu_elevated.may_spawn_worker_process(0));
    assert!(cpu_elevated.may_spawn_fd_overflow_worker(0));

    let cpu_critical = HealthSnapshot {
        cpu_pressure: PressureLevel::Critical,
        ..healthy
    };
    assert!(cpu_critical.may_grow_blocking_waiters(0));
    assert!(cpu_critical.may_grow_blocking_waiters(4));
    assert!(cpu_critical.may_grow_blocking_waiters(999));
    assert!(!cpu_critical.may_grow_blocking_waiters(1000));
    assert!(!cpu_critical.may_spawn_fd_overflow_worker(0));

    let tight_headroom = HealthSnapshot {
        task_headroom: Some(2),
        ..healthy
    };
    assert!(tight_headroom.may_grow_threads(0));
    assert!(tight_headroom.may_grow_threads(1));
    assert!(!tight_headroom.may_grow_threads(4));
    assert!(tight_headroom.may_grow_blocking_waiters(0));
    assert!(tight_headroom.may_grow_blocking_waiters(1));
    assert!(!tight_headroom.may_grow_blocking_waiters(2));
    assert_eq!(tight_headroom.target_idle_threads(10), 2);
    assert_eq!(tight_headroom.io_wq_max_workers(), [1, 1]);
    assert!(!tight_headroom.may_spawn_worker_process(0));
    assert!(!tight_headroom.may_spawn_fd_overflow_worker(0));

    let exhausted_headroom = HealthSnapshot {
        task_headroom: Some(1),
        ..healthy
    };
    assert!(exhausted_headroom.may_grow_threads(0));
    assert!(!exhausted_headroom.may_grow_threads(1));
    assert!(exhausted_headroom.may_grow_blocking_waiters(0));
    assert!(!exhausted_headroom.may_grow_blocking_waiters(1));
    assert_eq!(exhausted_headroom.target_idle_threads(6), 1);
    assert!(!exhausted_headroom.may_spawn_worker_process(0));
    assert!(!exhausted_headroom.may_spawn_fd_overflow_worker(0));

    let tight_process_budget = HealthSnapshot {
        process_threads: Some(20),
        task_headroom: Some(40),
        ..healthy
    };
    assert!(!tight_process_budget.may_spawn_worker_process(0));
    assert!(!tight_process_budget.may_spawn_fd_overflow_worker(0));
    let comfortable_process_budget = HealthSnapshot {
        task_headroom: Some(41),
        ..tight_process_budget
    };
    assert!(comfortable_process_budget.may_spawn_worker_process(0));
    assert!(comfortable_process_budget.may_spawn_fd_overflow_worker(0));
    assert!(comfortable_process_budget.may_spawn_fd_overflow_worker(1));
    assert!(!comfortable_process_budget.may_spawn_fd_overflow_worker(2));
    assert!(
        HealthSnapshot {
            task_headroom: None,
            ..healthy
        }
        .may_spawn_fd_overflow_worker(100)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manual_health_sample_now_and_subscriptions_are_deterministic() {
    let initial = base_snapshot(4);
    let (handle, manual) = ManualHealth::new(initial);
    let mut sub = handle.subscribe();

    assert_eq!(handle.latest(), initial);
    assert_eq!(handle.sample_now(), initial);

    let updated = HealthSnapshot {
        cpu_pressure: PressureLevel::Elevated,
        task_headroom: Some(32),
        ..initial
    };
    manual.set(updated);
    assert!(sub.changed().await.is_ok());
    assert_eq!(*sub.borrow(), updated);
    assert_eq!(handle.sample_now(), updated);

    manual.update(|snap| {
        snap.memory_pressure = PressureLevel::Critical;
    });
    assert!(sub.changed().await.is_ok());
    assert_eq!(sub.borrow().memory_pressure, PressureLevel::Critical);
    assert_eq!(handle.sample_now().memory_pressure, PressureLevel::Critical);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_health_monitor_tracks_memory_pressure_and_stops_cleanly() {
    let local = HostHealthHandle::local_host().sample_now();
    assert!(local.online_cpus >= 1);
    assert!(local.process_threads.is_some_and(|threads| threads >= 1));

    let (pressure_tx, pressure_rx) = ManualPressure::new();
    let (memory, mem_coord) = MemoryCoordinator::start(pressure_rx);
    let (health, monitor) = HostHealthMonitor::start(&memory);
    let mut sub = health.subscribe();

    assert_eq!(health.latest().memory_pressure, PressureLevel::Normal);

    let wait_timeout = Duration::from_secs(5);
    assert_eq!(pressure_tx.set(PressureLevel::Elevated), Ok(()));
    assert!(
        timeout(wait_timeout, async {
            loop {
                assert!(sub.changed().await.is_ok());
                if sub.borrow().memory_pressure == PressureLevel::Elevated {
                    break;
                }
            }
        })
        .await
        .is_ok()
    );

    assert_eq!(pressure_tx.set(PressureLevel::Critical), Ok(()));
    assert!(
        timeout(wait_timeout, async {
            loop {
                assert!(sub.changed().await.is_ok());
                if sub.borrow().memory_pressure == PressureLevel::Critical {
                    break;
                }
            }
        })
        .await
        .is_ok()
    );

    assert_eq!(pressure_tx.set(PressureLevel::Normal), Ok(()));
    assert!(
        timeout(wait_timeout, async {
            loop {
                assert!(sub.changed().await.is_ok());
                if sub.borrow().memory_pressure == PressureLevel::Normal {
                    break;
                }
            }
        })
        .await
        .is_ok()
    );

    monitor.stop().await;
    mem_coord.stop().await;
}
