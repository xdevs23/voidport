//! A host that refuses the lease of an inode refuses it at every try, so the
//! cache tries it once.

use std::path::Path;
use std::time::Duration;

use voidport_memory::Memory;
use voidport_test_host::TempDir;

use super::super::*;
use super::uncached;
use crate::data::descriptor_budget::DescriptorBudget;
use crate::data::leases::LeaseThread;
use crate::data::locks::FileLocks;
use crate::data::rig::{pinned_file, pinned_path, renew_window};
use crate::data::subscribe::NotificationQueue;

#[tokio::test]
async fn a_file_whose_filesystem_has_no_leases_is_not_tried_for_one_again() {
    let thread = LeaseThread::start(DescriptorBudget::new(1), tokio::runtime::Handle::current())
        .expect("the lease thread starts");
    let recalls = Recalls::new();
    recalls.route(Some(&NotificationQueue::new()));
    renew_window(&recalls, Duration::from_secs(60)).await;
    // procfs has no leases.
    let (pinned, identity) = pinned_path(Path::new("/proc/version"));
    let cache = FileCache::new(1, identity, Coverage::HostLease, &recalls, thread.leases());
    let locks = FileLocks::new(&Memory::host());
    assert!(!cache.locked().refused);

    drop(uncached(cache.open(
        &pinned,
        OFlags::RDONLY,
        &locks,
        &mut None,
    )));
    assert!(cache.locked().refused, "the host refused the inode");
}

/// A cache that recorded the refusal opens a file whose lease the host would
/// grant without trying for one, so only a try could show the lease.
#[tokio::test]
async fn a_cache_that_recorded_a_refusal_tries_no_lease_at_the_next_open() {
    let thread = LeaseThread::start(DescriptorBudget::new(1), tokio::runtime::Handle::current())
        .expect("the lease thread starts");
    let recalls = Recalls::new();
    recalls.route(Some(&NotificationQueue::new()));
    renew_window(&recalls, Duration::from_secs(60)).await;
    let scratch = TempDir::new("refused-not-tried");
    let (pinned, identity) = pinned_file(&scratch, "file");
    let cache = FileCache::new(1, identity, Coverage::HostLease, &recalls, thread.leases());
    let locks = FileLocks::new(&Memory::host());
    cache.locked().refused = true;

    let grant = uncached(cache.open(&pinned, OFlags::RDONLY, &locks, &mut None));
    assert!(!cache.leased(), "no lease was tried");
    drop(grant);
}
