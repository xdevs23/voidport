use rustix::mm::{Advice, madvise};
use rustix::param::page_size;

use super::Discardable;
use voidport_test_alloc::Allocations;
use voidport_test_host::alone_on_a_runtime;

use crate::Memory;
use crate::tests::{ALLOC, pending};

fn bytes(len: usize) -> Vec<u8> {
    (0..len)
        .map(|at| u8::try_from(at % 251).expect("below 251"))
        .collect()
}

/// Leaves the page at `offset` as the reclaim of a lazily freed page does:
/// it reads back as zeros.
fn drop_page(kept: &Discardable, offset: usize) {
    let page = kept.lent.region.at(offset, page_size());
    // SAFETY: one page of the mapping, of which no slice exists while its
    // pages are given back.
    unsafe { madvise(page, page_size(), Advice::LinuxDontNeed) }.expect("the page drops");
}

/// The kernel drops a lazily freed page only once it runs short of memory,
/// which a host that gives the other tests their memory does not.
#[test]
fn bytes_whose_pages_the_kernel_kept_come_back_whole() {
    let memory = Memory::host();
    for len in [0, 5, page_size(), 3 * page_size() + 5] {
        let written = bytes(len);
        let kept = memory
            .discardable(&written)
            .expect("the host gives the room");
        let taken = kept.take().expect("the kernel kept every page");
        assert_eq!(&taken[..], &written[..]);
    }
}

#[test]
fn bytes_are_lost_once_the_kernel_drops_one_of_their_pages() {
    let memory = Memory::host();
    let kept = memory
        .discardable(&bytes(3 * page_size()))
        .expect("the host gives the room");
    drop_page(&kept, page_size());
    assert!(kept.take().is_none());
    assert_eq!(
        memory.arena.state().kept.len(),
        1,
        "the mapping serves the next buffer"
    );
}

#[test]
fn a_refused_discardable_is_skipped_and_raises_pressure() {
    alone_on_a_runtime(async || {
        let memory = Memory::host();
        let mut pressure = std::pin::pin!(memory.pressure());
        let refusal = ALLOC.refusal();
        refusal.refuse(&[Allocations::Every]);
        let kept = memory.discardable(b"read again");
        refusal.lift();
        assert!(kept.is_none());
        assert_eq!(refusal.refused(), 1);
        assert!(!pending(pressure.as_mut()).await, "the refusal pressed");
        assert!(memory.arena.state().kept.is_empty());
    });
}
