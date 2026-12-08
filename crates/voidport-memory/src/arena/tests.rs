use rustix::param::page_size;

use crate::Memory;
use crate::tests::pending;

#[test]
fn a_drained_buffer_is_as_long_and_as_aligned_as_asked_and_zeroed_on_a_mapping_used_again() {
    let memory = Memory::host();
    for alignment in [1, 512, 4096, 2 * page_size()] {
        let mut buffer = memory
            .optional(|attempt| attempt.drained(1000, alignment))
            .expect("arena two is open");
        assert_eq!(buffer.len(), 1000);
        assert_eq!(buffer.as_ptr() as usize % alignment, 0);
        assert!(
            buffer.iter().all(|&byte| byte == 0),
            "the bytes the buffer before left are gone"
        );
        buffer.fill(7);
        buffer.truncate(10);
        assert_eq!(buffer.len(), 10);
    }
}

#[test]
fn a_mapping_given_back_serves_the_next_buffer_until_a_pressure_unmaps_it() {
    let memory = Memory::host();
    let buffer = memory
        .optional(|attempt| attempt.drained(64, 1))
        .expect("arena two is open");
    let address = buffer.as_ptr() as usize;
    drop(buffer);
    assert_eq!(memory.arena.state().kept.len(), 1);
    let again = memory
        .optional(|attempt| attempt.drained(64, 1))
        .expect("arena two is open");
    assert_eq!(again.as_ptr() as usize, address, "the kept mapping");
    drop(again);
    memory.press();
    assert!(memory.arena.state().kept.is_empty());
}

#[test]
fn a_trim_unmaps_a_kept_mapping_once_a_whole_trim_cycle_passed_without_a_buffer_taking_it() {
    let memory = Memory::host();
    let drained = |len| {
        memory
            .optional(|attempt| attempt.drained(len, 1))
            .expect("arena two is open")
    };
    let (used, unused) = (drained(64), drained(2 * page_size()));
    let address = used.as_ptr() as usize;
    drop((used, unused));
    memory.release_unused_mappings();
    assert_eq!(
        memory.arena.state().kept.len(),
        2,
        "given back since the trim before"
    );
    let again = drained(64);
    assert_eq!(again.as_ptr() as usize, address, "the kept mapping");
    drop(again);
    memory.release_unused_mappings();
    let kept: Vec<usize> = memory
        .arena
        .state()
        .kept
        .iter()
        .map(|kept| kept.region.address())
        .collect();
    assert_eq!(kept, [address], "the mapping no buffer took is unmapped");
    memory.release_unused_mappings();
    assert!(memory.arena.state().kept.is_empty());
    assert_eq!(
        memory.arena.state().kept.capacity(),
        0,
        "the emptied list gives the memory of the list back"
    );
}

#[test]
fn a_kept_mapping_serves_only_a_buffer_of_its_own_length() {
    let memory = Memory::host();
    let drained = |len| {
        memory
            .optional(|attempt| attempt.drained(len, 1))
            .expect("arena two is open")
    };
    let long = drained(16 * page_size());
    let address = long.as_ptr() as usize;
    drop(long);
    let short = drained(64);
    assert_ne!(short.as_ptr() as usize, address, "a mapping of its own");
    assert_eq!(memory.arena.state().kept.len(), 1, "the long mapping stays");
    drop(short);
    let again = drained(16 * page_size() - 1);
    assert_eq!(again.as_ptr() as usize, address, "a buffer of its length");
}

#[tokio::test]
async fn a_pressure_while_bytes_drain_closes_arena_two_until_the_last_of_them_drained() {
    let memory = Memory::host();
    let (first, second) = (memory.draining(), memory.draining());
    memory.press();
    let mut asked = std::pin::pin!(memory.drained(64, 1));
    assert!(pending(asked.as_mut()).await, "arena two is closed");
    assert_eq!(memory.parked(), 1);
    drop(first);
    assert!(pending(asked.as_mut()).await, "bytes still drain");
    drop(second);
    assert_eq!(asked.await.len(), 64);
    assert_eq!(memory.parked(), 0);
}

#[test]
fn a_pressure_with_nothing_draining_leaves_arena_two_open() {
    let memory = Memory::host();
    memory.press();
    assert!(memory.optional(|attempt| attempt.drained(64, 1)).is_some());
}

#[test]
fn bytes_that_drain_after_a_pressure_leave_arena_two_open_until_the_next_one() {
    let memory = Memory::host();
    memory.press();
    let draining = memory.draining();
    assert!(
        memory.optional(|attempt| attempt.drained(64, 1)).is_some(),
        "the pressure came before the bytes drained"
    );
    memory.press();
    assert!(memory.optional(|attempt| attempt.drained(64, 1)).is_none());
    drop(draining);
    assert!(memory.optional(|attempt| attempt.drained(64, 1)).is_some());
}
