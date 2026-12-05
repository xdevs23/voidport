use voidport_memory::Memory;

/// Waits until an allocation of `memory` parks, and returns how many are
/// parked then: a park presses once it counts itself, and the wait for that
/// press starts before the count is read.
pub async fn until_parked(memory: &Memory) -> usize {
    loop {
        let pressed = memory.pressure();
        let parked = memory.parked();
        if parked > 0 {
            return parked;
        }
        pressed.await;
    }
}
