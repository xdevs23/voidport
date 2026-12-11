use voidport_memory::Memory;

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
