// SPDX-License-Identifier: GPL-2.0

use super::writable::{FIRST_FILE, Held, Peer, Received, mount, path, unmount};
use crate::{Result, load_module, unload_module};
use std::fs::File;

const RELEASED: u64 = FIRST_FILE;
const FORGOTTEN: [u64; 3] = [FIRST_FILE + 1, FIRST_FILE + 2, FIRST_FILE + 3];

fn is_forget(request: &Received) -> bool {
    matches!(request, Received::Forget { .. })
}

fn forgot_all(received: &[Received]) -> bool {
    FORGOTTEN.iter().all(|&node| {
        received.iter().any(
            |request| matches!(request, Received::Forget { node: forgot, .. } if *forgot == node),
        )
    })
}

pub(crate) fn run() -> Result {
    load_module()?;
    let regular = |name: &str| Held::new(name, libc::S_IFREG | 0o644, vec![]);
    let mut files = vec![regular("released")];
    files.extend((0..FORGOTTEN.len()).map(|index| regular(&format!("forgotten-{index}"))));
    files.push(regular("spare"));
    let peer = Peer::new(files);
    let session = mount(&peer, "")?;

    for index in 0..FORGOTTEN.len() {
        std::fs::metadata(path(&format!("forgotten-{index}")))?;
    }
    let released = File::open(path("released"))?;
    let cached_spare = File::open(path("spare"))?;
    let open_spares = peer.hold_cleanup_worker("spare")?;
    std::fs::write("/proc/sys/vm/drop_caches", "2\n")?;
    peer.hold_next_join();
    peer.release_held_join();
    peer.wait(|fresh| fresh.contains(&Received::JoinHeld))?;

    peer.take();
    drop(released);
    peer.hold_next_join();
    peer.release_held_join();
    peer.wait_for(&Received::Release { node: RELEASED })?;
    let mut seen = peer.take();
    let released_at = seen
        .iter()
        .position(|request| *request == Received::Release { node: RELEASED })
        .ok_or("the Release went missing")?;
    assert_eq!(
        seen[..released_at]
            .iter()
            .filter(|request| is_forget(request))
            .count(),
        1,
        "only the forget the worker was dialing for went before the Release: {seen:?}"
    );

    peer.answer_withheld()?;
    peer.release_held_join();
    peer.wait(|fresh| {
        let mut received = seen.clone();
        received.extend_from_slice(fresh);
        forgot_all(&received)
    })?;
    seen.extend(peer.take());
    assert_eq!(
        seen[released_at..]
            .iter()
            .filter(|request| is_forget(request))
            .count(),
        FORGOTTEN.len() - 1,
        "the forgets of the pass left behind the Release followed it: {seen:?}"
    );
    drop(open_spares);
    drop(cached_spare);

    unmount(session)?;
    println!(
        "cleanup order acceptance: a Release that arrives while forgets wait for a connection goes before the forgets left in the pass"
    );
    unload_module()
}
