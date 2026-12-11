// SPDX-License-Identifier: GPL-2.0

use super::guest::{SIGUSR1_HANDLED, count_sigusr1_restarting};
use super::writable::{FIRST_FILE, Held, Peer, Received, mount, path, unmount};
use crate::supervision::{Supervision, fork_child};
use crate::{Result, load_module, unload_module};
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::Ordering;
use voidport_proto::opcode::Opcode;

const HELD: u64 = FIRST_FILE;
const CREATED: u64 = FIRST_FILE + 1;
const CREATED_SIGNALLED: u64 = FIRST_FILE + 2;

const OTHER_USER: libc::uid_t = 65_534;
const OTHER_GROUP: libc::gid_t = 65_534;

fn created_file_opens_without_getattr(peer: &Peer) -> Result {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(path("created"))?;
    assert_eq!(
        peer.asked_about(CREATED),
        0,
        "the open asked for the attributes of the file it created"
    );
    drop(file);
    peer.wait_for(&Received::Release { node: CREATED })
}

fn create_with_restarting_signal(path: &CString) -> libc::c_int {
    if !count_sigusr1_restarting() {
        return 1;
    }
    // SAFETY: the path is a live NUL-terminated string, and the descriptor
    // the open returns is closed once, here.
    let closed = unsafe {
        let file = libc::open(
            path.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o644,
        );
        file >= 0 && libc::close(file) == 0
    };
    if closed && SIGUSR1_HANDLED.load(Ordering::Relaxed) == 1 {
        0
    } else {
        1
    }
}

fn restarting_signal_keeps_the_created_file(peer: &Peer) -> Result {
    let name = "created-signalled";
    let created = CString::new(path(name))?;
    peer.withhold(&[Opcode::Create]);
    let supervision = Supervision::new();
    let creator = fork_child(|| create_with_restarting_signal(&created));
    peer.wait_for(&Received::Create {
        name: name.as_bytes().to_vec(),
    })?;
    // SAFETY: `kill` reads only its arguments.
    assert_eq!(unsafe { libc::kill(creator, libc::SIGUSR1) }, 0);
    peer.answer_withheld()?;
    assert_eq!(
        supervision.reap(creator)?,
        0,
        "the signalled exclusive create did not return the file it created"
    );
    peer.wait_for(&Received::Release {
        node: CREATED_SIGNALLED,
    })
}

#[derive(Clone, Copy, Debug)]
enum Probe {
    Access(libc::c_int),
    Reopen,
}

impl Probe {
    fn check(self, held: &File) -> std::io::Result<()> {
        match self {
            Self::Access(mode) => {
                // SAFETY: the descriptor is live, the path is an empty
                // NUL-terminated string, and the call writes no memory.
                let checked = unsafe {
                    libc::syscall(
                        libc::SYS_faccessat2,
                        held.as_raw_fd(),
                        c"".as_ptr(),
                        mode,
                        libc::AT_EACCESS | libc::AT_EMPTY_PATH,
                    )
                };
                if checked == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            }
            Self::Reopen => File::open(descriptor_path(held)).map(drop),
        }
    }
}

fn descriptor_path(held: &File) -> String {
    format!("/proc/self/fd/{}", held.as_raw_fd())
}

#[derive(Debug)]
struct Step {
    mode: u32,
    probe: Probe,
    refused: Option<i32>,
    asked: usize,
}

fn set_filesystem_identity(
    user: libc::uid_t,
    group: libc::gid_t,
) -> Result<(libc::uid_t, libc::gid_t)> {
    // SAFETY: both calls change only the credentials of the calling thread.
    let (had_group, had_user) = unsafe { (libc::setfsgid(group), libc::setfsuid(user)) };
    Ok((
        libc::uid_t::try_from(had_user)?,
        libc::gid_t::try_from(had_group)?,
    ))
}

fn as_other_user<T>(check: impl FnOnce() -> T) -> Result<T> {
    assert_eq!(set_filesystem_identity(OTHER_USER, OTHER_GROUP)?, (0, 0));
    let checked = check();
    assert_eq!(set_filesystem_identity(0, 0)?, (OTHER_USER, OTHER_GROUP));
    Ok(checked)
}

fn checks_ask_for_the_current_mode(peer: &Peer) -> Result {
    let held = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(path("held"))?;
    let steps = [
        Step {
            mode: 0o600,
            probe: Probe::Reopen,
            refused: Some(libc::EACCES),
            asked: 1,
        },
        Step {
            mode: 0o644,
            probe: Probe::Reopen,
            refused: None,
            asked: 1,
        },
        Step {
            mode: 0o644,
            probe: Probe::Access(libc::W_OK),
            refused: Some(libc::EACCES),
            asked: 1,
        },
        Step {
            mode: 0o666,
            probe: Probe::Access(libc::W_OK),
            refused: None,
            asked: 1,
        },
        Step {
            mode: 0o666,
            probe: Probe::Access(libc::X_OK),
            refused: Some(libc::EACCES),
            asked: 1,
        },
        Step {
            mode: 0o755,
            probe: Probe::Access(libc::X_OK),
            refused: None,
            asked: 1,
        },
        Step {
            mode: 0o000,
            probe: Probe::Access(libc::F_OK),
            refused: None,
            asked: 0,
        },
    ];
    for step in steps {
        peer.set_permissions(HELD, step.mode)?;
        let before = peer.asked_about(HELD);
        let checked = as_other_user(|| step.probe.check(&held))?;
        let refused = checked.err().and_then(|error| error.raw_os_error());
        assert_eq!(refused, step.refused, "{step:?}");
        assert_eq!(peer.asked_about(HELD) - before, step.asked, "{step:?}");
    }
    Ok(())
}

pub(crate) fn run() -> Result {
    load_module()?;
    let peer = Peer::new(vec![Held::new("held", libc::S_IFREG | 0o600, vec![])]);
    let session = mount(&peer, "")?;
    created_file_opens_without_getattr(&peer)?;
    restarting_signal_keeps_the_created_file(&peer)?;
    checks_ask_for_the_current_mode(&peer)?;
    unmount(session)?;
    println!(
        "permission acceptance: an exclusive create asks nothing after its Create and keeps its file through a restarting signal, and each read, write or execute check asks for the current mode"
    );
    unload_module()
}
