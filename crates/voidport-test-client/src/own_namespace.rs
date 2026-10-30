use std::env;
use std::fs::{self, File};
use std::io;
use std::os::fd::IntoRawFd as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use rustix::mount::{MountPropagationFlags, mount_change};
use rustix::thread::{UnshareFlags, unshare_unsafe};
use voidport_spawn::Program;

/// The kernel does not end a FUSE connection while any mount of it exists, and
/// a process outside the test binary that copies the mount namespace has a
/// mount of every test in its copy. The test binary therefore moves into a
/// mount namespace of its own before `main`, while it has one thread, because
/// `unshare` moves only the calling thread.
///
/// Every mount of the new namespace is downstream of the mount it was copied
/// from (`MS_SLAVE`): an unmount of a shared mount in the namespace the binary
/// started in also removes it from the namespace of the test, and a mount of a
/// test does not propagate out. A mount made in the namespace the binary
/// started in after the move shows in the namespace of the test, and a copy a
/// test makes has it for the life of that copy.
// SAFETY: Unavoidable: the test harness starts its threads in `main`, and only
// a constructor runs before it. Safe forms tried:
// * A cargo `runner` that starts the binary under `unshare` also wraps `cargo
//   run`, so a `voidport mount` started that way would mount where no other
//   process sees it. A test binary run directly skips the runner, and with it
//   the move.
// * A test target with `harness = false` and a `main` of its own gives up the
//   `#[test]` functions and the options of the libtest harness that the suites
//   and their re-runs use (`--exact`, `--nocapture`, `--test-threads`).
// The dynamic loader calls each pointer in `.init_array` once, before `main`,
// as a function that takes the arguments of the process, which a function
// without parameters ignores. The function does not unwind: nothing in it
// panics.
#[used]
#[unsafe(link_section = ".init_array")]
static ENTER_OWN_NAMESPACE: extern "C" fn() = enter_own_namespace;

/// Contains the path of the mount namespace the first test binary started in.
/// Only [`this_test_binary`] sets it.
const STARTED_IN_VARIABLE: &str = "VOIDPORT_TEST_STARTED_IN_NAMESPACE";

/// The path of the mount namespace the first test binary started in.
static STARTED_IN: OnceLock<io::Result<PathBuf>> = OnceLock::new();

extern "C" fn enter_own_namespace() {
    let _started_in = STARTED_IN.get_or_init(|| match env::var_os(STARTED_IN_VARIABLE) {
        Some(started_in) => check_started_by_test_binary(started_in.into()),
        None => move_into_own_namespace(),
    });
}

fn move_into_own_namespace() -> io::Result<PathBuf> {
    let started_in = File::open("/proc/self/ns/mnt")
        .map_err(|error| failed("open the mount namespace it started in", &error))?;
    // SAFETY: Unavoidable: no safe form of `unshare(2)` exists. The contract
    // concerns `UnshareFlags::FILES`, which is not passed. `NEWNS` also
    // unshares the root and working directory of the calling thread, and the
    // process has no other thread yet that could share them.
    unsafe { unshare_unsafe(UnshareFlags::NEWNS) }
        .map_err(|errno| failed("move into a mount namespace of its own", &errno.into()))?;
    mount_change(
        "/",
        MountPropagationFlags::REC | MountPropagationFlags::DOWNSTREAM,
    )
    .map_err(|errno| {
        failed(
            "make its mounts downstream of the namespace it started in",
            &errno.into(),
        )
    })?;
    // The descriptor stays open until the process ends, so that the path
    // leads to the namespace for every process the tests start meanwhile.
    let descriptor = started_in.into_raw_fd();
    Ok(format!("/proc/{}/fd/{descriptor}", std::process::id()).into())
}

/// A test binary started by a test runs in the namespace of that test or in a
/// copy of it, and both differ from the namespace the first test binary
/// started in. A value left in a shell leads to no namespace once the process
/// that had it open has ended, or to the namespace the shell and this binary
/// run in.
fn check_started_by_test_binary(started_in: PathBuf) -> io::Result<PathBuf> {
    let started_in_identity = namespace_identity(&started_in).map_err(|error| {
        failed(
            &format!(
                "open {}, the namespace in {STARTED_IN_VARIABLE}",
                started_in.display()
            ),
            &error,
        )
    })?;
    let own_identity = namespace_identity(Path::new("/proc/self/ns/mnt"))
        .map_err(|error| failed("open its mount namespace", &error))?;
    if started_in_identity == own_identity {
        return Err(failed(
            "move out of the namespace it started in",
            &io::Error::other(format!(
                "{STARTED_IN_VARIABLE} leads to the namespace it runs in"
            )),
        ));
    }
    Ok(started_in)
}

fn namespace_identity(path: &Path) -> io::Result<(u64, u64)> {
    fs::metadata(path).map(|metadata| (metadata.dev(), metadata.ino()))
}

fn failed(step: &str, error: &io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!("the test binary did not {step}: {error}"),
    )
}

/// Panics with the cause where the test binary is not in a mount namespace of
/// its own.
pub(crate) fn expect_own_namespace() {
    if let Err(error) = started_in() {
        panic!("{error}");
    }
}

pub(crate) fn started_in_namespace() -> &'static Path {
    started_in()
        .as_deref()
        .unwrap_or_else(|error| panic!("{error}"))
}

fn started_in() -> &'static io::Result<PathBuf> {
    STARTED_IN.get().unwrap_or_else(|| {
        panic!("the test binary did not try to move into a mount namespace of its own")
    })
}

/// This test binary, to be run again by a test. It runs in the namespace it
/// is started in, so it has the mounts of the test.
///
/// # Panics
///
/// Panics where the path of the test binary cannot be read, or where the test
/// binary did not move into a mount namespace of its own.
#[must_use]
pub fn this_test_binary() -> Program<'static> {
    Program::new(env::current_exe().expect("the test binary has a path"))
        .env(STARTED_IN_VARIABLE, started_in_namespace())
}

const OWN_NETWORK_VARIABLE: &str = "VOIDPORT_TEST_OWN_NETWORK";

/// Runs `body` in a network namespace of its own. The outer invocation runs the
/// same test again through `unshare`; the inner invocation prints a completion
/// marker that the outer one requires, so an empty or filtered test run fails.
///
/// # Panics
///
/// Panics where the test binary cannot be re-executed or the inner test fails.
pub fn run_in_own_network_namespace(test_name: &str, body: impl FnOnce()) {
    let completed = format!("{test_name} completed in its own network namespace");
    if env::var_os(OWN_NETWORK_VARIABLE).is_some() {
        body();
        println!("{completed}");
        return;
    }
    let output = this_test_binary()
        .args(["--exact", test_name, "--nocapture"])
        .env(OWN_NETWORK_VARIABLE, "1")
        .run_through("unshare", ["--net"])
        .output()
        .expect("unshare starts");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.lines().any(|line| line == completed),
        "the test in a network namespace of its own failed ({}):\n{stdout}{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_variable_that_leads_to_no_namespace_or_to_its_own_is_refused() {
        assert!(check_started_by_test_binary("/proc/self/ns/mnt".into()).is_err());
        assert!(check_started_by_test_binary("/nonexistent".into()).is_err());
    }
}
