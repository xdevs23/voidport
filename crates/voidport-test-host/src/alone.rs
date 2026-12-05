use std::thread;

use voidport_spawn::Program;

/// Names the one test that a child process of [`alone`] runs.
const ALONE: &str = "VOIDPORT_TEST_ALONE";

/// Runs `test` in a child process of the test binary that runs no other test,
/// so whatever `test` does to the whole process (a refusal of allocations on
/// every thread, or an abort when an allocation it refuses was not one it
/// meant) reaches only that child. Called on the thread libtest runs the test
/// on, which it names after the test.
///
/// # Panics
///
/// When the calling thread is not named after a test, the child cannot run,
/// or `test` fails in it.
pub fn alone(test: impl FnOnce()) {
    let current = thread::current();
    let name = current
        .name()
        .expect("libtest names the thread of a test after the test");
    if let Some(alone) = std::env::var_os(ALONE) {
        assert!(
            alone == name,
            "the child runs {} alone, not {name}",
            alone.display()
        );
        test();
        return;
    }
    let ran = Program::new(Program::current_executable())
        .args([name, "--exact", "--test-threads=1", "--nocapture"])
        .env(ALONE, name)
        .output()
        .expect("the test binary runs again");
    let out = String::from_utf8_lossy(&ran.stdout);
    assert!(
        ran.status.success(),
        "{name} failed alone with {}:\n{out}{}",
        ran.status,
        String::from_utf8_lossy(&ran.stderr),
    );
    assert!(out.contains("1 passed"), "the child ran {name}:\n{out}");
}

/// [`alone`] for an async test, which runs on a runtime on the thread of the
/// test.
///
/// # Panics
///
/// As [`alone`], and when the runtime cannot be built.
pub fn alone_on_a_runtime(test: impl AsyncFnOnce()) {
    alone(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime")
            .block_on(test());
    });
}
