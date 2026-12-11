use std::thread;

use voidport_spawn::Program;

const ALONE: &str = "VOIDPORT_TEST_ALONE";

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

pub fn alone_on_a_runtime(test: impl AsyncFnOnce()) {
    alone(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime")
            .block_on(test());
    });
}
