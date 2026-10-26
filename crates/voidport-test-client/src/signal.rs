use std::os::unix::thread::JoinHandleExt as _;
use std::sync::Arc;
use std::sync::Once;
use std::sync::atomic::AtomicBool;
use std::thread::JoinHandle;

use rustix::process::Signal;

/// The kernel interrupts the request of the thread that receives the signal, so
/// the signal goes to exactly the thread that waits on the mount.
pub fn interrupt<T>(waiting: &JoinHandle<T>) {
    static HANDLER: Once = Once::new();
    HANDLER.call_once(|| catch(Signal::USR1));
    send(waiting, Signal::USR1);
}

/// Gives `signal` a handler that does nothing, so the signal neither ends the
/// process nor is discarded.
///
/// # Panics
///
/// Panics where the signal cannot get a handler.
pub fn catch(signal: Signal) {
    let _handler = signal_hook::flag::register(signal.as_raw(), Arc::new(AtomicBool::new(false)))
        .expect("the signal gets a handler");
}

/// # Panics
///
/// Panics where the signal cannot be sent.
pub fn send<T>(thread: &JoinHandle<T>, signal: Signal) {
    // SAFETY: Unavoidable: `kill` and `rustix::process::kill_process`, the
    // safe forms, signal the whole process, and the kernel then interrupts
    // whichever thread takes the signal. The thread is neither joined nor
    // detached while `thread` is borrowed, so the handle names a thread that
    // exists.
    let sent = unsafe { libc::pthread_kill(thread.as_pthread_t(), signal.as_raw()) };
    assert_eq!(sent, 0, "the signal is sent");
}
