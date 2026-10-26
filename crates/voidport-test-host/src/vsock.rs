use std::io::{self, Read as _, Write as _};
use std::path::Path;

/// A machine where this path exists reports vsock support.
pub const LOOPBACK_MODULE: &str = "/sys/module/vsock_loopback";

#[must_use]
pub fn claims_support() -> bool {
    Path::new(LOOPBACK_MODULE).exists()
}

/// # Errors
///
/// Returns the error of the first step that fails, or an error where the echo
/// differs from the bytes sent.
pub fn probe() -> io::Result<()> {
    let (mut dialed, mut accepted) = loopback_pair()?;
    dialed.write_all(b"ping")?;
    let mut received = [0u8; 4];
    accepted.read_exact(&mut received)?;
    accepted.write_all(&received)?;
    let mut echoed = [0u8; 4];
    dialed.read_exact(&mut echoed)?;
    if echoed == *b"ping" {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "the loopback echoed {echoed:?}, not the bytes sent"
        )))
    }
}

/// Returns the dialed end and the accepted end.
///
/// # Errors
///
/// Returns the error of the first socket call that fails.
pub fn loopback_pair() -> io::Result<(vsock::VsockStream, vsock::VsockStream)> {
    // The kernel picks the port as part of the bind, so no other process can take it first.
    let listener =
        vsock::VsockListener::bind_with_cid_port(vsock::VMADDR_CID_ANY, libc::VMADDR_PORT_ANY)?;
    let port = listener.local_addr()?.port();
    // The kernel completes the connection into the backlog of the listener, so
    // the dial returns before the accept.
    let dialed = vsock::VsockStream::connect_with_cid_port(vsock::VMADDR_CID_LOCAL, port)?;
    let (accepted, _) = listener.accept()?;
    Ok((dialed, accepted))
}

/// On a machine that reports vsock support, a failing probe panics. `false` is
/// returned only where the kernel has no loopback transport.
#[must_use]
pub fn preflight() -> bool {
    decide(claims_support(), probe())
}

/// Separate from `preflight`, so a test can check the results on a machine that
/// reports support.
fn decide(claims: bool, probe: io::Result<()>) -> bool {
    match probe {
        Ok(()) => true,
        Err(error) => {
            assert!(
                !claims,
                "this machine claims vsock support ({LOOPBACK_MODULE} exists) but the \
                 loopback probe failed: {error}. On a machine that claims support this is \
                 a failure, never a skip."
            );
            eprintln!("skipping: vsock loopback is unusable ({error})");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_working_probe_runs_the_suite() {
        assert!(decide(true, Ok(())));
        assert!(decide(false, Ok(())));
    }

    #[test]
    fn a_machine_without_the_module_skips() {
        assert!(!decide(false, Err(io::Error::other("no transport"))));
    }

    #[test]
    #[should_panic(expected = "claims vsock support")]
    fn a_machine_that_claims_support_cannot_skip() {
        assert!(!decide(true, Err(io::Error::other("no transport"))));
    }
}
