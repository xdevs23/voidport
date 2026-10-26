use std::io;
use std::net::{Ipv4Addr, TcpListener, TcpStream};

/// Returns the dialed end and the accepted end.
///
/// # Errors
///
/// Returns the error of the first socket call that fails.
pub fn loopback_pair() -> io::Result<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let dialed = TcpStream::connect(listener.local_addr()?)?;
    let (accepted, _) = listener.accept()?;
    // Nagle would hold back a small write until the peer acknowledges the one
    // before it, which a delayed acknowledgement turns into a wait.
    for end in [&dialed, &accepted] {
        end.set_nodelay(true)?;
    }
    Ok((dialed, accepted))
}
