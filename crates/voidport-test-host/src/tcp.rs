use std::io;
use std::net::{Ipv4Addr, TcpListener, TcpStream};

pub fn loopback_pair() -> io::Result<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let dialed = TcpStream::connect(listener.local_addr()?)?;
    let (accepted, _) = listener.accept()?;
    for end in [&dialed, &accepted] {
        end.set_nodelay(true)?;
    }
    Ok((dialed, accepted))
}
