use std::io;
use std::os::fd::AsFd;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::Child;

use rustix::event::{PollFd, PollFlags, poll};
use rustix::io::retry_on_intr;
use rustix::net::RecvFlags;
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use sd_notify::NotifyState;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Startup {
    Ready,
    Exited,
}

#[derive(Debug)]
pub struct ReadinessSocket {
    path: PathBuf,
    socket: UnixDatagram,
}

impl ReadinessSocket {
    pub fn bind(path: PathBuf) -> io::Result<Self> {
        let socket = UnixDatagram::bind(&path)?;
        Ok(Self { path, socket })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn wait_for(&self, child: &Child) -> io::Result<Startup> {
        let exited = pidfd_open(Pid::from_child(child), PidfdFlags::empty())?;
        self.wait(exited)
    }

    pub fn wait(&self, exited: impl AsFd) -> io::Result<Startup> {
        loop {
            let mut events = [
                PollFd::new(&self.socket, PollFlags::IN),
                PollFd::new(&exited, PollFlags::IN),
            ];
            retry_on_intr(|| poll(&mut events, None)).map(drop)?;
            if !events[0].revents().contains(PollFlags::IN) {
                return Ok(Startup::Exited);
            }
            if self.received_ready()? {
                return Ok(Startup::Ready);
            }
        }
    }

    fn received_ready(&self) -> io::Result<bool> {
        let length = rustix::net::recv(
            &self.socket,
            &mut [0_u8; 0],
            RecvFlags::PEEK | RecvFlags::TRUNC,
        )?
        .1;
        let mut report = vec![0_u8; length];
        let received = self.socket.recv(&mut report)?;
        if received != length {
            return Err(io::Error::other(format!(
                "a readiness report of {length} bytes arrived as {received}"
            )));
        }
        let ready = NotifyState::Ready.to_string();
        Ok(report
            .split(|byte| *byte == b'\n')
            .any(|line| line == ready.as_bytes()))
    }
}

impl Drop for ReadinessSocket {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_file(&self.path)
            && error.kind() != io::ErrorKind::NotFound
        {
            eprintln!("{} is not removed: {error}", self.path.display());
        }
    }
}
