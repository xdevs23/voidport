use std::ffi::{OsStr, OsString};
use std::io::{self, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd as _, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::Child;

use rustix::event::{PollFd, PollFlags, poll};
use rustix::fs::{AtFlags, CWD, StatxFlags, statx};
use rustix::io::Errno;
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SocketFlags, SocketType,
    recvmsg, socketpair,
};
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use voidport_spawn::{Program, Stream};

use super::{MountError, MountOptions, Mounted, NotReceived, Unmount, UnmountError};
use crate::device::Device;

const COMMAND_SOCKET: &str = "_FUSE_COMMFD";

const HELPER_SOCKET: RawFd = 3;

const HELPER_VARIABLE: &str = "FUSERMOUNT_PATH";

/// Where the helper is looked for, in order: by name on `PATH`, then where
/// distributions install it when `PATH` misses those directories.
const HELPERS: [&str; 6] = [
    "fusermount3",
    "fusermount",
    "/sbin/fusermount3",
    "/sbin/fusermount",
    "/bin/fusermount3",
    "/bin/fusermount",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fusermount(OsString);

/// `FUSERMOUNT_PATH` names the only helper to use where it is set.
/// Otherwise the first of `fusermount3` and `fusermount` found on `PATH`,
/// in `/sbin` or in `/bin` is used. A helper counts as found when it can be
/// started.
#[must_use]
pub fn fusermount() -> Option<Fusermount> {
    if let Some(named) = std::env::var_os(HELPER_VARIABLE) {
        return starts(&named).then_some(Fusermount(named));
    }
    HELPERS
        .into_iter()
        .map(OsString::from)
        .find(|helper| starts(helper))
        .map(Fusermount)
}

/// Whether `helper` can be started; what it answers does not matter.
fn starts(helper: &OsStr) -> bool {
    Program::new(helper)
        .arg("-h")
        .spawn()
        .is_ok_and(|mut helper| helper.wait().is_ok())
}

fn helper_options(options: &MountOptions) -> String {
    let mut list = vec![format!("fsname={}", options.source.as_str())];
    for (option, set) in [
        ("default_permissions", options.default_permissions),
        ("allow_other", options.allow_other),
        ("ro", options.read_only),
        ("auto_unmount", options.auto_unmount.is_some()),
    ] {
        if set {
            list.push(option.to_owned());
        }
    }
    list.join(",")
}

impl Fusermount {
    #[must_use]
    pub fn new(path: impl Into<OsString>) -> Self {
        Self(path.into())
    }

    #[must_use]
    pub fn path(&self) -> &OsStr {
        &self.0
    }

    pub(crate) fn mount(
        &self,
        mountpoint: &Path,
        options: &MountOptions,
    ) -> Result<Mounted, MountError> {
        let before = MountId::of(mountpoint);
        self.start(mountpoint, options)
            .inspect_err(|_| self.unmount_after_failed_start(mountpoint, before))
    }

    /// The fusermount3 helper that an auto-unmount starts writes to the
    /// standard error of this process, because it lives as long as the mount
    /// and nothing would read a pipe of it.
    fn start(&self, mountpoint: &Path, options: &MountOptions) -> Result<Mounted, MountError> {
        let (ours, theirs) = socketpair(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .map_err(|error| MountError::Helper(error.into()))?;
        // The helper of an auto-unmount is handed on with the mountpoint, to
        // a process that may have another working directory.
        let unmounted_at = options
            .auto_unmount
            .as_ref()
            .map(|_| std::path::absolute(mountpoint))
            .transpose()
            .map_err(MountError::AbsoluteMountpoint)?;
        let auto_unmount = unmounted_at.is_some();
        let spawned = Program::new(&self.0)
            .arg("-o")
            .arg(helper_options(options))
            .arg("--")
            .arg(mountpoint)
            .env(COMMAND_SOCKET, HELPER_SOCKET.to_string())
            .descriptor(HELPER_SOCKET, theirs.as_fd())
            .stderr(if auto_unmount {
                Stream::Inherit
            } else {
                Stream::Piped
            })
            .spawn();
        // The socket shows that the helper has ended only once no copy of its
        // end is open here.
        drop(theirs);
        let helper = spawned.map_err(MountError::Start)?;

        let descriptor = match receive_descriptor(&ours, &helper) {
            Ok(Received::Descriptor(descriptor)) => descriptor,
            Ok(Received::Missing(reason)) => return Err(refused(ours, helper, reason)),
            Err(error) => {
                end(ours, helper);
                return Err(MountError::Helper(error));
            }
        };
        let device = match Device::new(descriptor) {
            Ok(device) => device,
            Err(error) => {
                end(ours, helper);
                return Err(MountError::Device(error));
            }
        };
        if let Some(mountpoint) = unmounted_at {
            let mount = match HelperMount::read(self, mountpoint) {
                Ok(mount) => mount,
                Err(error) => {
                    drop(device);
                    end(ours, helper);
                    return Err(MountError::Mountpoint(error));
                }
            };
            return Ok(Mounted {
                device: device.unmounted_by(AutoUnmount {
                    socket: ours,
                    helper: Helper {
                        child: helper,
                        mount,
                    },
                }),
                unmount: Unmount::Auto,
            });
        }
        end(ours, helper);
        Ok(Mounted {
            device,
            unmount: Unmount::Helper(self.clone()),
        })
    }

    /// # Errors
    ///
    /// The error of the start of the helper or of the wait for it, and
    /// [`UnmountError::Refused`] where the helper did not unmount, also where
    /// nothing is mounted on `mountpoint`.
    pub fn unmount(&self, mountpoint: &Path) -> Result<(), UnmountError> {
        let output = Program::new(&self.0)
            .args(["-u", "-q", "-z", "--"])
            .arg(mountpoint)
            .stderr(Stream::Piped)
            .spawn()
            .map_err(UnmountError::Start)?
            .wait_with_output()
            .map_err(UnmountError::Helper)?;
        if output.status.success() {
            return Ok(());
        }
        Err(UnmountError::Refused {
            status: output.status,
            message: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        })
    }

    /// Unmounts `mountpoint` where the connection on it has ended. A mount
    /// whose connection is still open, such as one made by another process
    /// meanwhile, is not unmounted. A failed unmount counts as success once
    /// `mountpoint` shows no ended connection, since another process
    /// unmounted it.
    ///
    /// # Errors
    ///
    /// The error of [`Fusermount::unmount`] while `mountpoint` still shows
    /// the ended connection.
    pub fn unmount_if_connection_ended(&self, mountpoint: &Path) -> Result<(), UnmountError> {
        if !connection_ended(mountpoint) {
            return Ok(());
        }
        match self.unmount(mountpoint) {
            Err(error) if connection_ended(mountpoint) => Err(error),
            Ok(()) | Err(_) => Ok(()),
        }
    }

    /// A helper that fails or is killed after it mounted leaves the mount it
    /// made on `mountpoint`, with a connection that has ended.
    fn unmount_after_failed_start(&self, mountpoint: &Path, before: Result<MountId, Errno>) {
        match (before, MountId::of(mountpoint)) {
            (Ok(before), Ok(after)) if before == after => {}
            (Ok(_), Ok(_)) => {
                if let Err(error) = self.unmount_if_connection_ended(mountpoint) {
                    tracing::warn!(%error, "the mount left by the failed fusermount3 helper could not be unmounted");
                }
            }
            (Err(error), _) | (_, Err(error)) => {
                tracing::warn!(%error, "whether the failed fusermount3 helper left a mount could not be read");
            }
        }
    }
}

/// The mount on a path. The kernel never gives the unique id of a mount to
/// another mount. A kernel that does not report that id (before Linux 6.8)
/// gives the device number of the filesystem instead, which the kernel gives
/// to another filesystem once the first is gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MountId {
    Unique(u64),
    Device { major: u32, minor: u32 },
}

impl MountId {
    /// `AT_STATX_DONT_SYNC` lets the kernel answer without a request to a FUSE
    /// mount that no process may read.
    fn of(path: &Path) -> Result<Self, Errno> {
        let unique = StatxFlags::from_bits_retain(linux_raw_sys::general::STATX_MNT_ID_UNIQUE);
        let flags = AtFlags::STATX_DONT_SYNC | AtFlags::NO_AUTOMOUNT;
        let status = statx(CWD, path, flags, unique)?;
        Ok(
            if StatxFlags::from_bits_retain(status.stx_mask).contains(unique) {
                Self::Unique(status.stx_mnt_id)
            } else {
                Self::Device {
                    major: status.stx_dev_major,
                    minor: status.stx_dev_minor,
                }
            },
        )
    }
}

/// A `statfs` on the mount fails with `ENOTCONN` once its connection has ended
/// (`fuse_statfs` in `fs/fuse/inode.c`). A process that read requests from the
/// connection and is exiting can close its descriptor of the connection after
/// the request went out, and that request fails with `ECONNABORTED` once the
/// connection ends, so it is sent again.
fn connection_ended(mountpoint: &Path) -> bool {
    loop {
        match rustix::fs::statfs(mountpoint) {
            Err(Errno::NOTCONN | Errno::CONNREFUSED) => return true,
            Err(Errno::CONNABORTED | Errno::INTR) => {}
            Ok(_) | Err(_) => return false,
        }
    }
}

/// The helper unmounts once every copy of the end of its socket is closed, in
/// every process that has one: when this is dropped, or when this process
/// ends, and when each [`AutoUnmountCopy`] is dropped.
///
/// Before it unmounts, the helper checks that the mountpoint still has the
/// same FUSE mount and that an open of it fails because the connection has
/// ended, so this is dropped after the descriptor of the connection is
/// closed (see [`Device`]). A check that sends a request to a connection that
/// no process reads would wait for a reply, and a check that a process still
/// serving the connection replies to finds the mount alive and leaves it. A
/// mount that the helper leaves is unmounted by the drop of [`Helper`].
#[derive(Debug)]
pub(crate) struct AutoUnmount {
    /// The end of the socket. It comes before the helper, so that it is
    /// closed before the drop waits for the helper.
    socket: OwnedFd,
    helper: Helper,
}

impl AutoUnmount {
    pub(crate) fn copy(&self) -> io::Result<AutoUnmountCopy> {
        Ok(AutoUnmountCopy {
            socket: self.socket.try_clone()?,
            mountpoint: self.helper.mount.mountpoint.clone(),
            helper: self.helper.mount.program.clone(),
        })
    }
}

/// The helper checks the mountpoint only once the socket in here is closed
/// as well, and `helper` and `mountpoint` let a process unmount itself first,
/// with [`Fusermount::unmount`].
#[derive(Debug)]
pub struct AutoUnmountCopy {
    pub socket: OwnedFd,
    pub mountpoint: PathBuf,
    pub helper: Fusermount,
}

/// The helper of an auto-unmount. The drop waits for the helper, which ends
/// once it has unmounted, or found the mount gone, and then unmounts the
/// mount where the helper left it. The helper starts its check only once
/// every copy of the end of its socket is closed, so the drop waits for the
/// copies in other processes as well.
#[derive(Debug)]
struct Helper {
    child: Child,
    mount: HelperMount,
}

impl Drop for Helper {
    fn drop(&mut self) {
        match self.child.wait() {
            Ok(status) if status.success() => {}
            Ok(status) => {
                tracing::warn!(%status, "the fusermount3 helper of the auto-unmount ended with an error");
            }
            Err(error) => {
                tracing::warn!(%error, "the fusermount3 helper of the auto-unmount could not be waited for");
            }
        }
        self.mount.unmount_if_left();
    }
}

/// The mount made by the helper of an auto-unmount, with the id read on
/// `mountpoint` once the helper handed over the connection.
///
/// The check that the helper makes before it unmounts misses the mount where
/// other mounts leave the copy of the mount namespace made for the check
/// while it reads `/proc/mounts`, as they do when another process removes the
/// directories the mounts sit on. The check counts the entries, adds entries
/// with a bind mount, and skips as many entries as it counted before it looks
/// for the mount, so each mount that left meanwhile shifts the match onto one
/// of the added entries (`check_is_mount_child` in `util/fusermount.c` of
/// libfuse 3.18). The helper then ends with success and leaves the mount.
/// [`HelperMount::unmount_if_left`] can go once the installed libfuse checks
/// the mount without counting the entries.
#[derive(Debug)]
struct HelperMount {
    program: Fusermount,
    mountpoint: PathBuf,
    id: MountId,
}

impl HelperMount {
    fn read(program: &Fusermount, mountpoint: PathBuf) -> Result<Self, Errno> {
        Ok(Self {
            program: program.clone(),
            id: MountId::of(&mountpoint)?,
            mountpoint,
        })
    }

    fn unmount_if_left(&self) {
        let mountpoint = self.mountpoint.display();
        match presence(MountId::of(&self.mountpoint), self.id) {
            Presence::Elsewhere => {}
            Presence::Unreadable(error) => {
                tracing::warn!(%error, %mountpoint, "whether the fusermount3 helper left the mount it made could not be read");
            }
            Presence::Same => {
                tracing::warn!(%mountpoint, "the fusermount3 helper ended and left the mount it made, which is unmounted here if its connection has ended");
                if let Err(error) = self.program.unmount_if_connection_ended(&self.mountpoint) {
                    tracing::warn!(%error, %mountpoint, "the mount left by the fusermount3 helper could not be unmounted");
                }
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Presence {
    Same,
    Elsewhere,
    Unreadable(Errno),
}

/// A mountpoint that is gone (`ENOENT`, `ENOTDIR`) has no mount.
fn presence(read: Result<MountId, Errno>, wanted: MountId) -> Presence {
    match read {
        Ok(id) if id == wanted => Presence::Same,
        Ok(_) | Err(Errno::NOENT | Errno::NOTDIR) => Presence::Elsewhere,
        Err(error) => Presence::Unreadable(error),
    }
}

fn end(socket: OwnedFd, helper: Child) {
    drop(socket);
    match helper.wait_with_output() {
        Ok(output) => log_helper_output(&output.stderr),
        Err(error) => tracing::warn!(%error, "the fusermount3 helper could not be waited for"),
    }
}

/// A copy of the end of the helper may live on in another process, such as
/// one started by the helper, so the socket alone does not show that the
/// helper ended: its process is watched as well, where the kernel gives out a
/// descriptor for it.
fn receive_descriptor(socket: &OwnedFd, helper: &Child) -> io::Result<Received> {
    let Ok(ended) = pidfd_open(Pid::from_child(helper), PidfdFlags::empty()) else {
        return Ok(receive(socket, RecvFlags::empty())?);
    };
    loop {
        let mut events = [
            PollFd::new(socket, PollFlags::IN),
            PollFd::new(&ended, PollFlags::IN),
        ];
        match poll(&mut events, None) {
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            Err(error) => return Err(error.into()),
        }
        if !events[0].revents().is_empty() {
            return Ok(receive(socket, RecvFlags::empty())?);
        }
        if !events[1].revents().is_empty() {
            return match receive(socket, RecvFlags::DONTWAIT) {
                Err(Errno::AGAIN) => Ok(Received::Missing(NotReceived::HelperEnded)),
                received => Ok(received?),
            };
        }
    }
}

#[derive(Debug)]
enum Received {
    Descriptor(OwnedFd),
    Missing(NotReceived),
}

fn receive(socket: &OwnedFd, flags: RecvFlags) -> Result<Received, Errno> {
    let mut byte = [0];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let received = loop {
        match recvmsg(
            socket,
            &mut [IoSliceMut::new(&mut byte)],
            &mut control,
            flags | RecvFlags::CMSG_CLOEXEC,
        ) {
            Err(Errno::INTR) => {}
            received => break received?,
        }
    };
    if received.bytes == 0 {
        return Ok(Received::Missing(NotReceived::EndOfStream));
    }
    Ok(control
        .drain()
        .find_map(|message| match message {
            RecvAncillaryMessage::ScmRights(mut descriptors) => descriptors.next(),
            _ => None,
        })
        .map_or(
            Received::Missing(NotReceived::NoDescriptor),
            Received::Descriptor,
        ))
}

fn refused(socket: OwnedFd, helper: Child, reason: NotReceived) -> MountError {
    // A helper that waits for this end to close never ends otherwise.
    drop(socket);
    match helper.wait_with_output() {
        Ok(output) => MountError::Refused {
            status: output.status,
            message: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            reason,
        },
        Err(error) => MountError::Helper(error),
    }
}

fn log_helper_output(said: &[u8]) {
    let said = String::from_utf8_lossy(said);
    if !said.trim().is_empty() {
        tracing::warn!(said = %said.trim(), "the fusermount3 helper wrote to its standard error");
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use super::*;
    use crate::mount::MountSource;

    fn options() -> MountOptions {
        MountOptions {
            source: MountSource::new("voidport").expect("a plain source"),
            default_permissions: true,
            allow_other: false,
            read_only: false,
            auto_unmount: None,
        }
    }

    #[test]
    fn the_helper_gets_one_comma_separated_list_of_what_is_set() {
        assert_eq!(
            helper_options(&options()),
            "fsname=voidport,default_permissions"
        );
        let everything = MountOptions {
            allow_other: true,
            read_only: true,
            auto_unmount: Some(Fusermount("fusermount3".into())),
            ..options()
        };
        assert_eq!(
            helper_options(&everything),
            "fsname=voidport,default_permissions,allow_other,ro,auto_unmount"
        );
    }

    #[test]
    fn a_helper_that_sends_nothing_is_a_refusal_with_its_message() {
        let (ours, theirs) = socketpair(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("a socket pair");
        let helper = Program::new("sh")
            .args(["-c", "echo 'user_allow_other is not set' >&2; exit 1"])
            .stderr(Stream::Piped)
            .spawn()
            .expect("sh starts");
        let Received::Missing(reason) = receive_descriptor(&ours, &helper).expect("received")
        else {
            panic!("a descriptor arrived");
        };
        assert_eq!(reason, NotReceived::HelperEnded);
        drop(theirs);
        let MountError::Refused {
            status, message, ..
        } = refused(ours, helper, reason)
        else {
            panic!("a refusal");
        };
        assert_eq!(status.code(), Some(1));
        assert_eq!(message, "user_allow_other is not set");
    }

    #[test]
    fn an_answer_without_a_descriptor_names_what_the_socket_showed() {
        use rustix::net::{SendFlags, send};

        let (ours, theirs) = socketpair(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("a socket pair");
        let missing = |flags| match receive(&ours, flags) {
            Ok(Received::Missing(reason)) => Ok(reason),
            Ok(Received::Descriptor(_)) => panic!("a descriptor arrived"),
            Err(error) => Err(error),
        };
        assert_eq!(send(&theirs, b"\0", SendFlags::empty()), Ok(1));
        assert_eq!(missing(RecvFlags::empty()), Ok(NotReceived::NoDescriptor));
        assert_eq!(missing(RecvFlags::DONTWAIT), Err(Errno::AGAIN));
        drop(theirs);
        assert_eq!(missing(RecvFlags::empty()), Ok(NotReceived::EndOfStream));
    }

    #[test]
    fn a_helper_that_ends_with_an_error_did_not_unmount() {
        let mountpoint = Path::new("/mountpoint");
        assert!(Fusermount("true".into()).unmount(mountpoint).is_ok());
        let Err(UnmountError::Refused { status, .. }) =
            Fusermount("false".into()).unmount(mountpoint)
        else {
            panic!("a refusal");
        };
        assert_eq!(status.code(), Some(1));
    }

    #[test]
    fn the_last_drop_of_the_device_ends_the_helper_and_waits_for_it() {
        use std::sync::Arc;

        use rustix::event::Timespec;

        let (ours, theirs) = socketpair(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("a socket pair");
        // `cat` stands in for the helper: it reads its end until the socket
        // closes, and then ends.
        let helper = Program::new("cat")
            .stdin(Stream::Descriptor(theirs.as_fd()))
            .stderr(Stream::Inherit)
            .spawn()
            .expect("cat starts");
        drop(theirs);
        let ended = pidfd_open(Pid::from_child(&helper), PidfdFlags::empty()).expect("a pidfd");
        let has_ended = || {
            let mut events = [PollFd::new(&ended, PollFlags::IN)];
            poll(&mut events, Some(&Timespec::default())).expect("polled") == 1
        };
        let mount = HelperMount::read(&Fusermount::new("false"), PathBuf::from("/"))
            .expect("the mount on / is read");
        let device = Arc::new(
            crate::device::tests::discarding().unmounted_by(AutoUnmount {
                socket: ours,
                helper: Helper {
                    child: helper,
                    mount,
                },
            }),
        );
        let notifier = Arc::clone(&device);
        drop(device);
        assert!(!has_ended(), "a copy of the device is left");
        drop(notifier);
        assert!(has_ended());
    }

    #[test]
    fn the_mount_read_again_is_the_same_elsewhere_or_unreadable() {
        let wanted = MountId::Unique(7);
        assert_eq!(presence(Ok(wanted), wanted), Presence::Same);
        assert_eq!(
            presence(Ok(MountId::Unique(8)), wanted),
            Presence::Elsewhere
        );
        assert_eq!(presence(Err(Errno::NOENT), wanted), Presence::Elsewhere);
        assert_eq!(presence(Err(Errno::NOTDIR), wanted), Presence::Elsewhere);
        assert_eq!(
            presence(Err(Errno::ACCESS), wanted),
            Presence::Unreadable(Errno::ACCESS)
        );
    }

    #[test]
    fn the_descriptor_sent_is_received() {
        use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};

        let (ours, theirs) = socketpair(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("a socket pair");
        let (reader, writer) = std::io::pipe().expect("a pipe");
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        let sent = [writer.as_fd()];
        assert!(control.push(SendAncillaryMessage::ScmRights(&sent)));
        let written = sendmsg(
            &theirs,
            &[std::io::IoSlice::new(b"\0")],
            &mut control,
            SendFlags::empty(),
        )
        .expect("sent");
        assert_eq!(written, 1);
        drop(writer);

        let Received::Descriptor(received) = receive(&ours, RecvFlags::empty()).expect("received")
        else {
            panic!("no descriptor arrived");
        };
        let written =
            rustix::io::write(&received, b"x").expect("the descriptor received is the pipe");
        assert_eq!(written, 1);
        drop(received);
        let mut read = Vec::new();
        let mut reader = reader;
        let length = reader.read_to_end(&mut read).expect("read");
        assert_eq!(length, 1);
        assert_eq!(read, b"x");
    }
}
