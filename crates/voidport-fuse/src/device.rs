mod attach;

use std::io::{self, IoSlice};
use std::mem::MaybeUninit;
use std::ops::Deref;
use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, OwnedFd};

use rustix::event::{PollFd, PollFlags, Timespec, epoll, poll};
use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;
use zerocopy::IntoBytes as _;
use zerocopy::byteorder::native_endian::{I32, U32, U64};

use crate::abi::{NotifyCode, OutHeader};
use crate::mount::{AutoUnmount, AutoUnmountCopy};
use crate::stop::Stop;

const LAST_STANDARD_STREAM: i32 = 2;

const LAST_ERRNO: i32 = 511;

#[derive(Debug)]
pub(crate) struct Device {
    descriptor: OwnedFd,
    auto_unmount: Option<AutoUnmount>,
}

impl Device {
    pub(crate) fn open() -> io::Result<Self> {
        let descriptor =
            rustix::fs::open("/dev/fuse", OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())?;
        Self::new(descriptor)
    }

    pub(crate) fn new(descriptor: OwnedFd) -> io::Result<Self> {
        let descriptor = above_standard_streams(descriptor)?;
        rustix::io::ioctl_fionbio(&descriptor, true)?;
        Ok(Self {
            descriptor,
            auto_unmount: None,
        })
    }

    pub(crate) fn unmounted_by(self, auto_unmount: AutoUnmount) -> Self {
        Self {
            auto_unmount: Some(auto_unmount),
            ..self
        }
    }

    pub(crate) fn copy_auto_unmount(&self) -> io::Result<Option<AutoUnmountCopy>> {
        self.auto_unmount
            .as_ref()
            .map(AutoUnmount::copy)
            .transpose()
    }

    pub(crate) fn clone_connection(&self) -> io::Result<Self> {
        let clone = Self::open()?;
        attach::attach(clone.descriptor.as_fd(), self.descriptor.as_fd())?;
        Ok(clone)
    }

    pub(crate) fn read(&self, buffer: &mut [u8]) -> Result<usize, Errno> {
        loop {
            match rustix::io::read(&self.descriptor, &mut *buffer) {
                Err(Errno::NOENT | Errno::INTR) => {}
                Err(Errno::AGAIN) => {
                    wait(&mut [PollFd::new(&self.descriptor, PollFlags::IN)])?;
                }
                read => return read,
            }
        }
    }

    pub(crate) fn connection_ended(&self) -> bool {
        let mut reported = [PollFd::new(&self.descriptor, PollFlags::empty())];
        poll(&mut reported, Some(&Timespec::default()))
            .is_ok_and(|_| reported[0].revents().contains(PollFlags::ERR))
    }

    pub(crate) fn reply_ok(&self, unique: u64, payload: [&[u8]; 2]) -> Result<(), Errno> {
        self.write(unique, 0, payload)
    }

    pub(crate) fn reply_error(&self, unique: u64, error: Errno) -> Result<(), Errno> {
        self.write(unique, -reply_errno(error), [&[], &[]])
    }

    pub(crate) fn notify(&self, code: NotifyCode, payload: [&[u8]; 2]) -> Result<(), Errno> {
        match self.write(0, code.wire(), payload) {
            Err(Errno::INVAL) if self.connection_ended() => Err(Errno::NODEV),
            other => other,
        }
    }

    fn write(&self, unique: u64, error: i32, payload: [&[u8]; 2]) -> Result<(), Errno> {
        let header = header(unique, error, payload_len(payload.as_slice())?)?;
        let parts = [
            IoSlice::new(header.as_bytes()),
            IoSlice::new(payload[0]),
            IoSlice::new(payload[1]),
        ];
        rustix::io::writev(&self.descriptor, &parts).map(drop)
    }

    pub(crate) fn reply_ok_vectored(
        &self,
        unique: u64,
        payload: &[IoSlice<'_>],
    ) -> Result<(), Errno> {
        let header = header(unique, 0, payload_len(payload)?)?;
        let mut parts = [IoSlice::new(&[]); PAYLOAD_SLICES + 1];
        let parts = parts.get_mut(..=payload.len()).ok_or(Errno::TOOBIG)?;
        parts[0] = IoSlice::new(header.as_bytes());
        parts[1..].copy_from_slice(payload);
        rustix::io::writev(&self.descriptor, parts).map(drop)
    }
}

pub(crate) const PAYLOAD_SLICES: usize = linux_raw_sys::general::UIO_MAXIOV as usize - 1;

fn payload_len(payload: &[impl Deref<Target = [u8]>]) -> Result<usize, Errno> {
    payload
        .iter()
        .try_fold(0usize, |length, slice| length.checked_add(slice.len()))
        .ok_or(Errno::TOOBIG)
}

fn header(unique: u64, error: i32, payload: usize) -> Result<OutHeader, Errno> {
    let length = size_of::<OutHeader>()
        .checked_add(payload)
        .ok_or(Errno::TOOBIG)?;
    Ok(OutHeader {
        len: U32::new(u32::try_from(length).map_err(|_| Errno::TOOBIG)?),
        error: I32::new(error),
        unique: U64::new(unique),
    })
}

fn wait(ready: &mut [PollFd<'_>]) -> Result<(), Errno> {
    match poll(ready, None) {
        Ok(_) | Err(Errno::INTR) => Ok(()),
        Err(error) => Err(error),
    }
}

pub(crate) struct ReadWaiter<'a> {
    device: &'a Device,
    stop: &'a Stop,
    sibling_stop: Option<&'a Stop>,
    epoll: Option<OwnedFd>,
}

impl<'a> ReadWaiter<'a> {
    pub(crate) fn new(
        device: &'a Device,
        stop: &'a Stop,
        sibling_stop: Option<&'a Stop>,
        exclusive: bool,
    ) -> Self {
        let epoll = match create_epoll(device, stop, sibling_stop, exclusive) {
            Ok(epoll) => Some(epoll),
            Err(error) => {
                tracing::warn!(
                    %error,
                    "could not set up epoll for FUSE reader; falling back to poll"
                );
                None
            }
        };
        Self {
            device,
            stop,
            sibling_stop,
            epoll,
        }
    }

    pub(crate) fn read(&self, buffer: &mut [u8]) -> Result<Option<usize>, Errno> {
        let stopped =
            || self.stop.is_requested() || self.sibling_stop.is_some_and(Stop::is_requested);
        while !stopped() {
            match rustix::io::read(&self.device.descriptor, &mut *buffer) {
                Err(Errno::NOENT | Errno::INTR) => {}
                Err(Errno::AGAIN) => self.wait()?,
                read => return read.map(Some),
            }
        }
        Ok(None)
    }

    fn wait(&self) -> Result<(), Errno> {
        if let Some(epoll) = &self.epoll {
            let mut events = [MaybeUninit::<epoll::Event>::uninit(); 3];
            return match epoll::wait(epoll, &mut events, None) {
                Ok(_) | Err(Errno::INTR) => Ok(()),
                Err(error) => Err(error),
            };
        }
        match self.sibling_stop {
            Some(sibling) => wait(&mut [
                PollFd::new(&self.stop.pipe(), PollFlags::IN),
                PollFd::new(&sibling.pipe(), PollFlags::IN),
                PollFd::new(&self.device.descriptor, PollFlags::IN),
            ]),
            None => wait(&mut [
                PollFd::new(&self.stop.pipe(), PollFlags::IN),
                PollFd::new(&self.device.descriptor, PollFlags::IN),
            ]),
        }
    }
}

fn create_epoll(
    device: &Device,
    stop: &Stop,
    sibling_stop: Option<&Stop>,
    exclusive: bool,
) -> Result<OwnedFd, Errno> {
    let epoll = epoll::create(epoll::CreateFlags::CLOEXEC)?;
    epoll::add(
        &epoll,
        stop.pipe(),
        epoll::EventData::new_u64(0),
        epoll::EventFlags::IN,
    )?;
    if let Some(sibling) = sibling_stop {
        epoll::add(
            &epoll,
            sibling.pipe(),
            epoll::EventData::new_u64(1),
            epoll::EventFlags::IN,
        )?;
    }
    let flags = if exclusive {
        epoll::EventFlags::IN | epoll::EventFlags::EXCLUSIVE
    } else {
        epoll::EventFlags::IN
    };
    match epoll::add(&epoll, device.as_fd(), epoll::EventData::new_u64(2), flags) {
        Ok(()) => Ok(epoll),
        Err(Errno::INVAL) if exclusive => {
            epoll::add(
                &epoll,
                device.as_fd(),
                epoll::EventData::new_u64(2),
                epoll::EventFlags::IN,
            )?;
            Ok(epoll)
        }
        Err(error) => Err(error),
    }
}

pub(crate) fn above_standard_streams(descriptor: OwnedFd) -> io::Result<OwnedFd> {
    if descriptor.as_raw_fd() > LAST_STANDARD_STREAM {
        return Ok(descriptor);
    }
    Ok(rustix::io::fcntl_dupfd_cloexec(
        &descriptor,
        LAST_STANDARD_STREAM + 1,
    )?)
}

fn reply_errno(error: Errno) -> i32 {
    match error.raw_os_error() {
        errno @ 1..=LAST_ERRNO => errno,
        _ => Errno::IO.raw_os_error(),
    }
}

impl From<Device> for OwnedFd {
    fn from(device: Device) -> Self {
        device.descriptor
    }
}

impl AsFd for Device {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.descriptor.as_fd()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::Shutdown;
    use std::os::unix::net::UnixDatagram;

    use zerocopy::FromBytes as _;

    use super::*;

    pub(crate) fn kernel(requests: &[Vec<u8>]) -> (Device, UnixDatagram) {
        let (ours, theirs) = UnixDatagram::pair().expect("a socket pair");
        for request in requests {
            assert_eq!(
                theirs.send(request).expect("the request is sent"),
                request.len()
            );
        }
        ours.shutdown(Shutdown::Read).expect("the input ends");
        (
            Device {
                descriptor: OwnedFd::from(ours),
                auto_unmount: None,
            },
            theirs,
        )
    }

    pub(crate) fn answer(kernel: &UnixDatagram) -> (OutHeader, Vec<u8>) {
        let mut message = vec![0; 1 << 16];
        let length = kernel.recv(&mut message).expect("a message");
        let (header, payload) = OutHeader::read_from_prefix(&message[..length]).expect("a header");
        assert_eq!(
            header.len.get() as usize,
            length,
            "the header gives the length written"
        );
        (header, payload.to_vec())
    }

    pub(crate) fn discarding() -> Device {
        let null = std::fs::File::options()
            .write(true)
            .open("/dev/null")
            .expect("/dev/null opens");
        Device {
            descriptor: OwnedFd::from(null),
            auto_unmount: None,
        }
    }

    #[test]
    fn a_message_is_one_header_with_the_whole_length_and_the_payload() {
        let (device, kernel) = kernel(&[]);
        device.reply_ok(42, [b"ab", b"cde"]).expect("written");
        let (header, payload) = answer(&kernel);
        assert_eq!(header.len.get(), 21);
        assert_eq!(header.error.get(), 0);
        assert_eq!(header.unique.get(), 42);
        assert_eq!(payload, b"abcde");
    }

    #[test]
    fn a_vectored_message_is_one_header_with_the_sum_of_its_slices() {
        let (device, kernel) = kernel(&[]);
        let slices = [b"ab".as_slice(), b"", b"cdefg", b"h"].map(IoSlice::new);
        device.reply_ok_vectored(42, &slices).expect("written");
        let (header, payload) = answer(&kernel);
        assert_eq!(header.len.get() as usize, size_of::<OutHeader>() + 8);
        assert_eq!((header.error.get(), header.unique.get()), (0, 42));
        assert_eq!(payload, b"abcdefgh");
    }

    #[test]
    fn a_vectored_message_of_as_many_slices_as_a_writev_takes_is_written_whole() {
        let (device, kernel) = kernel(&[]);
        let bytes: Vec<u8> = (0..PAYLOAD_SLICES).map(|at| at.to_le_bytes()[0]).collect();
        let slices: Vec<IoSlice<'_>> = bytes.chunks(1).map(IoSlice::new).collect();
        device.reply_ok_vectored(7, &slices).expect("written");
        let (_, payload) = answer(&kernel);
        assert_eq!(payload, bytes);

        let one_more: Vec<IoSlice<'_>> = slices
            .iter()
            .copied()
            .chain(std::iter::once(IoSlice::new(b"x")))
            .collect();
        assert_eq!(device.reply_ok_vectored(7, &one_more), Err(Errno::TOOBIG));
    }

    #[test]
    fn an_error_is_the_header_alone_with_the_negative_errno() {
        let (device, kernel) = kernel(&[]);
        device.reply_error(77, Errno::NOENT).expect("written");
        let (header, payload) = answer(&kernel);
        assert_eq!(header.error.get(), -Errno::NOENT.raw_os_error());
        assert_eq!(header.unique.get(), 77);
        assert_eq!(payload, [] as [u8; 0]);
    }

    #[test]
    fn an_errno_outside_what_the_kernel_takes_becomes_eio() {
        for beyond in [512, 4095] {
            assert_eq!(
                reply_errno(Errno::from_raw_os_error(beyond)),
                Errno::IO.raw_os_error()
            );
        }
        assert_eq!(reply_errno(Errno::ACCESS), Errno::ACCESS.raw_os_error());
    }

    #[test]
    fn a_notification_is_a_message_for_request_zero_with_its_code() {
        let (device, kernel) = kernel(&[]);
        device
            .notify(NotifyCode::Resend, [&[], &[]])
            .expect("written");
        let (header, payload) = answer(&kernel);
        assert_eq!(
            (header.unique.get(), header.error.get()),
            (0, NotifyCode::Resend.wire())
        );
        assert_eq!(payload, [] as [u8; 0]);
    }

    #[test]
    fn a_descriptor_above_the_standard_streams_is_not_moved() {
        let (ours, _theirs) = UnixDatagram::pair().expect("a socket pair");
        let descriptor = OwnedFd::from(ours);
        let number = descriptor.as_raw_fd();
        assert!(number > LAST_STANDARD_STREAM);
        let returned = above_standard_streams(descriptor).expect("not moved");
        assert_eq!(returned.as_raw_fd(), number);
    }

    #[test]
    fn a_descriptor_whose_reads_do_not_wait_waits_for_the_next_request() {
        let (ours, theirs) = UnixDatagram::pair().expect("a socket pair");
        ours.set_nonblocking(true).expect("reads do not wait");
        let device = Device {
            descriptor: OwnedFd::from(ours),
            auto_unmount: None,
        };
        std::thread::scope(|scope| {
            let sender = scope.spawn(|| theirs.send(b"request").expect("sent"));
            assert_eq!(device.read(&mut [0; 16]), Ok(7));
            assert_eq!(sender.join().expect("the sender ends"), 7);
        });
    }

    #[test]
    fn read_waiter_uses_epoll_and_wakes_on_request_or_stop() {
        let (ours, theirs) = UnixDatagram::pair().expect("a socket pair");
        let device = Device::new(OwnedFd::from(ours)).expect("a device");
        let (stop, running) = crate::stop().expect("a stop");
        let (sibling_stop, sibling_stopper) = crate::stop().expect("a sibling stop");
        let waiter = ReadWaiter::new(&device, &stop, Some(&sibling_stop), true);
        assert!(waiter.epoll.is_some());
        std::thread::scope(|scope| {
            let sender = scope.spawn(|| theirs.send(b"request").expect("sent"));
            assert_eq!(waiter.read(&mut [0; 16]), Ok(Some(7)));
            assert_eq!(sender.join().expect("the sender ends"), 7);
        });
        std::thread::scope(|scope| {
            let reading = scope.spawn(|| waiter.read(&mut [0; 16]));
            drop(sibling_stopper);
            assert_eq!(reading.join().expect("the reader ends"), Ok(None));
        });
        drop(running);
    }

    #[test]
    fn read_waiter_falls_back_to_poll_when_epoll_rejects_the_descriptor() {
        let null = std::fs::File::options()
            .read(true)
            .open("/dev/null")
            .expect("/dev/null opens");
        let device = Device {
            descriptor: OwnedFd::from(null),
            auto_unmount: None,
        };
        let (stop, stopper) = crate::stop().expect("a stop");
        let waiter = ReadWaiter::new(&device, &stop, None, true);
        assert!(waiter.epoll.is_none());
        drop(stopper);
        assert_eq!(waiter.read(&mut [0; 16]), Ok(None));
    }
}
