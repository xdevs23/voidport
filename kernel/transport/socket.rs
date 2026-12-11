// SPDX-License-Identifier: GPL-2.0

use core::mem::{offset_of, MaybeUninit};
use core::num::{NonZeroU16, NonZeroUsize};
use core::ptr::NonNull;

use kernel::bindings;
use kernel::error::{to_result, Error};
use kernel::prelude::*;
use kernel::task::{MAX_SCHEDULE_TIMEOUT, TASK_NORMAL};
use voidport_bindings as generated;

use crate::task::fatal_signal_pending;

pub struct Network {
    net: NonNull<bindings::net>,
}

// SAFETY: a namespace reference is not tied to the task that took it, and it
// is given back from whichever task drops it.
unsafe impl Send for Network {}

// SAFETY: the namespace is only handed to socket creation, which takes its
// own synchronization.
unsafe impl Sync for Network {}

impl Network {
    /// # Safety
    ///
    /// `net` points to a live network namespace for the duration of the call,
    /// one the caller has a reference to.
    pub unsafe fn get(net: *mut bindings::net) -> Self {
        // SAFETY: the namespace is live and already referenced, per the
        // caller's contract, so its count cannot drop to zero meanwhile.
        #[cfg(CONFIG_NET_NS)]
        unsafe {
            generated::get_net_ns(&raw mut (*net.cast::<generated::net>()).ns)
        };
        Self {
            // SAFETY: a pointer to a live namespace is not null.
            net: unsafe { NonNull::new_unchecked(net) },
        }
    }

    pub(crate) fn as_ptr(&self) -> *mut bindings::net {
        self.net.as_ptr()
    }
}

impl Drop for Network {
    fn drop(&mut self) {
        #[cfg(CONFIG_NET_NS)]
        {
            // SAFETY: the namespace is live while this value has a reference
            // to it, and so is the table of its operations.
            let (ns, put) = unsafe {
                let ns = &raw mut (*self.net.as_ptr().cast::<generated::net>()).ns;
                (ns, (*(*ns).ops.cast::<generated::proc_ns_operations>()).put)
            };
            match put {
                // SAFETY: gives back the reference this value has, exactly once.
                Some(put) => unsafe { put(ns) },
                None => {
                    // SAFETY: a warning needs no context.
                    unsafe { bindings::WARN_ON(true) };
                }
            }
        }
    }
}

pub(crate) const UNIX_PATH_MAX: usize = generated::UNIX_PATH_MAX as usize;

type Storage = bindings::__kernel_sockaddr_storage;

const SUN_PATH: usize = offset_of!(generated::sockaddr_un, sun_path);

static_assert!(bindings::AF_INET <= u16::MAX as u32);
static_assert!(bindings::AF_INET6 <= u16::MAX as u32);
static_assert!(bindings::AF_UNIX <= u16::MAX as u32);
static_assert!(size_of::<generated::sockaddr_in>() <= size_of::<Storage>());
static_assert!(align_of::<generated::sockaddr_in>() <= align_of::<Storage>());
static_assert!(size_of::<bindings::sockaddr_in6>() <= size_of::<Storage>());
static_assert!(align_of::<bindings::sockaddr_in6>() <= align_of::<Storage>());
static_assert!(align_of::<bindings::__kernel_sa_family_t>() <= align_of::<Storage>());
static_assert!(SUN_PATH + UNIX_PATH_MAX < size_of::<Storage>());

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Address {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl Address {
    pub fn parse(text: &[u8]) -> Result<Self> {
        let len = c_int::try_from(text.len()).map_err(|_| EINVAL)?;
        let source = text.as_ptr().cast::<c_char>();
        let whole = |end: *const c_char| end == source.wrapping_add(text.len());
        let mut end = core::ptr::null();
        let mut v4 = [0u8; 4];
        // SAFETY: the parser reads at most `len` bytes of `text`, writes at
        // most the four bytes of `v4` and stores a pointer into `text` in `end`.
        if unsafe { generated::in4_pton(source, len, v4.as_mut_ptr(), -1, &mut end) } == 1
            && whole(end)
        {
            return Ok(Self::V4(v4));
        }
        let mut v6 = [0u8; 16];
        // SAFETY: as above, with the sixteen bytes of `v6`.
        if unsafe { generated::in6_pton(source, len, v6.as_mut_ptr(), -1, &mut end) } == 1
            && whole(end)
        {
            return Ok(Self::V6(v6));
        }
        Err(EINVAL)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnixPath {
    bytes: [u8; UNIX_PATH_MAX],
    len: usize,
}

impl UnixPath {
    pub fn new(path: &[u8]) -> Result<Self> {
        if path.first() != Some(&b'/') || path.len() > UNIX_PATH_MAX || path.contains(&0) {
            return Err(EINVAL);
        }
        let mut bytes = [0; UNIX_PATH_MAX];
        bytes[..path.len()].copy_from_slice(path);
        Ok(Self {
            bytes,
            len: path.len(),
        })
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Endpoint {
    Tcp {
        address: Address,
        port: NonZeroU16,
    },
    Unix(UnixPath),
}

impl Endpoint {
    fn family(&self) -> u16 {
        match self {
            Self::Tcp {
                address: Address::V4(_),
                ..
            } => bindings::AF_INET as u16,
            Self::Tcp {
                address: Address::V6(_),
                ..
            } => bindings::AF_INET6 as u16,
            Self::Unix(_) => bindings::AF_UNIX as u16,
        }
    }
}

struct EndpointAddress {
    storage: Storage,
    len: usize,
}

impl EndpointAddress {
    fn of(endpoint: &Endpoint) -> Self {
        let mut storage: Storage = pin_init::zeroed();
        let base = (&raw mut storage).cast::<u8>();
        let len = match endpoint {
            Endpoint::Tcp {
                address: Address::V4(bytes),
                port,
            } => {
                let address = generated::sockaddr_in {
                    sin_family: endpoint.family(),
                    sin_port: port.get().to_be(),
                    sin_addr: generated::in_addr {
                        s_addr: u32::from_ne_bytes(*bytes),
                    },
                    ..pin_init::zeroed()
                };
                // SAFETY: the storage is at least as large and as aligned as
                // the address, asserted at compile time.
                unsafe { base.cast::<generated::sockaddr_in>().write(address) };
                size_of::<generated::sockaddr_in>()
            }
            Endpoint::Tcp {
                address: Address::V6(bytes),
                port,
            } => {
                let address = bindings::sockaddr_in6 {
                    sin6_family: endpoint.family(),
                    sin6_port: port.get().to_be(),
                    sin6_addr: bindings::in6_addr {
                        in6_u: bindings::in6_addr__bindgen_ty_1 { u6_addr8: *bytes },
                    },
                    ..Default::default()
                };
                // SAFETY: as above, for the IPv6 address.
                unsafe { base.cast::<bindings::sockaddr_in6>().write(address) };
                size_of::<bindings::sockaddr_in6>()
            }
            Endpoint::Unix(path) => {
                let path = path.as_bytes();
                // SAFETY: the family is the storage's aligned first field. The
                // path has at most UNIX_PATH_MAX bytes, which fit in the
                // storage from SUN_PATH on with a byte to spare, and it does
                // not overlap the local storage.
                unsafe {
                    base.cast::<bindings::__kernel_sa_family_t>()
                        .write(endpoint.family());
                    core::ptr::copy_nonoverlapping(path.as_ptr(), base.add(SUN_PATH), path.len());
                }
                SUN_PATH + path.len()
            }
        };
        Self { storage, len }
    }
}

pub(crate) struct Unconnected<'a> {
    stream: Stream,
    endpoint: &'a Endpoint,
}

impl<'a> Unconnected<'a> {
    pub(crate) fn open(network: &Network, endpoint: &'a Endpoint) -> Result<Self> {
        let mut sock: *mut bindings::socket = core::ptr::null_mut();
        // SAFETY: the namespace is referenced by `network`; sock_create_kern
        // initializes the output pointer on success.
        to_result(unsafe {
            bindings::sock_create_kern(
                network.net.as_ptr(),
                c_int::from(endpoint.family()),
                bindings::sock_type_SOCK_STREAM as c_int,
                0,
                &mut sock,
            )
        })?;
        let stream = Stream {
            sock: NonNull::new(sock).ok_or(EINVAL)?,
        };
        // SAFETY: a kernel socket owned here, whose sock is set by creation
        // and has only its passive namespace reference yet.
        let sk = unsafe { (*stream.sock.as_ptr()).sk };
        // SAFETY: as above; this is the socket's one upgrade.
        unsafe { generated::sk_net_refcnt_upgrade(sk) };
        if matches!(endpoint, Endpoint::Tcp { .. }) {
            // SAFETY: the sock of a kernel TCP socket owned here.
            unsafe { generated::tcp_sock_set_nodelay(sk) };
        }
        Ok(Self { stream, endpoint })
    }

    pub(crate) fn connect(self) -> Result<Stream> {
        let mut address = EndpointAddress::of(self.endpoint);
        let len = c_int::try_from(address.len).map_err(|_| EINVAL)?;
        let sock = self.stream.sock.as_ptr();
        let storage = &raw mut address.storage;
        // SAFETY: the socket is valid. By the address's invariant its first
        // `len` bytes are a socket address of the socket's own family inside
        // storage the kernel may write the byte after a unix path into, and
        // the kernel copies them before using them.
        let connect = || unsafe {
            bindings::kernel_connect(sock, storage.cast::<bindings::sockaddr_unsized>(), len, 0)
        };
        to_result(match self.endpoint {
            Endpoint::Tcp { .. } => connect(),
            Endpoint::Unix(_) => crate::task::with_init_root(connect),
        })?;
        Ok(self.stream)
    }
}

const SCRATCH_LEN: usize = 256;

enum Received {
    Bytes(NonZeroUsize),
    EndOfStream,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Continued {
    Ends,
    Follows,
}

impl Continued {
    fn flags(self) -> c_uint {
        match self {
            Self::Ends => 0,
            Self::Follows => bindings::MSG_MORE,
        }
    }
}

pub struct Stream {
    sock: NonNull<bindings::socket>,
}

// SAFETY: the socket is not tied to the creating task; every operation takes
// its execution context from its caller.
unsafe impl Send for Stream {}

// SAFETY: the socket layer synchronizes its state. The caller serializes
// complete frames in each direction to prevent interleaved protocol bytes.
unsafe impl Sync for Stream {}

impl Stream {
    pub fn shutdown(&self) {
        self.shut(bindings::sock_shutdown_cmd_SHUT_RDWR);
    }

    pub fn shutdown_send(&self) {
        self.shut(bindings::sock_shutdown_cmd_SHUT_WR);
    }

    pub fn receive_buffer_size(&self) -> usize {
        let mut rcvbuf: c_int = 0;
        let mut len: c_int = size_of::<c_int>() as c_int;
        let kernel_ptr = |ptr: *mut c_int| {
            // SAFETY: `sockptr_t` is a C struct of a pointer union and a bool
            // bitfield, for which all-zeroes is a valid representation.
            let mut sockptr =
                unsafe { MaybeUninit::<generated::sockptr_t>::zeroed().assume_init() };
            sockptr.__bindgen_anon_1 = generated::sockptr_t__bindgen_ty_1 { kernel: ptr.cast() };
            sockptr.set_is_kernel(true);
            sockptr
        };
        // SAFETY: `self.sock` is a live kernel socket, and `optval` and
        // `optlen` point to local kernel variables of `c_int` size.
        let status = unsafe {
            generated::do_sock_getsockopt(
                self.sock.as_ptr(),
                false,
                generated::SOL_SOCKET as c_int,
                generated::SO_RCVBUF as c_int,
                kernel_ptr(&raw mut rcvbuf),
                kernel_ptr(&raw mut len),
            )
        };
        if status == 0 {
            usize::try_from(rcvbuf).unwrap_or(0)
        } else {
            0
        }
    }

    fn shut(&self, how: bindings::sock_shutdown_cmd) {
        // SAFETY: shutdown is valid concurrently with transfers on this socket.
        let _disconnected = unsafe { bindings::kernel_sock_shutdown(self.sock.as_ptr(), how) };
    }

    pub(crate) fn discard(&self, mut len: usize) -> Result {
        while len > 0 {
            match self.receive_dropped(len, bindings::MSG_WAITALL as c_int)? {
                Received::Bytes(received) => len -= received.get(),
                Received::EndOfStream => return Err(EPIPE),
            }
        }
        Ok(())
    }

    pub fn discard_to_end(&self) -> Result {
        while let Received::Bytes(_) = self.receive_dropped(usize::MAX, 0)? {}
        Ok(())
    }

    fn receive_dropped(&self, at_most: usize, flags: c_int) -> Result<Received> {
        let mut scratch = [0u8; SCRATCH_LEN];
        self.receive(&mut scratch[..at_most.min(SCRATCH_LEN)], flags)
    }

    pub fn send_interruptibly(&self, frame: &[u8]) -> Result<usize> {
        let mut sent = 0;
        while sent < frame.len() {
            sent += self.send(&frame[sent..], 0)?;
        }
        Ok(sent)
    }

    pub fn send_killably(&self, bytes: &[u8], continued: Continued) -> Result {
        let flags = continued.flags();
        let mut sent = 0;
        while sent < bytes.len() {
            match self.send(&bytes[sent..], flags) {
                Ok(count) => sent += count,
                Err(error) if error == ERESTARTSYS || error == EINTR => {
                    return self.send_through_signals(&bytes[sent..], flags);
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn send_through_signals(&self, bytes: &[u8], flags: c_uint) -> Result {
        let mut wait = MaybeUninit::<bindings::wait_queue_entry>::uninit();
        // SAFETY: the socket is valid. `init_wait` sets every field of the
        // entry, which remains on this stack frame until it is removed from
        // the queue below.
        let queue = unsafe {
            let queue = &raw mut (*self.sock.as_ptr()).wq.wait;
            bindings::init_wait(wait.as_mut_ptr());
            (*wait.as_mut_ptr()).func = Some(wake_sleeper);
            bindings::add_wait_queue(queue, wait.as_mut_ptr());
            queue
        };
        let mut sent = 0;
        let outcome = loop {
            if sent == bytes.len() {
                break Ok(());
            }
            match self.send(&bytes[sent..], bindings::MSG_DONTWAIT | flags) {
                Ok(count) => sent += count,
                Err(error) if error == EAGAIN => {
                    // SAFETY: the entry is on the queue of the socket.
                    let _remaining_timeout = unsafe {
                        bindings::wait_woken(
                            wait.as_mut_ptr(),
                            bindings::TASK_KILLABLE,
                            MAX_SCHEDULE_TIMEOUT,
                        )
                    };
                    if fatal_signal_pending() {
                        break Err(ERESTARTSYS);
                    }
                }
                Err(error) => break Err(error),
            }
        };
        // SAFETY: the entry was added to `queue` above, which the socket has
        // for as long as it is valid.
        unsafe { bindings::remove_wait_queue(queue, wait.as_mut_ptr()) };
        outcome
    }

    fn send(&self, chunk: &[u8], flags: c_uint) -> Result<usize> {
        let mut vector = bindings::kvec {
            iov_base: chunk.as_ptr().cast_mut().cast::<c_void>(),
            iov_len: chunk.len(),
        };
        let mut message = bindings::msghdr {
            msg_flags: bindings::MSG_NOSIGNAL | flags,
            ..Default::default()
        };
        // SAFETY: the socket and borrowed kernel buffer remain live for the
        // call; the iterator cannot read beyond the supplied slice.
        advance(unsafe {
            bindings::kernel_sendmsg(
                self.sock.as_ptr(),
                &mut message,
                &mut vector,
                1,
                chunk.len(),
            )
        })
    }

    pub(crate) fn receive_exact(&self, buf: &mut [u8]) -> Result {
        let mut filled = 0;
        while filled < buf.len() {
            match self.receive(&mut buf[filled..], bindings::MSG_WAITALL as c_int)? {
                Received::Bytes(received) => filled += received.get(),
                Received::EndOfStream => return Err(EPIPE),
            }
        }
        Ok(())
    }

    pub(crate) fn receive_exact_and_arrived(
        &self,
        buf: &mut [u8],
        after: &mut [u8],
    ) -> Result<usize> {
        let mut filled = 0;
        while filled < buf.len() {
            match self.receive_vectored(&mut [&mut buf[filled..], after], 0)? {
                Received::Bytes(received) => filled += received.get(),
                Received::EndOfStream => return Err(EPIPE),
            }
        }
        Ok(filled - buf.len())
    }

    fn receive(&self, buf: &mut [u8], flags: c_int) -> Result<Received> {
        self.receive_vectored(&mut [buf], flags)
    }

    fn receive_vectored<const N: usize>(
        &self,
        bufs: &mut [&mut [u8]; N],
        flags: c_int,
    ) -> Result<Received> {
        let room = bufs.iter().map(|buf| buf.len()).sum();
        let mut vectors = bufs.each_mut().map(|buf| bindings::kvec {
            iov_base: buf.as_mut_ptr().cast::<c_void>(),
            iov_len: buf.len(),
        });
        let mut message = bindings::msghdr::default();
        // SAFETY: the socket is valid and the writable kernel buffers are
        // exclusively borrowed for the call's entire duration.
        let received = unsafe {
            bindings::kernel_recvmsg(
                self.sock.as_ptr(),
                &mut message,
                vectors.as_mut_ptr(),
                N,
                room,
                flags,
            )
        };
        to_result(received)?;
        let received = usize::try_from(received).map_err(|_| EINVAL)?;
        Ok(NonZeroUsize::new(received).map_or(Received::EndOfStream, Received::Bytes))
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        // SAFETY: the socket is exclusively owned here, released exactly once.
        unsafe { bindings::sock_release(self.sock.as_ptr()) };
    }
}

/// # Safety
///
/// The wait queue calls it with one of its entries and the arguments of a
/// wakeup.
unsafe extern "C" fn wake_sleeper(
    wait: *mut bindings::wait_queue_entry,
    _mode: c_uint,
    sync: c_int,
    key: *mut c_void,
) -> c_int {
    // SAFETY: the arguments of the wakeup, per the caller's contract.
    unsafe { bindings::woken_wake_function(wait, TASK_NORMAL, sync, key) }
}

fn advance(transferred: c_int) -> Result<usize> {
    if transferred < 0 {
        return Err(Error::from_errno(transferred));
    }
    if transferred == 0 {
        return Err(EPIPE);
    }
    usize::try_from(transferred).map_err(|_| EINVAL)
}
