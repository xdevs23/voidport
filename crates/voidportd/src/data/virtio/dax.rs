//! The shared memory window of the device. The frontend maps a range of a host
//! file into it on request, at an offset the guest chooses. Each range belongs
//! to the connection of the channel that mapped it, so one channel can neither
//! take over nor take back a range of another, and a range ends with its
//! connection.
//!
//! A map or an unmap waits for the answer of the frontend with no lock of the
//! window held, so the vhost-user thread can always empty the window. A range
//! is claimed under the lock before the frontend is asked, so no two requests
//! ask for overlapping ranges at once, and a window emptied meanwhile drops
//! the claim with everything else.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::os::fd::BorrowedFd;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use rustix::fs::{MemfdFlags, SealFlags};
use rustix::io::Errno;
use tokio::sync::watch;
use vhost::vhost_user::message::{VhostUserMMap, VhostUserMMapFlags};
use vhost::vhost_user::{Backend, VhostUserFrontendReqHandler as _, VhostUserProtocolFeatures};
use voidport_proto::chain::ChannelNumber;
use voidport_proto::ops::dax::WindowAccess;
use voidport_vhost::device::FS_CACHE_SHMID;

use crate::data::descriptor_budget::DescriptorBudget;

/// The connection of a channel, which owns the ranges it maps. A range whose
/// connection has stopped belongs to no channel: a request over it takes it
/// back first, so a request sent again on another channel never fails on a
/// range of the connection that was lost.
#[derive(Clone, Debug)]
pub(in crate::data) struct Owner {
    channel: ChannelNumber,
    stopped: watch::Receiver<bool>,
}

impl Owner {
    pub(in crate::data) fn new(channel: ChannelNumber, stopped: watch::Receiver<bool>) -> Self {
        Self { channel, stopped }
    }

    /// The owner of a range no request names, so the next request over it
    /// takes it back.
    fn stopped(channel: ChannelNumber) -> Self {
        let (_stopped_for_good, stopped) = watch::channel(true);
        Self { channel, stopped }
    }

    fn same_connection(&self, other: &Self) -> bool {
        self.stopped.same_channel(&other.stopped)
    }

    fn has_stopped(&self) -> bool {
        *self.stopped.borrow()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::data) struct WindowRange {
    pub(in crate::data) offset: u64,
    pub(in crate::data) len: u64,
}

impl WindowRange {
    fn end(self) -> Result<u64, Errno> {
        self.offset.checked_add(self.len).ok_or(Errno::INVAL)
    }
}

#[derive(Clone, Copy, Debug)]
pub(in crate::data) struct FileRange<'fd> {
    pub(in crate::data) fd: BorrowedFd<'fd>,
    /// Whether `fd` is open for reading only.
    pub(in crate::data) fd_read_only: bool,
    pub(in crate::data) offset: u64,
    pub(in crate::data) access: WindowAccess,
}

pub(in crate::data) struct DaxShmem {
    state: Mutex<State>,
    /// Signalled each time a call to the frontend over a range returns, and
    /// each time the window is emptied.
    settled: Condvar,
    /// Makes room for the page of a probe where the host has no descriptor
    /// left.
    budget: Arc<DescriptorBudget>,
}

#[derive(Default)]
struct State {
    frontend: Option<Backend>,
    /// Counts the times the window was emptied, so that a request answered
    /// after that leaves the window as it is.
    emptied: u64,
    ranges: BTreeMap<u64, Claimed>,
    /// The frontend maps no descriptor open for reading only, but maps one
    /// open for writing. Learned once per frontend.
    read_only_unsupported: bool,
}

/// Why the frontend did not map a range.
enum MapFailure {
    Failed(io::Error),
    /// The frontend refused a descriptor open for reading only, and mapped
    /// one open for writing at the same place, as QEMU 11.1.2 does, whose
    /// handling of `RAM_READONLY_FD` fails a descriptor open for reading
    /// only.
    ReadOnlyRefused,
    /// [`Self::ReadOnlyRefused`], and the frontend failed to take back the
    /// page open for writing, which stays mapped at the offset of the range.
    ReadOnlyRefusedProbeLeftMapped,
}

/// What became of the page open for writing that tells a refused map of a
/// descriptor open for reading only apart.
enum Probe {
    /// The frontend mapped the page and took it back.
    Unmapped,
    /// The frontend mapped the page and failed to take it back.
    LeftMapped,
    /// The page was not mapped.
    Failed,
}

struct Claimed {
    len: u64,
    owner: Owner,
    stage: Stage,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stage {
    Mapping,
    Mapped,
    Unmapping,
}

impl fmt::Debug for DaxShmem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.state();
        formatter
            .debug_struct("DaxShmem")
            .field("attached", &state.frontend.is_some())
            .field("ranges", &state.ranges.len())
            .finish_non_exhaustive()
    }
}

impl State {
    /// The ranges are disjoint, so only the last one that starts before
    /// `start` can reach into `start..end`.
    fn overlapping(&self, start: u64, end: u64) -> impl Iterator<Item = (u64, &Claimed)> {
        let reaching_in = self
            .ranges
            .range(..start)
            .next_back()
            .filter(|(offset, claimed)| offset.saturating_add(claimed.len) > start);
        reaching_in
            .into_iter()
            .chain(self.ranges.range(start..end))
            .map(|(offset, claimed)| (*offset, claimed))
    }

    /// Removes the mapped ranges over `start..end` whose connection has
    /// stopped, for the caller to take back from the frontend.
    fn take_abandoned(&mut self, start: u64, end: u64) -> Vec<WindowRange> {
        let abandoned: Vec<WindowRange> = self
            .overlapping(start, end)
            .filter(|(_, claimed)| claimed.stage == Stage::Mapped && claimed.owner.has_stopped())
            .map(|(offset, claimed)| WindowRange {
                offset,
                len: claimed.len,
            })
            .collect();
        for range in &abandoned {
            let _taken = self.ranges.remove(&range.offset);
        }
        abandoned
    }

    /// The frontend emptied its window as well, or a lost frontend no longer
    /// shows it.
    fn empty(&mut self) {
        self.ranges.clear();
        self.emptied += 1;
    }
}

impl DaxShmem {
    pub(in crate::data) fn new(budget: &Arc<DescriptorBudget>) -> Self {
        Self {
            state: Mutex::default(),
            settled: Condvar::new(),
            budget: Arc::clone(budget),
        }
    }

    /// The flags of the channel follow the protocol features `acked`, which
    /// the frontend agreed on before it could hand the channel over.
    pub(in crate::data) fn attach(&self, frontend: Backend, acked: VhostUserProtocolFeatures) {
        frontend.set_reply_ack_flag(acked.contains(VhostUserProtocolFeatures::REPLY_ACK));
        frontend.set_shmem_flag(acked.contains(VhostUserProtocolFeatures::SHMEM));
        let mut state = self.state();
        state.frontend = Some(frontend);
        state.read_only_unsupported = false;
        state.empty();
        self.settled.notify_all();
    }

    /// The device was reset or the frontend has gone, and the window with it.
    pub(in crate::data) fn detach(&self) {
        let mut state = self.state();
        state.frontend = None;
        state.read_only_unsupported = false;
        state.empty();
        self.settled.notify_all();
    }

    /// # Errors
    ///
    /// `ENODEV` without a frontend or once the window is emptied meanwhile,
    /// `EOPNOTSUPP` only for a descriptor open for reading only where the
    /// frontend maps none but maps one open for writing,
    /// `EINVAL` for a range not on page boundaries, `EBUSY` for a range that
    /// shares a byte with a range of another connection that has not stopped,
    /// and the errno of the frontend, or `EIO`, when the frontend fails the
    /// map.
    pub(in crate::data) fn map(
        &self,
        owner: &Owner,
        at: WindowRange,
        file: FileRange<'_>,
    ) -> Result<(), Errno> {
        let page = page_size();
        if [at.offset, at.len, file.offset]
            .into_iter()
            .any(|value| !value.is_multiple_of(page))
        {
            return Err(Errno::INVAL);
        }
        let end = at.end()?;
        let (frontend, emptied, abandoned) = {
            let mut state = self.settled_over(at.offset, end);
            let frontend = state.frontend.clone().ok_or(Errno::NODEV)?;
            if file.fd_read_only && state.read_only_unsupported {
                return Err(Errno::OPNOTSUPP);
            }
            if state
                .overlapping(at.offset, end)
                .any(|(_, claimed)| !claimed.owner.has_stopped())
            {
                return Err(Errno::BUSY);
            }
            let abandoned = state.take_abandoned(at.offset, end);
            // A BTreeMap insert cannot return an error, so a refusal of its
            // node aborts the process.
            let _vacant = state.ranges.insert(
                at.offset,
                Claimed {
                    len: at.len,
                    owner: owner.clone(),
                    stage: Stage::Mapping,
                },
            );
            (frontend, state.emptied, abandoned)
        };
        let flags = match file.access {
            WindowAccess::Read => VhostUserMMapFlags::empty(),
            WindowAccess::ReadWrite => VhostUserMMapFlags::WRITABLE,
        };
        let request = VhostUserMMap {
            shmid: FS_CACHE_SHMID,
            padding: [0; 7],
            fd_offset: file.offset,
            shm_offset: at.offset,
            len: at.len,
            flags: flags.bits(),
        };
        let mapped = self.ask_map(&frontend, &abandoned, &request, file, emptied);
        let mut state = self.state();
        self.settled.notify_all();
        if state.emptied != emptied {
            return Err(Errno::NODEV);
        }
        let failure = match mapped {
            Ok(()) => {
                if let Some(claimed) = state.ranges.get_mut(&at.offset) {
                    claimed.stage = Stage::Mapped;
                }
                return Ok(());
            }
            Err(failure) => failure,
        };
        if matches!(failure, MapFailure::ReadOnlyRefusedProbeLeftMapped)
            && let Some(claimed) = state.ranges.get_mut(&at.offset)
        {
            *claimed = Claimed {
                len: page,
                owner: Owner::stopped(owner.channel),
                stage: Stage::Mapped,
            };
        } else {
            let _unclaimed = state.ranges.remove(&at.offset);
        }
        match failure {
            MapFailure::ReadOnlyRefused | MapFailure::ReadOnlyRefusedProbeLeftMapped => {
                state.read_only_unsupported = true;
                Err(Errno::OPNOTSUPP)
            }
            MapFailure::Failed(error) => Err(convert_to_errno(&error)),
        }
    }

    /// Asks the frontend to take back `abandoned` and to map `request`. A map
    /// of a descriptor open for reading only that the frontend fails is told
    /// apart from a frontend that maps nothing, such as one that stops, by a
    /// map of a page open for writing at the same place, while the window was
    /// not emptied since `emptied`.
    fn ask_map(
        &self,
        frontend: &Backend,
        abandoned: &[WindowRange],
        request: &VhostUserMMap,
        file: FileRange<'_>,
        emptied: u64,
    ) -> Result<(), MapFailure> {
        take_back(frontend, abandoned).map_err(MapFailure::Failed)?;
        match frontend.shmem_map(request, &file.fd) {
            Ok(_acked_with_zero) => Ok(()),
            Err(refused) if file.fd_read_only && self.unemptied_since(emptied) => Err(
                match maps_writable_page(&self.budget, frontend, request.shm_offset) {
                    Probe::Unmapped => MapFailure::ReadOnlyRefused,
                    Probe::LeftMapped => MapFailure::ReadOnlyRefusedProbeLeftMapped,
                    Probe::Failed => MapFailure::Failed(refused),
                },
            ),
            Err(error) => Err(MapFailure::Failed(error)),
        }
    }

    /// A range that no running connection has mapped is unmapped already.
    ///
    /// # Errors
    ///
    /// `ENODEV` without a frontend, `EPERM` when another connection that
    /// has not stopped has mapped a byte of the range, `EINVAL` when `at`
    /// covers part of a range of `owner` but is not exactly that range,
    /// `EBUSY` while that range is being mapped or taken back, and the errno
    /// of the frontend, or `EIO`, when the frontend fails the unmap.
    pub(in crate::data) fn unmap(&self, owner: &Owner, at: WindowRange) -> Result<(), Errno> {
        let end = at.end()?;
        let (frontend, emptied, abandoned, own) = {
            let mut state = self.settled_over(at.offset, end);
            let frontend = state.frontend.clone().ok_or(Errno::NODEV)?;
            if state.overlapping(at.offset, end).any(|(_, claimed)| {
                !claimed.owner.same_connection(owner) && !claimed.owner.has_stopped()
            }) {
                return Err(Errno::PERM);
            }
            let exact = state
                .ranges
                .get(&at.offset)
                .filter(|claimed| claimed.owner.same_connection(owner) && claimed.len == at.len)
                .map(|claimed| claimed.stage);
            let own = match exact {
                Some(Stage::Mapped) => true,
                Some(Stage::Mapping | Stage::Unmapping) => return Err(Errno::BUSY),
                None if state
                    .overlapping(at.offset, end)
                    .any(|(_, claimed)| claimed.owner.same_connection(owner)) =>
                {
                    return Err(Errno::INVAL);
                }
                None => false,
            };
            if own && let Some(claimed) = state.ranges.get_mut(&at.offset) {
                claimed.stage = Stage::Unmapping;
            }
            let abandoned = state.take_abandoned(at.offset, end);
            (frontend, state.emptied, abandoned, own)
        };
        let unmapped = take_back(&frontend, &abandoned).and_then(|()| {
            if own {
                frontend
                    .shmem_unmap(&unmap_request(at))
                    .map(|_acked_with_zero| ())
            } else {
                Ok(())
            }
        });
        let mut state = self.state();
        self.settled.notify_all();
        if state.emptied != emptied || !own {
            return unmapped.map_err(|error| convert_to_errno(&error));
        }
        match unmapped {
            Ok(()) => {
                let _unmapped = state.ranges.remove(&at.offset);
                Ok(())
            }
            Err(error) => {
                if let Some(claimed) = state.ranges.get_mut(&at.offset) {
                    claimed.stage = Stage::Mapped;
                }
                Err(convert_to_errno(&error))
            }
        }
    }

    /// `owner` has stopped and has no request left. A range the frontend
    /// fails to take back is dropped all the same: no request of the owner
    /// can name it again.
    pub(in crate::data) fn unmap_all(&self, owner: &Owner) {
        let (frontend, emptied, ranges) = {
            let mut state = self.state();
            let ranges: Vec<WindowRange> = state
                .ranges
                .iter_mut()
                .filter(|(_, claimed)| {
                    claimed.owner.same_connection(owner) && claimed.stage == Stage::Mapped
                })
                .map(|(&offset, claimed)| {
                    claimed.stage = Stage::Unmapping;
                    WindowRange {
                        offset,
                        len: claimed.len,
                    }
                })
                .collect();
            if ranges.is_empty() {
                return;
            }
            (state.frontend.clone(), state.emptied, ranges)
        };
        if let Some(frontend) = frontend {
            for &range in &ranges {
                if let Err(error) = frontend.shmem_unmap(&unmap_request(range)) {
                    tracing::warn!(
                        %error,
                        channel = owner.channel.0,
                        offset = range.offset,
                        len = range.len,
                        "the frontend failed to unmap a range of an ended channel"
                    );
                }
            }
        }
        let mut state = self.state();
        self.settled.notify_all();
        if state.emptied == emptied {
            for range in ranges {
                let _unmapped = state.ranges.remove(&range.offset);
            }
        }
    }

    /// A call to the frontend over a range of a stopped connection returns
    /// once the frontend answers, and the range then belongs to no channel.
    fn settled_over(&self, start: u64, end: u64) -> MutexGuard<'_, State> {
        self.settled
            .wait_while(self.state(), |state| {
                state.overlapping(start, end).any(|(_, claimed)| {
                    claimed.stage != Stage::Mapped && claimed.owner.has_stopped()
                })
            })
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Releases the lock before it returns, so the caller may ask the
    /// frontend next.
    fn unemptied_since(&self, emptied: u64) -> bool {
        self.state().emptied == emptied
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Clone, Debug)]
pub(in crate::data) struct ChannelDax {
    owner: Owner,
    shmem: Arc<DaxShmem>,
}

impl ChannelDax {
    pub(in crate::data) fn new(shmem: &Arc<DaxShmem>, owner: Owner) -> Self {
        Self {
            owner,
            shmem: Arc::clone(shmem),
        }
    }

    pub(in crate::data) fn map(&self, at: WindowRange, file: FileRange<'_>) -> Result<(), Errno> {
        self.shmem.map(&self.owner, at, file)
    }

    pub(in crate::data) fn unmap(&self, at: WindowRange) -> Result<(), Errno> {
        self.shmem.unmap(&self.owner, at)
    }

    /// Blocks on the frontend, so it belongs off the threads of the runtime.
    pub(in crate::data) fn unmap_all(&self) {
        self.shmem.unmap_all(&self.owner);
    }
}

fn take_back(frontend: &Backend, abandoned: &[WindowRange]) -> io::Result<()> {
    abandoned.iter().try_for_each(|&range| {
        frontend
            .shmem_unmap(&unmap_request(range))
            .map(|_acked_with_zero| ())
    })
}

/// Asks the frontend to map a page of an anonymous file open for reading and
/// writing at `offset`, and to take it back at once. An open that finds no
/// descriptor left evicts cache slots to make room.
fn maps_writable_page(budget: &DescriptorBudget, frontend: &Backend, offset: u64) -> Probe {
    let page = page_size();
    let Ok(probe) = budget.open_making_room(|| {
        rustix::fs::memfd_create(
            c"voidport-dax-probe",
            MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
        )
    }) else {
        return Probe::Failed;
    };
    if rustix::fs::ftruncate(&probe, page).is_err()
        || rustix::fs::fcntl_add_seals(&probe, SealFlags::SHRINK).is_err()
    {
        return Probe::Failed;
    }
    let request = VhostUserMMap {
        shmid: FS_CACHE_SHMID,
        padding: [0; 7],
        fd_offset: 0,
        shm_offset: offset,
        len: page,
        flags: VhostUserMMapFlags::WRITABLE.bits(),
    };
    if frontend.shmem_map(&request, &probe).is_err() {
        return Probe::Failed;
    }
    let mapped = WindowRange { offset, len: page };
    match frontend.shmem_unmap(&unmap_request(mapped)) {
        Ok(_acked_with_zero) => Probe::Unmapped,
        Err(error) => {
            tracing::warn!(%error, offset, "failed to unmap DAX read-only probe page");
            Probe::LeftMapped
        }
    }
}

fn unmap_request(range: WindowRange) -> VhostUserMMap {
    VhostUserMMap {
        shmid: FS_CACHE_SHMID,
        padding: [0; 7],
        fd_offset: 0,
        shm_offset: range.offset,
        len: range.len,
        flags: VhostUserMMapFlags::empty().bits(),
    }
}

fn page_size() -> u64 {
    u64::try_from(rustix::param::page_size()).expect("a page size fits 64 bits")
}

/// The frontend answers a failed request with a status the channel does not
/// carry on, so a failure without an errno of its own is `EIO`.
fn convert_to_errno(error: &io::Error) -> Errno {
    Errno::from_io_error(error).unwrap_or(Errno::IO)
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::os::fd::{AsFd as _, AsRawFd};
    use std::os::unix::net::UnixStream;

    use vhost::vhost_user::VhostUserFrontendReqHandler;
    use voidport_keeper::channel::BackendChannel;

    use super::*;

    struct StoppableConnection {
        owner: Owner,
        stop: watch::Sender<bool>,
    }

    impl StoppableConnection {
        fn new(channel: u64) -> Self {
            let (stop, stopped) = watch::channel(false);
            Self {
                owner: Owner::new(ChannelNumber(channel), stopped),
                stop,
            }
        }

        fn stop(&self) {
            self.stop.send_modify(|stopped| *stopped = true);
        }
    }

    /// A window without a frontend.
    fn unattached() -> DaxShmem {
        DaxShmem::new(&DescriptorBudget::new(1))
    }

    /// The channel agrees on no answers, so each request is only written to
    /// a frontend that reads nothing. Dropping the returned end breaks the
    /// channel.
    fn attached() -> (DaxShmem, UnixStream) {
        let (ours, frontend) = UnixStream::pair().expect("a socket pair");
        let shmem = unattached();
        shmem.attach(Backend::from_stream(ours), VhostUserProtocolFeatures::SHMEM);
        (shmem, frontend)
    }

    fn pages(count: u64) -> u64 {
        count * page_size()
    }

    fn range(offset: u64, len: u64) -> WindowRange {
        WindowRange {
            offset: pages(offset),
            len: pages(len),
        }
    }

    fn read_only(file: &File) -> FileRange<'_> {
        FileRange {
            fd: file.as_fd(),
            fd_read_only: true,
            offset: 0,
            access: WindowAccess::Read,
        }
    }

    fn read_write(file: &File) -> FileRange<'_> {
        FileRange {
            fd: file.as_fd(),
            fd_read_only: false,
            offset: 0,
            access: WindowAccess::ReadWrite,
        }
    }

    fn scratch_file() -> File {
        File::open("/dev/null").expect("a file to hand over")
    }

    fn writable_scratch_file() -> File {
        File::options()
            .read(true)
            .write(true)
            .open("/dev/null")
            .expect("a file open for writing to hand over")
    }

    fn channels_by_offset(shmem: &DaxShmem) -> Vec<(u64, u64)> {
        shmem
            .state()
            .ranges
            .iter()
            .map(|(&offset, claimed)| (offset, claimed.owner.channel.0))
            .collect()
    }

    #[test]
    fn a_range_off_the_page_boundaries_is_refused_before_the_frontend_is_asked() {
        let (shmem, _frontend) = attached();
        let one = StoppableConnection::new(1);
        let file = scratch_file();
        let half = page_size() / 2;
        for at in [
            WindowRange {
                offset: half,
                len: pages(1),
            },
            WindowRange {
                offset: 0,
                len: half,
            },
        ] {
            assert_eq!(
                shmem.map(&one.owner, at, read_only(&file)),
                Err(Errno::INVAL)
            );
        }
        let shifted = FileRange {
            offset: half,
            ..read_only(&file)
        };
        assert_eq!(
            shmem.map(&one.owner, range(0, 1), shifted),
            Err(Errno::INVAL)
        );
        assert_eq!(channels_by_offset(&shmem), [], "nothing was claimed");
    }

    #[test]
    fn without_a_frontend_nothing_is_mapped_or_taken_back() {
        let shmem = unattached();
        let one = StoppableConnection::new(1);
        let file = scratch_file();
        assert_eq!(
            shmem.map(&one.owner, range(0, 1), read_only(&file)),
            Err(Errno::NODEV)
        );
        assert_eq!(shmem.unmap(&one.owner, range(0, 1)), Err(Errno::NODEV));
    }

    #[test]
    fn a_running_connection_keeps_its_ranges_from_the_others() {
        let (shmem, _frontend) = attached();
        let (one, other) = (StoppableConnection::new(1), StoppableConnection::new(2));
        let file = scratch_file();
        shmem
            .map(&one.owner, range(1, 2), read_only(&file))
            .expect("the range maps");
        for overlapping in [range(0, 2), range(2, 1), range(0, 4)] {
            assert_eq!(
                shmem.map(&other.owner, overlapping, read_only(&file)),
                Err(Errno::BUSY)
            );
            assert_eq!(shmem.unmap(&other.owner, overlapping), Err(Errno::PERM));
        }
        assert_eq!(channels_by_offset(&shmem), [(pages(1), 1)]);
    }

    #[test]
    fn an_unmap_names_exactly_one_range_of_its_owner() {
        let (shmem, _frontend) = attached();
        let one = StoppableConnection::new(1);
        let file = scratch_file();
        shmem
            .map(&one.owner, range(0, 2), read_only(&file))
            .expect("the first range maps");
        shmem
            .map(&one.owner, range(2, 1), read_only(&file))
            .expect("the next range maps");
        assert_eq!(
            shmem.unmap(&one.owner, range(1, 1)),
            Err(Errno::INVAL),
            "a part"
        );
        assert_eq!(
            shmem.unmap(&one.owner, range(0, 3)),
            Err(Errno::INVAL),
            "two"
        );
        assert_eq!(shmem.unmap(&one.owner, range(8, 1)), Ok(()), "never mapped");
        assert_eq!(shmem.unmap(&one.owner, range(0, 2)), Ok(()));
        assert_eq!(
            shmem.unmap(&one.owner, range(0, 2)),
            Ok(()),
            "unmapped already"
        );
        assert_eq!(channels_by_offset(&shmem), [(pages(2), 1)]);
    }

    #[test]
    fn a_range_of_a_stopped_connection_is_taken_over_by_the_next_request() {
        let (shmem, _frontend) = attached();
        let (lost, next) = (StoppableConnection::new(1), StoppableConnection::new(2));
        let file = scratch_file();
        shmem
            .map(&lost.owner, range(0, 2), read_only(&file))
            .expect("the lost connection maps");
        shmem
            .map(&lost.owner, range(4, 1), read_only(&file))
            .expect("the lost connection maps again");
        lost.stop();
        shmem
            .map(&next.owner, range(1, 1), read_only(&file))
            .expect("the request sent again maps over the abandoned range");
        assert_eq!(
            channels_by_offset(&shmem),
            [(pages(1), 2), (pages(4), 1)],
            "the abandoned range is gone whole, and the other one waits for its channel"
        );
        assert_eq!(shmem.unmap(&next.owner, range(4, 1)), Ok(()));
        assert_eq!(channels_by_offset(&shmem), [(pages(1), 2)]);
    }

    #[test]
    fn a_map_the_frontend_fails_claims_nothing() {
        let (shmem, frontend) = attached();
        drop(frontend);
        let one = StoppableConnection::new(1);
        let file = scratch_file();
        assert!(
            shmem
                .map(&one.owner, range(0, 1), read_only(&file))
                .is_err()
        );
        assert_eq!(channels_by_offset(&shmem), []);
    }

    #[test]
    fn an_ended_connection_leaves_the_ranges_of_the_others() {
        let (shmem, _frontend) = attached();
        let (one, other) = (StoppableConnection::new(1), StoppableConnection::new(2));
        let file = scratch_file();
        shmem
            .map(&one.owner, range(0, 1), read_only(&file))
            .expect("one maps");
        shmem
            .map(&other.owner, range(1, 1), read_only(&file))
            .expect("the other maps");
        one.stop();
        shmem.unmap_all(&one.owner);
        assert_eq!(channels_by_offset(&shmem), [(pages(1), 2)]);
    }

    #[derive(Clone, Copy)]
    enum Refuses {
        /// Every map that is not writable, which the maps of a descriptor
        /// open for reading only are here.
        ReadOnly,
        /// Every map, as a frontend that stops does.
        Everything,
    }

    /// A frontend that answers on the backend channel, records whether each
    /// map it is asked for is writable and each range it is asked to unmap,
    /// and fails the first `failing_unmaps` unmaps.
    struct AnsweringFrontend {
        refuses: Refuses,
        failing_unmaps: usize,
        maps: Mutex<Vec<bool>>,
        unmaps: Mutex<Vec<WindowRange>>,
    }

    impl AnsweringFrontend {
        fn maps(&self) -> Vec<bool> {
            self.maps
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        fn unmaps(&self) -> Vec<WindowRange> {
            self.unmaps
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }
    }

    impl VhostUserFrontendReqHandler for AnsweringFrontend {
        fn shmem_map(&self, request: &VhostUserMMap, _fd: &dyn AsRawFd) -> io::Result<u64> {
            let writable = request.flags & VhostUserMMapFlags::WRITABLE.bits() != 0;
            self.maps
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(writable);
            match self.refuses {
                Refuses::ReadOnly if writable => Ok(0),
                Refuses::ReadOnly | Refuses::Everything => Err(Errno::INVAL.into()),
            }
        }

        fn shmem_unmap(&self, request: &VhostUserMMap) -> io::Result<u64> {
            let mut unmaps = self.unmaps.lock().unwrap_or_else(PoisonError::into_inner);
            unmaps.push(WindowRange {
                offset: request.shm_offset,
                len: request.len,
            });
            if unmaps.len() <= self.failing_unmaps {
                Err(Errno::INVAL.into())
            } else {
                Ok(0)
            }
        }
    }

    /// A window whose frontend answers each request, served until the
    /// window is dropped.
    struct AnsweredWindow {
        shmem: DaxShmem,
        frontend: Arc<AnsweringFrontend>,
        channel: Option<BackendChannel>,
    }

    impl AnsweredWindow {
        fn new(refuses: Refuses) -> Self {
            Self::failing_unmaps(refuses, 0)
        }

        fn failing_unmaps(refuses: Refuses, failing_unmaps: usize) -> Self {
            let frontend = Arc::new(AnsweringFrontend {
                refuses,
                failing_unmaps,
                maps: Mutex::default(),
                unmaps: Mutex::default(),
            });
            let (channel, handed) =
                BackendChannel::serve(Arc::clone(&frontend), true, "test-frontend")
                    .expect("the backend channel is served");
            let shmem = unattached();
            shmem.attach(
                Backend::from_stream(UnixStream::from(handed)),
                VhostUserProtocolFeatures::REPLY_ACK | VhostUserProtocolFeatures::SHMEM,
            );
            Self {
                shmem,
                frontend,
                channel: Some(channel),
            }
        }
    }

    impl Drop for AnsweredWindow {
        fn drop(&mut self) {
            if let Some(channel) = self.channel.take() {
                channel.stop();
            }
        }
    }

    #[test]
    fn a_frontend_that_maps_only_descriptors_open_for_writing_is_sent_no_read_only_map_again() {
        let window = AnsweredWindow::new(Refuses::ReadOnly);
        let one = StoppableConnection::new(1);
        let file = scratch_file();
        assert_eq!(
            window.shmem.map(&one.owner, range(0, 1), read_only(&file)),
            Err(Errno::OPNOTSUPP)
        );
        assert_eq!(
            window.frontend.maps(),
            [false, true],
            "the map, then the page open for writing that tells the refusal apart"
        );
        assert_eq!(
            window.shmem.map(&one.owner, range(0, 1), read_only(&file)),
            Err(Errno::OPNOTSUPP)
        );
        assert_eq!(
            window.frontend.maps().len(),
            2,
            "the frontend was asked nothing more"
        );

        let writable = writable_scratch_file();
        assert_eq!(
            window
                .shmem
                .map(&one.owner, range(0, 1), read_write(&writable)),
            Ok(())
        );
        assert_eq!(channels_by_offset(&window.shmem), [(0, 1)]);
    }

    #[test]
    fn a_probe_page_the_frontend_fails_to_take_back_is_taken_back_before_the_next_map_over_it() {
        let window = AnsweredWindow::failing_unmaps(Refuses::ReadOnly, 1);
        let one = StoppableConnection::new(1);
        let file = scratch_file();
        assert_eq!(
            window.shmem.map(&one.owner, range(0, 2), read_only(&file)),
            Err(Errno::OPNOTSUPP)
        );
        assert_eq!(
            window.frontend.unmaps(),
            [range(0, 1)],
            "the probe page the frontend failed to unmap"
        );
        {
            let state = window.shmem.state();
            let probe = state.ranges.get(&0).expect("the probe page stays tracked");
            assert_eq!((probe.len, probe.stage), (pages(1), Stage::Mapped));
            assert!(probe.owner.has_stopped(), "no request names the probe page");
        }

        let writable = writable_scratch_file();
        assert_eq!(
            window
                .shmem
                .map(&one.owner, range(0, 2), read_write(&writable)),
            Ok(())
        );
        assert_eq!(
            window.frontend.unmaps(),
            [range(0, 1), range(0, 1)],
            "the probe page was taken back"
        );
        assert_eq!(
            window.frontend.maps(),
            [false, true, true],
            "the map over the probe page reached the frontend"
        );
        let state = window.shmem.state();
        let mapped = state.ranges.get(&0).expect("the range is mapped");
        assert_eq!((mapped.len, mapped.stage), (pages(2), Stage::Mapped));
        assert!(mapped.owner.same_connection(&one.owner));
    }

    #[test]
    fn a_frontend_that_maps_nothing_fails_a_read_only_map_with_eio_and_is_asked_again() {
        let window = AnsweredWindow::new(Refuses::Everything);
        let one = StoppableConnection::new(1);
        let file = scratch_file();
        for _ in 0..2 {
            assert_eq!(
                window.shmem.map(&one.owner, range(0, 1), read_only(&file)),
                Err(Errno::IO)
            );
        }
        assert_eq!(
            window.frontend.maps(),
            [false, true, false, true],
            "each read-only map reached the frontend"
        );
        assert_eq!(channels_by_offset(&window.shmem), []);
    }

    #[test]
    fn a_detached_window_is_empty_and_maps_nothing() {
        let (shmem, _frontend) = attached();
        let one = StoppableConnection::new(1);
        let file = scratch_file();
        shmem
            .map(&one.owner, range(0, 1), read_only(&file))
            .expect("one maps");
        shmem.detach();
        assert_eq!(channels_by_offset(&shmem), []);
        assert_eq!(
            shmem.map(&one.owner, range(4, 1), read_only(&file)),
            Err(Errno::NODEV)
        );
    }
}
