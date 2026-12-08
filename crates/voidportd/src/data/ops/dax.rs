//! A channel of a virtio device maps ranges of its open files into the window
//! of the device. A stream has no window.

use rustix::io::Errno;
use voidport_proto::message::Request;
use voidport_proto::ops::dax::{
    MapWindowRequest, MapWindowResponse, UnmapWindowRequest, UnmapWindowResponse, WindowAccess,
};
use voidport_vhost::window_files::FileId;

use super::file::file_of;
use super::{Context, OpResult, Reply};
use crate::data::cache::Unserved;
use crate::data::virtio::dax::{FileRange, WindowRange};
use crate::host::lock::LockKind;

/// The handle is held until the frontend has answered, so its descriptor
/// stays open while the frontend maps it. A range past the end of the file
/// is refused: QEMU 11.1.2 (`qemu_ram_alloc_from_fd`) extends a file shorter
/// than the end of the range it maps. So the map counts in the files of the
/// windows before the size is read, which keeps a cut of the file waiting
/// until the frontend answered ([`crate::data::window_files`]).
pub(super) fn map_window(
    context: &Context<'_>,
    request: Request<'_, MapWindowRequest>,
) -> Result<Reply, Unserved> {
    let window = context.window.ok_or(Errno::NODEV)?;
    let body = request.body();
    let access = body.access();
    let file = file_of(context.session, body.handle.get())?;
    // The guest maps a slot of the window write-back, so its CPU reads the
    // bytes of the file whatever the frontend was told: every mapping grants
    // reading, and a handle that may not read maps nothing.
    let permitted = |kind| file.access().permits(kind);
    if !permitted(LockKind::Read)
        || (access == WindowAccess::ReadWrite && !permitted(LockKind::Write))
    {
        return Err(Errno::ACCESS.into());
    }
    let io = file.mapping()?;
    let node = file.grant().ok_or(Errno::NODEV)?.session_node();
    let in_flight = context
        .session
        .leases()
        .window_files()
        .start_map(FileId::of(io.fd())?, node)?;
    let (file_offset, len) = (body.file_offset.get(), body.len.get());
    let size = u64::try_from(rustix::fs::fstat(io.fd())?.st_size).map_err(|_| Errno::INVAL)?;
    if file_offset.checked_add(len).is_none_or(|end| end > size) {
        return Err(Errno::INVAL.into());
    }
    window.map(
        WindowRange {
            offset: body.window_offset.get(),
            len,
        },
        FileRange {
            fd: io.fd(),
            fd_read_only: !io.description().writable(),
            offset: file_offset,
            access,
            in_flight: &in_flight,
        },
    )?;
    Ok(context.reply(&MapWindowResponse)?)
}

pub(super) fn unmap_window(
    context: &Context<'_>,
    request: Request<'_, UnmapWindowRequest>,
) -> OpResult {
    let window = context.window.ok_or(Errno::NODEV)?;
    let body = request.body();
    window.unmap(WindowRange {
        offset: body.window_offset.get(),
        len: body.len.get(),
    })?;
    context.reply(&UnmapWindowResponse)
}
