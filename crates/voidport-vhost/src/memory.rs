//! The addresses of the queues come as addresses in the frontend, so a region
//! is mapped together with its translation into guest addresses.
//!
//! A frontend hands every device the regions of all its devices, such as a
//! region another device maps from a character device, from a memory file
//! that can still shrink, or from a shared file on a file system without
//! seals, as for a range another device maps into a window. Such a region is
//! left unmapped: the device never reaches it through its queues, and
//! mapping it could end the process with `SIGBUS`. So is a range of a file a
//! window of the backend maps, which the frontend hands over as a region too
//! ([`crate::window_files`]).

use std::fs::File;
use std::sync::Arc;

use rustix::fs::{SealFlags, fcntl_get_seals};
use rustix::io::Errno;
use vhost::vhost_user::message::VhostUserMemoryRegion;
use vm_memory::{
    FileOffset, GuestAddress, GuestMemoryBackend as _, GuestMemoryMmap, GuestMemoryRegion as _,
    GuestRegionMmap, MmapRegion,
};

use crate::window_files::{FileId, WindowFiles};
use crate::{Error, Unmappable};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Translation {
    frontend: u64,
    guest: u64,
    size: u64,
}

impl Translation {
    fn of(region: &VhostUserMemoryRegion) -> Self {
        Self {
            frontend: region.user_addr,
            guest: region.guest_phys_addr,
            size: region.memory_size,
        }
    }
}

/// The translations of the regions of guest memory, in the order of their
/// guest addresses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Translations(Vec<Translation>);

impl Translations {
    #[must_use]
    pub fn guest_address(&self, frontend: u64) -> Option<GuestAddress> {
        self.0
            .iter()
            .find(|region| {
                frontend
                    .checked_sub(region.frontend)
                    .is_some_and(|into| into < region.size)
            })
            .map(|region| GuestAddress(frontend - region.frontend + region.guest))
    }

    fn insert(&mut self, translation: Translation) {
        let at = self
            .0
            .partition_point(|held| held.guest < translation.guest);
        self.0.insert(at, translation);
    }

    /// Removes the translation of the region at the guest address `guest`
    /// of `size` bytes, which the guest memory had.
    fn remove(&mut self, guest: u64, size: u64) {
        self.0
            .retain(|held| held.guest != guest || held.size != size);
    }
}

/// The guest addresses a region covers, from `start` up to but not
/// including `end`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Span {
    start: u64,
    end: u64,
}

impl Span {
    fn of(region: &VhostUserMemoryRegion) -> Option<Self> {
        let end = region.guest_phys_addr.checked_add(region.memory_size)?;
        Some(Self {
            start: region.guest_phys_addr,
            end,
        })
    }

    fn overlaps(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }

    fn overlaps_mapped(self, memory: &GuestMemoryMmap) -> bool {
        memory
            .iter()
            .any(|mapped| self.start <= mapped.last_addr().0 && mapped.start_addr().0 < self.end)
    }
}

/// The regions a frontend gave besides their mappings: the translation of
/// each region mapped, and the guest addresses of each region left unmapped,
/// which the frontend names again to remove it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RegionTable {
    translations: Translations,
    unmapped: Vec<Span>,
}

impl RegionTable {
    #[must_use]
    pub fn translations(&self) -> &Translations {
        &self.translations
    }

    /// Whether `region` is one the table left unmapped, by its guest address
    /// and size.
    #[must_use]
    pub fn left_unmapped(&self, region: &VhostUserMemoryRegion) -> bool {
        Span::of(region).is_some_and(|span| self.unmapped.contains(&span))
    }

    fn overlaps_unmapped(&self, span: Span) -> bool {
        self.unmapped.iter().any(|left| left.overlaps(span))
    }

    /// Forgets the region left unmapped at the guest address and of the size
    /// of `region`, and tells whether the table had one.
    fn forget_unmapped(&mut self, region: &VhostUserMemoryRegion) -> bool {
        let position =
            Span::of(region).and_then(|span| self.unmapped.iter().position(|left| *left == span));
        position.map(|index| self.unmapped.remove(index)).is_some()
    }
}

/// What a region the frontend added or removed did to the guest memory.
#[derive(Debug)]
pub enum MemoryChange {
    /// The region is mapped: the guest memory with the region added, or
    /// without it once removed.
    Mapped(GuestMemoryMmap),
    /// The file of the region cannot be mapped safely, so the region is left
    /// unmapped and the guest memory stays as it was.
    LeftUnmapped,
}

/// The guest memory of `regions`, each mapped from the file at the same
/// position in `files` or left unmapped as [`add_region`] does with
/// `windows`, and the table of the regions.
///
/// # Errors
///
/// [`Error`] when a region has no file, or a region fails as in
/// [`add_region`].
pub fn map(
    regions: &[VhostUserMemoryRegion],
    files: Vec<File>,
    windows: &dyn WindowFiles,
) -> Result<(GuestMemoryMmap, RegionTable), Error> {
    if regions.len() != files.len() {
        return Err(Error::UnpairedRegions {
            regions: regions.len(),
            files: files.len(),
        });
    }
    let mut memory = GuestMemoryMmap::new();
    let mut table = RegionTable::default();
    for (region, file) in regions.iter().zip(files) {
        if let MemoryChange::Mapped(added) = add_region(&memory, &mut table, region, file, windows)?
        {
            memory = added;
        }
    }
    Ok((memory, table))
}

/// Adds `region` to the guest memory `memory`, mapped from `file`, with its
/// translation added to `table`. A region whose part of `file` is not
/// [`mappable`], or that the kernel does not map, is left unmapped instead:
/// it is logged and recorded in `table`, and `memory` stays as it was. A
/// region of a file one of `windows` maps is left unmapped and recorded the
/// same way without a log, since every writable map of a window adds one.
/// Neither changes when the region cannot be added.
///
/// # Errors
///
/// [`Error`] when the region lies past the end of the address space,
/// overlaps a region of `memory`, or is mapped over a region left unmapped.
pub fn add_region(
    memory: &GuestMemoryMmap,
    table: &mut RegionTable,
    region: &VhostUserMemoryRegion,
    file: File,
    windows: &dyn WindowFiles,
) -> Result<MemoryChange, Error> {
    let span = Span::of(region).ok_or(Error::RegionPastEnd)?;
    if FileId::of(&file).is_ok_and(|id| windows.maps(id)) {
        if span.overlaps_mapped(memory) {
            return Err(Error::UnmappedOverlap);
        }
        table.unmapped.push(span);
        return Ok(MemoryChange::LeftUnmapped);
    }
    let size = usize::try_from(region.memory_size).map_err(|_| Error::RegionPastEnd)?;
    let mapping = mappable(&file, region.mmap_offset, region.memory_size).and_then(|()| {
        MmapRegion::from_file(FileOffset::new(file, region.mmap_offset), size)
            .map_err(Unmappable::Map)
    });
    match mapping {
        Ok(mapping) => {
            if table.overlaps_unmapped(span) {
                return Err(Error::UnmappedOverlap);
            }
            let mapped = GuestRegionMmap::new(mapping, GuestAddress(region.guest_phys_addr))
                .ok_or(Error::RegionPastEnd)?;
            let added = memory
                .insert_region(Arc::new(mapped))
                .map_err(Error::CollectRegions)?;
            table.translations.insert(Translation::of(region));
            Ok(MemoryChange::Mapped(added))
        }
        Err(_) if span.overlaps_mapped(memory) => Err(Error::UnmappedOverlap),
        Err(Unmappable::Unsealable) => {
            let (guest_address, size) = (region.guest_phys_addr, region.memory_size);
            tracing::debug!(
                guest_address = format_args!("{guest_address:#x}"),
                size,
                reason = &Unmappable::Unsealable as &(dyn std::error::Error + 'static),
                "a region of guest memory is left unmapped and the device continues"
            );
            table.unmapped.push(span);
            Ok(MemoryChange::LeftUnmapped)
        }
        Err(reason) => {
            let (guest_address, size) = (region.guest_phys_addr, region.memory_size);
            tracing::warn!(
                guest_address = format_args!("{guest_address:#x}"),
                size,
                reason = &reason as &(dyn std::error::Error + 'static),
                "a region of guest memory is left unmapped and the device continues. Usually a \
                 GPU or other device of the VM maps it. Back the guest RAM with a memory file \
                 sealed against shrinking, or the device fails. The QEMU object \
                 memory-backend-memfd creates such a file by default"
            );
            table.unmapped.push(span);
            Ok(MemoryChange::LeftUnmapped)
        }
    }
}

/// Removes the region at the guest address and of the size of `region`: a
/// region left unmapped from `table`, or a mapped region from `memory` with
/// its translation. Neither changes when there is no such region. The
/// mapping of a mapped region ends once nothing holds it any more.
///
/// # Errors
///
/// [`Error::RemoveRegion`] when no region of `memory` and no region left
/// unmapped starts at that guest address with that size.
pub fn remove_region(
    memory: &GuestMemoryMmap,
    table: &mut RegionTable,
    region: &VhostUserMemoryRegion,
) -> Result<MemoryChange, Error> {
    if table.forget_unmapped(region) {
        return Ok(MemoryChange::LeftUnmapped);
    }
    let (remaining, removed) = memory
        .remove_region(GuestAddress(region.guest_phys_addr), region.memory_size)
        .map_err(Error::RemoveRegion)?;
    drop(removed);
    table
        .translations
        .remove(region.guest_phys_addr, region.memory_size);
    Ok(MemoryChange::Mapped(remaining))
}

/// Whether the `len` bytes from `offset` on of `file` can be mapped without a
/// later access past the end of the file: the file is a regular file that
/// long, sealed against shrinking. Any process with a file open for writing
/// can shrink a file on a file system without seals, such as a shared file
/// another device maps into a window, so such a file is never mappable.
pub(crate) fn mappable(file: &File, offset: u64, len: u64) -> Result<(), Unmappable> {
    let metadata = file.metadata().map_err(Unmappable::Inspect)?;
    if !metadata.is_file() {
        return Err(Unmappable::NotRegularFile);
    }
    match fcntl_get_seals(file) {
        Ok(seals) if !seals.contains(SealFlags::SHRINK) => return Err(Unmappable::Shrinkable),
        Ok(_) => {}
        Err(Errno::INVAL) => return Err(Unmappable::Unsealable),
        Err(errno) => return Err(Unmappable::Inspect(errno.into())),
    }
    if offset
        .checked_add(len)
        .is_none_or(|end| end > metadata.len())
    {
        return Err(Unmappable::PastEnd);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
