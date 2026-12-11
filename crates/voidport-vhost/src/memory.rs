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

    fn remove(&mut self, guest: u64, size: u64) {
        self.0
            .retain(|held| held.guest != guest || held.size != size);
    }
}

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

    #[must_use]
    pub fn left_unmapped(&self, region: &VhostUserMemoryRegion) -> bool {
        Span::of(region).is_some_and(|span| self.unmapped.contains(&span))
    }

    fn overlaps_unmapped(&self, span: Span) -> bool {
        self.unmapped.iter().any(|left| left.overlaps(span))
    }

    fn forget_unmapped(&mut self, region: &VhostUserMemoryRegion) -> bool {
        let position =
            Span::of(region).and_then(|span| self.unmapped.iter().position(|left| *left == span));
        position.map(|index| self.unmapped.remove(index)).is_some()
    }
}

#[derive(Debug)]
pub enum MemoryChange {
    Mapped(GuestMemoryMmap),
    LeftUnmapped,
}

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
