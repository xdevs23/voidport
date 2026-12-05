use std::fs::File;
use std::io;
use std::os::fd::AsRawFd as _;

use vhost::VhostUserMemoryRegionInfo;
use vhost::vhost_user::message::VhostUserMemoryRegion;
use vm_memory::GuestMemoryMmap;
use voidport_vhost::memory::{self, Translations};

#[derive(Default)]
pub(crate) struct Memory {
    held: Vec<HeldRegion>,
    mapped: GuestMemoryMmap,
    translations: Translations,
}

/// A region of the guest memory, with the file it is mapped from, kept to
/// hand the region on to voidportd.
pub(crate) struct HeldRegion {
    region: VhostUserMemoryRegion,
    file: File,
}

impl HeldRegion {
    /// The region as it is handed on, with the descriptor of its file, which
    /// stays open while the region is held.
    pub(crate) fn info(&self) -> VhostUserMemoryRegionInfo {
        VhostUserMemoryRegionInfo {
            guest_phys_addr: self.region.guest_phys_addr,
            memory_size: self.region.memory_size,
            userspace_addr: self.region.user_addr,
            mmap_offset: self.region.mmap_offset,
            mmap_handle: self.file.as_raw_fd(),
        }
    }

    fn of(region: &VhostUserMemoryRegion, file: &File) -> Result<Self, MemoryError> {
        Ok(Self {
            region: *region,
            file: file.try_clone().map_err(MemoryError::Duplicate)?,
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum MemoryError {
    #[error("a file of the guest memory could not be duplicated")]
    Duplicate(#[source] io::Error),
    #[error("the guest memory could not be mapped")]
    Map(#[source] voidport_vhost::Error),
    #[error("guest memory region to remove was not found")]
    Unheld,
    #[error("failed to remove guest memory region")]
    Remove(#[source] voidport_vhost::Error),
}

impl Memory {
    pub(crate) fn map(
        regions: &[VhostUserMemoryRegion],
        files: Vec<File>,
    ) -> Result<Self, MemoryError> {
        let held = regions
            .iter()
            .zip(&files)
            .map(|(region, file)| HeldRegion::of(region, file))
            .collect::<Result<Vec<HeldRegion>, MemoryError>>()?;
        let (mapped, translations) = memory::map(regions, files).map_err(MemoryError::Map)?;
        Ok(Self {
            held,
            mapped,
            translations,
        })
    }

    /// Adds `region`, mapped from `file`, and returns it as it is handed on.
    pub(crate) fn add(
        &mut self,
        region: &VhostUserMemoryRegion,
        file: File,
    ) -> Result<VhostUserMemoryRegionInfo, MemoryError> {
        let held = HeldRegion::of(region, &file)?;
        self.mapped = memory::add_region(&self.mapped, &mut self.translations, region, file)
            .map_err(MemoryError::Map)?;
        let handed = held.info();
        self.held.push(held);
        Ok(handed)
    }

    /// Removes the region at the guest address and of the size of `region`,
    /// and returns it, to be handed on before it is dropped.
    pub(crate) fn remove(
        &mut self,
        region: &VhostUserMemoryRegion,
    ) -> Result<HeldRegion, MemoryError> {
        let index = self
            .held
            .iter()
            .position(|held| {
                held.region.guest_phys_addr == region.guest_phys_addr
                    && held.region.memory_size == region.memory_size
            })
            .ok_or(MemoryError::Unheld)?;
        self.mapped = memory::remove_region(&self.mapped, &mut self.translations, region)
            .map_err(MemoryError::Remove)?;
        Ok(self.held.remove(index))
    }

    pub(crate) fn regions(&self) -> Vec<VhostUserMemoryRegionInfo> {
        self.held.iter().map(HeldRegion::info).collect()
    }

    pub(crate) fn mapped(&self) -> &GuestMemoryMmap {
        &self.mapped
    }

    pub(crate) fn translations(&self) -> &Translations {
        &self.translations
    }
}
