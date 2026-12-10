use std::fs::File;
use std::io;
use std::os::fd::AsRawFd as _;

use vhost::VhostUserMemoryRegionInfo;
use vhost::vhost_user::message::VhostUserMemoryRegion;
use vm_memory::GuestMemoryMmap;
use voidport_vhost::memory::{self, MemoryChange, RegionTable, Translations};
use voidport_vhost::window_files::WindowFiles;

/// The guest memory QEMU gave. Only the regions it maps are held and handed
/// on to voidportd: a region left unmapped is one voidportd would leave
/// unmapped as well.
#[derive(Default)]
pub(crate) struct Memory {
    held: Vec<HeldRegion>,
    mapped: GuestMemoryMmap,
    table: RegionTable,
}

/// A mapped region of the guest memory, with the file it is mapped from, kept
/// to hand the region on to voidportd.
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
    #[error(
        "the keeper did not record the file of a region QEMU removed. Guest mounts \
         hang until the VM restarts: report this defect"
    )]
    Unheld,
    #[error("failed to remove guest memory region")]
    Remove(#[source] voidport_vhost::Error),
}

impl Memory {
    pub(crate) fn map(
        regions: &[VhostUserMemoryRegion],
        files: Vec<File>,
        windows: &dyn WindowFiles,
    ) -> Result<Self, MemoryError> {
        let mut held = regions
            .iter()
            .zip(&files)
            .map(|(region, file)| HeldRegion::of(region, file))
            .collect::<Result<Vec<HeldRegion>, MemoryError>>()?;
        let (mapped, table) = memory::map(regions, files, windows).map_err(MemoryError::Map)?;
        held.retain(|held| !table.left_unmapped(&held.region));
        Ok(Self {
            held,
            mapped,
            table,
        })
    }

    /// Adds `region`, mapped from `file`, and returns it as it is handed on,
    /// or nothing for a region left unmapped, such as one of a file of
    /// `windows`.
    pub(crate) fn add(
        &mut self,
        region: &VhostUserMemoryRegion,
        file: File,
        windows: &dyn WindowFiles,
    ) -> Result<Option<VhostUserMemoryRegionInfo>, MemoryError> {
        let held = HeldRegion::of(region, &file)?;
        match memory::add_region(&self.mapped, &mut self.table, region, file, windows)
            .map_err(MemoryError::Map)?
        {
            MemoryChange::LeftUnmapped => Ok(None),
            MemoryChange::Mapped(added) => {
                self.mapped = added;
                let handed = held.info();
                self.held.push(held);
                Ok(Some(handed))
            }
        }
    }

    /// Removes the region at the guest address and of the size of `region`,
    /// and returns it, to be handed on before it is dropped, or nothing for a
    /// region left unmapped.
    pub(crate) fn remove(
        &mut self,
        region: &VhostUserMemoryRegion,
    ) -> Result<Option<HeldRegion>, MemoryError> {
        let index = self.held.iter().position(|held| {
            held.region.guest_phys_addr == region.guest_phys_addr
                && held.region.memory_size == region.memory_size
        });
        match memory::remove_region(&self.mapped, &mut self.table, region)
            .map_err(MemoryError::Remove)?
        {
            MemoryChange::LeftUnmapped => Ok(None),
            MemoryChange::Mapped(remaining) => {
                self.mapped = remaining;
                index
                    .map(|index| self.held.remove(index))
                    .ok_or(MemoryError::Unheld)
                    .map(Some)
            }
        }
    }

    pub(crate) fn regions(&self) -> Vec<VhostUserMemoryRegionInfo> {
        self.held.iter().map(HeldRegion::info).collect()
    }

    pub(crate) fn mapped(&self) -> &GuestMemoryMmap {
        &self.mapped
    }

    pub(crate) fn translations(&self) -> &Translations {
        self.table.translations()
    }
}

#[cfg(test)]
mod tests {
    use rustix::fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create};
    use vm_memory::{GuestAddress, GuestMemoryBackend as _};
    use voidport_vhost::window_files::NoWindow;

    use super::*;

    const PAGE: u64 = 0x1000;

    fn memory_file(sealed: bool) -> File {
        let file = File::from(
            memfd_create(
                "voidport-keeper-test",
                MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
            )
            .expect("a memfd"),
        );
        file.set_len(PAGE).expect("the memfd takes its length");
        if sealed {
            fcntl_add_seals(&file, SealFlags::SHRINK).expect("sealed");
        }
        file
    }

    fn character_device() -> File {
        File::open("/dev/null").expect("a character device")
    }

    fn page_region(guest: u64, frontend: u64) -> VhostUserMemoryRegion {
        VhostUserMemoryRegion::new(guest, PAGE, frontend, 0)
    }

    /// The guest address and size of each region handed on.
    fn handed(memory: &Memory) -> Vec<(u64, u64)> {
        memory
            .regions()
            .iter()
            .map(|region| (region.guest_phys_addr, region.memory_size))
            .collect()
    }

    const RAM: u64 = 0;
    const RENDER_NODE: u64 = 0x1_0000_0000;
    const SHRINKABLE: u64 = 0x2_0000_0000;

    #[test]
    fn a_region_left_unmapped_is_neither_held_nor_handed_on_and_is_removed_without_a_hand_on() {
        let mut memory = Memory::default();
        let ram = page_region(RAM, 0x7f00_0000_0000);
        let added = memory
            .add(&ram, memory_file(true), &NoWindow)
            .expect("the guest RAM is added")
            .expect("the guest RAM is handed on");
        assert_eq!((added.guest_phys_addr, added.memory_size), (RAM, PAGE));
        let foreign = [
            (
                page_region(RENDER_NODE, 0x7f80_0000_0000),
                character_device(),
            ),
            (
                page_region(SHRINKABLE, 0x7f90_0000_0000),
                memory_file(false),
            ),
        ];
        for (region, file) in foreign.each_ref() {
            let file = file.try_clone().expect("the file duplicates");
            assert!(
                memory
                    .add(region, file, &NoWindow)
                    .expect("the region is taken")
                    .is_none()
            );
        }
        assert_eq!(handed(&memory), [(RAM, PAGE)]);
        assert_eq!(memory.translations().guest_address(0x7f80_0000_0000), None);

        for (region, _) in &foreign {
            assert!(
                memory
                    .remove(region)
                    .expect("the region is removed")
                    .is_none()
            );
        }
        assert_eq!(handed(&memory), [(RAM, PAGE)]);
        assert_eq!(
            memory.translations().guest_address(0x7f00_0000_0010),
            Some(GuestAddress(0x10))
        );
        let removed = memory
            .remove(&ram)
            .expect("the guest RAM is removed")
            .expect("the guest RAM is handed on");
        assert_eq!(removed.info().guest_phys_addr, RAM);
        assert_eq!(handed(&memory), []);
        assert_eq!(memory.mapped().num_regions(), 0);
    }

    #[test]
    fn a_region_neither_mapped_nor_left_unmapped_cannot_be_removed() {
        let mut memory = Memory::default();
        assert!(
            memory
                .add(
                    &page_region(RENDER_NODE, 0x7f80_0000_0000),
                    character_device(),
                    &NoWindow,
                )
                .expect("the region is taken")
                .is_none()
        );
        assert!(matches!(
            memory.remove(&page_region(SHRINKABLE, 0x7f90_0000_0000)),
            Err(MemoryError::Remove(voidport_vhost::Error::RemoveRegion(_)))
        ));
    }

    #[test]
    fn a_memory_table_holds_only_the_regions_it_maps() {
        let ram = page_region(RAM, 0x7f00_0000_0000);
        let render_node = page_region(RENDER_NODE, 0x7f80_0000_0000);
        let mut memory = Memory::map(
            &[render_node, ram],
            vec![character_device(), memory_file(true)],
            &NoWindow,
        )
        .expect("the table is taken");
        assert_eq!(handed(&memory), [(RAM, PAGE)]);
        assert_eq!(memory.mapped().num_regions(), 1);
        assert!(
            memory
                .remove(&render_node)
                .expect("the region left unmapped is removed")
                .is_none()
        );
        assert_eq!(handed(&memory), [(RAM, PAGE)]);
    }

    #[test]
    fn overlapping_unmapped_regions_are_accepted_and_removed_without_hand_on() {
        let mut memory = Memory::default();
        let ram = page_region(RAM, 0x7f00_0000_0000);
        let _added = memory
            .add(&ram, memory_file(true), &NoWindow)
            .expect("the guest RAM is added")
            .expect("the guest RAM is handed on");
        let bar = VhostUserMemoryRegion::new(RENDER_NODE, 4 * PAGE, 0x7f80_0000_0000, 0);
        let nested = page_region(RENDER_NODE + PAGE, 0x7f90_0000_0000);
        assert!(
            memory
                .add(&bar, character_device(), &NoWindow)
                .expect("first unmapped region")
                .is_none()
        );
        assert!(
            memory
                .add(&bar, character_device(), &NoWindow)
                .expect("duplicate unmapped region")
                .is_none()
        );
        assert!(
            memory
                .add(&nested, memory_file(false), &NoWindow)
                .expect("nested unmapped region")
                .is_none()
        );
        assert_eq!(handed(&memory), [(RAM, PAGE)]);
        for region in [nested, bar, bar] {
            assert!(
                memory
                    .remove(&region)
                    .expect("overlapping unmapped region removed")
                    .is_none()
            );
        }
        assert_eq!(handed(&memory), [(RAM, PAGE)]);
    }
}
