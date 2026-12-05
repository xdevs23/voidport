//! The addresses of the queues come as addresses in the frontend, so a region
//! is mapped together with its translation into guest addresses.

use std::fs::File;
use std::sync::Arc;

use rustix::fs::{SealFlags, fcntl_get_seals};
use rustix::io::Errno;
use vhost::vhost_user::message::VhostUserMemoryRegion;
use vm_memory::{FileOffset, GuestAddress, GuestMemoryMmap, GuestRegionMmap, MmapRegion};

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

/// # Errors
///
/// [`Error`] when a region has no file, runs past the end of its file or lies
/// in a memory file that can still shrink, cannot be mapped, or overlaps
/// another.
pub fn map(
    regions: &[VhostUserMemoryRegion],
    files: Vec<File>,
) -> Result<(GuestMemoryMmap, Translations), Error> {
    if regions.len() != files.len() {
        return Err(Error::UnpairedRegions {
            regions: regions.len(),
            files: files.len(),
        });
    }
    // The memory expects its regions in the order of their guest addresses,
    // which the frontend does not promise.
    let mut given: Vec<(&VhostUserMemoryRegion, File)> = regions.iter().zip(files).collect();
    given.sort_by_key(|(region, _)| region.guest_phys_addr);
    let mut mapped = Vec::with_capacity(given.len());
    let mut translations = Vec::with_capacity(given.len());
    for (region, file) in given {
        mapped.push(map_region(region, file)?);
        translations.push(Translation::of(region));
    }
    let memory = GuestMemoryMmap::from_regions(mapped).map_err(Error::CollectRegions)?;
    Ok((memory, Translations(translations)))
}

/// The guest memory `memory` with `region` added, mapped from `file`, whose
/// translation is added to `translations`. Neither changes when the region
/// cannot be added.
///
/// # Errors
///
/// [`Error`] when the region runs past the end of its file or lies in a
/// memory file that can still shrink, cannot be mapped, or overlaps a region
/// of `memory`.
pub fn add_region(
    memory: &GuestMemoryMmap,
    translations: &mut Translations,
    region: &VhostUserMemoryRegion,
    file: File,
) -> Result<GuestMemoryMmap, Error> {
    let added = memory
        .insert_region(Arc::new(map_region(region, file)?))
        .map_err(Error::CollectRegions)?;
    translations.insert(Translation::of(region));
    Ok(added)
}

/// The guest memory `memory` without the region at the guest address and of
/// the size of `region`, whose translation is removed from `translations`.
/// Neither changes when `memory` has no such region. The mapping of the
/// region ends once nothing holds it any more.
///
/// # Errors
///
/// [`Error::RemoveRegion`] when no region of `memory` starts at that guest
/// address with that size.
pub fn remove_region(
    memory: &GuestMemoryMmap,
    translations: &mut Translations,
    region: &VhostUserMemoryRegion,
) -> Result<GuestMemoryMmap, Error> {
    let (remaining, removed) = memory
        .remove_region(GuestAddress(region.guest_phys_addr), region.memory_size)
        .map_err(Error::RemoveRegion)?;
    drop(removed);
    translations.remove(region.guest_phys_addr, region.memory_size);
    Ok(remaining)
}

/// Maps `region` from `file`, once the part of the file it maps is
/// [`mappable`].
fn map_region(region: &VhostUserMemoryRegion, file: File) -> Result<GuestRegionMmap, Error> {
    mappable(&file, region.mmap_offset, region.memory_size).map_err(Error::RegionFile)?;
    let size = usize::try_from(region.memory_size).map_err(|_| Error::RegionPastEnd)?;
    let mapping = MmapRegion::from_file(FileOffset::new(file, region.mmap_offset), size)
        .map_err(Error::MapRegion)?;
    GuestRegionMmap::new(mapping, GuestAddress(region.guest_phys_addr)).ok_or(Error::RegionPastEnd)
}

/// Whether the `len` bytes from `offset` on of `file` can be mapped without a
/// later access past the end of the file: the file is that long, and a memory
/// file is sealed against shrinking. A file of a file system without seals has
/// only its length checked.
pub(crate) fn mappable(file: &File, offset: u64, len: u64) -> Result<(), Unmappable> {
    match fcntl_get_seals(file) {
        Ok(seals) if !seals.contains(SealFlags::SHRINK) => return Err(Unmappable::Shrinkable),
        Ok(_) | Err(Errno::INVAL) => {}
        Err(errno) => return Err(Unmappable::Inspect(errno.into())),
    }
    let size = file.metadata().map_err(Unmappable::Inspect)?.len();
    if offset.checked_add(len).is_none_or(|end| end > size) {
        return Err(Unmappable::PastEnd);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use rustix::fs::{MemfdFlags, memfd_create};
    use vm_memory::{GuestMemoryBackend as _, GuestMemoryRegion as _};

    use super::*;

    fn memory_file(len: u64, sealed: bool) -> File {
        let file = File::from(
            memfd_create(
                "voidport-test",
                MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
            )
            .expect("a memfd"),
        );
        file.set_len(len).expect("the memfd takes its length");
        if sealed {
            rustix::fs::fcntl_add_seals(&file, SealFlags::SHRINK).expect("sealed");
        }
        file
    }

    #[test]
    fn only_a_part_inside_a_file_that_cannot_shrink_is_mappable() {
        let sealed = memory_file(0x2000, true);
        assert!(mappable(&sealed, 0x1000, 0x1000).is_ok());
        assert!(matches!(
            mappable(&sealed, 0x1000, 0x1001),
            Err(Unmappable::PastEnd)
        ));
        assert!(matches!(
            mappable(&sealed, u64::MAX, 1),
            Err(Unmappable::PastEnd)
        ));
        assert!(matches!(
            mappable(&memory_file(0x2000, false), 0, 0x1000),
            Err(Unmappable::Shrinkable)
        ));
    }

    const PAGE: u64 = 0x1000;

    /// A region of one page at the guest address `guest` and the frontend
    /// address `frontend`.
    fn page_region(guest: u64, frontend: u64) -> VhostUserMemoryRegion {
        VhostUserMemoryRegion::new(guest, PAGE, frontend, 0)
    }

    /// The guest address and size of each region of `memory`, in order.
    fn spans(memory: &GuestMemoryMmap) -> Vec<(u64, u64)> {
        memory
            .iter()
            .map(|region| (region.start_addr().0, region.len()))
            .collect()
    }

    /// Sixteen regions, twice the eight a `SET_MEM_TABLE` message of QEMU
    /// carries, added one at a time out of the order of their guest
    /// addresses, then one removed: the memory and the translations follow
    /// each step.
    #[test]
    fn regions_added_and_removed_one_at_a_time_change_the_memory_and_its_translations() {
        const REGIONS: u64 = 16;
        let guest = |index: u64| index * 2 * PAGE;
        let frontend = |index: u64| 0x7f00_0000_0000 + index * PAGE;
        let mut memory = GuestMemoryMmap::new();
        let mut translations = Translations::default();
        for index in (0..REGIONS).rev() {
            memory = add_region(
                &memory,
                &mut translations,
                &page_region(guest(index), frontend(index)),
                memory_file(PAGE, true),
            )
            .expect("the region is added");
        }
        assert_eq!(
            spans(&memory),
            (0..REGIONS)
                .map(|index| (guest(index), PAGE))
                .collect::<Vec<_>>()
        );
        for index in 0..REGIONS {
            assert_eq!(
                translations.guest_address(frontend(index) + 0x10),
                Some(GuestAddress(guest(index) + 0x10)),
                "region {index}"
            );
        }

        memory = remove_region(
            &memory,
            &mut translations,
            &page_region(guest(5), frontend(5)),
        )
        .expect("the region is removed");
        assert_eq!(
            spans(&memory),
            (0..REGIONS)
                .filter(|&index| index != 5)
                .map(|index| (guest(index), PAGE))
                .collect::<Vec<_>>()
        );
        assert_eq!(translations.guest_address(frontend(5)), None);
        assert_eq!(
            translations.guest_address(frontend(6)),
            Some(GuestAddress(guest(6)))
        );
    }

    #[test]
    fn the_first_region_is_added_to_empty_memory_and_the_last_removed_from_it() {
        let region = page_region(0x10_0000, 0x7f00_0000_0000);
        let mut translations = Translations::default();
        let memory = add_region(
            &GuestMemoryMmap::new(),
            &mut translations,
            &region,
            memory_file(PAGE, true),
        )
        .expect("the region is added");
        assert_eq!(spans(&memory), [(0x10_0000, PAGE)]);
        let emptied =
            remove_region(&memory, &mut translations, &region).expect("the region is removed");
        assert_eq!(spans(&emptied), []);
        assert_eq!(translations, Translations::default());
    }

    #[test]
    fn a_region_that_overlaps_or_is_unknown_leaves_the_memory_and_its_translations_alone() {
        let mut translations = Translations::default();
        let memory = add_region(
            &GuestMemoryMmap::new(),
            &mut translations,
            &page_region(0, 0x7f00_0000_0000),
            memory_file(PAGE, true),
        )
        .expect("the region is added");
        let before = translations.clone();

        let overlapping = VhostUserMemoryRegion::new(PAGE / 2, PAGE, 0x7f80_0000_0000, 0);
        assert!(matches!(
            add_region(
                &memory,
                &mut translations,
                &overlapping,
                memory_file(PAGE, true)
            ),
            Err(Error::CollectRegions(_))
        ));
        assert!(matches!(
            add_region(
                &memory,
                &mut translations,
                &page_region(PAGE, 0x7f80_0000_0000),
                memory_file(PAGE, false)
            ),
            Err(Error::RegionFile(Unmappable::Shrinkable))
        ));
        let other_size = VhostUserMemoryRegion::new(0, 2 * PAGE, 0x7f00_0000_0000, 0);
        for unknown in [page_region(PAGE, 0x7f80_0000_0000), other_size] {
            assert!(matches!(
                remove_region(&memory, &mut translations, &unknown),
                Err(Error::RemoveRegion(_))
            ));
        }
        assert_eq!(translations, before);
        assert_eq!(spans(&memory), [(0, PAGE)]);
    }

    #[test]
    fn a_frontend_address_is_translated_by_the_region_it_falls_in() {
        let regions = Translations(vec![
            Translation {
                frontend: 0x7f00_0000_0000,
                guest: 0,
                size: 0x8000_0000,
            },
            Translation {
                frontend: 0x7f80_0000_0000,
                guest: 0x1_0000_0000,
                size: 0x1000,
            },
        ]);
        assert_eq!(
            regions.guest_address(0x7f00_0000_1234),
            Some(GuestAddress(0x1234))
        );
        assert_eq!(
            regions.guest_address(0x7f80_0000_0fff),
            Some(GuestAddress(0x1_0000_0fff))
        );
        assert_eq!(regions.guest_address(0x7f80_0000_1000), None);
        assert_eq!(regions.guest_address(0x7e00_0000_0000), None);
    }
}
