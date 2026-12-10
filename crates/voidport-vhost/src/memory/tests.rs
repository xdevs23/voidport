use rustix::fs::{MemfdFlags, memfd_create};

use super::*;
use crate::window_files::{FileId, NoWindow, WindowFiles};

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

/// A character device, as the render node another device of the
/// frontend maps, which reports a length of zero.
fn character_device() -> File {
    File::open("/dev/null").expect("a character device")
}

#[test]
fn only_a_part_inside_a_regular_file_that_cannot_shrink_is_mappable() {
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
    assert!(matches!(
        mappable(&character_device(), 0, 0x1000),
        Err(Unmappable::NotRegularFile)
    ));
}

/// A region of a regular file that another device maps into a window, which
/// any process with the file open for writing can shrink, is left unmapped.
/// A file on a file system with seals has none against shrinking, and a file
/// on a file system without seals has none at all.
#[test]
fn a_region_of_a_regular_file_another_opener_can_shrink_is_left_unmapped() {
    let scratch = voidport_test_host::TempDir::new("vhost-unsealed-region");
    let shared = File::options()
        .read(true)
        .write(true)
        .open(scratch.write("shared", &[0; 4096]))
        .expect("the shared file opens");
    let refusal = match fcntl_get_seals(&shared) {
        Ok(seals) => {
            assert!(!seals.contains(SealFlags::SHRINK));
            Unmappable::Shrinkable
        }
        Err(errno) => {
            assert_eq!(errno, Errno::INVAL, "a file system without seals");
            Unmappable::Unsealable
        }
    };
    assert_eq!(
        mappable(&shared, 0, 4096)
            .err()
            .map(|refused| refused.to_string()),
        Some(refusal.to_string())
    );
    let window = page_region(4 * PAGE, 0x7f00_0001_0000);
    let (memory, mut table) = map(&[], Vec::new(), &NoWindow).expect("the empty table is taken");
    assert!(matches!(
        add_region(&memory, &mut table, &window, shared, &NoWindow),
        Ok(MemoryChange::LeftUnmapped)
    ));
    assert!(table.left_unmapped(&window));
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

fn mapped(change: MemoryChange) -> GuestMemoryMmap {
    match change {
        MemoryChange::Mapped(memory) => memory,
        MemoryChange::LeftUnmapped => panic!("the region is left unmapped"),
    }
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
    let mut table = RegionTable::default();
    for index in (0..REGIONS).rev() {
        memory = mapped(
            add_region(
                &memory,
                &mut table,
                &page_region(guest(index), frontend(index)),
                memory_file(PAGE, true),
                &NoWindow,
            )
            .expect("the region is added"),
        );
    }
    assert_eq!(
        spans(&memory),
        (0..REGIONS)
            .map(|index| (guest(index), PAGE))
            .collect::<Vec<_>>()
    );
    for index in 0..REGIONS {
        assert_eq!(
            table.translations().guest_address(frontend(index) + 0x10),
            Some(GuestAddress(guest(index) + 0x10)),
            "region {index}"
        );
    }

    memory = mapped(
        remove_region(&memory, &mut table, &page_region(guest(5), frontend(5)))
            .expect("the region is removed"),
    );
    assert_eq!(
        spans(&memory),
        (0..REGIONS)
            .filter(|&index| index != 5)
            .map(|index| (guest(index), PAGE))
            .collect::<Vec<_>>()
    );
    assert_eq!(table.translations().guest_address(frontend(5)), None);
    assert_eq!(
        table.translations().guest_address(frontend(6)),
        Some(GuestAddress(guest(6)))
    );
}

#[test]
fn the_first_region_is_added_to_empty_memory_and_the_last_removed_from_it() {
    let region = page_region(0x10_0000, 0x7f00_0000_0000);
    let mut table = RegionTable::default();
    let memory = mapped(
        add_region(
            &GuestMemoryMmap::new(),
            &mut table,
            &region,
            memory_file(PAGE, true),
            &NoWindow,
        )
        .expect("the region is added"),
    );
    assert_eq!(spans(&memory), [(0x10_0000, PAGE)]);
    let emptied =
        mapped(remove_region(&memory, &mut table, &region).expect("the region is removed"));
    assert_eq!(spans(&emptied), []);
    assert_eq!(table, RegionTable::default());
}

#[test]
fn a_region_that_overlaps_or_is_unknown_leaves_the_memory_and_its_table_alone() {
    let mut table = RegionTable::default();
    let memory = mapped(
        add_region(
            &GuestMemoryMmap::new(),
            &mut table,
            &page_region(0, 0x7f00_0000_0000),
            memory_file(PAGE, true),
            &NoWindow,
        )
        .expect("the region is added"),
    );
    let before = table.clone();

    let overlapping = VhostUserMemoryRegion::new(PAGE / 2, PAGE, 0x7f80_0000_0000, 0);
    assert!(matches!(
        add_region(
            &memory,
            &mut table,
            &overlapping,
            memory_file(PAGE, true),
            &NoWindow
        ),
        Err(Error::CollectRegions(_))
    ));
    let other_size = VhostUserMemoryRegion::new(0, 2 * PAGE, 0x7f00_0000_0000, 0);
    for unknown in [page_region(PAGE, 0x7f80_0000_0000), other_size] {
        assert!(matches!(
            remove_region(&memory, &mut table, &unknown),
            Err(Error::RemoveRegion(_))
        ));
    }
    assert_eq!(table, before);
    assert_eq!(spans(&memory), [(0, PAGE)]);
}

/// The regions another device of the frontend maps: one from a character
/// device and one from a memory file that can still shrink.
fn foreign_regions() -> [(VhostUserMemoryRegion, File); 2] {
    [
        (
            VhostUserMemoryRegion::new(0x1_0000_0000, 4 * PAGE, 0x7f80_0000_0000, 0),
            character_device(),
        ),
        (
            VhostUserMemoryRegion::new(0x2_0000_0000, PAGE, 0x7f90_0000_0000, 0),
            memory_file(PAGE, false),
        ),
    ]
}

#[test]
fn a_region_whose_file_cannot_be_mapped_is_left_unmapped_and_removed_again() {
    let guest_ram = page_region(0, 0x7f00_0000_0000);
    let mut table = RegionTable::default();
    let memory = mapped(
        add_region(
            &GuestMemoryMmap::new(),
            &mut table,
            &guest_ram,
            memory_file(PAGE, true),
            &NoWindow,
        )
        .expect("the guest RAM is added"),
    );
    let with_ram = table.clone();
    let foreign = foreign_regions();
    for (region, file) in foreign.each_ref() {
        let file = file.try_clone().expect("the file duplicates");
        assert!(matches!(
            add_region(&memory, &mut table, region, file, &NoWindow),
            Ok(MemoryChange::LeftUnmapped)
        ));
        assert!(table.left_unmapped(region));
        assert_eq!(table.translations().guest_address(region.user_addr), None);
    }
    assert!(!table.left_unmapped(&guest_ram));
    assert_eq!(table.translations(), with_ram.translations());
    assert_eq!(spans(&memory), [(0, PAGE)]);

    for (region, _) in &foreign {
        assert!(matches!(
            remove_region(&memory, &mut table, region),
            Ok(MemoryChange::LeftUnmapped)
        ));
        assert!(!table.left_unmapped(region));
        assert!(matches!(
            remove_region(&memory, &mut table, region),
            Err(Error::RemoveRegion(_))
        ));
    }
    assert_eq!(table, with_ram);
    assert_eq!(spans(&memory), [(0, PAGE)]);
    assert_eq!(
        table.translations().guest_address(0x7f00_0000_0010),
        Some(GuestAddress(0x10))
    );
}

/// A memory file sealed against shrinking and against writes: it passes
/// [`mappable`], and the kernel refuses the shared writable mapping of it, as
/// it refuses the file of a device that reports a length.
fn write_sealed_memory_file() -> File {
    let file = memory_file(PAGE, true);
    rustix::fs::fcntl_add_seals(&file, SealFlags::WRITE).expect("sealed against writes");
    file
}

#[test]
fn a_region_the_kernel_does_not_map_is_left_unmapped_and_removed_again() {
    let mut table = RegionTable::default();
    let memory = mapped(
        add_region(
            &GuestMemoryMmap::new(),
            &mut table,
            &page_region(0, 0x7f00_0000_0000),
            memory_file(PAGE, true),
            &NoWindow,
        )
        .expect("the guest RAM is added"),
    );
    let with_ram = table.clone();
    let refused = write_sealed_memory_file();
    assert!(mappable(&refused, 0, PAGE).is_ok());

    let region = page_region(0x1_0000_0000, 0x7f80_0000_0000);
    assert!(matches!(
        add_region(&memory, &mut table, &region, refused, &NoWindow),
        Ok(MemoryChange::LeftUnmapped)
    ));
    assert!(table.left_unmapped(&region));
    assert_eq!(table.translations(), with_ram.translations());
    assert_eq!(spans(&memory), [(0, PAGE)]);

    assert!(matches!(
        remove_region(&memory, &mut table, &region),
        Ok(MemoryChange::LeftUnmapped)
    ));
    assert_eq!(table, with_ram);
}

#[test]
fn a_region_the_kernel_does_not_map_is_refused_when_it_overlaps_a_mapped_region() {
    let mut table = RegionTable::default();
    let memory = mapped(
        add_region(
            &GuestMemoryMmap::new(),
            &mut table,
            &page_region(0, 0x7f00_0000_0000),
            memory_file(PAGE, true),
            &NoWindow,
        )
        .expect("the guest RAM is added"),
    );
    let before = table.clone();
    assert!(matches!(
        add_region(
            &memory,
            &mut table,
            &page_region(0, 0x7f80_0000_0000),
            write_sealed_memory_file(),
            &NoWindow
        ),
        Err(Error::UnmappedOverlap)
    ));
    assert_eq!(table, before);
}

#[test]
fn a_region_left_unmapped_is_removed_only_at_its_guest_address_with_its_size() {
    let mut table = RegionTable::default();
    let [(region, file), _] = foreign_regions();
    assert!(matches!(
        add_region(
            &GuestMemoryMmap::new(),
            &mut table,
            &region,
            file,
            &NoWindow
        ),
        Ok(MemoryChange::LeftUnmapped)
    ));
    let before = table.clone();
    let other_size = VhostUserMemoryRegion::new(
        region.guest_phys_addr,
        region.memory_size + PAGE,
        region.user_addr,
        0,
    );
    let other_address = VhostUserMemoryRegion::new(
        region.guest_phys_addr + PAGE,
        region.memory_size,
        region.user_addr,
        0,
    );
    for unknown in [other_size, other_address] {
        assert!(matches!(
            remove_region(&GuestMemoryMmap::new(), &mut table, &unknown),
            Err(Error::RemoveRegion(_))
        ));
    }
    assert_eq!(table, before);
}

#[test]
fn a_mapped_region_overlapping_an_unmapped_region_and_vice_versa_are_refused() {
    let mut table = RegionTable::default();
    let memory = mapped(
        add_region(
            &GuestMemoryMmap::new(),
            &mut table,
            &page_region(0, 0x7f00_0000_0000),
            memory_file(PAGE, true),
            &NoWindow,
        )
        .expect("the guest RAM is added"),
    );
    let [(foreign, file), _] = foreign_regions();
    assert!(matches!(
        add_region(&memory, &mut table, &foreign, file, &NoWindow),
        Ok(MemoryChange::LeftUnmapped)
    ));
    let before = table.clone();

    let inside_foreign = page_region(foreign.guest_phys_addr + PAGE, 0x7fa0_0000_0000);
    let over_ram = VhostUserMemoryRegion::new(0, 2 * PAGE, 0x7fb0_0000_0000, 0);
    let attempts = [
        (inside_foreign, memory_file(PAGE, true)),
        (over_ram, character_device()),
    ];
    for (region, file) in attempts {
        assert!(matches!(
            add_region(&memory, &mut table, &region, file, &NoWindow),
            Err(Error::UnmappedOverlap)
        ));
    }
    assert_eq!(table, before);
    assert_eq!(spans(&memory), [(0, PAGE)]);
}

#[test]
fn overlapping_unmapped_regions_are_accepted_and_removed_cleanly() {
    let mut table = RegionTable::default();
    let memory = mapped(
        add_region(
            &GuestMemoryMmap::new(),
            &mut table,
            &page_region(0, 0x7f00_0000_0000),
            memory_file(PAGE, true),
            &NoWindow,
        )
        .expect("the guest RAM is added"),
    );
    let with_ram = table.clone();
    let [(foreign, file), _] = foreign_regions();
    let inside_foreign = page_region(foreign.guest_phys_addr + PAGE, 0x7fa0_0000_0000);
    let window_file = memory_file(PAGE, true);
    let windows = MappedFiles(vec![
        FileId::of(&window_file).expect("the window file is inspected"),
    ]);
    let window_overlap = page_region(foreign.guest_phys_addr + 2 * PAGE, 0x7fb0_0000_0000);

    assert!(matches!(
        add_region(&memory, &mut table, &foreign, file, &windows),
        Ok(MemoryChange::LeftUnmapped)
    ));
    assert!(matches!(
        add_region(&memory, &mut table, &foreign, character_device(), &windows),
        Ok(MemoryChange::LeftUnmapped)
    ));
    assert!(matches!(
        add_region(
            &memory,
            &mut table,
            &inside_foreign,
            memory_file(PAGE, false),
            &windows,
        ),
        Ok(MemoryChange::LeftUnmapped)
    ));
    assert!(matches!(
        add_region(&memory, &mut table, &window_overlap, window_file, &windows),
        Ok(MemoryChange::LeftUnmapped)
    ));
    assert!(table.left_unmapped(&foreign));
    assert!(table.left_unmapped(&inside_foreign));
    assert!(table.left_unmapped(&window_overlap));
    assert!(matches!(
        add_region(
            &memory,
            &mut table,
            &inside_foreign,
            memory_file(PAGE, true),
            &windows,
        ),
        Err(Error::UnmappedOverlap)
    ));

    assert!(matches!(
        remove_region(&memory, &mut table, &inside_foreign),
        Ok(MemoryChange::LeftUnmapped)
    ));
    assert!(!table.left_unmapped(&inside_foreign));
    assert!(matches!(
        remove_region(&memory, &mut table, &window_overlap),
        Ok(MemoryChange::LeftUnmapped)
    ));
    assert!(matches!(
        remove_region(&memory, &mut table, &foreign),
        Ok(MemoryChange::LeftUnmapped)
    ));
    assert!(table.left_unmapped(&foreign));
    assert!(matches!(
        remove_region(&memory, &mut table, &foreign),
        Ok(MemoryChange::LeftUnmapped)
    ));
    assert!(!table.left_unmapped(&foreign));
    assert!(matches!(
        remove_region(&memory, &mut table, &foreign),
        Err(Error::RemoveRegion(_))
    ));
    assert_eq!(table, with_ram);
    assert_eq!(spans(&memory), [(0, PAGE)]);
}

#[test]
fn a_region_past_the_end_of_the_address_space_is_refused_before_its_file_is_judged() {
    let mut table = RegionTable::default();
    let past_end = VhostUserMemoryRegion::new(u64::MAX - PAGE + 1, 2 * PAGE, 0, 0);
    assert!(matches!(
        add_region(
            &GuestMemoryMmap::new(),
            &mut table,
            &past_end,
            character_device(),
            &NoWindow
        ),
        Err(Error::RegionPastEnd)
    ));
    assert_eq!(table, RegionTable::default());
}

#[test]
fn a_memory_table_maps_its_guest_ram_and_leaves_the_regions_of_other_devices_unmapped() {
    let [
        (char_region, char_file),
        (shrinkable_region, shrinkable_file),
    ] = foreign_regions();
    let low = page_region(0, 0x7f00_0000_0000);
    let high = page_region(0x10_0000, 0x7f00_1000_0000);
    let (memory, table) = map(
        &[high, char_region, low, shrinkable_region],
        vec![
            memory_file(PAGE, true),
            char_file,
            memory_file(PAGE, true),
            shrinkable_file,
        ],
        &NoWindow,
    )
    .expect("the table is taken");
    assert_eq!(spans(&memory), [(0, PAGE), (0x10_0000, PAGE)]);
    assert!(table.left_unmapped(&char_region));
    assert!(table.left_unmapped(&shrinkable_region));
    assert!(!table.left_unmapped(&low));
    assert_eq!(
        table.translations().guest_address(0x7f00_1000_0004),
        Some(GuestAddress(0x10_0004))
    );
    assert_eq!(
        table.translations().guest_address(char_region.user_addr),
        None
    );
}

#[test]
fn a_memory_table_of_only_unmappable_regions_leaves_the_guest_memory_empty() {
    let [first, second] = foreign_regions();
    let (memory, table) =
        map(&[first.0, second.0], vec![first.1, second.1], &NoWindow).expect("the table is taken");
    assert_eq!(spans(&memory), []);
    assert!(table.left_unmapped(&first.0));
    assert!(table.left_unmapped(&second.0));
    assert_eq!(table.translations(), &Translations::default());
}

/// A new memory table replaces the old one whole, the regions it left
/// unmapped too, so a region the old table left unmapped is unknown
/// afterwards.
#[test]
fn a_new_memory_table_forgets_the_regions_the_old_one_left_unmapped() {
    let [(foreign, file), _] = foreign_regions();
    let ram = page_region(0, 0x7f00_0000_0000);
    let (_, old) = map(
        &[ram, foreign],
        vec![memory_file(PAGE, true), file],
        &NoWindow,
    )
    .expect("the old table is taken");
    assert!(old.left_unmapped(&foreign));

    let (memory, mut new) =
        map(&[ram], vec![memory_file(PAGE, true)], &NoWindow).expect("the new table is taken");
    assert!(!new.left_unmapped(&foreign));
    assert!(matches!(
        remove_region(&memory, &mut new, &foreign),
        Err(Error::RemoveRegion(_))
    ));
}

#[test]
fn a_memory_table_whose_guest_ram_overlaps_is_refused() {
    let overlapping = VhostUserMemoryRegion::new(PAGE / 2, PAGE, 0x7f80_0000_0000, 0);
    assert!(matches!(
        map(
            &[page_region(0, 0x7f00_0000_0000), overlapping],
            vec![memory_file(PAGE, true), memory_file(PAGE, true)],
            &NoWindow,
        ),
        Err(Error::CollectRegions(_))
    ));
}

#[test]
fn a_memory_table_with_a_region_without_its_file_is_refused() {
    assert!(matches!(
        map(&[page_region(0, 0x7f00_0000_0000)], Vec::new(), &NoWindow),
        Err(Error::UnpairedRegions {
            regions: 1,
            files: 0
        })
    ));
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

/// The windows of a backend that map ranges of `files`.
struct MappedFiles(Vec<FileId>);

impl WindowFiles for MappedFiles {
    fn maps(&self, file: FileId) -> bool {
        self.0.contains(&file)
    }
}

/// A frontend hands over a range it maps into a window as a region, whose
/// file another opener may cut: it is left unmapped even where its file
/// could be mapped, the guest RAM beside it is mapped, and the frontend
/// removes it again.
#[test]
fn a_region_of_a_file_a_window_maps_is_left_unmapped_and_removed_again() {
    let window_file = memory_file(PAGE, true);
    let windows = MappedFiles(vec![
        FileId::of(&window_file).expect("the file is inspected"),
    ]);
    let (ram, window) = (
        page_region(0, 0x7f00_0000_0000),
        page_region(4 * PAGE, 0x7f00_0001_0000),
    );
    let (memory, mut table) =
        map(&[ram], vec![memory_file(PAGE, true)], &windows).expect("the guest RAM is mapped");
    assert!(matches!(
        add_region(&memory, &mut table, &window, window_file, &windows),
        Ok(MemoryChange::LeftUnmapped)
    ));
    assert_eq!(spans(&memory), [(0, PAGE)]);
    assert!(table.left_unmapped(&window));
    assert_eq!(table.translations().guest_address(window.user_addr), None);
    assert!(matches!(
        remove_region(&memory, &mut table, &window),
        Ok(MemoryChange::LeftUnmapped)
    ));
    assert!(!table.left_unmapped(&window));
}
