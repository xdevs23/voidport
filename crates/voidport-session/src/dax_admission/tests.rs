use super::*;

impl Rent {
    fn paid_ns(&self) -> u128 {
        self.paid_ns
    }
}

impl FileExtent {
    /// `None` when `len` is zero or the range ends past `u64::MAX`.
    fn new(offset: u64, len: u64) -> Option<Self> {
        (len != 0 && offset.checked_add(len).is_some()).then_some(Self { offset, len })
    }
}

impl TileGeometry {
    fn largest_unit(self) -> u64 {
        self.largest_unit
    }
}

const PAGE: u64 = 4096;
const KIB: u64 = 1 << 10;
const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

fn price(map_ns: u64, unmap_ns: Option<u64>) -> Price {
    let mut price = Price::default();
    price.record_map(map_ns);
    if let Some(unmap_ns) = unmap_ns {
        price.record_unmap(unmap_ns);
    }
    price
}

fn page_read(wire_ns: u64) -> Miss {
    Miss {
        bytes: PAGE,
        wire_ns,
    }
}

fn geometry(largest_hardware_unit: u64, window_len: u64) -> TileGeometry {
    TileGeometry::new(PAGE, largest_hardware_unit, window_len).expect("a geometry")
}

fn extent(offset: u64, len: u64) -> FileExtent {
    FileExtent::new(offset, len).expect("an extent")
}

fn left(neighbor: FileExtent) -> Neighbors {
    Neighbors {
        left: Some(neighbor),
        right: None,
    }
}

fn right(neighbor: FileExtent) -> Neighbors {
    Neighbors {
        left: None,
        right: Some(neighbor),
    }
}

#[test]
fn a_price_is_the_running_mean_of_each_measurement() {
    let mut price = Price::default();
    assert_eq!(
        (price.map_ns(), price.unmap_ns(), price.copy_ns(PAGE)),
        (None, None, None)
    );
    assert_eq!(price.buy_ns(), None);

    price.record_map(100);
    price.record_map(300);
    price.record_unmap(50);
    price.record_copy(1000, 100);
    price.record_copy(3000, 100);
    price.record_copy(0, 500);
    assert_eq!(price.map_ns(), Some(200));
    assert_eq!(price.unmap_ns(), Some(50));
    assert_eq!(price.buy_ns(), Some(250));
    assert_eq!(price.copy_ns(2000), Some(100));
}

#[test]
fn the_longest_measurements_keep_their_mean() {
    let mut price = Price::default();
    for _ in 0..3 {
        price.record_map(u64::MAX);
        price.record_unmap(u64::MAX / 2);
    }
    assert_eq!(price.map_ns(), Some(u128::from(u64::MAX)));
    assert_eq!(price.unmap_ns(), Some(u128::from(u64::MAX / 2)));
    assert_eq!(
        price.buy_ns(),
        Some(u128::from(u64::MAX) + u128::from(u64::MAX / 2))
    );
}

#[test]
fn a_weight_that_would_overflow_halves_the_copies_before_it() {
    let half = 1 << 63;
    let mut price = Price::default();
    price.record_copy(half, half);
    price.record_copy(half, half);
    assert_eq!(price.copy_ns(3000), Some(3000));

    price.record_copy(half, half / 2 * 3);
    let (halved_bytes, newer_bytes) = (3_u128 << 61, u128::from(half));
    let copied_ns = halved_bytes + newer_bytes / 2 * 3;
    assert_eq!(
        price.copy_ns(3000),
        Some(3000 * copied_ns / (halved_bytes + newer_bytes))
    );
}

#[test]
fn a_miss_buys_before_a_map_is_measured() {
    let mut rent = Rent::default();
    assert_eq!(
        rent.admit(&Price::default(), page_read(1)),
        AdmissionDecision::Buy
    );
    assert_eq!(rent.paid_ns(), 0);
}

#[test]
fn rent_buys_once_it_reaches_a_map_and_an_unmap() {
    let mut price = price(1000, Some(500));
    price.record_copy(PAGE, 400);
    let mut rent = Rent::default();
    let decisions = [
        (AdmissionDecision::Rent, 500),
        (AdmissionDecision::Rent, 1000),
        (AdmissionDecision::Buy, 0),
        (AdmissionDecision::Rent, 500),
    ];
    for (decision, paid_ns) in decisions {
        assert_eq!(rent.admit(&price, page_read(900)), decision);
        assert_eq!(rent.paid_ns(), paid_ns);
    }
}

#[test]
fn a_wire_read_faster_than_the_window_never_buys() {
    let mut price = Price::default();
    price.record_copy(PAGE, 400);
    let mut rent = Rent::default();
    assert_eq!(rent.admit(&price, page_read(300)), AdmissionDecision::Rent);

    price.record_map(1);
    for wire_ns in (0..=400).cycle().take(4000) {
        let decision = rent.admit(&price, page_read(wire_ns));
        assert_eq!(decision, AdmissionDecision::Rent, "{wire_ns}");
    }
    assert_eq!(rent.paid_ns(), 0);
}

#[test]
fn one_read_with_more_rent_than_the_price_buys_at_once() {
    let mut rent = Rent::default();
    assert_eq!(
        rent.admit(&price(1000, Some(500)), page_read(10_000)),
        AdmissionDecision::Buy
    );
}

#[test]
fn an_unmeasured_unmap_and_copy_cost_nothing() {
    let price = price(1000, None);
    let mut rent = Rent::default();
    assert_eq!(rent.admit(&price, page_read(999)), AdmissionDecision::Rent);
    assert_eq!(rent.paid_ns(), 999);
    assert_eq!(rent.admit(&price, page_read(1)), AdmissionDecision::Buy);
}

/// Every sequence of five reads over a set of wire times, at several prices,
/// checked after each read. A read after the buy copies from the window, which
/// costs no net rent.
#[test]
fn rent_pays_at_most_twice_the_best_choice_plus_the_triggering_read() {
    let wire_times = [0, 1, 400, 999, 1500, 3000];
    let reads = 5;
    for buy_ns in [1, 1000, 1500, 2999] {
        let price = price(buy_ns, None);
        for sequence in 0..wire_times.len().pow(reads) {
            let mut rent = Rent::default();
            let mut bought = false;
            let (mut paid_ns, mut rented_ns, mut triggering_ns) = (0, 0, 0);
            let mut digits = sequence;
            for _ in 0..reads {
                let wire_ns = wire_times[digits % wire_times.len()];
                digits /= wire_times.len();
                rented_ns += wire_ns;
                if !bought {
                    paid_ns += wire_ns;
                    if rent.admit(&price, page_read(wire_ns)) == AdmissionDecision::Buy {
                        paid_ns += buy_ns;
                        triggering_ns = wire_ns;
                        bought = true;
                    }
                }
                let best_ns = rented_ns.min(buy_ns);
                assert!(
                    paid_ns <= 2 * best_ns + triggering_ns,
                    "sequence {sequence} at a price of {buy_ns} paid {paid_ns}"
                );
            }
        }
    }
}

#[test]
fn a_file_extent_is_not_empty_and_ends_within_u64() {
    assert_eq!(FileExtent::new(0, 0), None);
    assert_eq!(FileExtent::new(u64::MAX, 1), None);
    let extent = extent(5, 10);
    assert_eq!(
        (extent.offset(), extent.length(), extent.end()),
        (5, 10, 15)
    );
}

#[test]
fn a_geometry_needs_powers_of_two_and_a_window_of_whole_pages() {
    let not_power_of_two = WindowLayoutError::PageSizeNotPowerOfTwo { page_size: 3000 };
    assert_eq!(
        TileGeometry::new(3000, 2 * MIB, 2 * GIB),
        Err(GeometryError::Window(not_power_of_two))
    );
    assert_eq!(
        TileGeometry::new(PAGE, 3 * MIB, 2 * GIB),
        Err(GeometryError::HardwareUnitNotPowerOfTwo { unit: 3 * MIB })
    );
    assert_eq!(
        TileGeometry::new(PAGE, 2 * KIB, 2 * GIB),
        Err(GeometryError::HardwareUnitBelowPage {
            unit: 2 * KIB,
            page_size: PAGE,
        })
    );
    assert_eq!(
        TileGeometry::new(PAGE, 2 * MIB, 0),
        Err(GeometryError::Window(WindowLayoutError::WindowEmpty))
    );
    let not_whole_pages = WindowLayoutError::WindowNotWholePages {
        window_len: 6 * KIB,
        page_size: PAGE,
    };
    assert_eq!(
        TileGeometry::new(PAGE, 2 * MIB, 6 * KIB),
        Err(GeometryError::Window(not_whole_pages))
    );
}

#[test]
fn the_largest_unit_is_the_hardware_unit_or_the_largest_block_of_the_window() {
    let cases = [
        (2 * MIB, 8 * KIB, 8 * KIB),
        (2 * MIB, 12 * KIB, 8 * KIB),
        (2 * MIB, 3 * MIB, 2 * MIB),
        (GIB, 3 * MIB, 2 * MIB),
        (GIB, 384 * MIB, 256 * MIB),
        (GIB, 512 * MIB, 512 * MIB),
        (GIB, 2 * GIB, GIB),
        (4 * GIB, 2 * GIB, 2 * GIB),
    ];
    for (hardware_unit, window_len, largest_unit) in cases {
        assert_eq!(
            geometry(hardware_unit, window_len).largest_unit(),
            largest_unit,
            "a unit of {hardware_unit} in a window of {window_len}"
        );
    }
}

#[test]
fn the_natural_tile_is_the_whole_pages_rounded_up_within_the_largest_unit() {
    let window_2g = geometry(GIB, 2 * GIB);
    let cases = [
        (0, None),
        (PAGE - 1, None),
        (PAGE, Some(PAGE)),
        (8 * KIB, Some(8 * KIB)),
        (12 * KIB, Some(16 * KIB)),
        (12 * KIB + 100, Some(16 * KIB)),
        (3 * MIB, Some(4 * MIB)),
        (384 * MIB, Some(512 * MIB)),
        (512 * MIB, Some(512 * MIB)),
        (2 * GIB, Some(GIB)),
        (u64::MAX, Some(GIB)),
    ];
    for (file_len, tile) in cases {
        assert_eq!(window_2g.natural_tile(file_len), tile, "{file_len}");
    }
    assert_eq!(
        geometry(2 * MIB, 384 * MIB).natural_tile(3 * MIB),
        Some(2 * MIB)
    );
    assert_eq!(
        geometry(GIB, 384 * MIB).natural_tile(384 * MIB),
        Some(256 * MIB)
    );
}

#[test]
fn a_range_in_an_empty_window_is_the_aligned_tile_within_the_whole_pages() {
    let unclamped = Neighbors::default();
    let large = geometry(GIB, 2 * GIB);
    let empty = large.layout().largest_block();
    let cases = [
        (12 * KIB, 9000, Some(extent(0, 12 * KIB))),
        (12 * KIB + 100, 100, Some(extent(0, 12 * KIB))),
        (12 * KIB + 100, 12 * KIB + 50, None),
        (100, 0, None),
        (2 * GIB, 3 * GIB / 2, Some(extent(GIB, GIB))),
    ];
    for (file_len, offset, range) in cases {
        assert_eq!(
            large.opportunistic_range(offset, file_len, unclamped, empty),
            range,
            "a read at {offset} of a file of {file_len}"
        );
    }

    let huge_pages = geometry(2 * MIB, 384 * MIB);
    let empty = huge_pages.layout().largest_block();
    assert_eq!(
        huge_pages.opportunistic_range(5 * MIB / 2, 3 * MIB, unclamped, empty),
        Some(extent(2 * MIB, MIB))
    );
    assert_eq!(
        huge_pages.opportunistic_range(MIB, 3 * MIB, unclamped, empty),
        Some(extent(0, 2 * MIB))
    );
}

#[test]
fn a_range_stays_in_the_gap_between_mapped_neighbors() {
    let geometry = geometry(2 * MIB, 384 * MIB);
    let empty = geometry.layout().largest_block();
    let file_len = 3 * MIB;
    let between = Neighbors {
        left: Some(extent(0, 256 * KIB)),
        right: Some(extent(3 * MIB / 2, 64 * KIB)),
    };
    assert_eq!(
        geometry.opportunistic_range(MIB, file_len, between, empty),
        Some(extent(256 * KIB, 5 * MIB / 4))
    );
    assert_eq!(
        geometry.opportunistic_range(100, file_len, between, empty),
        None
    );
    assert_eq!(
        geometry.opportunistic_range(3 * MIB / 2 + 100, file_len, between, empty),
        None
    );

    let unaligned_left = left(extent(0, 5000));
    assert_eq!(
        geometry.opportunistic_range(6000, file_len, unaligned_left, empty),
        None
    );
    assert_eq!(
        geometry.opportunistic_range(9000, file_len, unaligned_left, empty),
        Some(extent(8 * KIB, 2 * MIB - 8 * KIB))
    );

    let unaligned_right = right(extent(MIB + 100, PAGE));
    assert_eq!(
        geometry.opportunistic_range(512 * KIB, file_len, unaligned_right, empty),
        Some(extent(0, MIB))
    );
}

#[test]
fn an_opportunistic_range_fits_the_largest_free_block() {
    let window_384m = geometry(GIB, 384 * MIB);
    let unclamped = Neighbors::default();
    assert_eq!(
        window_384m.opportunistic_range(100 * MIB, 2 * GIB, unclamped, 64 * MIB),
        Some(extent(64 * MIB, 64 * MIB))
    );
    assert_eq!(
        window_384m.opportunistic_range(100 * MIB, 2 * GIB, unclamped, 256 * MIB),
        Some(extent(0, 256 * MIB))
    );
    assert_eq!(
        window_384m.opportunistic_range(100 * MIB, 2 * GIB, left(extent(0, 80 * MIB)), 64 * MIB),
        Some(extent(80 * MIB, 48 * MIB))
    );

    let window_12k = geometry(2 * MIB, 12 * KIB);
    let cases = [
        (5000, 4 * KIB, extent(4 * KIB, 4 * KIB)),
        (5000, 8 * KIB, extent(0, 8 * KIB)),
        (9000, 8 * KIB, extent(8 * KIB, 4 * KIB)),
    ];
    for (offset, largest_free_block, range) in cases {
        assert_eq!(
            window_12k.opportunistic_range(offset, 12 * KIB, unclamped, largest_free_block),
            Some(range),
            "a read at {offset} with a free block of {largest_free_block}"
        );
    }

    let window_3m = geometry(2 * MIB, 3 * MIB);
    for largest_free_block in [MIB, 2 * MIB] {
        assert_eq!(
            window_3m.opportunistic_range(5 * MIB / 2, 3 * MIB, unclamped, largest_free_block),
            Some(extent(2 * MIB, MIB))
        );
    }

    let two_gib = geometry(GIB, 2 * GIB);
    assert_eq!(
        two_gib.opportunistic_range(3 * GIB / 2, 2 * GIB, unclamped, GIB),
        Some(extent(GIB, GIB))
    );
    assert_eq!(
        two_gib.opportunistic_range(3 * GIB / 2, 2 * GIB, unclamped, 512 * MIB),
        Some(extent(3 * GIB / 2, 512 * MIB))
    );
}
