//! Which reads of a file a DAX window maps. A read of pages the window does
//! not map goes over the wire, which rents them. Mapping a range of the file
//! into the window buys it: a map now and an unmap at eviction, after which a
//! read copies from the window. Renting costs, for each read, how much longer
//! the wire takes than a copy from the window would. [`Rent`] rents until the
//! rent paid on a range reaches the price of buying it, and then buys.
//!
//! Every cost is a running mean of what the device measured, so no latency of
//! a device is assumed. [`TileGeometry`] picks the range of the file that a
//! buy maps.

use core::fmt;

use crate::window_extents::{WindowLayout, WindowLayoutError};

/// A sum of measurements and the weight they were taken over, such as
/// nanoseconds over maps or over bytes copied. Each measurement is at most
/// `u64::MAX` over a weight of at least one, so the mean is at most
/// `u64::MAX` and the total overflows only after the weight does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Measurements {
    total: u128,
    weight: u64,
}

impl Measurements {
    /// Adds `value`, measured over `weight`. When the weight would overflow,
    /// the measurements before are halved first, which keeps their mean and
    /// gives the newer ones more weight. A weight of zero measures nothing.
    fn record(&mut self, value: u64, weight: u64) {
        if weight == 0 {
            return;
        }
        *self = loop {
            match self.plus(value, weight) {
                Some(sum) => break sum,
                None => *self = self.halved(),
            }
        };
    }

    fn plus(self, value: u64, weight: u64) -> Option<Self> {
        Some(Self {
            total: self.total.checked_add(u128::from(value))?,
            weight: self.weight.checked_add(weight)?,
        })
    }

    fn halved(self) -> Self {
        let weight = self.weight / 2;
        Self {
            total: self.over(weight).unwrap_or(0),
            weight,
        }
    }

    /// The mean over `weight`, rounded down, such as the nanoseconds of a
    /// copy of that many bytes. `None` before any measurement. Neither
    /// product overflows: the mean and `weight` are at most `u64::MAX`.
    fn over(self, weight: u64) -> Option<u128> {
        let (whole, fraction) = div_rem_u128_by_u64(self.total, self.weight)?;
        let (scaled, _) =
            div_rem_u128_by_u64(u128::from(fraction) * u128::from(weight), self.weight)?;
        Some(whole * u128::from(weight) + scaled)
    }
}

/// Divides `dividend` by `divisor`, returning `(quotient, remainder)`, without
/// 128-bit division intrinsics (`__udivti3`/`__umodti3`), which the Linux
/// kernel does not export.
fn div_rem_u128_by_u64(dividend: u128, divisor: u64) -> Option<(u128, u64)> {
    if divisor == 0 {
        return None;
    }
    if let Ok(small) = u64::try_from(dividend) {
        return Some((u128::from(small / divisor), small % divisor));
    }
    let d = u128::from(divisor);
    let mut quotient = 0u128;
    let mut rem = 0u128;
    for shift in (0..128).rev() {
        rem = (rem << 1) | ((dividend >> shift) & 1);
        if rem >= d {
            rem -= d;
            quotient |= 1u128 << shift;
        }
    }
    Some((quotient, u64::try_from(rem).ok()?))
}

/// What the device measured: the running means of a map and of an unmap of a
/// range, and of a copy from the window per byte.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Price {
    map: Measurements,
    unmap: Measurements,
    copy: Measurements,
}

impl Price {
    pub fn record_map(&mut self, map_ns: u64) {
        self.map.record(map_ns, 1);
    }

    pub fn record_unmap(&mut self, unmap_ns: u64) {
        self.unmap.record(unmap_ns, 1);
    }

    /// Records a copy of `bytes` bytes from the window that took `copy_ns`.
    pub fn record_copy(&mut self, bytes: u64, copy_ns: u64) {
        self.copy.record(copy_ns, bytes);
    }

    /// The mean map, or `None` before a map is measured.
    #[must_use]
    pub fn map_ns(&self) -> Option<u128> {
        self.map.over(1)
    }

    /// The mean unmap, or `None` before an unmap is measured.
    #[must_use]
    pub fn unmap_ns(&self) -> Option<u128> {
        self.unmap.over(1)
    }

    /// A copy of `bytes` bytes from the window at the mean rate, or `None`
    /// before a copy is measured.
    #[must_use]
    pub fn copy_ns(&self, bytes: u64) -> Option<u128> {
        self.copy.over(bytes)
    }

    /// The price of buying a range: a map and an unmap. `None` before a map is
    /// measured. An unmap not measured yet adds nothing, so until the first
    /// eviction the price is the map alone.
    #[must_use]
    pub fn buy_ns(&self) -> Option<u128> {
        Some(self.map_ns()? + self.unmap_ns().unwrap_or(0))
    }
}

/// A read of pages that the window does not map, served over the wire in
/// `wire_ns`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Miss {
    pub bytes: u64,
    pub wire_ns: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionDecision {
    /// The range stays unmapped, and its reads go over the wire.
    Rent,
    /// The range is mapped into the window.
    Buy,
}

/// The net rent paid on one range of a file, or on one file, since it was
/// last bought: for each miss, how much longer the wire took than a copy of
/// its bytes from the window. A read that the wire serves faster than the
/// window adds no rent. A copy not measured yet counts as free, so the whole
/// wire time is rent until the first copy from the window.
///
/// Whatever reads follow, as long as none reads faster over the wire than
/// from the window, this pays at most twice what the best choice in hindsight
/// pays, plus the rent of that one triggering read. The price is the one
/// measured when the range is bought.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rent {
    paid_ns: u128,
}

impl Rent {
    #[must_use]
    pub fn paid_ns(&self) -> u128 {
        self.paid_ns
    }

    /// Adds the net rent of `miss`, and buys once the rent paid reaches the
    /// price of buying, which starts the rent over. A miss with net rent buys
    /// while no map is measured, so the buy measures one.
    #[must_use]
    pub fn admit(&mut self, price: &Price, miss: Miss) -> AdmissionDecision {
        let copy_ns = price.copy_ns(miss.bytes).unwrap_or(0);
        let net_ns = u128::from(miss.wire_ns).saturating_sub(copy_ns);
        if net_ns == 0 {
            return AdmissionDecision::Rent;
        }
        let paid_ns = self.paid_ns.saturating_add(net_ns);
        if price.buy_ns().is_some_and(|buy_ns| paid_ns < buy_ns) {
            self.paid_ns = paid_ns;
            return AdmissionDecision::Rent;
        }
        self.paid_ns = 0;
        AdmissionDecision::Buy
    }
}

/// A range of a file, in bytes. It is not empty and ends within `u64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileExtent {
    offset: u64,
    len: u64,
}

impl FileExtent {
    /// `None` when `len` is zero or the range ends past `u64::MAX`.
    #[must_use]
    pub fn new(offset: u64, len: u64) -> Option<Self> {
        (len != 0 && offset.checked_add(len).is_some()).then_some(Self { offset, len })
    }

    #[must_use]
    pub fn offset(self) -> u64 {
        self.offset
    }

    #[must_use]
    pub fn length(self) -> u64 {
        self.len
    }

    #[must_use]
    pub fn end(self) -> u64 {
        self.offset + self.len
    }
}

/// The mapped ranges of a file closest to an offset on each side.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Neighbors {
    pub left: Option<FileExtent>,
    pub right: Option<FileExtent>,
}

/// Why a page size, a largest hardware unit and a window length make no
/// tiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GeometryError {
    Window(WindowLayoutError),
    HardwareUnitNotPowerOfTwo { unit: u64 },
    HardwareUnitBelowPage { unit: u64, page_size: u64 },
}

impl fmt::Display for GeometryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Window(_) => f.write_str("the page size and the window length make no window"),
            Self::HardwareUnitNotPowerOfTwo { unit } => {
                write!(f, "the largest hardware unit {unit} is not a power of two")
            }
            Self::HardwareUnitBelowPage { unit, page_size } => write!(
                f,
                "the largest hardware unit {unit} is shorter than the page size {page_size}"
            ),
        }
    }
}

impl core::error::Error for GeometryError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Window(error) => Some(error),
            Self::HardwareUnitNotPowerOfTwo { .. } | Self::HardwareUnitBelowPage { .. } => None,
        }
    }
}

/// The ranges of a file that a buy maps. The natural tile of a file is its
/// whole pages rounded up to a power of two, at least one page and at most
/// the largest unit: the largest hardware unit, or the largest block of the
/// window when that is shorter. A range is a tile aligned to its length,
/// clamped to the whole pages of the file and to the unmapped gap around the
/// read. The last page of a file that ends within a page is never mapped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TileGeometry {
    layout: WindowLayout,
    largest_unit: u64,
}

impl TileGeometry {
    /// # Errors
    ///
    /// When `page_size` or `largest_hardware_unit` is not a power of two, when
    /// the unit is shorter than a page, or when `window_len` is zero or not a
    /// whole number of pages.
    pub fn new(
        page_size: u64,
        largest_hardware_unit: u64,
        window_len: u64,
    ) -> Result<Self, GeometryError> {
        let layout = WindowLayout::new(page_size, window_len).map_err(GeometryError::Window)?;
        if !largest_hardware_unit.is_power_of_two() {
            return Err(GeometryError::HardwareUnitNotPowerOfTwo {
                unit: largest_hardware_unit,
            });
        }
        if largest_hardware_unit < page_size {
            return Err(GeometryError::HardwareUnitBelowPage {
                unit: largest_hardware_unit,
                page_size,
            });
        }
        Ok(Self {
            layout,
            largest_unit: largest_hardware_unit.min(layout.largest_block()),
        })
    }

    #[must_use]
    pub fn layout(self) -> WindowLayout {
        self.layout
    }

    #[must_use]
    pub fn largest_unit(self) -> u64 {
        self.largest_unit
    }

    /// The natural tile of a file of `file_len` bytes, or `None` for a file
    /// shorter than one page.
    #[must_use]
    pub fn natural_tile(self, file_len: u64) -> Option<u64> {
        let whole_pages = self.layout.round_down_to_page(file_len);
        (whole_pages != 0).then(|| {
            whole_pages
                .checked_next_power_of_two()
                .map_or(self.largest_unit, |tile| tile.min(self.largest_unit))
        })
    }

    /// The range that a buy for a read at `offset` maps: the natural tile
    /// around it, clamped to the whole pages of the file and to the gap
    /// between `neighbors`. `None` when `offset` is mapped already, past the
    /// whole pages of the file, or in a file shorter than one page.
    #[must_use]
    pub fn candidate_range(
        self,
        offset: u64,
        file_len: u64,
        neighbors: Neighbors,
    ) -> Option<FileExtent> {
        let tile = self.natural_tile(file_len)?;
        self.range_around(offset, file_len, neighbors, tile)
    }

    /// The candidate range for a read at `offset`, with its tile capped to
    /// `largest_free_block` rounded down to a power of two, so it fits the
    /// window without an eviction. `None` also when that block is shorter
    /// than a page.
    #[must_use]
    pub fn opportunistic_range(
        self,
        offset: u64,
        file_len: u64,
        neighbors: Neighbors,
        largest_free_block: u64,
    ) -> Option<FileExtent> {
        let fitting: u64 = 1 << largest_free_block.checked_ilog2()?;
        if fitting < self.layout.page_size() {
            return None;
        }
        let tile = self.natural_tile(file_len)?.min(fitting);
        self.range_around(offset, file_len, neighbors, tile)
    }

    fn range_around(
        self,
        offset: u64,
        file_len: u64,
        neighbors: Neighbors,
        tile: u64,
    ) -> Option<FileExtent> {
        let page_size = self.layout.page_size();
        let tile_start = offset - offset % tile;
        let gap_start = match neighbors.left {
            Some(left) => left.end().checked_next_multiple_of(page_size)?,
            None => 0,
        };
        let gap_end = match neighbors.right {
            Some(right) => self.layout.round_down_to_page(right.offset),
            None => u64::MAX,
        };
        let start = tile_start.max(gap_start);
        let end = tile_start
            .saturating_add(tile)
            .min(self.layout.round_down_to_page(file_len))
            .min(gap_end);
        (start <= offset && offset < end).then(|| FileExtent {
            offset: start,
            len: end - start,
        })
    }
}

#[cfg(test)]
mod tests;
