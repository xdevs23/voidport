use core::fmt;

use crate::window_extents::{WindowLayout, WindowLayoutError};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Measurements {
    total: u128,
    weight: u64,
}

impl Measurements {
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

    fn over(self, weight: u64) -> Option<u128> {
        let (whole, fraction) = div_rem_u128_by_u64(self.total, self.weight)?;
        let (scaled, _) =
            div_rem_u128_by_u64(u128::from(fraction) * u128::from(weight), self.weight)?;
        Some(whole * u128::from(weight) + scaled)
    }
}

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

    pub fn record_copy(&mut self, bytes: u64, copy_ns: u64) {
        self.copy.record(copy_ns, bytes);
    }

    #[must_use]
    pub(crate) fn map_ns(&self) -> Option<u128> {
        self.map.over(1)
    }

    #[must_use]
    pub(crate) fn unmap_ns(&self) -> Option<u128> {
        self.unmap.over(1)
    }

    #[must_use]
    pub(crate) fn copy_ns(&self, bytes: u64) -> Option<u128> {
        self.copy.over(bytes)
    }

    #[must_use]
    pub(crate) fn buy_ns(&self) -> Option<u128> {
        Some(self.map_ns()? + self.unmap_ns().unwrap_or(0))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Miss {
    pub bytes: u64,
    pub wire_ns: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionDecision {
    Rent,
    Buy,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rent {
    paid_ns: u128,
}

impl Rent {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileExtent {
    offset: u64,
    len: u64,
}

impl FileExtent {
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Neighbors {
    pub left: Option<FileExtent>,
    pub right: Option<FileExtent>,
}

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TileGeometry {
    layout: WindowLayout,
    largest_unit: u64,
}

impl TileGeometry {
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
    pub(crate) fn natural_tile(self, file_len: u64) -> Option<u64> {
        let whole_pages = self.layout.round_down_to_page(file_len);
        (whole_pages != 0).then(|| {
            whole_pages
                .checked_next_power_of_two()
                .map_or(self.largest_unit, |tile| tile.min(self.largest_unit))
        })
    }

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
