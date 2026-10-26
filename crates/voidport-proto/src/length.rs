use core::mem::size_of;

use crate::error::FramingError;

/// A length as a length field of the wire carries it: a `u32`, or its
/// little-endian form.
///
/// # Errors
///
/// Returns [`FramingError::LengthOverflow`] for a length past `u32::MAX`.
pub fn wire_len<T: From<u32>>(len: usize) -> Result<T, FramingError> {
    u32::try_from(len)
        .map(T::from)
        .map_err(|_| FramingError::LengthOverflow)
}

/// The size of `T` as a length field of the wire carries it. A type past
/// `u32::MAX` bytes stops the build.
pub(crate) const fn wire_size_of<T>() -> u32 {
    let size = size_of::<T>();
    let bytes = size.to_le_bytes();
    let narrow = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    assert!(narrow as usize == size, "a wire struct fits a length field");
    narrow
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_length_past_the_field_is_an_overflow() {
        assert_eq!(wire_len::<u32>(7), Ok(7));
        assert_eq!(
            wire_len::<u32>(usize::try_from(u64::from(u32::MAX) + 1).expect("a 64-bit target")),
            Err(FramingError::LengthOverflow)
        );
    }

    #[test]
    fn a_wire_struct_has_its_size_as_a_length() {
        assert_eq!(wire_size_of::<u8>(), 1);
        assert_eq!(wire_size_of::<[u64; 3]>(), 24);
    }
}
