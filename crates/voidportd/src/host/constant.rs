//! Narrows a libc or kernel constant to the type of the field it is written
//! to. Called in a const context, a constant that does not fit stops the
//! build.

pub(crate) const fn c_int_of(raw: u32) -> libc::c_int {
    assert!(
        raw <= libc::c_int::MAX.cast_unsigned(),
        "the constant fits a c_int"
    );
    raw.cast_signed()
}

pub(crate) const fn c_short_of(raw: libc::c_int) -> libc::c_short {
    let bytes = raw.to_le_bytes();
    let narrow = libc::c_short::from_le_bytes([bytes[0], bytes[1]]);
    assert!(narrow as libc::c_int == raw, "the constant fits a c_short");
    narrow
}

pub(crate) const fn usize_of(raw: libc::c_int) -> usize {
    assert!(raw >= 0, "the constant is not negative");
    raw.cast_unsigned() as usize
}

pub(crate) const fn u16_of(raw: u32) -> u16 {
    let bytes = raw.to_le_bytes();
    let narrow = u16::from_le_bytes([bytes[0], bytes[1]]);
    assert!(narrow as u32 == raw, "the constant fits a u16");
    narrow
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_constant_keeps_its_value_where_it_fits() {
        assert_eq!(c_int_of(7), 7);
        assert_eq!(c_short_of(-1), -1);
        assert_eq!(
            c_short_of(libc::c_int::from(libc::c_short::MAX)),
            libc::c_short::MAX
        );
        assert_eq!(u16_of(u32::from(u16::MAX)), u16::MAX);
        assert_eq!(usize_of(libc::c_int::MAX), 0x7fff_ffff);
    }

    #[test]
    #[should_panic(expected = "the constant is not negative")]
    fn a_negative_constant_is_refused_as_a_size() {
        let _narrowed = usize_of(-1);
    }

    #[test]
    #[should_panic(expected = "the constant fits a c_short")]
    fn a_constant_too_wide_for_a_short_is_refused() {
        let _narrowed = c_short_of(libc::c_int::from(libc::c_short::MAX) + 1);
    }
}
