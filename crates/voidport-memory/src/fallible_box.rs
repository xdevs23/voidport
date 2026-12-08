use std::ops::{Deref, DerefMut};

use crate::Refused;

/// A box of one value whose allocation returns [`Refused`] when the host
/// refuses the memory, where `Box::new` aborts the process. The value is
/// stored as an array of one: a vector reserved fallibly converts into that
/// array without a second allocation, so the box is one pointer wide.
#[derive(Debug)]
pub struct FallibleBox<T>(Box<[T; 1]>);

impl<T> FallibleBox<T> {
    /// `value` is dropped when the host refuses the memory, so a `Drop` of
    /// `value` undoes what the caller recorded for it.
    ///
    /// # Errors
    ///
    /// [`Refused`] when the host refuses the memory for the box.
    pub fn try_new(value: T) -> Result<Self, Refused> {
        let mut one = Vec::new();
        one.try_reserve_exact(1).map_err(|_| Refused)?;
        one.push(value);
        one.try_into().map(Self).map_err(|_| Refused)
    }
}

impl<T> Deref for FallibleBox<T> {
    type Target = T;

    fn deref(&self) -> &T {
        let [value] = &*self.0;
        value
    }
}

impl<T> DerefMut for FallibleBox<T> {
    fn deref_mut(&mut self) -> &mut T {
        let [value] = &mut *self.0;
        value
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::ALLOC;
    use std::cell::Cell;
    use voidport_test_alloc::Allocations;

    #[test]
    fn a_box_is_one_pointer_wide_and_derefs_to_the_value() {
        assert_eq!(size_of::<FallibleBox<[u64; 8]>>(), size_of::<usize>());
        let mut boxed = FallibleBox::try_new(vec![1, 2]).expect("the host gives room");
        boxed.push(3);
        assert_eq!(*boxed, [1, 2, 3]);
    }

    /// Counts each time the boxed value is dropped.
    struct Counted<'a>(&'a Cell<u32>);

    impl Drop for Counted<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }

    #[test]
    fn a_refused_box_returns_the_refusal_and_drops_the_value() {
        let drops = Cell::new(0);
        let refusal = ALLOC.refusal();
        refusal.refuse(&[Allocations::arrays_of::<Counted<'_>>()]);
        let refused = FallibleBox::try_new(Counted(&drops)).map(drop);
        refusal.lift();
        assert_eq!(refused, Err(Refused));
        assert_eq!(refusal.refused(), 1);
        assert_eq!(drops.get(), 1, "the value was dropped once");
    }
}
