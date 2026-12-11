// SPDX-License-Identifier: GPL-2.0

use core::ops::ControlFlow;

use kernel::bindings;
use kernel::page::PAGE_SIZE;
use kernel::prelude::*;

use crate::pages::{folio_page, PageRef};

#[derive(Clone, Copy)]
enum Place {
    Page {
        page: *mut bindings::page,
        offset: usize,
    },
    Kernel {
        page: *mut bindings::page,
        offset: usize,
    },
    Folio {
        folio: *mut bindings::folio,
        offset: usize,
    },
}

#[derive(Clone, Copy)]
pub struct Part {
    place: Place,
    len: usize,
}

pub type Step = ControlFlow<Result>;

pub fn step(result: Result) -> Step {
    match result {
        Ok(()) => ControlFlow::Continue(()),
        Err(error) => ControlFlow::Break(Err(error)),
    }
}

pub fn ended(step: Step) -> Result {
    match step {
        ControlFlow::Continue(()) => Ok(()),
        ControlFlow::Break(result) => result,
    }
}

pub fn fitting(
    count: usize,
    parts: impl FnOnce(&mut dyn FnMut(Part) -> Step) -> Result,
) -> Result<usize> {
    let (mut taken, mut bytes) = (0, 0);
    parts(&mut |part| {
        if taken == count {
            return ControlFlow::Break(Ok(()));
        }
        taken += 1;
        bytes += part.len();
        ControlFlow::Continue(())
    })?;
    Ok(bytes)
}

pub fn for_first_bytes(
    len: usize,
    parts: impl FnOnce(&mut dyn FnMut(Part) -> Step) -> Result,
    mut each: impl FnMut(&Part) -> Result,
) -> Result {
    let mut left = len;
    parts(&mut |part| {
        if left == 0 {
            return ControlFlow::Break(Ok(()));
        }
        left = left.saturating_sub(part.len());
        step(each(&part))
    })
}

impl Part {
    /// # Safety
    ///
    /// `page` is not freed while the part exists, and `offset + len` is at
    /// most the size of a page.
    pub unsafe fn page(page: *mut bindings::page, offset: usize, len: usize) -> Self {
        Self {
            place: Place::Page { page, offset },
            len,
        }
    }

    /// # Safety
    ///
    /// As for [`Part::page`].
    pub unsafe fn kernel(page: *mut bindings::page, offset: usize, len: usize) -> Self {
        Self {
            place: Place::Kernel { page, offset },
            len,
        }
    }

    /// # Safety
    ///
    /// `folio` is not freed while the part exists, and the bytes lie inside
    /// one page of it.
    pub unsafe fn folio(folio: *mut bindings::folio, offset: usize, len: usize) -> Self {
        Self {
            place: Place::Folio { folio, offset },
            len,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(crate) fn counted(&self) -> bool {
        !matches!(self.place, Place::Kernel { .. })
    }

    pub fn page_of(&self) -> (*mut bindings::page, usize) {
        match self.place {
            Place::Page { page, offset } | Place::Kernel { page, offset } => (page, offset),
            Place::Folio { folio, offset } => {
                // SAFETY: the folio is not freed while the part exists, and
                // the bytes lie inside the page of the folio with this index.
                (
                    unsafe { folio_page(folio, offset / PAGE_SIZE) },
                    offset % PAGE_SIZE,
                )
            }
        }
    }

    /// # Safety
    ///
    /// The kernel counts the references to the page of the part.
    pub(crate) unsafe fn reference(&self) -> PageRef {
        match self.place {
            // SAFETY: the folio is not freed while the part exists, and the
            // kernel counts its references, as the caller ensures.
            Place::Folio { folio, .. } => unsafe { PageRef::of_folio(folio) },
            // SAFETY: as above, for the page.
            Place::Page { page, .. } | Place::Kernel { page, .. } => unsafe { PageRef::new(page) },
        }
    }

    pub fn map<R>(&self, visit: impl FnOnce(*mut u8) -> R) -> R {
        let (page, offset) = self.page_of();
        // SAFETY: the page is not freed while the part exists. A local
        // mapping belongs to this task, remains valid while it sleeps, and
        // ends before the call returns. The bytes lie inside the page.
        unsafe {
            let map = bindings::kmap_local_page(page).cast::<u8>();
            let visited = visit(map.add(offset));
            bindings::kunmap_local(map.cast::<c_void>());
            visited
        }
    }
}
