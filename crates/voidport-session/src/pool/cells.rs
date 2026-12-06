//! A place leads to its cell, and each list to its next cell, so no step
//! searches the storage. A list that leads to a cell of another kind is
//! reported as [`InvariantError`].

use core::marker::PhantomData;

use crate::table::{AllocationRefused, InvariantError};

#[derive(Debug)]
pub struct Cell<C> {
    content: Content<C>,
}

impl<C> Cell<C> {
    #[must_use]
    pub const fn vacant() -> Self {
        Self {
            content: Content::Vacant { next: None },
        }
    }
}

impl<C> Default for Cell<C> {
    fn default() -> Self {
        Self::vacant()
    }
}

/// Both accessors expose the same cells. Their number changes only through a
/// successful [`GrowCells::grow`], and the cells a pool starts with are vacant.
pub trait Cells<C> {
    fn cells(&self) -> &[Cell<C>];
    fn cells_mut(&mut self) -> &mut [Cell<C>];
}

/// Storage whose cells can grow without a reservation capability from the caller.
pub trait GrowCells<C>: Cells<C> {
    /// # Errors
    ///
    /// [`AllocationRefused`] when the storage cannot be enlarged to `len`.
    fn grow(&mut self, len: usize) -> Result<(), AllocationRefused>;
}

#[derive(Debug)]
pub(super) enum Content<C> {
    /// Nothing. `next` is the cell vacated before this one, while this one is
    /// among the vacated cells.
    Vacant { next: Option<usize> },
    Open {
        id: u64,
        stamp: Stamp,
        connection: C,
        role: Role,
        /// A ping written on this connection is not answered yet.
        pinging: bool,
    },
    Settling {
        id: u64,
        stamp: Stamp,
        outstanding: Outstanding,
    },
}

/// A place whose connection has left, or whose cell another connection took
/// since, refers to no connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    pub(super) index: usize,
    pub(super) stamp: Stamp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Stamp(pub(super) u64);

#[derive(Debug, PartialEq, Eq)]
pub struct Open<'a, C> {
    pub place: Place,
    pub connection: &'a C,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Role {
    /// Idle, between the idle connection given back after it (`above`) and
    /// the one given back before it (`below`), since the pool had counted
    /// `since`.
    Idle {
        above: Option<usize>,
        below: Option<usize>,
        since: Counted,
    },
    Busy,
    Resting,
    Subscribed,
    Leaving,
}

/// What a pool counted at one moment: the renewals of the window of the
/// leases that the adapter reported, and the requests that took an idle
/// connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Counted {
    pub(super) renewals: u64,
    pub(super) idle_takes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Outstanding {
    Request,
    Forgets,
    Both,
}

impl Outstanding {
    pub(super) fn of(role: Role, forgets: usize) -> Option<Self> {
        match (role == Role::Busy, forgets != 0) {
            (true, true) => Some(Self::Both),
            (true, false) => Some(Self::Request),
            (false, true) => Some(Self::Forgets),
            (false, false) => None,
        }
    }

    pub(super) fn without(self, settled: Self) -> Option<Self> {
        match (self, settled) {
            (Self::Both, Self::Request) => Some(Self::Forgets),
            (Self::Both, Self::Forgets) => Some(Self::Request),
            (Self::Request, Self::Request) | (Self::Forgets, Self::Forgets) | (_, Self::Both) => {
                None
            }
            (outstanding, _) => Some(outstanding),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Unplaced {
    /// The cells could not grow to `wanted`.
    Refused {
        wanted: usize,
    },
    Broken,
}

#[derive(Debug)]
pub(super) struct Storage<C, S> {
    cells: S,
    vacated: Option<usize>,
    /// The first cell no connection was put in yet. Every cell from it on is
    /// vacant and in no list.
    fresh: usize,
    stamp: u64,
    connection: PhantomData<C>,
}

impl<C, S: Cells<C>> Storage<C, S> {
    pub(super) fn new(cells: S) -> Self {
        Self {
            cells,
            vacated: None,
            fresh: 0,
            stamp: 0,
            connection: PhantomData,
        }
    }

    pub(super) fn put_with(
        &mut self,
        id: u64,
        connection: C,
        role: Role,
        mut grow: impl FnMut(&mut S, usize) -> Result<(), AllocationRefused>,
    ) -> Result<Place, Unplaced> {
        let index = if let Some(vacated) = self.vacated {
            vacated
        } else {
            let len = self.cells.cells().len();
            if self.fresh == len {
                // Doubled, so that growing to n connections moves each cell
                // a constant number of times on average.
                let grown = len.checked_mul(2).ok_or(Unplaced::Broken)?.max(1);
                grow(&mut self.cells, grown)
                    .map_err(|AllocationRefused| Unplaced::Refused { wanted: grown })?;
            }
            self.fresh
        };
        let stamp = Stamp(self.stamp);
        let content = self.content_mut(index).ok_or(Unplaced::Broken)?;
        let Content::Vacant { next } = *content else {
            return Err(Unplaced::Broken);
        };
        *content = Content::Open {
            id,
            stamp,
            connection,
            role,
            pinging: false,
        };
        self.stamp = self.stamp.wrapping_add(1);
        if self.vacated.is_some() {
            self.vacated = next;
        } else {
            self.fresh += 1;
        }
        Ok(Place { index, stamp })
    }

    pub(super) fn vacate(&mut self, index: usize) -> Result<(), InvariantError> {
        let next = self.vacated;
        *self.content_mut(index).ok_or(InvariantError)? = Content::Vacant { next };
        self.vacated = Some(index);
        Ok(())
    }

    pub(super) fn content(&self, index: usize) -> Option<&Content<C>> {
        Some(&self.cells.cells().get(index)?.content)
    }

    pub(super) fn content_mut(&mut self, index: usize) -> Option<&mut Content<C>> {
        Some(&mut self.cells.cells_mut().get_mut(index)?.content)
    }

    /// The position `place` refers to, while the connection put there when
    /// the place was handed out is still there, open or being settled.
    pub(super) fn index(&self, place: Place) -> Option<usize> {
        let stamp = match self.content(place.index)? {
            Content::Open { stamp, .. } | Content::Settling { stamp, .. } => *stamp,
            Content::Vacant { .. } => return None,
        };
        (stamp == place.stamp).then_some(place.index)
    }

    pub(super) fn open(&self, index: usize) -> Option<Open<'_, C>> {
        match self.content(index)? {
            Content::Open {
                stamp, connection, ..
            } => Some(Open {
                place: Place {
                    index,
                    stamp: *stamp,
                },
                connection,
            }),
            Content::Vacant { .. } | Content::Settling { .. } => None,
        }
    }

    pub(super) fn take_open(&mut self, next: &mut usize) -> Option<C> {
        while let Some(cell) = self.cells.cells_mut().get_mut(*next) {
            *next += 1;
            match core::mem::replace(&mut cell.content, Content::Vacant { next: None }) {
                Content::Open { connection, .. } => return Some(connection),
                other => cell.content = other,
            }
        }
        None
    }

    fn role_mut(&mut self, index: usize) -> Result<&mut Role, InvariantError> {
        match self.content_mut(index) {
            Some(Content::Open { role, .. }) => Ok(role),
            _ => Err(InvariantError),
        }
    }
}

/// The idle connections, from the one given back last (`top`) to the one
/// given back first (`bottom`).
#[derive(Debug, Default)]
pub(super) struct Idle {
    pub(super) top: Option<usize>,
    pub(super) bottom: Option<usize>,
}

impl Idle {
    pub(super) fn only(index: usize) -> Self {
        Self {
            top: Some(index),
            bottom: Some(index),
        }
    }

    /// Puts the connection at `index` on top, idle since the pool had counted
    /// `since`.
    pub(super) fn push<C, S: Cells<C>>(
        &mut self,
        storage: &mut Storage<C, S>,
        index: usize,
        since: Counted,
    ) -> Result<(), InvariantError> {
        let below = self.top;
        match below {
            Some(below) => set_above(storage, below, Some(index))?,
            None => self.bottom = Some(index),
        }
        *storage.role_mut(index)? = Role::Idle {
            above: None,
            below,
            since,
        };
        self.top = Some(index);
        Ok(())
    }

    pub(super) fn pop<C, S: Cells<C>>(
        &mut self,
        storage: &mut Storage<C, S>,
    ) -> Result<Option<usize>, InvariantError> {
        let Some(top) = self.top else {
            return Ok(None);
        };
        let role = storage.role_mut(top)?;
        let Role::Idle {
            above: None, below, ..
        } = *role
        else {
            return Err(InvariantError);
        };
        *role = Role::Busy;
        self.unlink(storage, top, None, below)?;
        Ok(Some(top))
    }

    pub(super) fn unlink<C, S: Cells<C>>(
        &mut self,
        storage: &mut Storage<C, S>,
        index: usize,
        above: Option<usize>,
        below: Option<usize>,
    ) -> Result<(), InvariantError> {
        match above {
            Some(above) => set_below(storage, above, below)?,
            None if self.top == Some(index) => self.top = below,
            None => return Err(InvariantError),
        }
        match below {
            Some(below) => set_above(storage, below, above)?,
            None if self.bottom == Some(index) => self.bottom = above,
            None => return Err(InvariantError),
        }
        Ok(())
    }
}

fn set_above<C, S: Cells<C>>(
    storage: &mut Storage<C, S>,
    index: usize,
    to: Option<usize>,
) -> Result<(), InvariantError> {
    let Role::Idle { above, .. } = storage.role_mut(index)? else {
        return Err(InvariantError);
    };
    *above = to;
    Ok(())
}

fn set_below<C, S: Cells<C>>(
    storage: &mut Storage<C, S>,
    index: usize,
    to: Option<usize>,
) -> Result<(), InvariantError> {
    let Role::Idle { below, .. } = storage.role_mut(index)? else {
        return Err(InvariantError);
    };
    *below = to;
    Ok(())
}
