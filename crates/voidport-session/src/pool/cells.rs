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

pub trait Cells<C> {
    fn cells(&self) -> &[Cell<C>];
    fn cells_mut(&mut self) -> &mut [Cell<C>];
}

pub trait GrowCells<C>: Cells<C> {
    fn grow(&mut self, len: usize) -> Result<(), AllocationRefused>;
}

#[derive(Debug)]
pub(super) enum Content<C> {
    Vacant {
        next: Option<usize>,
    },
    Open {
        id: u64,
        stamp: Stamp,
        connection: C,
        role: Role,
        pinging: bool,
    },
    Settling {
        id: u64,
        stamp: Stamp,
        outstanding: Outstanding,
    },
    Retiring {
        id: u64,
        stamp: Stamp,
        prev: Option<usize>,
        next: Option<usize>,
    },
}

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
    Refused { wanted: usize },
    Broken,
}

#[derive(Debug)]
pub(super) struct Storage<C, S> {
    cells: S,
    vacated: Option<usize>,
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

    pub(super) fn index(&self, place: Place) -> Option<usize> {
        let stamp = match self.content(place.index)? {
            Content::Open { stamp, .. } | Content::Settling { stamp, .. } => *stamp,
            Content::Vacant { .. } | Content::Retiring { .. } => return None,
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
            Content::Vacant { .. } | Content::Settling { .. } | Content::Retiring { .. } => None,
        }
    }

    pub(super) fn open_entries(&self) -> impl Iterator<Item = Open<'_, C>> {
        self.cells
            .cells()
            .iter()
            .enumerate()
            .filter_map(|(index, cell)| match &cell.content {
                Content::Open {
                    stamp, connection, ..
                } => Some(Open {
                    place: Place {
                        index,
                        stamp: *stamp,
                    },
                    connection,
                }),
                Content::Vacant { .. } | Content::Settling { .. } | Content::Retiring { .. } => {
                    None
                }
            })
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

#[derive(Debug, Default)]
pub(super) struct Retires {
    pub(super) head: Option<usize>,
    pub(super) tail: Option<usize>,
}

impl Retires {
    pub(super) fn push<C, S: Cells<C>>(
        &mut self,
        storage: &mut Storage<C, S>,
        index: usize,
        id: u64,
        stamp: Stamp,
    ) -> Result<(), InvariantError> {
        let prev = self.tail;
        match prev {
            Some(prev) => set_retire_next(storage, prev, Some(index))?,
            None => self.head = Some(index),
        }
        *storage.content_mut(index).ok_or(InvariantError)? = Content::Retiring {
            id,
            stamp,
            prev,
            next: None,
        };
        self.tail = Some(index);
        Ok(())
    }

    pub(super) fn pop<C, S: Cells<C>>(
        &mut self,
        storage: &mut Storage<C, S>,
    ) -> Result<Option<u64>, InvariantError> {
        let Some(head) = self.head else {
            return Ok(None);
        };
        let Some(Content::Retiring {
            id,
            prev: None,
            next,
            ..
        }) = storage.content(head)
        else {
            return Err(InvariantError);
        };
        let (id, next) = (*id, *next);
        self.unlink(storage, head, None, next)?;
        storage.vacate(head)?;
        Ok(Some(id))
    }

    pub(super) fn take_at<C, S: Cells<C>>(
        &mut self,
        storage: &mut Storage<C, S>,
        place: Place,
    ) -> Result<Option<u64>, InvariantError> {
        let Some(Content::Retiring {
            id,
            stamp,
            prev,
            next,
        }) = storage.content(place.index)
        else {
            return Ok(None);
        };
        if *stamp != place.stamp {
            return Ok(None);
        }
        let (id, prev, next) = (*id, *prev, *next);
        self.unlink(storage, place.index, prev, next)?;
        storage.vacate(place.index)?;
        Ok(Some(id))
    }

    fn unlink<C, S: Cells<C>>(
        &mut self,
        storage: &mut Storage<C, S>,
        index: usize,
        prev: Option<usize>,
        next: Option<usize>,
    ) -> Result<(), InvariantError> {
        match prev {
            Some(prev) => set_retire_next(storage, prev, next)?,
            None if self.head == Some(index) => self.head = next,
            None => return Err(InvariantError),
        }
        match next {
            Some(next) => set_retire_prev(storage, next, prev)?,
            None if self.tail == Some(index) => self.tail = prev,
            None => return Err(InvariantError),
        }
        Ok(())
    }
}

fn set_retire_prev<C, S: Cells<C>>(
    storage: &mut Storage<C, S>,
    index: usize,
    to: Option<usize>,
) -> Result<(), InvariantError> {
    let Some(Content::Retiring { prev, .. }) = storage.content_mut(index) else {
        return Err(InvariantError);
    };
    *prev = to;
    Ok(())
}

fn set_retire_next<C, S: Cells<C>>(
    storage: &mut Storage<C, S>,
    index: usize,
    to: Option<usize>,
) -> Result<(), InvariantError> {
    let Some(Content::Retiring { next, .. }) = storage.content_mut(index) else {
        return Err(InvariantError);
    };
    *next = to;
    Ok(())
}
