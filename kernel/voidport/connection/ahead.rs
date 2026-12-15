// SPDX-License-Identifier: GPL-2.0

use kernel::prelude::*;
use kernel::sync::{new_mutex, Arc, Mutex};
use voidport_transport::wire::{drain_pieces, read_piece, Piece, Source};

use super::{
    death_of, fill_range, Connection, Death, End, Filled, Interrupt, Left, PastRange, Pieces,
    ReadRange, Tail,
};
use crate::killable_condvar::KillableCondVar;

pub(crate) struct AheadStream {
    handoff: Arc<StreamHandoff>,
}

pub(crate) enum Taken {
    Full {
        range: ReadRange,
        stream: Option<AheadStream>,
    },
    Ended {
        range: ReadRange,
        end: End,
    },
    Reclaimed(ReadRange),
    Withdrawn(AheadStream),
    Left(Left),
}

#[pin_data]
pub(crate) struct StreamHandoff {
    #[pin]
    state: Mutex<HandoffState>,
    #[pin]
    changed: KillableCondVar,
}

struct HandoffState {
    phase: Phase,
    buried: Option<Death>,
    reclaimed: bool,
}

enum Phase {
    Live(Lent),
    Ending,
    Ended(End),
}

enum Lent {
    Nothing,
    Waiting(ReadRange),
    Filling,
    Back(ReadRange, Filled),
}

enum Next {
    Lend(ReadRange),
    End,
    Buried(Death),
}

impl StreamHandoff {
    pub(crate) fn new() -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                state <- new_mutex!(HandoffState {
                    phase: Phase::Live(Lent::Nothing),
                    buried: None,
                    reclaimed: false,
                }, "voidport::stream_handoff"),
                changed <- KillableCondVar::new(
                    kernel::optional_name!("voidport::stream_handoff_changed"),
                    kernel::static_lock_class!(),
                ),
            }),
            GFP_KERNEL,
        )
    }

    pub(super) fn bury(&self, death: Death) {
        self.state.lock().buried = Some(death);
        self.changed.notify_all();
    }

    fn ending(&self) -> bool {
        matches!(self.state.lock().phase, Phase::Ending)
    }

    fn reclaim(&self) {
        let mut state = self.state.lock();
        let Phase::Live(lent) = &state.phase else {
            return;
        };
        let idle = matches!(lent, Lent::Nothing);
        state.reclaimed = true;
        if !idle {
            return;
        }
        state.phase = Phase::Ending;
        drop(state);
        self.changed.notify_all();
    }

    fn next(&self) -> Next {
        let mut state = self.state.lock();
        loop {
            if let Some(death) = state.buried {
                return Next::Buried(death);
            }
            match core::mem::replace(&mut state.phase, Phase::Live(Lent::Filling)) {
                Phase::Live(Lent::Waiting(range)) => return Next::Lend(range),
                phase => state.phase = phase,
            }
            if let Phase::Ending = state.phase {
                return Next::End;
            }
            state = self.changed.wait_idle(state);
        }
    }

    fn give_back(&self, range: ReadRange, filled: Filled) {
        let mut state = self.state.lock();
        if let Phase::Live(lent @ Lent::Filling) = &mut state.phase {
            *lent = Lent::Back(range, filled);
            drop(state);
            self.changed.notify_all();
            return;
        }
        drop(state);
        range.end_folio_read(filled);
    }

    fn end(&self, end: End) {
        let mut state = self.state.lock();
        state.phase = match core::mem::replace(&mut state.phase, Phase::Ended(end)) {
            Phase::Live(Lent::Waiting(range) | Lent::Back(range, _)) => {
                Phase::Live(Lent::Back(range, Filled::Ended(end)))
            }
            _ => Phase::Ended(end),
        };
        drop(state);
        self.changed.notify_all();
    }
}

impl AheadStream {
    pub(super) fn handoff(&self) -> &Arc<StreamHandoff> {
        &self.handoff
    }

    pub(crate) fn take(self, range: ReadRange, fatal_only: bool) -> Taken {
        let left = range.pages().left();
        let fatal_only = fatal_only || matches!(range.pages().interrupt(), Interrupt::Fatal);
        let mut state = self.handoff.state.lock();
        if state.reclaimed {
            drop(state);
            return Taken::Reclaimed(range);
        }
        if let Phase::Ended(end) = state.phase {
            drop(state);
            return Taken::Ended { range, end };
        }
        state.phase = Phase::Live(Lent::Waiting(range));
        self.handoff.changed.notify_all();
        loop {
            match core::mem::replace(&mut state.phase, Phase::Live(Lent::Nothing)) {
                Phase::Live(Lent::Back(range, Filled::Full)) => {
                    let reclaimed = state.reclaimed;
                    drop(state);
                    return Taken::Full {
                        range,
                        stream: (!reclaimed).then_some(self),
                    };
                }
                Phase::Live(Lent::Back(range, Filled::Ended(end))) => {
                    state.phase = Phase::Ended(end);
                    drop(state);
                    return Taken::Ended { range, end };
                }
                phase => state.phase = phase,
            }
            let signalled;
            (state, signalled) = self.handoff.changed.wait_signalled(state, fatal_only);
            if !signalled {
                continue;
            }
            match core::mem::replace(&mut state.phase, Phase::Live(Lent::Nothing)) {
                Phase::Live(Lent::Waiting(_)) => {
                    if state.reclaimed {
                        state.phase = Phase::Ending;
                    }
                    drop(state);
                    self.handoff.changed.notify_all();
                    return Taken::Withdrawn(self);
                }
                Phase::Live(Lent::Filling) => {
                    state.phase = Phase::Ending;
                    drop(state);
                    self.handoff.changed.notify_all();
                    return Taken::Left(left);
                }
                phase => state.phase = phase,
            }
        }
    }
}

impl Drop for AheadStream {
    fn drop(&mut self) {
        let mut state = self.handoff.state.lock();
        if let Phase::Live(_) = state.phase {
            state.phase = Phase::Ending;
        }
        drop(state);
        self.handoff.changed.notify_all();
    }
}

impl Connection {
    pub(super) fn park(&self, handoff: &Arc<StreamHandoff>) {
        let mut state = self.state.lock();
        state.stream = Some(handoff.clone());
        let Some(death) = state.death else {
            return;
        };
        drop(state);
        handoff.bury(death);
        self.link.abort();
    }

    pub(super) fn unpark(&self) {
        self.state.lock().stream = None;
    }

    pub(crate) fn take_stream(&self) -> bool {
        self.state.lock().stream.take().is_some()
    }

    pub(crate) fn reclaim_stream(&self) {
        if let Some(handoff) = &self.state.lock().stream {
            handoff.reclaim();
        }
    }
}

pub(super) fn read_up_to_stream(
    source: &impl Source,
    pieces: &mut Pieces,
    handoff: Arc<StreamHandoff>,
) -> core::result::Result<Tail, Death> {
    let mut rest = 0;
    if let Pieces::Read(range) = pieces {
        if let Some(closing) = fill_range(source, range, &mut rest, PastRange::Waits)? {
            return Ok(Tail::Closed(closing));
        }
    }
    Ok(Tail::Streaming {
        stream: AheadStream { handoff },
        rest,
    })
}

struct Feeding<'a> {
    handoff: &'a StreamHandoff,
    end: End,
}

impl Drop for Feeding<'_> {
    fn drop(&mut self) {
        self.handoff.end(self.end);
    }
}

pub(super) fn feed(
    source: &impl Source,
    cancel: impl FnOnce() -> core::result::Result<(), Death>,
    mut rest: u32,
    handoff: &StreamHandoff,
) -> core::result::Result<(), Death> {
    let mut feeding = Feeding {
        handoff,
        end: End::Lost,
    };
    loop {
        if rest == 0 && !handoff.ending() {
            match read_piece(source).map_err(death_of)? {
                Piece::Closing(closing) => {
                    feeding.end = End::Closed(closing);
                    return Ok(());
                }
                Piece::Of(len) => rest = len,
            }
        }
        match handoff.next() {
            Next::Buried(death) => return Err(death),
            Next::Lend(mut range) => {
                match fill_range(source, &mut range, &mut rest, PastRange::Waits) {
                    Ok(None) => handoff.give_back(range, Filled::Full),
                    Ok(Some(closing)) => {
                        feeding.end = End::Closed(closing);
                        handoff.give_back(range, Filled::Ended(feeding.end));
                        return Ok(());
                    }
                    Err(death) => {
                        handoff.give_back(range, Filled::Ended(End::Lost));
                        return Err(death);
                    }
                }
            }
            Next::End => {
                cancel()?;
                source.discard(rest as usize).map_err(Death::Transport)?;
                let closing = drain_pieces(source, u64::MAX).map_err(death_of)?;
                feeding.end = End::Closed(closing);
                return Ok(());
            }
        }
    }
}
