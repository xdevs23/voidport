// SPDX-License-Identifier: GPL-2.0

//! The state of a stream is locked after the state of the connection.

use kernel::prelude::*;
use kernel::sync::{new_condvar, new_mutex, Arc, CondVar, Mutex};

use super::{
    death_of, fill_range, Connection, Death, End, Filled, Interrupt, PastRange, Pieces, ReadRange,
    Tail,
};
use crate::socket::Stream;
use crate::task::FatalSignalsOnly;
use crate::wire::{drain_pieces, read_piece, Piece, Source};

/// The rest of a reply on its connection. Dropped, it ends the stream: the
/// thread of the connection cancels the request, reads the reply to its
/// closing piece and drops it.
pub(crate) struct AheadStream {
    handoff: Arc<StreamHandoff>,
}

pub(crate) enum Taken {
    /// The range is full. The stream goes on, unless the pool reclaimed its
    /// connection, which ends it.
    Full {
        range: ReadRange,
        stream: Option<AheadStream>,
    },
    Ended {
        range: ReadRange,
        end: End,
    },
    /// The pool reclaimed the connection of the stream before the read, so
    /// the range is left to a read request of its own.
    Reclaimed(ReadRange),
    /// A signal came before the thread of the connection started to fill the
    /// range, and the stream is as it was.
    Withdrawn(AheadStream),
    /// A signal came while the thread of the connection filled the range,
    /// which ends the stream. The thread ends the read of the folio of the
    /// range, and the read returns the error.
    Left(Error),
}

/// Where a read lends its range to the thread of the connection of its
/// stream, and gets it back filled.
#[pin_data]
pub(crate) struct StreamHandoff {
    #[pin]
    state: Mutex<HandoffState>,
    /// Raised when a range is lent or given back, when the stream ends or
    /// ends to be, and when the connection ends.
    #[pin]
    changed: CondVar,
}

struct HandoffState {
    phase: Phase,
    /// The death of the connection.
    buried: Option<Death>,
    /// Whether the pool reclaimed the connection of the stream for a request
    /// that waits for one: the stream ends once no read takes from it.
    reclaimed: bool,
}

enum Phase {
    Live(Lent),
    /// The stream was dropped, and the thread of the connection ends it.
    Ending,
    Ended(End),
}

enum Lent {
    Nothing,
    /// A read lent its range, which the thread of the connection has not
    /// started to fill yet.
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
    /// Allocated before the read that may start a stream is sent, so that a
    /// failed allocation leaves that read plain.
    pub(crate) fn new() -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                state <- new_mutex!(HandoffState {
                    phase: Phase::Live(Lent::Nothing),
                    buried: None,
                    reclaimed: false,
                }, "voidport::stream_handoff"),
                changed <- new_condvar!("voidport::stream_handoff_changed"),
            }),
            GFP_KERNEL,
        )
    }

    /// Ends the waits of the thread of the connection, which `death` ended.
    pub(super) fn bury(&self, death: Death) {
        self.state.lock().buried = Some(death);
        self.changed.notify_all();
    }

    fn ending(&self) -> bool {
        matches!(self.state.lock().phase, Phase::Ending)
    }

    /// Ends the stream for the pool, which takes its connection back: at
    /// once while no read takes from it, and once the read that takes from
    /// it is done otherwise. A stream that ends already is left as it is.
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

    /// Waits for a range, the end of the stream or the end of the connection.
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
            // A thread of the session does not receive signals.
            let _signalled = self.changed.wait_interruptible(&mut state);
        }
    }

    /// Gives `range` back to its read. The read of a folio whose read left
    /// is ended here.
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

    /// A range that a read lent, or that waits to be collected, goes back to
    /// the read with the end.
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

    /// Fills `range` from the stream. A signal ends the wait as
    /// [`super::ReadPages::interrupt`] sets.
    pub(crate) fn take(self, range: ReadRange) -> Taken {
        let left = range.pages().left();
        let _signals =
            matches!(range.pages().interrupt(), Interrupt::Fatal).then(FatalSignalsOnly::enter);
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
            if !self.handoff.changed.wait_interruptible(&mut state) {
                continue;
            }
            match core::mem::replace(&mut state.phase, Phase::Live(Lent::Nothing)) {
                // The caller of the read still owns the folio of the range.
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
    /// Leaves the connection to the stream of `handoff`. A connection that
    /// ended already is cut, so that its drain does not read the rest of the
    /// file.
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

    /// Whether the thread of the connection was feeding a stream when the
    /// connection was lost, which leaves the thread to give the connection
    /// back.
    pub(crate) fn take_stream(&self) -> bool {
        self.state.lock().stream.take().is_some()
    }

    /// Ends the stream that the thread of the connection feeds, as
    /// [`StreamHandoff::reclaim`] does, so that the thread gives the
    /// connection back to the pool.
    pub(crate) fn reclaim_stream(&self) {
        if let Some(handoff) = &self.state.lock().stream {
            handoff.reclaim();
        }
    }
}

/// Reads the reply to a read that asked for read-ahead into the range of the
/// read, until the range is full or the reply closes. A read whose caller
/// left before the reply arrived reads none of it, and the stream of the
/// reply ends.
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

/// Ends the stream with what the thread recorded last, on every way out of
/// [`feed`].
struct Feeding<'a> {
    handoff: &'a StreamHandoff,
    end: End,
}

impl Drop for Feeding<'_> {
    fn drop(&mut self) {
        self.handoff.end(self.end);
    }
}

/// Feeds each read that lends its range to the stream on `stream`, in turn,
/// until the reply closes or the stream ends, which `cancel` asks the server
/// to do. `rest` is what is left of the piece read last. Between two ranges
/// the length of the next piece is read, so a reply that closes there ends
/// without a read.
pub(super) fn feed(
    stream: &Stream,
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
            match read_piece(stream).map_err(death_of)? {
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
                match fill_range(stream, &mut range, &mut rest, PastRange::Waits) {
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
                stream.discard(rest as usize).map_err(Death::Transport)?;
                let closing = drain_pieces(stream, u64::MAX).map_err(death_of)?;
                feeding.end = End::Closed(closing);
                return Ok(());
            }
        }
    }
}
