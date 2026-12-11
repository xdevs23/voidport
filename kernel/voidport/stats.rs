// SPDX-License-Identifier: GPL-2.0

use kernel::debugfs::{Dir, File};
use kernel::fmt;
use kernel::prelude::*;
use kernel::sync::atomic::{Atomic, Relaxed};
use voidport_session::cleanup::Discharge;

struct Counter(Atomic<u64>);

impl Counter {
    const fn new() -> Self {
        Self(Atomic::new(0))
    }

    fn add(&self, count: u64) {
        self.0.fetch_add(count, Relaxed);
    }

    fn increment(&self) -> u64 {
        self.0.fetch_add(1, Relaxed) + 1
    }

    fn decrement(&self) {
        self.0.fetch_sub(1, Relaxed);
    }

    fn raise(&self, seen: u64) {
        let mut current = self.0.load(Relaxed);
        while seen > current {
            match self.0.cmpxchg(current, seen, Relaxed) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
    }

    fn get(&self) -> u64 {
        self.0.load(Relaxed)
    }
}

macro_rules! counters {
    ($($(#[$doc:meta])* $name:ident,)+) => {
        struct Stats {
            $($(#[$doc])* $name: Counter,)+
        }

        static STATS: Stats = Stats {
            $($name: Counter::new(),)+
        };

        impl Stats {
            fn files(
                &'static self,
            ) -> impl ExactSizeIterator<Item = (&'static CStr, &'static Counter)> {
                [$((
                    const {
                        match CStr::from_bytes_with_nul(
                            concat!(stringify!($name), "\0").as_bytes(),
                        ) {
                            Ok(name) => name,
                            Err(_) => panic!("the name of a counter contains a NUL byte"),
                        }
                    },
                    &self.$name,
                ),)+]
                .into_iter()
            }
        }
    };
}

counters! {
    requests_in_flight,
    requests_peak,
    reads_in_flight,
    reads_peak,
    replies_live,
    connections_live,
    connections_lost,
    cancelled,
    interrupted,
    orphans,
    nodes_admitted,
    nodes_forgotten,
    handles_opened,
    handles_released,
    cleanup_sent,
    cleanup_teardown,
    pauses_ended_by_network,
    dax_maps,
    dax_mapped_bytes,
    dax_unmaps,
    dax_misses_rented,
    dax_misses_bought,
    dax_map_fallbacks,
    dax_rents_unrecorded,
}

#[derive(Clone, Copy)]
pub(crate) enum Gauge {
    Requests,
    Reads,
    Replies,
    Connections,
}

impl Gauge {
    fn now(self) -> &'static Counter {
        match self {
            Self::Requests => &STATS.requests_in_flight,
            Self::Reads => &STATS.reads_in_flight,
            Self::Replies => &STATS.replies_live,
            Self::Connections => &STATS.connections_live,
        }
    }

    fn peak(self) -> Option<&'static Counter> {
        match self {
            Self::Requests => Some(&STATS.requests_peak),
            Self::Reads => Some(&STATS.reads_peak),
            Self::Replies | Self::Connections => None,
        }
    }
}

pub(crate) struct Counted(Gauge);

impl Counted {
    pub(crate) fn new(gauge: Gauge) -> Self {
        let now = gauge.now().increment();
        if let Some(peak) = gauge.peak() {
            peak.raise(now);
        }
        Self(gauge)
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.now().decrement();
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Reference {
    Node,
    Handle,
}

pub(crate) enum Event {
    Cancelled,
    Interrupted,
    Orphaned,
    ConnectionLost,
    PauseEndedByNetwork,
    Admitted {
        reference: Reference,
        count: u64,
    },
    Discharged {
        reference: Reference,
        count: u64,
        by: Discharge,
    },
    DaxMapped {
        bytes: u64,
    },
    DaxUnmapped,
    DaxMissRented,
    DaxMissBought,
    DaxMapFallback,
    DaxRentUnrecorded,
}

pub(crate) fn record(event: Event) {
    match event {
        Event::Cancelled => STATS.cancelled.add(1),
        Event::Interrupted => STATS.interrupted.add(1),
        Event::Orphaned => STATS.orphans.add(1),
        Event::ConnectionLost => STATS.connections_lost.add(1),
        Event::PauseEndedByNetwork => STATS.pauses_ended_by_network.add(1),
        Event::Admitted { reference, count } => match reference {
            Reference::Node => STATS.nodes_admitted.add(count),
            Reference::Handle => STATS.handles_opened.add(count),
        },
        Event::Discharged {
            reference,
            count,
            by,
        } => {
            match reference {
                Reference::Node => STATS.nodes_forgotten.add(count),
                Reference::Handle => STATS.handles_released.add(count),
            }
            match by {
                Discharge::Sent => STATS.cleanup_sent.add(count),
                Discharge::Teardown => STATS.cleanup_teardown.add(count),
            }
        }
        Event::DaxMapped { bytes } => {
            STATS.dax_maps.add(1);
            STATS.dax_mapped_bytes.add(bytes);
        }
        Event::DaxUnmapped => STATS.dax_unmaps.add(1),
        Event::DaxMissRented => STATS.dax_misses_rented.add(1),
        Event::DaxMissBought => STATS.dax_misses_bought.add(1),
        Event::DaxMapFallback => STATS.dax_map_fallbacks.add(1),
        Event::DaxRentUnrecorded => STATS.dax_rents_unrecorded.add(1),
    }
}

fn render(counter: &&Counter, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    writeln!(f, "{}", counter.get())
}

pub(crate) struct Published {
    _files: KVec<Pin<KBox<File<&'static Counter>>>>,
    _dir: Dir,
}

pub(crate) fn publish() -> Result<Published> {
    let dir = Dir::new(c"voidport");
    let counters = STATS.files();
    let mut files = KVec::with_capacity(counters.len(), GFP_KERNEL)?;
    for (name, counter) in counters {
        let file = KBox::pin_init(dir.read_callback_file(name, counter, &render), GFP_KERNEL)?;
        files.push(file, GFP_KERNEL)?;
    }
    Ok(Published {
        _files: files,
        _dir: dir,
    })
}
