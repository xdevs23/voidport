// SPDX-License-Identifier: GPL-2.0

use kernel::prelude::*;
use kernel::sync::atomic::{Acquire, Atomic, Full, Release};
use kernel::sync::barrier::smp_mb;
use kernel::sync::{new_mutex, Arc, Mutex};
use voidport_proto::chain::ChannelNumber;

use super::chain::Mailbox;
use super::Wait;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Turn {
    Idle,
    Waking(ChannelNumber),
    Active(ChannelNumber),
}

struct ChannelEntry {
    channel: ChannelNumber,
    mailbox: Arc<Mailbox>,
    waiters: usize,
    rr_seq: u64,
    failed_epoch: Option<u64>,
}

struct FairState {
    channels: KVec<ChannelEntry>,
    waiting_channels: usize,
    turn: Turn,
    next_seq: u64,
    epoch: u64,
    empty_epoch: Option<u64>,
    available_credits: usize,
    retired: bool,
}

impl FairState {
    fn allocate_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.wrapping_add(1);
        self.next_seq
    }

    fn best_index(&self) -> Option<usize> {
        let mut best: Option<(usize, usize, u64)> = None;
        for (index, entry) in self.channels.iter().enumerate() {
            if entry.waiters == 0
                || entry.mailbox.is_shut()
                || entry.failed_epoch == Some(self.epoch)
            {
                continue;
            }
            let key = (entry.mailbox.in_flight_slots(), entry.rr_seq);
            let better = match best {
                None => true,
                Some((_, best_slots, best_seq)) => key < (best_slots, best_seq),
            };
            if better {
                best = Some((index, key.0, key.1));
            }
        }
        best.map(|(index, _, _)| index)
    }

    fn best_channel(&self) -> Option<ChannelNumber> {
        self.best_index().map(|index| self.channels[index].channel)
    }

    fn bump_rr_seq(&mut self, channel: ChannelNumber) {
        let seq = self.allocate_seq();
        if let Some(entry) = self
            .channels
            .iter_mut()
            .find(|entry| entry.channel == channel)
        {
            entry.rr_seq = seq;
        }
    }

    fn mark_failed_epoch(&mut self, channel: ChannelNumber, epoch: u64) {
        if let Some(entry) = self
            .channels
            .iter_mut()
            .find(|entry| entry.channel == channel)
        {
            entry.failed_epoch = Some(epoch);
        }
    }

    fn handoff_next(&mut self) -> Option<Arc<Mailbox>> {
        if self.retired || self.turn != Turn::Idle {
            return None;
        }
        let index = self.best_index()?;
        let seq = self.allocate_seq();
        let entry = &mut self.channels[index];
        entry.rr_seq = seq;
        self.turn = Turn::Waking(entry.channel);
        Some(entry.mailbox.clone())
    }

    fn grant_next(&mut self) -> Option<Arc<Mailbox>> {
        let mailbox = self.handoff_next()?;
        self.available_credits = self.available_credits.saturating_sub(1);
        Some(mailbox)
    }
}

#[pin_data]
pub(super) struct FairScheduler {
    waiting_channels: Atomic<usize>,
    #[pin]
    state: Mutex<FairState>,
}

impl FairScheduler {
    pub(super) fn new() -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                waiting_channels: Atomic::new(0),
                state <- new_mutex!(FairState {
                    channels: KVec::new(),
                    waiting_channels: 0,
                    turn: Turn::Idle,
                    next_seq: 0,
                    epoch: 0,
                    empty_epoch: None,
                    available_credits: 0,
                    retired: false,
                }, "voidport::fair"),
            }),
            GFP_KERNEL,
        )
    }

    pub(super) fn register_channel(&self, channel: ChannelNumber, mailbox: Arc<Mailbox>) -> Result {
        let mut state = self.state.lock();
        if state.retired {
            return Err(ENODEV);
        }
        state.channels.push(
            ChannelEntry {
                channel,
                mailbox,
                waiters: 0,
                rr_seq: 0,
                failed_epoch: None,
            },
            GFP_KERNEL,
        )?;
        Ok(())
    }

    pub(super) fn unregister_channel(&self, channel: ChannelNumber) {
        let removed = {
            let mut state = self.state.lock();
            state
                .channels
                .iter()
                .position(|entry| entry.channel == channel)
                .and_then(|index| state.channels.remove(index).ok())
        };
        drop(removed);
    }

    pub(super) fn has_waiters(&self) -> bool {
        self.waiting_channels.load(Acquire) != 0
    }

    pub(super) fn enter<'a>(
        &'a self,
        channel: ChannelNumber,
        mailbox: &'a Arc<Mailbox>,
    ) -> Result<WaitTicket<'a>> {
        {
            let mut state = self.state.lock();
            if state.retired {
                return Err(ENODEV);
            }
            if mailbox.is_shut() {
                return Err(crate::errno::enotconn());
            }
            let index = state
                .channels
                .iter()
                .position(|entry| entry.channel == channel)
                .ok_or(ENODEV)?;
            if state.channels[index].waiters == 0 {
                let rr_seq = state.allocate_seq();
                state.channels[index].rr_seq = rr_seq;
                state.waiting_channels += 1;
                self.waiting_channels.store(state.waiting_channels, Release);
            }
            let entry = &mut state.channels[index];
            entry.failed_epoch = None;
            entry.waiters += 1;
        }
        smp_mb(Full);
        Ok(WaitTicket {
            scheduler: self,
            channel,
            mailbox,
            registered: true,
            active: false,
            probed_epoch: None,
        })
    }

    pub(super) fn notify_slots_available(&self, slots: usize) {
        if slots == 0 {
            return;
        }
        smp_mb(Full);
        if self.waiting_channels.load(Acquire) == 0 {
            return;
        }
        let wake = {
            let mut state = self.state.lock();
            state.epoch = state.epoch.wrapping_add(1);
            state.empty_epoch = None;
            if state.waiting_channels == 0 {
                state.available_credits = 0;
                None
            } else {
                state.available_credits = state.available_credits.saturating_add(slots);
                state.grant_next()
            }
        };
        if let Some(mailbox) = wake {
            mailbox.wake_one_room_waiter();
        }
    }

    pub(super) fn channel_shut(&self, channel: ChannelNumber) {
        let (shut_mailbox, next_mailbox) = {
            let mut state = self.state.lock();
            let shut_mailbox = state
                .channels
                .iter()
                .find(|entry| entry.channel == channel && entry.waiters > 0)
                .map(|entry| entry.mailbox.clone());
            let next_mailbox = if state.turn == Turn::Waking(channel) {
                state.turn = Turn::Idle;
                if state.retired {
                    state.available_credits = 0;
                    None
                } else {
                    state.available_credits = state.available_credits.saturating_add(1);
                    state.grant_next()
                }
            } else if state.turn == Turn::Idle && state.available_credits > 0 && !state.retired {
                state.grant_next()
            } else {
                None
            };
            (shut_mailbox, next_mailbox)
        };
        if let Some(mailbox) = shut_mailbox {
            mailbox.wake_all_room_waiters();
        }
        if let Some(mailbox) = next_mailbox {
            mailbox.wake_one_room_waiter();
        }
    }

    pub(super) fn retire(&self) {
        let mut state = self.state.lock();
        state.retired = true;
        state.turn = Turn::Idle;
        state.empty_epoch = None;
        state.available_credits = 0;
        for entry in &state.channels {
            if entry.waiters > 0 {
                entry.mailbox.wake_all_room_waiters();
            }
        }
    }

    fn decrement_waiter(&self, state: &mut FairState, channel: ChannelNumber) {
        let Some(entry) = state
            .channels
            .iter_mut()
            .find(|entry| entry.channel == channel)
        else {
            return;
        };
        if entry.waiters == 0 {
            return;
        }
        entry.waiters -= 1;
        if entry.waiters == 0 {
            entry.failed_epoch = None;
            state.waiting_channels -= 1;
            self.waiting_channels.store(state.waiting_channels, Release);
            if state.waiting_channels == 0 {
                state.empty_epoch = None;
                state.available_credits = 0;
                state.epoch = state.epoch.wrapping_add(1);
                for entry in &mut state.channels {
                    entry.failed_epoch = None;
                }
            }
        }
    }

    fn finish_turn(&self, channel: ChannelNumber, seen_epoch: u64, queue_has_free: bool) {
        let wake = {
            let mut state = self.state.lock();
            self.decrement_waiter(&mut state, channel);
            if state.turn == Turn::Active(channel) {
                state.turn = Turn::Idle;
            }
            if state.retired || state.waiting_channels == 0 {
                state.available_credits = 0;
                None
            } else if queue_has_free || state.available_credits > 0 || state.epoch != seen_epoch {
                state.grant_next()
            } else {
                None
            }
        };
        if let Some(mailbox) = wake {
            mailbox.wake_one_room_waiter();
        }
    }

    fn leave(&self, channel: ChannelNumber, was_active: bool) {
        let wake = {
            let mut state = self.state.lock();
            self.decrement_waiter(&mut state, channel);
            let pass_turn = (was_active && state.turn == Turn::Active(channel))
                || state.turn == Turn::Waking(channel);
            if pass_turn {
                state.turn = Turn::Idle;
                if state.retired || state.waiting_channels == 0 {
                    state.available_credits = 0;
                    None
                } else {
                    state.available_credits = state.available_credits.saturating_add(1);
                    state.grant_next()
                }
            } else if state.turn == Turn::Idle && state.available_credits > 0 && !state.retired {
                state.grant_next()
            } else {
                None
            }
        };
        if let Some(mailbox) = wake {
            mailbox.wake_one_room_waiter();
        }
    }
}

pub(super) struct WaitTicket<'a> {
    scheduler: &'a FairScheduler,
    channel: ChannelNumber,
    mailbox: &'a Arc<Mailbox>,
    registered: bool,
    active: bool,
    probed_epoch: Option<u64>,
}

impl<'a> WaitTicket<'a> {
    pub(super) fn acquire_turn(&mut self, wait: Wait) -> Result<u64> {
        let mut state = self.scheduler.state.lock();
        loop {
            if state.retired {
                return Err(ENODEV);
            }
            if self.mailbox.is_shut() {
                return Err(crate::errno::enotconn());
            }
            match state.turn {
                Turn::Waking(channel) if channel == self.channel => {
                    state.turn = Turn::Active(self.channel);
                    self.active = true;
                    self.probed_epoch = Some(state.epoch);
                    return Ok(state.epoch);
                }
                Turn::Idle
                    if self.probed_epoch != Some(state.epoch)
                        && state.empty_epoch != Some(state.epoch)
                        && state.best_channel() == Some(self.channel) =>
                {
                    state.bump_rr_seq(self.channel);
                    state.available_credits = state.available_credits.saturating_sub(1);
                    state.turn = Turn::Active(self.channel);
                    self.active = true;
                    self.probed_epoch = Some(state.epoch);
                    return Ok(state.epoch);
                }
                _ => {}
            }
            if self.mailbox.wait_room_turn(&mut state, wait) {
                return Err(ERESTARTSYS);
            }
        }
    }

    pub(super) fn yield_empty(&mut self, seen_epoch: u64, empty_for_single_slot: bool) {
        let wake = {
            let mut state = self.scheduler.state.lock();
            self.active = false;
            if state.turn == Turn::Active(self.channel) {
                state.turn = Turn::Idle;
            }
            if state.retired {
                None
            } else if state.epoch != seen_epoch {
                if state.best_channel() == Some(self.channel) {
                    None
                } else {
                    state.grant_next()
                }
            } else if empty_for_single_slot {
                state.empty_epoch = Some(seen_epoch);
                state.available_credits = 0;
                None
            } else {
                state.mark_failed_epoch(self.channel, seen_epoch);
                state.handoff_next()
            }
        };
        if let Some(mailbox) = wake {
            mailbox.wake_one_room_waiter();
        }
    }

    pub(super) fn into_room_turn(mut self, seen_epoch: u64) -> FairTurn<'a> {
        self.registered = false;
        self.active = false;
        FairTurn {
            scheduler: Some(self.scheduler),
            channel: self.channel,
            seen_epoch,
        }
    }
}

impl Drop for WaitTicket<'_> {
    fn drop(&mut self) {
        if self.registered {
            self.scheduler.leave(self.channel, self.active);
        }
    }
}

pub(super) struct FairTurn<'a> {
    scheduler: Option<&'a FairScheduler>,
    channel: ChannelNumber,
    seen_epoch: u64,
}

impl FairTurn<'_> {
    pub(super) fn finish(mut self, queue_has_free: bool) {
        if let Some(scheduler) = self.scheduler.take() {
            scheduler.finish_turn(self.channel, self.seen_epoch, queue_has_free);
        }
    }
}

impl Drop for FairTurn<'_> {
    fn drop(&mut self) {
        if let Some(scheduler) = self.scheduler.take() {
            scheduler.finish_turn(self.channel, self.seen_epoch, true);
        }
    }
}
