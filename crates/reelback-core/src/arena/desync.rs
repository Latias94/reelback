//! Bounded online 16-way prefix and per-stage desync bisection over the fast lane.
//!
//! Keeps protocol-level forensics state (token-bucket responder, RTT-tolerant active-probe
//! snapshots, `probe_floor` gap shifting, mid-round MTU shrinkage, and SRTT-adaptive retries)
//! isolated from [`super::ArenaRoom`]'s hot input-scheduling loop.

use core::num::NonZeroU32;

use alloc::{vec, vec::Vec};

use super::ArenaRoomEvent;
use super::peer::ArenaPeer;
use super::wire::{
    DESYNC_PROBE_HEADER_BYTES, DESYNC_REPLY_HEADER_BYTES, DesyncProbePacket, DesyncReplyPacket,
    encode_desync_probe, encode_desync_reply, max_desync_probes_for_mtu,
};
use crate::{
    BeforeFrame, CompletedTick, DesyncReport, SendError, SettledPrefixLog, Timestamp,
    first_divergent_stage,
};

pub(super) const MAX_DESYNC_BISECT_ROUNDS: u8 = 12;
pub(super) const MAX_DESYNC_PROBE_RETRIES: u8 = 6;
pub(super) const DESYNC_PROBE_MIN_RETRY_US: u64 = 100_000;
pub(super) const DESYNC_PROBE_MAX_RETRY_US: u64 = 2_000_000;
pub(super) const DESYNC_RELIABLE_TIMEOUT_US: u64 = 5_000_000;
pub(super) const DESYNC_REPLY_RETRY_COOLDOWN_US: u64 = 50_000;
pub(super) const DESYNC_REPLY_BURST: u16 = 32;
pub(super) const DESYNC_REPLY_REFILL_US: u64 = 250_000;

pub(super) struct DesyncBisectState {
    pub basis_token: u64,
    pub detected_tick: CompletedTick,
    pub detected_local_digest: [u8; 32],
    pub detected_remote_digest: [u8; 32],
    /// Highest tick proven matching on this `basis_token` (`None` if none known yet).
    pub last_matched: Option<CompletedTick>,
    /// Lower search floor advanced when remote evicted older ticks (distinct from `last_matched`).
    pub probe_floor: Option<CompletedTick>,
    /// Lowest tick proven diverging on this `basis_token` (starts at `detected_tick`).
    pub first_divergent: CompletedTick,
    pub first_divergent_local_digest: [u8; 32],
    pub first_divergent_remote_digest: [u8; 32],
    pub first_divergent_stage: Option<u8>,
    pub stage_probe_sent: bool,
    pub probe_id: u32,
    pub rounds_completed: u8,
    pub retries_in_round: u8,
    pub last_sent_at: Option<Timestamp>,
    pub backpressure_since: Option<Timestamp>,
    pub awaiting_reply: bool,
    /// Snapshotted `(tick, local_cumulative_prefix)` pairs sent in the active round so RTT-window
    /// eviction under `DetectAndReport` never drops valid replies.
    pub active_probes: Vec<(CompletedTick, [u8; 32])>,
    pub active_probe_wants_stages: bool,
}

impl DesyncBisectState {
    #[inline]
    pub fn search_lower_bound(&self) -> Option<CompletedTick> {
        match (self.last_matched, self.probe_floor) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }
}

#[derive(Default)]
pub(super) struct DesyncResponderState {
    pub basis_token: Option<u64>,
    pub last_probe_id: Option<u32>,
    pub last_reply_at: Option<Timestamp>,
    pub last_refill_at: Option<Timestamp>,
    pub tokens: u16,
    /// Single-slot bounded reply deferred on transient `SendError::WouldBlock` so
    /// `ReliableFallback` peers recover on the next poll without re-charging tokens.
    pub pending_reply: Option<(u64, Vec<u8>)>,
}

impl DesyncResponderState {
    pub fn allow_reply(&mut self, basis: u64, probe_id: u32, now: Timestamp) -> bool {
        if self.basis_token != Some(basis) {
            self.basis_token = Some(basis);
            self.last_probe_id = None;
            self.last_reply_at = None;
            self.last_refill_at = Some(now);
            self.tokens = DESYNC_REPLY_BURST;
            self.pending_reply = None;
        }
        if let Some(last_refill) = self.last_refill_at {
            let elapsed = now.saturating_sub(last_refill);
            let gained = elapsed / DESYNC_REPLY_REFILL_US;
            if gained > 0 {
                let add = gained.min(u64::from(DESYNC_REPLY_BURST)) as u16;
                self.tokens = self.tokens.saturating_add(add).min(DESYNC_REPLY_BURST);
                self.last_refill_at = Some(
                    last_refill
                        .saturating_add_micros(gained.saturating_mul(DESYNC_REPLY_REFILL_US)),
                );
            }
        } else {
            self.last_refill_at = Some(now);
            self.tokens = DESYNC_REPLY_BURST;
        }
        if self.tokens == 0 {
            return false;
        }
        let is_new_probe = self.last_probe_id.is_none_or(|prev| probe_id > prev);
        if !is_new_probe
            && self
                .last_reply_at
                .is_some_and(|at| now.saturating_sub(at) < DESYNC_REPLY_RETRY_COOLDOWN_US)
        {
            return false;
        }
        self.tokens -= 1;
        self.last_probe_id = Some(
            self.last_probe_id
                .map_or(probe_id, |prev| prev.max(probe_id)),
        );
        self.last_reply_at = Some(now);
        true
    }
}

/// Returns `true` iff `tick` is mathematically proven to be the earliest divergent sampled tick
/// on this `basis_token` epoch given `origin_frame`, `digest_interval`, and `last_matched`.
pub(super) fn is_exact_first_divergent(
    origin_frame: BeforeFrame,
    digest_interval: Option<NonZeroU32>,
    last_matched: Option<CompletedTick>,
    tick: CompletedTick,
) -> bool {
    let Some(interval) = digest_interval else {
        return false;
    };
    let step = u64::from(interval.get());
    match last_matched {
        Some(m) => m < tick && tick.get().saturating_sub(m.get()) <= step,
        None => {
            let origin = origin_frame.get();
            if tick.get() < origin {
                return false;
            }
            let first_sampled = if step == 1 || origin.is_multiple_of(step) {
                origin
            } else {
                match origin.checked_add(step - (origin % step)) {
                    Some(t) => t,
                    None => return false,
                }
            };
            tick.get() == first_sampled
        }
    }
}

pub(super) struct BisectionStartContext<'a> {
    pub settled_log: &'a SettledPrefixLog,
    pub basis: u64,
    pub tick: CompletedTick,
    pub last_matched: Option<CompletedTick>,
    pub exact_first: bool,
    pub remote_had_stages: bool,
    pub mtu: usize,
    pub report: &'a DesyncReport,
}

/// Initializes a per-peer bisection state machine (or single-tick stage query) when divergence is
/// first observed on a `basis_token` epoch.
pub(super) fn maybe_start_bisection<I>(peer: &mut ArenaPeer<I>, ctx: BisectionStartContext<'_>) {
    if peer.bisect.is_some() || peer.desync_localized_basis == Some(ctx.basis) {
        return;
    }
    let has_candidates =
        ctx.settled_log
            .has_probe_candidates_between(ctx.basis, ctx.last_matched, ctx.tick);
    let local_stages = ctx.settled_log.stage_digests(ctx.tick);
    let want_stage_only = ctx.exact_first
        && ctx.report.first_divergent_stage.is_none()
        && !ctx.remote_had_stages
        && local_stages.is_some_and(|s| {
            !s.is_empty() && DESYNC_REPLY_HEADER_BYTES + 40 + 41 * s.len() <= ctx.mtu
        });
    if !ctx.exact_first && has_candidates && max_desync_probes_for_mtu(ctx.mtu) > 0 {
        peer.bisect = Some(DesyncBisectState {
            basis_token: ctx.basis,
            detected_tick: ctx.tick,
            detected_local_digest: ctx.report.local_digest,
            detected_remote_digest: ctx.report.remote_digest,
            last_matched: ctx.last_matched,
            probe_floor: None,
            first_divergent: ctx.tick,
            first_divergent_local_digest: ctx.report.local_digest,
            first_divergent_remote_digest: ctx.report.remote_digest,
            first_divergent_stage: ctx.report.first_divergent_stage,
            stage_probe_sent: false,
            probe_id: 0,
            rounds_completed: 0,
            retries_in_round: 0,
            last_sent_at: None,
            backpressure_since: None,
            awaiting_reply: false,
            active_probes: Vec::new(),
            active_probe_wants_stages: false,
        });
    } else if want_stage_only {
        peer.bisect = Some(DesyncBisectState {
            basis_token: ctx.basis,
            detected_tick: ctx.tick,
            detected_local_digest: ctx.report.local_digest,
            detected_remote_digest: ctx.report.remote_digest,
            last_matched: ctx.last_matched,
            probe_floor: None,
            first_divergent: ctx.tick,
            first_divergent_local_digest: ctx.report.local_digest,
            first_divergent_remote_digest: ctx.report.remote_digest,
            first_divergent_stage: None,
            stage_probe_sent: true,
            probe_id: 0,
            rounds_completed: 0,
            retries_in_round: 0,
            last_sent_at: None,
            backpressure_since: None,
            awaiting_reply: false,
            active_probes: vec![(ctx.tick, ctx.report.local_digest)],
            active_probe_wants_stages: true,
        });
    } else if ctx.exact_first {
        peer.desync_localized_basis = Some(ctx.basis);
    }
}

/// Validates anti-amplification budget and builds an MTU-bounded reply packet for an inbound
/// `DesyncProbePacket`.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_probe_reply<I>(
    peer: &mut ArenaPeer<I>,
    sender: u8,
    now: Timestamp,
    mtu: usize,
    settled_log: &SettledPrefixLog,
    probe: &DesyncProbePacket,
    is_eligible: impl Fn(CompletedTick) -> bool,
) -> Option<Vec<u8>> {
    if !peer
        .desync_responder
        .allow_reply(probe.basis, probe.probe_id, now)
    {
        return None;
    }
    let mut entries = Vec::with_capacity(probe.ticks.len());
    for &tick in &probe.ticks {
        if !is_eligible(tick) {
            continue;
        }
        if let Some((local_basis, prefix)) = settled_log.prefix_at(tick)
            && local_basis == probe.basis
        {
            entries.push((tick, prefix));
        }
    }
    let stages = if probe.want_stages
        && probe.ticks.len() == 1
        && let Some(&tick) = probe.ticks.first()
        && is_eligible(tick)
    {
        settled_log.stage_digests(tick).unwrap_or(&[])
    } else {
        &[]
    };
    encode_desync_reply(sender, probe.basis, probe.probe_id, &entries, stages, mtu)
}

pub(super) fn finalize_bisect_report<I>(
    peer: &mut ArenaPeer<I>,
    state: DesyncBisectState,
    proven_tick: bool,
    out: &mut Vec<ArenaRoomEvent>,
) {
    peer.desync_localized_basis = Some(state.basis_token);
    let (local_digest, remote_digest, first_divergent_stage) = if proven_tick {
        (
            state.first_divergent_local_digest,
            state.first_divergent_remote_digest,
            state.first_divergent_stage,
        )
    } else {
        (
            state.detected_local_digest,
            state.detected_remote_digest,
            None,
        )
    };
    out.push(ArenaRoomEvent::DesyncLocalized(DesyncReport {
        peer: peer.identity(),
        detected_tick: state.detected_tick,
        last_matched_tick: state.last_matched,
        first_divergent_tick: proven_tick.then_some(state.first_divergent),
        local_digest,
        remote_digest,
        basis_token: state.basis_token,
        first_divergent_stage,
    }));
}

/// Applies an inbound `DesyncReplyPacket` to `peer`'s active bisection state, narrowing bounds,
/// queuing a final proven stage query when eligible, or emitting [`ArenaRoomEvent::DesyncLocalized`].
#[allow(clippy::too_many_arguments)]
pub(super) fn apply_probe_reply<I>(
    peer: &mut ArenaPeer<I>,
    origin_frame: BeforeFrame,
    digest_interval: Option<NonZeroU32>,
    mtu: usize,
    settled_log: &SettledPrefixLog,
    reply: DesyncReplyPacket,
    out: &mut Vec<ArenaRoomEvent>,
) {
    let Some(state) = peer.bisect.as_mut() else {
        return;
    };
    if !state.awaiting_reply || state.basis_token != reply.basis || state.probe_id != reply.probe_id
    {
        return;
    }

    let old_bounds = (state.last_matched, state.probe_floor, state.first_divergent);
    let reply_had_entries = !reply.entries.is_empty();
    let mut matched_any_probe = false;
    let mut stage_entry_verified = false;
    for (tick, remote_prefix) in reply.entries {
        let Ok(idx) = state.active_probes.binary_search_by_key(&tick, |&(t, _)| t) else {
            continue;
        };
        let Some(&(_, local_prefix)) = state.active_probes.get(idx) else {
            continue;
        };
        matched_any_probe = true;
        if tick == state.first_divergent && remote_prefix == state.first_divergent_remote_digest {
            stage_entry_verified = true;
        }
        if local_prefix == remote_prefix {
            if tick < state.first_divergent && state.last_matched.is_none_or(|prev| tick > prev) {
                state.last_matched = Some(tick);
            }
        } else if tick < state.first_divergent {
            state.first_divergent = tick;
            state.first_divergent_local_digest = local_prefix;
            state.first_divergent_remote_digest = remote_prefix;
            state.first_divergent_stage = None;
        }
    }
    // Ignore stale or spoofed non-empty replies that carry zero entries matching our active probe
    // set—or, for a dedicated stage query, fail to echo the verified `(first_divergent,
    // first_divergent_remote_digest)` pair—so they cannot prematurely consume the round.
    if reply_had_entries
        && (!matched_any_probe || (state.active_probe_wants_stages && !stage_entry_verified))
    {
        return;
    }
    // If remote evicted the older probed ticks and returned zero entries, shift only `probe_floor`
    // (never `last_matched`) so bisection still narrows newer overlapping ticks to the right of
    // the gap without fabricating a match.
    if !reply_had_entries
        && !state.active_probe_wants_stages
        && let Some(&(last_probed, _)) = state.active_probes.last()
        && last_probed < state.first_divergent
        && state.probe_floor.is_none_or(|prev| last_probed > prev)
    {
        state.probe_floor = Some(last_probed);
    }

    if state.active_probe_wants_stages
        && stage_entry_verified
        && state.active_probes.len() == 1
        && state
            .active_probes
            .first()
            .is_some_and(|&(t, _)| t == state.first_divergent)
        && !reply.stages.is_empty()
        && let Some(local_stages) = settled_log.stage_digests(state.first_divergent)
    {
        state.first_divergent_stage = first_divergent_stage(local_stages, &reply.stages);
    }

    state.awaiting_reply = false;
    state.retries_in_round = 0;
    state.rounds_completed = state.rounds_completed.saturating_add(1);

    let exact_first = is_exact_first_divergent(
        origin_frame,
        digest_interval,
        state.last_matched,
        state.first_divergent,
    );
    let made_progress =
        (state.last_matched, state.probe_floor, state.first_divergent) != old_bounds;
    let has_more_ticks = !state.stage_probe_sent
        && !exact_first
        && made_progress
        && state.rounds_completed < MAX_DESYNC_BISECT_ROUNDS
        && settled_log.has_probe_candidates_between(
            state.basis_token,
            state.search_lower_bound(),
            state.first_divergent,
        );
    if has_more_ticks {
        return;
    }
    // Only issue a single-tick stage query when `first_divergent` is mathematically proven to be
    // the earliest divergent sampled tick (never attribute stages on an unproven cascade tick).
    if exact_first
        && !state.stage_probe_sent
        && state.first_divergent_stage.is_none()
        && state.rounds_completed < MAX_DESYNC_BISECT_ROUNDS
        && let Some(local_stages) = settled_log.stage_digests(state.first_divergent)
        && !local_stages.is_empty()
        && DESYNC_REPLY_HEADER_BYTES + 40 + 41 * local_stages.len() <= mtu
    {
        state.stage_probe_sent = true;
        state.active_probe_wants_stages = true;
        state.active_probes.clear();
        state
            .active_probes
            .push((state.first_divergent, state.first_divergent_local_digest));
        return;
    }
    if let Some(finished) = peer.bisect.take() {
        finalize_bisect_report(peer, finished, exact_first, out);
    }
}

/// Advances one peer's outbound bisection timer/state, invoking `send` for any probe packet
/// ready to transmit on `Lane::UnreliableFast`.
///
/// Only commits `awaiting_reply` / `last_sent_at` / `retries_in_round` after `send` returns `Ok`,
/// retries transient [`SendError::WouldBlock`] on the next poll without burning budgets or
/// stalling `ReliableFallback`, and finalizes cleanly on permanent transport errors.
#[allow(clippy::too_many_arguments)]
pub(super) fn drive_peer_bisection<I>(
    peer: &mut ArenaPeer<I>,
    sender: u8,
    basis: u64,
    origin_frame: BeforeFrame,
    digest_interval: Option<NonZeroU32>,
    mtu: usize,
    is_reliable_fallback: bool,
    now: Timestamp,
    settled_log: &SettledPrefixLog,
    selected_ticks: &mut Vec<CompletedTick>,
    out: &mut Vec<ArenaRoomEvent>,
    mut send: impl FnMut(Vec<u8>) -> Result<(), SendError>,
) {
    let retry_interval_us = peer
        .sync
        .rtt()
        .srtt_us()
        .map_or(DESYNC_PROBE_MIN_RETRY_US, |srtt| {
            srtt.saturating_mul(2)
                .clamp(DESYNC_PROBE_MIN_RETRY_US, DESYNC_PROBE_MAX_RETRY_US)
        });
    let Some(mut state) = peer.bisect.take() else {
        return;
    };
    if state.basis_token != basis {
        return;
    }

    // If dynamic path MTU shrank mid-round on a multi-tick probe, re-select probes at the new
    // smaller MTU immediately instead of burning retries.
    if state.awaiting_reply
        && !state.active_probe_wants_stages
        && DESYNC_PROBE_HEADER_BYTES + 8 * state.active_probes.len() > mtu
    {
        state.awaiting_reply = false;
        state.retries_in_round = 0;
    }

    let proven = is_exact_first_divergent(
        origin_frame,
        digest_interval,
        state.last_matched,
        state.first_divergent,
    );
    if !state.awaiting_reply {
        if !state.stage_probe_sent {
            let max_probes = max_desync_probes_for_mtu(mtu);
            settled_log.select_probe_ticks(
                basis,
                state.search_lower_bound(),
                state.first_divergent,
                max_probes,
                selected_ticks,
            );
            state.active_probes.clear();
            for &t in selected_ticks.iter() {
                if let Some((b, prefix)) = settled_log.prefix_at(t)
                    && b == basis
                {
                    state.active_probes.push((t, prefix));
                }
            }
            state.active_probe_wants_stages = false;
            if state.active_probes.is_empty() {
                let can_probe_stages = proven
                    && state.first_divergent_stage.is_none()
                    && settled_log
                        .stage_digests(state.first_divergent)
                        .is_some_and(|s| {
                            !s.is_empty() && DESYNC_REPLY_HEADER_BYTES + 40 + 41 * s.len() <= mtu
                        });
                if can_probe_stages {
                    state.stage_probe_sent = true;
                    state.active_probe_wants_stages = true;
                    state
                        .active_probes
                        .push((state.first_divergent, state.first_divergent_local_digest));
                } else {
                    finalize_bisect_report(peer, state, proven, out);
                    return;
                }
            }
        }
        let next_probe_id = peer.next_desync_probe_id.wrapping_add(1).max(1);
        let bytes = encode_desync_probe(
            sender,
            basis,
            next_probe_id,
            state.active_probe_wants_stages,
            &state.active_probes,
        );
        if bytes.len() > mtu {
            finalize_bisect_report(peer, state, proven, out);
            return;
        }
        match send(bytes) {
            Ok(()) => {
                peer.next_desync_probe_id = next_probe_id;
                state.probe_id = next_probe_id;
                state.awaiting_reply = true;
                state.last_sent_at = Some(now);
                state.backpressure_since = None;
            }
            Err(SendError::WouldBlock) => {
                let since = *state.backpressure_since.get_or_insert(now);
                if now.saturating_sub(since) >= DESYNC_RELIABLE_TIMEOUT_US {
                    finalize_bisect_report(peer, state, proven, out);
                    return;
                }
            }
            Err(_) => {
                finalize_bisect_report(peer, state, proven, out);
                return;
            }
        }
    } else if is_reliable_fallback {
        // Zero double-ARQ on ReliableFallback: TCP/WebSocket already guarantees delivery, so only
        // apply a generous dead-peer timeout.
        if state
            .last_sent_at
            .is_some_and(|at| now.saturating_sub(at) >= DESYNC_RELIABLE_TIMEOUT_US)
        {
            finalize_bisect_report(peer, state, proven, out);
            return;
        }
    } else if state
        .last_sent_at
        .is_some_and(|at| now.saturating_sub(at) >= retry_interval_us)
    {
        if state.retries_in_round >= MAX_DESYNC_PROBE_RETRIES {
            finalize_bisect_report(peer, state, proven, out);
            return;
        }
        let bytes = encode_desync_probe(
            sender,
            basis,
            state.probe_id,
            state.active_probe_wants_stages,
            &state.active_probes,
        );
        if bytes.len() <= mtu {
            match send(bytes) {
                Ok(()) => {
                    state.retries_in_round = state.retries_in_round.saturating_add(1);
                    state.last_sent_at = Some(now);
                    state.backpressure_since = None;
                }
                Err(SendError::WouldBlock) => {
                    let since = *state.backpressure_since.get_or_insert(now);
                    if now.saturating_sub(since) >= DESYNC_RELIABLE_TIMEOUT_US {
                        finalize_bisect_report(peer, state, proven, out);
                        return;
                    }
                }
                Err(_) => {
                    finalize_bisect_report(peer, state, proven, out);
                    return;
                }
            }
        } else {
            finalize_bisect_report(peer, state, proven, out);
            return;
        }
    }
    peer.bisect = Some(state);
}

/// Flushes a single deferred responder reply on the active `basis` after transient `WouldBlock`.
pub(super) fn flush_pending_reply<I>(
    peer: &mut ArenaPeer<I>,
    basis: u64,
    mut send: impl FnMut(Vec<u8>) -> Result<(), SendError>,
) {
    let Some((reply_basis, bytes)) = peer.desync_responder.pending_reply.take() else {
        return;
    };
    if reply_basis != basis {
        return;
    }
    if let Err(SendError::WouldBlock) = send(bytes.clone()) {
        peer.desync_responder.pending_reply = Some((reply_basis, bytes));
    }
}
