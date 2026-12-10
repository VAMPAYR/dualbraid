//! Pure checked-integer dual-cadence multiplexing scheduler (`SPEC-Sec.4.2`, `DEC-008`, `CT-REQ-07`).
//!
//! Enforces fair `50/50` active contention, `100%` idle-slot absorption, proactive `20%` FEC
//! cushions, reactive `25%` NACK wake-up batches, and `3k`-threshold `1/8` stall-isolation backoff
//! using strictly checked integer arithmetic with zero floating-point types.

use crate::types::BraidId;

/// Compute exact integer proactive parity cushion `max(1, ceil(0.20 * k)) = max(1, (k + 4) / 5)`
/// (`SPEC-Sec.4.2` item 1).
#[must_use]
pub const fn proactive_parity(k: u16) -> u32 {
    let k32 = k as u32;
    let p = k32.div_ceil(5);
    if p < 1 { 1 } else { p }
}

/// Compute initial adaptive target chunk count `k + proactive_parity(k)` (`SPEC-Sec.4.2` item 1).
#[must_use]
pub const fn initial_adaptive_target(k: u16) -> u32 {
    (k as u32) + proactive_parity(k)
}

/// Compute exact integer reactive NACK wake-up batch `max(2, ceil(0.25 * k)) = max(2, (k + 3) / 4)`
/// (`SPEC-Sec.4.2` item 3).
#[must_use]
pub const fn reactive_batch(k: u16) -> u32 {
    let k32 = k as u32;
    let b = k32.div_ceil(4);
    if b < 2 { 2 } else { b }
}

/// Return `true` when a sending braid has emitted at least `3 * k` chunks in its active phase
/// (`SPEC-Sec.4.2` item 4).
#[must_use]
pub const fn is_stalled(is_sending: bool, chunks_sent_in_phase: u32, current_send_k: u16) -> bool {
    if !is_sending || current_send_k == 0 {
        return false;
    }
    let threshold = (current_send_k as u32).saturating_mul(3);
    chunks_sent_in_phase >= threshold
}

/// Deterministic `DualBraid` v1.1 slot selector (`SPEC-Sec.4.2` item 4).
///
/// Updates `adaptive_contention_tick` strictly when both `Braid-F` and `Braid-S` actively contend.
#[must_use]
pub fn select_braid(
    need_f: bool,
    need_s: bool,
    stalled_f: bool,
    stalled_s: bool,
    adaptive_contention_tick: &mut u64,
) -> BraidId {
    match (need_f, need_s) {
        (true, false) => BraidId::BraidF,
        (false, true) => BraidId::BraidS,
        (false, false) => BraidId::AckOnly,
        (true, true) => {
            let tick = *adaptive_contention_tick;
            *adaptive_contention_tick = tick.wrapping_add(1);
            if stalled_f && !stalled_s {
                if tick.is_multiple_of(8) {
                    BraidId::BraidF
                } else {
                    BraidId::BraidS
                }
            } else if stalled_s && !stalled_f {
                if tick.is_multiple_of(8) {
                    BraidId::BraidS
                } else {
                    BraidId::BraidF
                }
            } else if tick.is_multiple_of(2) {
                BraidId::BraidF
            } else {
                BraidId::BraidS
            }
        }
    }
}
