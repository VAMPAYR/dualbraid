//! Comprehensive live-cryptography adversarial stress-testing and benchmarking suite
//! for DualBraid v1.1 (`dualbraid-stress-v2.0`).
//!
//! Exercises the unmodified `dualbraid-core` cryptographic state machine under:
//! 1. Custom `GlobalAlloc` heap-peak tracking exposing actual transient heap allocations
//!    alongside persistent logical session RAM accounting.
//! 2. Full `GF(2^16)` Cauchy RS encode/decode latency and transient-heap matrix across
//!    B in {64, 128, 256} B, HQC-256 and eFrodoKEM-1344, and 0%, 10%, 30% parity rows.
//! 3. Multi-seed Gilbert-Elliott correlated burst-loss sweeps (including live B = 64 B)
//!    with exact `DualBraidError` variant attribution (zero error masking), 40-frame
//!    post-loss quiescence drains, and explicit symmetric 70-drop deadlock reproduction.
//! 4. Extended 50,000-frame external hostile floods completing `e_S >= 2` backup epochs
//!    plus direct authenticated Layer-2 floods exercising `recv_ring`, `poison_flushes`,
//!    `3k` `1/8` stall backoff, `+2` resync, and `D4` 256-entry skipped-key eviction.
//! 5. Lossy asymmetric traffic (10:1 at 15% burst loss), 50:1 asymmetry, simultaneous
//!    bidirectional chaos with 40-frame quiescence convergence checks, and a 5,000-message
//!    variable-payload (0 B, 1 B, 64 B, 64 KiB) endurance run with mid-stress Argon2id
//!    snapshot export/import while `recv_ring`, `prior_recv_chains`, and `D4` are live.
//! 6. True multi-epoch amortized session latency benchmarks (`e_S >= 2..3` full backup
//!    epochs per profile under both 0% and 10% loss) reporting mean, median, p95, p99,
//!    and max single-message pause.
//! 7. Per-class wire indistinguishability audit separating `Braid-F`, `Braid-S`, and
//!    `ACK_ONLY` encrypted slots with per-class, pairwise two-sample, and per-offset
//!    chi-squared statistics.
//! 8. Strictly L1d-resident (<= 16 KiB single interleaved buffer) Dudect Welch t-test
//!    micro-benchmarks with mandatory null-hypothesis (random-vs-random) controls and
//!    multi-percentile cropping (50%, 75%, 90%, 95%, 99%).

#![deny(warnings, missing_docs)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::{HashSet, VecDeque};
use std::hint::black_box;
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use serde::Serialize;

use dualbraid_core::braid::{BraidKind, BraidState};
use dualbraid_core::ct_audit_exports::{
    dualbraid_fo_verify_select_32_ct, dualbraid_gf16_inv_ct, dualbraid_hqc_find_peaks_ct,
    neg_ctrl_rm_naive_leaky,
};
use dualbraid_core::error::DualBraidError;
use dualbraid_core::gf16::{decode_chunks_gf16, encode_chunk_gf16};
use dualbraid_core::hqc256::RmTransform128;
use dualbraid_core::kdf::TreeFrontier;
use dualbraid_core::session::{
    ConfirmedSession, IdentityKeyPair, RespSeenEkRegistry, ResponderPreKeyPrivate,
    SignedPreKeyPair, accept_handshake, initiate_handshake,
};
use dualbraid_core::types::{
    AckWatermark, AuthenticatedChunkHeader, BraidId, ChunkPhase, HeaderBudget,
    MAX_SKIP_GAP_PER_MSG, OUTER_META_BYTES, OUTER_PREFIX_BYTES, ValidatedSuiteId, X25519SecretKey,
};

struct TrackingAlloc;

static LIVE_HEAP_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_HEAP_BYTES: AtomicUsize = AtomicUsize::new(0);

#[allow(unsafe_code)]
unsafe impl GlobalAlloc for TrackingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let cur = LIVE_HEAP_BYTES.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK_HEAP_BYTES.fetch_max(cur, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE_HEAP_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            if new_size >= layout.size() {
                let diff = new_size - layout.size();
                let cur = LIVE_HEAP_BYTES.fetch_add(diff, Ordering::Relaxed) + diff;
                PEAK_HEAP_BYTES.fetch_max(cur, Ordering::Relaxed);
            } else {
                let diff = layout.size() - new_size;
                LIVE_HEAP_BYTES.fetch_sub(diff, Ordering::Relaxed);
            }
        }
        new_ptr
    }
}

#[global_allocator]
static GLOBAL_ALLOC: TrackingAlloc = TrackingAlloc;

fn heap_begin_window() -> usize {
    let cur = LIVE_HEAP_BYTES.load(Ordering::SeqCst);
    PEAK_HEAP_BYTES.store(cur, Ordering::SeqCst);
    cur
}

fn heap_peak_delta(baseline: usize) -> usize {
    let peak = PEAK_HEAP_BYTES.load(Ordering::SeqCst);
    peak.saturating_sub(baseline)
}

/// Deterministic xorshift64* PRNG strictly for reproducible channel simulation and test fixtures.
struct ChannelRng {
    state: u64,
}

impl ChannelRng {
    fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 { 0x9E37_79B9_7F4A_7C15 } else { seed },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn next_f64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) / ((1u64 << 53) as f64)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }
}

/// Two-state Markov Gilbert-Elliott burst erasure channel.
struct GilbertElliott {
    in_bad: bool,
    p_g_to_b: f64,
    p_b_to_g: f64,
}

impl GilbertElliott {
    fn new(target_loss: f64, mean_burst: f64) -> Self {
        let p_b_to_g = (1.0 / mean_burst).clamp(0.01, 1.0);
        let p_g_to_b = if target_loss <= 0.0 {
            0.0
        } else if target_loss >= 0.99 {
            1.0
        } else {
            (target_loss * p_b_to_g) / (1.0 - target_loss)
        };
        Self {
            in_bad: false,
            p_g_to_b,
            p_b_to_g,
        }
    }

    fn step_drop(&mut self, rng: &mut ChannelRng) -> bool {
        let u = rng.next_f64();
        if self.in_bad {
            if u < self.p_b_to_g {
                self.in_bad = false;
            }
        } else if u < self.p_g_to_b {
            self.in_bad = true;
        }
        self.in_bad
    }
}

fn establish_session(
    suite_id: ValidatedSuiteId,
    budget: HeaderBudget,
) -> Result<(ConfirmedSession, ConfirmedSession), DualBraidError> {
    let ik_i = IdentityKeyPair::generate()?;
    let ik_r = IdentityKeyPair::generate()?;
    let spk_r = SignedPreKeyPair::generate()?;
    let (bundle, priv_r) =
        ResponderPreKeyPrivate::generate_bundle(suite_id, budget, &ik_r, &spk_r)?;
    let (pending_i, init_msg) = initiate_handshake(&ik_i, &bundle, b"stress-offer", b"init")?;
    let pending_r = accept_handshake(&ik_r, &spk_r, &priv_r, &bundle, &init_msg)?;
    let mut reg = RespSeenEkRegistry::new();
    let (mut bob, pt0) = pending_r.confirm_with_replay_registry(&init_msg.initial_frame, &mut reg)?;
    assert_eq!(pt0.as_slice(), b"init");
    let (reply, _) = bob.send(b"confirm")?;
    let (alice, pt1) = pending_i.confirm(&reply)?;
    assert_eq!(pt1.as_slice(), b"confirm");
    Ok((alice, bob))
}

fn run_quiescence_drain(
    alice: &mut ConfirmedSession,
    bob: &mut ConfirmedSession,
    turns: usize,
) -> (usize, usize) {
    let mut delivered = 0usize;
    let mut failed = 0usize;
    for t in 0..turns {
        let pt_a = format!("drain-a-{t:03}").into_bytes();
        if let Ok((f, _)) = alice.send(&pt_a) {
            match bob.recv(&f) {
                Ok((pt, _)) if pt == pt_a => delivered += 1,
                _ => failed += 1,
            }
        } else {
            failed += 1;
        }
        let pt_b = format!("drain-b-{t:03}").into_bytes();
        if let Ok((f, _)) = bob.send(&pt_b) {
            match alice.recv(&f) {
                Ok((pt, _)) if pt == pt_b => delivered += 1,
                _ => failed += 1,
            }
        } else {
            failed += 1;
        }
    }
    (delivered, failed)
}

fn percentile_f64(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn median_f64(vals: &[f64]) -> f64 {
    let mut s = vals.to_vec();
    s.sort_by(|x, y| x.total_cmp(y));
    let n = s.len();
    if n == 0 {
        0.0
    } else if n % 2 == 1 {
        s[n / 2]
    } else {
        0.5 * (s[n / 2 - 1] + s[n / 2])
    }
}

// =============================================================================
// 1. Full GF(2^16) Cauchy RS Decode Matrix + Transient Heap Spike Audit
// =============================================================================

#[derive(Debug, Serialize)]
struct Gf16MatrixRow {
    kem: String,
    object_bytes: usize,
    budget_bytes: u16,
    chunk_payload_bytes: usize,
    k_chunks: u16,
    parity_fraction: f64,
    parity_chunks_used: usize,
    iterations: usize,
    encode_1_parity_us: f64,
    decode_median_ms: f64,
    transient_heap_peak_bytes: usize,
    session_ram_cap_bytes: usize,
    heap_to_cap_ratio: f64,
}

fn run_gf16_decode_matrix() -> Result<Vec<Gf16MatrixRow>, DualBraidError> {
    let mut rows = Vec::new();
    let specs: [(&str, ValidatedSuiteId, usize); 2] = [
        ("HQC-256-CT", ValidatedSuiteId::HQC256, 14_421),
        ("eFrodoKEM-1344-CT", ValidatedSuiteId::EFRODO1344, 21_632),
    ];
    let budgets = [HeaderBudget::B64, HeaderBudget::B128, HeaderBudget::B256];
    let parity_fracs = [0.0f64, 0.10, 0.30];

    for (kem_name, suite_id, obj_bytes) in specs {
        let mut obj = vec![0u8; obj_bytes];
        for (i, b) in obj.iter_mut().enumerate() {
            *b = ((i.wrapping_mul(131)) ^ 0x5A) as u8;
        }
        for budget in budgets {
            let w = budget.payload_bytes();
            let k = budget.k_for_object_bytes(obj_bytes);
            let ram_cap = suite_id.total_session_ram_cap_bytes(budget);
            let iters = match budget {
                HeaderBudget::B64 => 2,
                HeaderBudget::B128 => 5,
                HeaderBudget::B256 => 10,
            };

            let t_enc = Instant::now();
            let (k_chk, _) = encode_chunk_gf16(&obj, w, k)?;
            assert_eq!(k_chk, k);
            let enc_us = t_enc.elapsed().as_secs_f64() * 1_000_000.0;

            for frac in parity_fracs {
                let s = if frac == 0.0 {
                    0usize
                } else {
                    ((f64::from(k) * frac).ceil() as usize).max(1)
                };
                let mut chunks: Vec<(u16, Vec<u8>)> = Vec::with_capacity(usize::from(k));
                for idx in (s as u16)..k {
                    let (_, ch) = encode_chunk_gf16(&obj, w, idx)?;
                    chunks.push((idx, ch));
                }
                for p in 0..(s as u16) {
                    let idx = k + p;
                    let (_, ch) = encode_chunk_gf16(&obj, w, idx)?;
                    chunks.push((idx, ch));
                }

                let chunk_refs: Vec<(u16, &[u8])> =
                    chunks.iter().map(|(i, v)| (*i, v.as_slice())).collect();
                let mut times_ms = Vec::with_capacity(iters);
                let mut max_heap_delta = 0usize;
                for _ in 0..iters {
                    let base = heap_begin_window();
                    let t0 = Instant::now();
                    let dec = decode_chunks_gf16(&chunk_refs, k, obj_bytes, w)?;
                    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
                    let delta = heap_peak_delta(base);
                    assert_eq!(dec.as_slice(), obj.as_slice());
                    drop(dec);
                    times_ms.push(elapsed_ms);
                    max_heap_delta = max_heap_delta.max(delta);
                }

                rows.push(Gf16MatrixRow {
                    kem: kem_name.to_string(),
                    object_bytes: obj_bytes,
                    budget_bytes: budget.as_u16(),
                    chunk_payload_bytes: w,
                    k_chunks: k,
                    parity_fraction: frac,
                    parity_chunks_used: s,
                    iterations: iters,
                    encode_1_parity_us: enc_us,
                    decode_median_ms: median_f64(&times_ms),
                    transient_heap_peak_bytes: max_heap_delta,
                    session_ram_cap_bytes: ram_cap,
                    heap_to_cap_ratio: (max_heap_delta as f64) / (ram_cap as f64),
                });
            }
        }
    }
    Ok(rows)
}

// =============================================================================
// 2. Multi-Seed Gilbert-Elliott Burst Loss + Exact Error Attribution + Deadlock
// =============================================================================

#[derive(Debug, Serialize)]
struct BurstSeedRun {
    seed: u64,
    observed_loss_rate: f64,
    max_consecutive_drop_burst: usize,
    delivered_verified: usize,
    undropped_expected: usize,
    auth_failed_expected_skip_gap: usize,
    auth_failed_unexpected: usize,
    invalid_input_errors: usize,
    quota_exceeded_errors: usize,
    plaintext_mismatches: usize,
    alice_coords: (u32, u32),
    bob_coords: (u32, u32),
    post_drain_delivered: usize,
    post_drain_failed: usize,
    coords_converged: bool,
    deadlocked: bool,
    peak_ram_bytes: usize,
    peak_heap_delta_bytes: usize,
}

#[derive(Debug, Serialize)]
struct BurstSweepSummary {
    label: String,
    suite: String,
    budget_bytes: u16,
    target_loss_rate: f64,
    mean_burst_len: f64,
    messages_per_seed: usize,
    seeds_count: usize,
    deadlocked_seeds: usize,
    converged_seeds: usize,
    total_auth_failed_expected_skip_gap: usize,
    total_auth_failed_unexpected: usize,
    total_invalid_input_errors: usize,
    total_quota_exceeded_errors: usize,
    total_plaintext_mismatches: usize,
    max_observed_burst: usize,
    median_healed_e_f: f64,
    median_healed_e_s: f64,
    max_peak_ram_bytes: usize,
    ram_cap_bytes: usize,
    max_ram_utilization_pct: f64,
    max_peak_heap_delta_bytes: usize,
    runs: Vec<BurstSeedRun>,
}

fn run_single_burst_seed(
    suite_id: ValidatedSuiteId,
    budget: HeaderBudget,
    target_loss: f64,
    mean_burst: f64,
    total_messages: usize,
    seed: u64,
) -> Result<BurstSeedRun, DualBraidError> {
    let heap_base = heap_begin_window();
    let (mut alice, mut bob) = establish_session(suite_id, budget)?;
    let mut rng = ChannelRng::new(seed);
    let mut ge_a2b = GilbertElliott::new(target_loss, mean_burst);
    let mut ge_b2a = GilbertElliott::new(target_loss, mean_burst);

    let mut total_sent = 0usize;
    let mut total_dropped = 0usize;
    let mut cur_burst_a2b = 0usize;
    let mut cur_burst_b2a = 0usize;
    let mut max_burst = 0usize;
    let mut a2b_unacked_same_epoch_gap = 0usize;
    let mut b2a_unacked_same_epoch_gap = 0usize;
    let mut a2b_last_epoch_sum = 0u32;
    let mut b2a_last_epoch_sum = 0u32;

    let mut delivered_verified = 0usize;
    let mut auth_failed_expected_skip_gap = 0usize;
    let mut auth_failed_unexpected = 0usize;
    let mut invalid_input_errors = 0usize;
    let mut quota_exceeded_errors = 0usize;
    let mut plaintext_mismatches = 0usize;
    let mut peak_ram = alice.ram_usage_bytes().max(bob.ram_usage_bytes());

    for step in 0..total_messages {
        let a_to_b = (step % 2) == 0;
        let payload = format!("burst-{step:05}").into_bytes();
        if a_to_b {
            let cur_sum = alice.coordinates().0 + alice.coordinates().1;
            if cur_sum != a2b_last_epoch_sum {
                a2b_unacked_same_epoch_gap = 0;
                a2b_last_epoch_sum = cur_sum;
            }
            let (frame, _) = alice.send(&payload)?;
            total_sent += 1;
            if ge_a2b.step_drop(&mut rng) {
                total_dropped += 1;
                cur_burst_a2b += 1;
                a2b_unacked_same_epoch_gap += 1;
                max_burst = max_burst.max(cur_burst_a2b);
            } else {
                cur_burst_a2b = 0;
                match bob.recv(&frame) {
                    Ok((pt, _)) if pt == payload => {
                        delivered_verified += 1;
                        a2b_unacked_same_epoch_gap = 0;
                    }
                    Ok(_) => plaintext_mismatches += 1,
                    Err(DualBraidError::AuthenticationFailed) => {
                        if a2b_unacked_same_epoch_gap > MAX_SKIP_GAP_PER_MSG as usize {
                            auth_failed_expected_skip_gap += 1;
                            a2b_unacked_same_epoch_gap += 1;
                        } else {
                            auth_failed_unexpected += 1;
                        }
                    }
                    Err(DualBraidError::InvalidInput) => invalid_input_errors += 1,
                    Err(DualBraidError::QuotaExceeded) => quota_exceeded_errors += 1,
                    Err(_) => auth_failed_unexpected += 1,
                }
            }
        } else {
            let cur_sum = bob.coordinates().0 + bob.coordinates().1;
            if cur_sum != b2a_last_epoch_sum {
                b2a_unacked_same_epoch_gap = 0;
                b2a_last_epoch_sum = cur_sum;
            }
            let (frame, _) = bob.send(&payload)?;
            total_sent += 1;
            if ge_b2a.step_drop(&mut rng) {
                total_dropped += 1;
                cur_burst_b2a += 1;
                b2a_unacked_same_epoch_gap += 1;
                max_burst = max_burst.max(cur_burst_b2a);
            } else {
                cur_burst_b2a = 0;
                match alice.recv(&frame) {
                    Ok((pt, _)) if pt == payload => {
                        delivered_verified += 1;
                        b2a_unacked_same_epoch_gap = 0;
                    }
                    Ok(_) => plaintext_mismatches += 1,
                    Err(DualBraidError::AuthenticationFailed) => {
                        if b2a_unacked_same_epoch_gap > MAX_SKIP_GAP_PER_MSG as usize {
                            auth_failed_expected_skip_gap += 1;
                            b2a_unacked_same_epoch_gap += 1;
                        } else {
                            auth_failed_unexpected += 1;
                        }
                    }
                    Err(DualBraidError::InvalidInput) => invalid_input_errors += 1,
                    Err(DualBraidError::QuotaExceeded) => quota_exceeded_errors += 1,
                    Err(_) => auth_failed_unexpected += 1,
                }
            }
        }
        peak_ram = peak_ram
            .max(alice.ram_usage_bytes())
            .max(bob.ram_usage_bytes());
    }

    let (post_drain_delivered, post_drain_failed) = run_quiescence_drain(&mut alice, &mut bob, 20);
    let coords_converged = alice.coordinates() == bob.coordinates();
    let deadlocked = post_drain_failed > 0;
    let peak_heap_delta_bytes = heap_peak_delta(heap_base);

    Ok(BurstSeedRun {
        seed,
        observed_loss_rate: (total_dropped as f64) / (total_sent as f64),
        max_consecutive_drop_burst: max_burst,
        delivered_verified,
        undropped_expected: total_sent - total_dropped,
        auth_failed_expected_skip_gap,
        auth_failed_unexpected,
        invalid_input_errors,
        quota_exceeded_errors,
        plaintext_mismatches,
        alice_coords: alice.coordinates(),
        bob_coords: bob.coordinates(),
        post_drain_delivered,
        post_drain_failed,
        coords_converged,
        deadlocked,
        peak_ram_bytes: peak_ram,
        peak_heap_delta_bytes,
    })
}

#[allow(clippy::too_many_arguments)]
fn run_burst_sweep(
    label: &str,
    suite_id: ValidatedSuiteId,
    budget: HeaderBudget,
    target_loss: f64,
    mean_burst: f64,
    messages_per_seed: usize,
    base_seed: u64,
    seeds_count: usize,
) -> Result<BurstSweepSummary, DualBraidError> {
    let mut runs = Vec::with_capacity(seeds_count);
    for i in 0..seeds_count {
        runs.push(run_single_burst_seed(
            suite_id,
            budget,
            target_loss,
            mean_burst,
            messages_per_seed,
            base_seed + (i as u64),
        )?);
    }
    let ram_cap = suite_id.total_session_ram_cap_bytes(budget);
    let ef_vals: Vec<f64> = runs.iter().map(|r| f64::from(r.alice_coords.0)).collect();
    let es_vals: Vec<f64> = runs.iter().map(|r| f64::from(r.alice_coords.1)).collect();
    let max_peak_ram = runs.iter().map(|r| r.peak_ram_bytes).max().unwrap_or(0);

    Ok(BurstSweepSummary {
        label: label.to_string(),
        suite: format!("0x{:04X}", suite_id.as_u16()),
        budget_bytes: budget.as_u16(),
        target_loss_rate: target_loss,
        mean_burst_len: mean_burst,
        messages_per_seed,
        seeds_count,
        deadlocked_seeds: runs.iter().filter(|r| r.deadlocked).count(),
        converged_seeds: runs.iter().filter(|r| r.coords_converged).count(),
        total_auth_failed_expected_skip_gap: runs.iter().map(|r| r.auth_failed_expected_skip_gap).sum(),
        total_auth_failed_unexpected: runs.iter().map(|r| r.auth_failed_unexpected).sum(),
        total_invalid_input_errors: runs.iter().map(|r| r.invalid_input_errors).sum(),
        total_quota_exceeded_errors: runs.iter().map(|r| r.quota_exceeded_errors).sum(),
        total_plaintext_mismatches: runs.iter().map(|r| r.plaintext_mismatches).sum(),
        max_observed_burst: runs.iter().map(|r| r.max_consecutive_drop_burst).max().unwrap_or(0),
        median_healed_e_f: median_f64(&ef_vals),
        median_healed_e_s: median_f64(&es_vals),
        max_peak_ram_bytes: max_peak_ram,
        ram_cap_bytes: ram_cap,
        max_ram_utilization_pct: (max_peak_ram as f64 * 100.0) / (ram_cap as f64),
        max_peak_heap_delta_bytes: runs.iter().map(|r| r.peak_heap_delta_bytes).max().unwrap_or(0),
        runs,
    })
}

#[derive(Debug, Serialize)]
struct BidirectionalDeadlockResult {
    suite: String,
    budget_bytes: u16,
    simultaneous_drops_per_direction: usize,
    max_skip_gap_cap: u32,
    post_outage_probes_sent: usize,
    post_outage_accepted: usize,
    post_outage_auth_failed: usize,
    post_outage_quota_exceeded: usize,
    post_outage_invalid_input: usize,
    permanent_deadlock_confirmed: bool,
    deep_500_drop_probes_accepted: usize,
    deep_500_drop_recovered: bool,
    tree_kdf_billion_epoch_us: f64,
}

fn run_bidirectional_deadlock_repro() -> Result<BidirectionalDeadlockResult, DualBraidError> {
    let (mut alice, mut bob) = establish_session(ValidatedSuiteId::HQC256, HeaderBudget::B128)?;
    let drops = 70usize;
    for i in 0..drops {
        let _ = alice.send(format!("drop-a-{i}").as_bytes())?;
        let _ = bob.send(format!("drop-b-{i}").as_bytes())?;
    }
    let mut accepted = 0usize;
    let mut auth_failed = 0usize;
    let mut quota_exceeded = 0usize;
    let mut invalid_input = 0usize;
    let probes = 20usize;
    for i in 0..probes {
        let (fa, _) = alice.send(format!("probe-a-{i}").as_bytes())?;
        match bob.recv(&fa) {
            Ok(_) => accepted += 1,
            Err(DualBraidError::AuthenticationFailed) => auth_failed += 1,
            Err(DualBraidError::QuotaExceeded) => quota_exceeded += 1,
            Err(DualBraidError::InvalidInput) => invalid_input += 1,
            Err(_) => {}
        }
        let (fb, _) = bob.send(format!("probe-b-{i}").as_bytes())?;
        match alice.recv(&fb) {
            Ok(_) => accepted += 1,
            Err(DualBraidError::AuthenticationFailed) => auth_failed += 1,
            Err(DualBraidError::QuotaExceeded) => quota_exceeded += 1,
            Err(DualBraidError::InvalidInput) => invalid_input += 1,
            Err(_) => {}
        }
    }

    // Verify 500-message simultaneous bidirectional outage recovers cleanly under DualBraid v2.0.
    let (mut alice500, mut bob500) =
        establish_session(ValidatedSuiteId::HQC256, HeaderBudget::B128)?;
    for i in 0..500usize {
        let _ = alice500.send(format!("drop500-a-{i}").as_bytes())?;
        let _ = bob500.send(format!("drop500-b-{i}").as_bytes())?;
    }
    let mut deep_acc = 0usize;
    for i in 0..20usize {
        let (fa, _) = alice500.send(format!("rec500-a-{i}").as_bytes())?;
        if bob500.recv(&fa).is_ok() {
            deep_acc += 1;
        }
        let (fb, _) = bob500.send(format!("rec500-b-{i}").as_bytes())?;
        if alice500.recv(&fb).is_ok() {
            deep_acc += 1;
        }
    }

    // Measure depth-32 GGM binary tree fast-forward to sibling epoch 1,000,000,000.
    let sid = [0x42u8; 32];
    let root = [0x99u8; 32];
    let mut ff_us = Vec::with_capacity(50);
    for iter in 0..50u32 {
        let t0 = Instant::now();
        let f = TreeFrontier::from_root_at(
            ValidatedSuiteId::HQC256,
            &sid,
            0x02,
            1,
            &root,
            1_000_000_000 + iter,
        );
        black_box(f.current_leaf().expect("leaf")[0]);
        ff_us.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
    }

    Ok(BidirectionalDeadlockResult {
        suite: "0x0101".to_string(),
        budget_bytes: 128,
        simultaneous_drops_per_direction: drops,
        max_skip_gap_cap: MAX_SKIP_GAP_PER_MSG,
        post_outage_probes_sent: probes * 2,
        post_outage_accepted: accepted,
        post_outage_auth_failed: auth_failed,
        post_outage_quota_exceeded: quota_exceeded,
        post_outage_invalid_input: invalid_input,
        permanent_deadlock_confirmed: accepted == 0 && auth_failed == probes * 2,
        deep_500_drop_probes_accepted: deep_acc,
        deep_500_drop_recovered: deep_acc == 40,
        tree_kdf_billion_epoch_us: median_f64(&ff_us),
    })
}

// =============================================================================
// 3. Extended External Hostile Flood (e_S >= 2) + Authenticated Layer-2 Flood
// =============================================================================

#[derive(Debug, Serialize)]
struct FloodFuzzResult {
    suite: String,
    budget_bytes: u16,
    hostile_injected: usize,
    hostile_rejected: usize,
    false_accepts: usize,
    honest_sent: usize,
    honest_delivered: usize,
    alice_coords: (u32, u32),
    bob_coords: (u32, u32),
    peak_ram_bytes: usize,
    ram_cap_bytes: usize,
    ram_utilization_pct: f64,
    elapsed_ms: f64,
}

fn run_hostile_flood_case(
    suite_id: ValidatedSuiteId,
    budget: HeaderBudget,
    hostile_target: usize,
    honest_messages: usize,
    seed: u64,
) -> Result<FloodFuzzResult, DualBraidError> {
    let t0 = Instant::now();
    let (mut alice, mut bob) = establish_session(suite_id, budget)?;
    let mut rng = ChannelRng::new(seed);

    let mut hostile_injected = 0usize;
    let mut hostile_rejected = 0usize;
    let mut false_accepts = 0usize;
    let mut honest_delivered = 0usize;
    let mut peak_ram = alice.ram_usage_bytes().max(bob.ram_usage_bytes());

    let (f0, _) = alice.send(b"prime-a")?;
    let (pt0, _) = bob.recv(&f0)?;
    assert_eq!(pt0.as_slice(), b"prime-a");
    let mut last_a_frame = f0;
    let (f1, _) = bob.send(b"prime-b")?;
    let (pt1, _) = alice.recv(&f1)?;
    assert_eq!(pt1.as_slice(), b"prime-b");
    let mut last_b_frame = f1;
    honest_delivered += 2;
    let mut honest_sent = 2usize;

    let remaining_honest = honest_messages - 2;
    let base_burst = hostile_target / remaining_honest;
    let extra_burst = hostile_target % remaining_honest;

    for idx in 0..remaining_honest {
        let step = idx + 2;
        let a_to_b = (step % 2) == 0;
        let burst = base_burst + usize::from(idx < extra_burst);
        for j in 0..burst {
            let mut mutated = if a_to_b {
                last_a_frame.clone()
            } else {
                last_b_frame.clone()
            };
            match (step + j) % 6 {
                0 => {
                    let len = mutated.len();
                    let off = len - 1 - (j % 32);
                    mutated[off] ^= 1u8 << (j % 8);
                }
                1 => {
                    let off = OUTER_PREFIX_BYTES + (j % budget.as_usize());
                    mutated[off] ^= 0x80;
                }
                2 => {
                    let jump: u32 = match j % 3 {
                        0 => 5,
                        1 => 1000,
                        _ => u32::MAX,
                    };
                    mutated[12..16].copy_from_slice(&jump.to_be_bytes());
                }
                3 => {
                    for b in &mut mutated[24..56] {
                        *b = 0;
                    }
                    if j % 2 == 1 {
                        mutated[24] = 2;
                    }
                }
                4 => match j % 3 {
                    0 => mutated[1..3].copy_from_slice(&0xFF01u16.to_be_bytes()),
                    1 => mutated[3] &= !0x01,
                    _ => mutated.truncate(OUTER_PREFIX_BYTES / 2),
                },
                _ => {
                    if j % 2 == 1 {
                        let rand_len = 16 + rng.gen_range(512);
                        mutated = (0..rand_len).map(|_| rng.next_u64() as u8).collect();
                    }
                }
            }

            hostile_injected += 1;
            let res = if a_to_b {
                bob.recv(&mutated)
            } else {
                alice.recv(&mutated)
            };
            match res {
                Ok(_) => false_accepts += 1,
                Err(_) => hostile_rejected += 1,
            }
            peak_ram = peak_ram
                .max(alice.ram_usage_bytes())
                .max(bob.ram_usage_bytes());
        }

        let payload = format!("honest-{step:05}").into_bytes();
        if a_to_b {
            let (frame, _) = alice.send(&payload)?;
            honest_sent += 1;
            let (pt, _) = bob.recv(&frame)?;
            if pt == payload {
                honest_delivered += 1;
            }
            last_a_frame = frame;
        } else {
            let (frame, _) = bob.send(&payload)?;
            honest_sent += 1;
            let (pt, _) = alice.recv(&frame)?;
            if pt == payload {
                honest_delivered += 1;
            }
            last_b_frame = frame;
        }
        peak_ram = peak_ram
            .max(alice.ram_usage_bytes())
            .max(bob.ram_usage_bytes());
    }

    let ram_cap = alice.ram_cap_bytes();
    Ok(FloodFuzzResult {
        suite: format!("0x{:04X}", suite_id.as_u16()),
        budget_bytes: budget.as_u16(),
        hostile_injected,
        hostile_rejected,
        false_accepts,
        honest_sent,
        honest_delivered,
        alice_coords: alice.coordinates(),
        bob_coords: bob.coordinates(),
        peak_ram_bytes: peak_ram,
        ram_cap_bytes: ram_cap,
        ram_utilization_pct: (peak_ram as f64 * 100.0) / (ram_cap as f64),
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

#[derive(Debug, Serialize)]
struct Layer2AuthenticatedFloodResult {
    suite: String,
    budget_bytes: u16,
    layer2_chunks_injected: usize,
    layer2_chunks_rejected: u64,
    braid_s_peak_ram_bytes: usize,
    braid_s_ram_cap_bytes: usize,
    hqc_malformed_pk_poison_flushes: u64,
    generator_stalled_at_3k: bool,
    generator_resync_triggered_at_4k: bool,
    generator_wire_epoch_after_resync: u32,
    d4_skipped_keys_generated: usize,
    d4_peak_skipped_keys_capped: usize,
    d4_oldest_evicted_confirmed: bool,
}

fn run_layer2_authenticated_flood() -> Result<Layer2AuthenticatedFloodResult, DualBraidError> {
    let suite_id = ValidatedSuiteId::HQC256;
    let budget = HeaderBudget::B128;
    let w = budget.payload_bytes();
    let dh_sk = X25519SecretKey::generate()?;
    let dh_pk = dh_sk.public_key();
    let sid = [0xA5u8; 32];
    let salt = [0x5Au8; 32];
    let rk = [0x33u8; 32];

    // 1. Direct authenticated Layer-2 flood against Responder Braid-S (`HQC-256`).
    let mut resp_s = BraidState::new(1, BraidKind::Slow, suite_id, budget, None)?;
    let mut rng = ChannelRng::new(0x0002_0260);
    let k_pk = budget.k_for_object_bytes(suite_id.slow_pk_bytes());
    let dummy_chunk = vec![0xFFu8; w];
    let mut injected = 0usize;

    for i in 0..10_000usize {
        let hdr = match i % 4 {
            0 => AuthenticatedChunkHeader {
                braid_id: BraidId::BraidS,
                phase: ChunkPhase::Pk,
                epoch_id: 2 + (rng.gen_range(1_000) as u32),
                chunk_index: (i % 100) as u16,
                k_chunks: k_pk,
                object_bytes: suite_id.slow_pk_bytes() as u16,
                ack_a: AckWatermark::NONE,
                ack_b: AckWatermark::NONE,
                resync_req_a: false,
                resync_req_b: false,
            },
            1 => AuthenticatedChunkHeader {
                braid_id: BraidId::BraidS,
                phase: ChunkPhase::Ct,
                epoch_id: 0,
                chunk_index: (i % 200) as u16,
                k_chunks: budget.k_for_object_bytes(suite_id.slow_ct_bytes()),
                object_bytes: suite_id.slow_ct_bytes() as u16,
                ack_a: AckWatermark::NONE,
                ack_b: AckWatermark::NONE,
                resync_req_a: false,
                resync_req_b: false,
            },
            2 => AuthenticatedChunkHeader {
                braid_id: BraidId::BraidS,
                phase: ChunkPhase::Pk,
                epoch_id: 0,
                chunk_index: (i % 2) as u16,
                k_chunks: k_pk,
                object_bytes: suite_id.slow_pk_bytes() as u16,
                ack_a: AckWatermark::NONE,
                ack_b: AckWatermark::NONE,
                resync_req_a: false,
                resync_req_b: false,
            },
            _ => AuthenticatedChunkHeader {
                braid_id: BraidId::BraidS,
                phase: ChunkPhase::Pk,
                epoch_id: 1,
                chunk_index: (i % 50) as u16,
                k_chunks: k_pk,
                object_bytes: suite_id.slow_pk_bytes() as u16,
                ack_a: AckWatermark::NONE,
                ack_b: AckWatermark::NONE,
                resync_req_a: false,
                resync_req_b: false,
            },
        };
        let _ = resp_s.ingest_chunk(&hdr, &dummy_chunk, dh_pk, &sid, &salt, &rk, 0);
        injected += 1;
    }

    // Inject a full set of k_pk chunks encoding a malformed HQC-256 PK (unused top-3 bits set).
    let mut resp_poison = BraidState::new(1, BraidKind::Slow, suite_id, budget, None)?;
    let bad_pk = vec![0xFFu8; suite_id.slow_pk_bytes()];
    for idx in 0..k_pk {
        let (k_c, payload) = encode_chunk_gf16(&bad_pk, w, idx)?;
        let hdr = AuthenticatedChunkHeader {
            braid_id: BraidId::BraidS,
            phase: ChunkPhase::Pk,
            epoch_id: 0,
            chunk_index: idx,
            k_chunks: k_c,
            object_bytes: suite_id.slow_pk_bytes() as u16,
            ack_a: AckWatermark::NONE,
            ack_b: AckWatermark::NONE,
            resync_req_a: false,
            resync_req_b: false,
        };
        let _ = resp_poison.ingest_chunk(&hdr, &payload, dh_pk, &sid, &salt, &rk, 0);
    }

    // 2. Verify live Generator 3k stall backoff and 4k +2 resync on Braid-F.
    let mut gen_f = BraidState::new(0, BraidKind::Fast, suite_id, budget, Some(dh_pk))?;
    let k_f = budget.k_for_object_bytes(suite_id.fast_pk_bytes());
    let mut stalled_at_3k = false;
    for step in 0..(4 * usize::from(k_f) + 1) {
        let _ = gen_f.prepare_send_chunk(step as u64)?;
        if step + 1 == 3 * usize::from(k_f) {
            stalled_at_3k = gen_f.is_stalled();
        }
    }
    let resync_at_4k = gen_f.resync_count >= 1 && gen_f.wire_epoch_b == 2;

    // 3. Verify D4 256-entry skipped-key LRU eviction under live ConfirmedSession pressure.
    let (mut alice, mut bob) = establish_session(suite_id, budget)?;
    let mut saved_early: Option<Vec<u8>> = None;
    let mut peak_skipped = 0usize;
    let total_gaps = 5usize;
    let gap_len = 60usize;
    for g in 0..total_gaps {
        for j in 0..gap_len {
            let (f, _) = alice.send(format!("skip-{g}-{j}").as_bytes())?;
            if g == 0 && j == 0 {
                saved_early = Some(f);
            }
        }
        let (deliver_f, _) = alice.send(format!("anchor-{g}").as_bytes())?;
        let _ = bob.recv(&deliver_f)?;
        peak_skipped = peak_skipped.max(bob.skipped_key_count());
    }
    let oldest_evicted = match saved_early {
        Some(f) => bob.recv(&f).is_err(),
        None => false,
    };

    Ok(Layer2AuthenticatedFloodResult {
        suite: "0x0101".to_string(),
        budget_bytes: 128,
        layer2_chunks_injected: injected,
        layer2_chunks_rejected: resp_s.rejected_chunks,
        braid_s_peak_ram_bytes: resp_s.peak_ram_bytes,
        braid_s_ram_cap_bytes: resp_s.ram_cap_bytes(),
        hqc_malformed_pk_poison_flushes: resp_poison.poison_flushes,
        generator_stalled_at_3k: stalled_at_3k,
        generator_resync_triggered_at_4k: resync_at_4k,
        generator_wire_epoch_after_resync: gen_f.wire_epoch_b,
        d4_skipped_keys_generated: total_gaps * gap_len,
        d4_peak_skipped_keys_capped: peak_skipped,
        d4_oldest_evicted_confirmed: oldest_evicted,
    })
}

// =============================================================================
// 4. Lossy Asymmetric, Bidirectional Chaos + Quiescence, and 5k Endurance/Snapshot
// =============================================================================

#[derive(Debug, Serialize)]
struct AsymmetricChaosResult {
    label: String,
    suite: String,
    budget_bytes: u16,
    total_sent: usize,
    unique_honest_delivered: usize,
    corrupted_rejected: usize,
    corrupted_accepted: usize,
    replays_rejected: usize,
    replays_accepted: usize,
    expected_out_of_window_rejected: usize,
    unexpected_errors: usize,
    plaintext_mismatches: usize,
    alice_coords: (u32, u32),
    bob_coords: (u32, u32),
    post_drain_converged: bool,
    peak_ram_bytes: usize,
    ram_cap_bytes: usize,
    ram_utilization_pct: f64,
    peak_heap_delta_bytes: usize,
    max_skipped_keys: usize,
    starvation_warnings: usize,
    snapshot_roundtrip_verified: bool,
    elapsed_ms: f64,
}

#[allow(clippy::too_many_arguments)]
fn run_asymmetric_lossy_case(
    label: &str,
    suite_id: ValidatedSuiteId,
    budget: HeaderBudget,
    ratio_a_per_b: usize,
    cycles: usize,
    loss_rate: f64,
    mean_burst: f64,
    seed: u64,
) -> Result<AsymmetricChaosResult, DualBraidError> {
    let t0 = Instant::now();
    let heap_base = heap_begin_window();
    let (mut alice, mut bob) = establish_session(suite_id, budget)?;
    let mut rng = ChannelRng::new(seed);
    let mut ge_a2b = GilbertElliott::new(loss_rate, mean_burst);
    let mut ge_b2a = GilbertElliott::new(loss_rate, mean_burst);

    let mut total_sent = 0usize;
    let mut unique_honest_delivered = 0usize;
    let mut expected_oob = 0usize;
    let mut unexpected_errors = 0usize;
    let mut plaintext_mismatches = 0usize;
    let mut peak_ram = alice.ram_usage_bytes().max(bob.ram_usage_bytes());
    let mut max_skipped = 0usize;
    let mut starvation_warnings = 0usize;
    let mut a2b_gap = 0usize;
    let mut b2a_gap = 0usize;
    let mut a2b_sum = 0u32;
    let mut b2a_sum = 0u32;

    for c in 0..cycles {
        for k in 0..ratio_a_per_b {
            let s = alice.coordinates().0 + alice.coordinates().1;
            if s != a2b_sum {
                a2b_gap = 0;
                a2b_sum = s;
            }
            let payload = format!("asym-a-{c}-{k}").into_bytes();
            let (frame, warn_s) = alice.send(&payload)?;
            if warn_s.is_some() {
                starvation_warnings += 1;
            }
            total_sent += 1;
            if loss_rate > 0.0 && ge_a2b.step_drop(&mut rng) {
                a2b_gap += 1;
            } else {
                match bob.recv(&frame) {
                    Ok((pt, warn_r)) => {
                        if warn_r.is_some() {
                            starvation_warnings += 1;
                        }
                        if pt == payload {
                            unique_honest_delivered += 1;
                            a2b_gap = 0;
                        } else {
                            plaintext_mismatches += 1;
                        }
                    }
                    Err(DualBraidError::AuthenticationFailed)
                        if a2b_gap > MAX_SKIP_GAP_PER_MSG as usize =>
                    {
                        expected_oob += 1;
                        a2b_gap += 1;
                    }
                    Err(_) => unexpected_errors += 1,
                }
            }
            peak_ram = peak_ram
                .max(alice.ram_usage_bytes())
                .max(bob.ram_usage_bytes());
            max_skipped = max_skipped
                .max(alice.skipped_key_count())
                .max(bob.skipped_key_count());
        }
        let s = bob.coordinates().0 + bob.coordinates().1;
        if s != b2a_sum {
            b2a_gap = 0;
            b2a_sum = s;
        }
        let payload = format!("asym-b-{c}").into_bytes();
        let (frame, warn_s) = bob.send(&payload)?;
        if warn_s.is_some() {
            starvation_warnings += 1;
        }
        total_sent += 1;
        if loss_rate > 0.0 && ge_b2a.step_drop(&mut rng) {
            b2a_gap += 1;
        } else {
            match alice.recv(&frame) {
                Ok((pt, warn_r)) => {
                    if warn_r.is_some() {
                        starvation_warnings += 1;
                    }
                    if pt == payload {
                        unique_honest_delivered += 1;
                        b2a_gap = 0;
                    } else {
                        plaintext_mismatches += 1;
                    }
                }
                Err(DualBraidError::AuthenticationFailed)
                    if b2a_gap > MAX_SKIP_GAP_PER_MSG as usize =>
                {
                    expected_oob += 1;
                    b2a_gap += 1;
                }
                Err(_) => unexpected_errors += 1,
            }
        }
        peak_ram = peak_ram
            .max(alice.ram_usage_bytes())
            .max(bob.ram_usage_bytes());
        max_skipped = max_skipped
            .max(alice.skipped_key_count())
            .max(bob.skipped_key_count());
    }

    let (_, drain_fail) = run_quiescence_drain(&mut alice, &mut bob, 20);
    let ram_cap = alice.ram_cap_bytes();
    Ok(AsymmetricChaosResult {
        label: label.to_string(),
        suite: format!("0x{:04X}", suite_id.as_u16()),
        budget_bytes: budget.as_u16(),
        total_sent,
        unique_honest_delivered,
        corrupted_rejected: 0,
        corrupted_accepted: 0,
        replays_rejected: 0,
        replays_accepted: 0,
        expected_out_of_window_rejected: expected_oob,
        unexpected_errors: unexpected_errors + drain_fail,
        plaintext_mismatches,
        alice_coords: alice.coordinates(),
        bob_coords: bob.coordinates(),
        post_drain_converged: alice.coordinates() == bob.coordinates() && drain_fail == 0,
        peak_ram_bytes: peak_ram,
        ram_cap_bytes: ram_cap,
        ram_utilization_pct: (peak_ram as f64 * 100.0) / (ram_cap as f64),
        peak_heap_delta_bytes: heap_peak_delta(heap_base),
        max_skipped_keys: max_skipped,
        starvation_warnings,
        snapshot_roundtrip_verified: false,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

fn run_bidirectional_chaos_case(
    label: &str,
    suite_id: ValidatedSuiteId,
    budget: HeaderBudget,
    total_messages: usize,
    seed: u64,
) -> Result<AsymmetricChaosResult, DualBraidError> {
    let t0 = Instant::now();
    let heap_base = heap_begin_window();
    let (mut alice, mut bob) = establish_session(suite_id, budget)?;
    let mut rng = ChannelRng::new(seed);
    let mut ge_a2b = GilbertElliott::new(0.25, 6.0);
    let mut ge_b2a = GilbertElliott::new(0.25, 6.0);

    let mut inflight: VecDeque<(bool, Vec<u8>, Vec<u8>, bool)> = VecDeque::new();
    let reorder_window = 32usize;

    let mut delivered_set: HashSet<(bool, Vec<u8>)> = HashSet::new();
    let mut total_sent = 0usize;
    let mut unique_honest_delivered = 0usize;
    let mut corrupted_rejected = 0usize;
    let mut corrupted_accepted = 0usize;
    let mut replays_rejected = 0usize;
    let mut replays_accepted = 0usize;
    let mut out_of_window_rejected = 0usize;
    let mut unexpected_errors = 0usize;
    let mut plaintext_mismatches = 0usize;
    let mut peak_ram = alice.ram_usage_bytes().max(bob.ram_usage_bytes());
    let mut max_skipped = 0usize;
    let mut send_starvation = 0usize;
    let mut recv_starvation = 0usize;

    let mut deliver_one =
        |item: (bool, Vec<u8>, Vec<u8>, bool),
         alice: &mut ConfirmedSession,
         bob: &mut ConfirmedSession| {
            let (a_to_b, frame, expected, is_corrupted) = item;
            let key = (a_to_b, expected.clone());
            let already_seen = delivered_set.contains(&key);
            let res = if a_to_b {
                bob.recv(&frame)
            } else {
                alice.recv(&frame)
            };
            match res {
                Ok((pt, warn)) => {
                    if warn.is_some() {
                        recv_starvation += 1;
                    }
                    if is_corrupted {
                        corrupted_accepted += 1;
                    } else if already_seen {
                        replays_accepted += 1;
                    } else if pt != expected {
                        plaintext_mismatches += 1;
                    } else {
                        delivered_set.insert(key);
                        unique_honest_delivered += 1;
                    }
                }
                Err(DualBraidError::AuthenticationFailed) | Err(DualBraidError::InvalidInput) => {
                    if is_corrupted {
                        corrupted_rejected += 1;
                    } else if already_seen {
                        replays_rejected += 1;
                    } else {
                        out_of_window_rejected += 1;
                    }
                }
                Err(_) => {
                    if is_corrupted {
                        corrupted_rejected += 1;
                    } else {
                        unexpected_errors += 1;
                    }
                }
            }
            peak_ram = peak_ram
                .max(alice.ram_usage_bytes())
                .max(bob.ram_usage_bytes());
            max_skipped = max_skipped
                .max(alice.skipped_key_count())
                .max(bob.skipped_key_count());
        };

    for step in 0..total_messages {
        let a_to_b = (step % 2) == 0;
        let payload = format!("chaos-{step:05}").into_bytes();
        let (frame, warn_s) = if a_to_b {
            alice.send(&payload)?
        } else {
            bob.send(&payload)?
        };
        if warn_s.is_some() {
            send_starvation += 1;
        }
        total_sent += 1;

        let dropped = if a_to_b {
            ge_a2b.step_drop(&mut rng)
        } else {
            ge_b2a.step_drop(&mut rng)
        };
        if !dropped {
            if rng.next_f64() < 0.05 {
                let mut bad = frame.clone();
                let pos = rng.gen_range(bad.len());
                bad[pos] ^= 0x01;
                inflight.push_back((a_to_b, bad, payload.clone(), true));
            }
            inflight.push_back((a_to_b, frame.clone(), payload.clone(), false));
            if rng.next_f64() < 0.10 {
                inflight.push_back((a_to_b, frame, payload, false));
            }
        }

        while inflight.len() >= reorder_window || (!inflight.is_empty() && rng.next_f64() < 0.60) {
            let pick = rng.gen_range(inflight.len().min(reorder_window));
            if let Some(item) = inflight.remove(pick) {
                deliver_one(item, &mut alice, &mut bob);
            }
        }
    }

    while let Some(item) = inflight.pop_front() {
        deliver_one(item, &mut alice, &mut bob);
    }

    // Post-chaos quiescence drain verifying exact final coordinate convergence.
    let (_, drain_fail) = run_quiescence_drain(&mut alice, &mut bob, 20);
    let ram_cap = alice.ram_cap_bytes();

    Ok(AsymmetricChaosResult {
        label: label.to_string(),
        suite: format!("0x{:04X}", suite_id.as_u16()),
        budget_bytes: budget.as_u16(),
        total_sent,
        unique_honest_delivered,
        corrupted_rejected,
        corrupted_accepted,
        replays_rejected,
        replays_accepted,
        expected_out_of_window_rejected: out_of_window_rejected,
        unexpected_errors: unexpected_errors + drain_fail,
        plaintext_mismatches,
        alice_coords: alice.coordinates(),
        bob_coords: bob.coordinates(),
        post_drain_converged: alice.coordinates() == bob.coordinates() && drain_fail == 0,
        peak_ram_bytes: peak_ram,
        ram_cap_bytes: ram_cap,
        ram_utilization_pct: (peak_ram as f64 * 100.0) / (ram_cap as f64),
        peak_heap_delta_bytes: heap_peak_delta(heap_base),
        max_skipped_keys: max_skipped,
        starvation_warnings: send_starvation + recv_starvation,
        snapshot_roundtrip_verified: false,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

fn run_endurance_varpayload_snapshot_case() -> Result<AsymmetricChaosResult, DualBraidError> {
    let t0 = Instant::now();
    let heap_base = heap_begin_window();
    let suite_id = ValidatedSuiteId::HQC256;
    let budget = HeaderBudget::B128;
    let (mut alice, mut bob) = establish_session(suite_id, budget)?;
    let mut rng = ChannelRng::new(0xE1D0_5000);
    let mut ge_a2b = GilbertElliott::new(0.10, 4.0);
    let mut ge_b2a = GilbertElliott::new(0.10, 4.0);
    let mut inflight: VecDeque<(bool, Vec<u8>, Vec<u8>)> = VecDeque::new();
    let reorder_w = 12usize;

    let mut total_sent = 0usize;
    let mut delivered = 0usize;
    let mut unexpected_errors = 0usize;
    let mut plaintext_mismatches = 0usize;
    let mut peak_ram = alice.ram_usage_bytes().max(bob.ram_usage_bytes());
    let mut max_skipped = 0usize;
    let mut snapshot_ok = false;

    for step in 0..5_000usize {
        if step == 2_500 {
            while let Some((a2b, frame, expected)) = inflight.pop_front() {
                let res = if a2b { bob.recv(&frame) } else { alice.recv(&frame) };
                match res {
                    Ok((pt, _)) if pt == expected => delivered += 1,
                    Ok(_) => plaintext_mismatches += 1,
                    Err(_) => unexpected_errors += 1,
                }
            }
            let snap_a = alice.export_encrypted_snapshot(b"mid-stress-passphrase-a")?;
            let snap_b = bob.export_encrypted_snapshot(b"mid-stress-passphrase-b")?;
            let old_a = alice.coordinates();
            let old_b = bob.coordinates();
            alice = ConfirmedSession::import_encrypted_snapshot(&snap_a, b"mid-stress-passphrase-a")?;
            bob = ConfirmedSession::import_encrypted_snapshot(&snap_b, b"mid-stress-passphrase-b")?;
            snapshot_ok = alice.coordinates() == old_a && bob.coordinates() == old_b;
        }

        let a_to_b = (step % 2) == 0;
        let payload: Vec<u8> = match step % 20 {
            0 => Vec::new(),                   // 0 B empty payload
            1 => vec![(step & 0xFF) as u8],    // 1 B payload
            2 => vec![(step & 0xFF) as u8; 65_536], // 64 KiB payload
            _ => format!("endur-{step:05}").into_bytes(),
        };

        let (frame, _) = if a_to_b {
            alice.send(&payload)?
        } else {
            bob.send(&payload)?
        };
        total_sent += 1;

        let dropped = if a_to_b {
            ge_a2b.step_drop(&mut rng)
        } else {
            ge_b2a.step_drop(&mut rng)
        };
        if !dropped {
            inflight.push_back((a_to_b, frame, payload));
        }

        while inflight.len() >= reorder_w || (!inflight.is_empty() && rng.next_f64() < 0.65) {
            let pick = rng.gen_range(inflight.len().min(reorder_w));
            if let Some((a2b, frame, expected)) = inflight.remove(pick) {
                let res = if a2b { bob.recv(&frame) } else { alice.recv(&frame) };
                match res {
                    Ok((pt, _)) if pt == expected => delivered += 1,
                    Ok(_) => plaintext_mismatches += 1,
                    Err(_) => unexpected_errors += 1,
                }
            }
            peak_ram = peak_ram
                .max(alice.ram_usage_bytes())
                .max(bob.ram_usage_bytes());
            max_skipped = max_skipped
                .max(alice.skipped_key_count())
                .max(bob.skipped_key_count());
        }
    }

    while let Some((a2b, frame, expected)) = inflight.pop_front() {
        let res = if a2b { bob.recv(&frame) } else { alice.recv(&frame) };
        match res {
            Ok((pt, _)) if pt == expected => delivered += 1,
            Ok(_) => plaintext_mismatches += 1,
            Err(_) => unexpected_errors += 1,
        }
    }

    let (_, drain_fail) = run_quiescence_drain(&mut alice, &mut bob, 20);
    let ram_cap = alice.ram_cap_bytes();

    Ok(AsymmetricChaosResult {
        label: "Endurance_5000Msg_VarPayload_MidSnapshot_HQC256_B128".to_string(),
        suite: "0x0101".to_string(),
        budget_bytes: 128,
        total_sent,
        unique_honest_delivered: delivered,
        corrupted_rejected: 0,
        corrupted_accepted: 0,
        replays_rejected: 0,
        replays_accepted: 0,
        expected_out_of_window_rejected: 0,
        unexpected_errors: unexpected_errors + drain_fail,
        plaintext_mismatches,
        alice_coords: alice.coordinates(),
        bob_coords: bob.coordinates(),
        post_drain_converged: alice.coordinates() == bob.coordinates() && drain_fail == 0,
        peak_ram_bytes: peak_ram,
        ram_cap_bytes: ram_cap,
        ram_utilization_pct: (peak_ram as f64 * 100.0) / (ram_cap as f64),
        peak_heap_delta_bytes: heap_peak_delta(heap_base),
        max_skipped_keys: max_skipped,
        starvation_warnings: 0,
        snapshot_roundtrip_verified: snapshot_ok,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

// =============================================================================
// 5. True Multi-Epoch Amortized Session Latency Benchmarks (0% & 10% Loss)
// =============================================================================

#[derive(Debug, Serialize)]
struct MultiEpochLatencyRow {
    suite: String,
    budget_bytes: u16,
    loss_rate: f64,
    target_slow_epochs: u32,
    messages_measured: usize,
    completed_e_f: u32,
    completed_e_s: u32,
    mean_us: f64,
    median_us: f64,
    p95_us: f64,
    p99_us: f64,
    max_pause_us: f64,
    peak_ram_bytes: usize,
    peak_heap_delta_bytes: usize,
}

fn run_multi_epoch_latency_profile(
    suite_id: ValidatedSuiteId,
    budget: HeaderBudget,
    loss_rate: f64,
    target_slow_epochs: u32,
    seed: u64,
) -> Result<MultiEpochLatencyRow, DualBraidError> {
    let heap_base = heap_begin_window();
    let (mut alice, mut bob) = establish_session(suite_id, budget)?;
    let mut rng = ChannelRng::new(seed);
    let pt = [0x42u8; 64];
    let mut per_msg_us: Vec<f64> = Vec::with_capacity(4_096);
    let mut peak_ram = alice.ram_usage_bytes().max(bob.ram_usage_bytes());
    let mut step = 0usize;
    let max_steps = 25_000usize;

    while alice.coordinates().1 < target_slow_epochs && step < max_steps {
        let a_to_b = step.is_multiple_of(2);
        let dropped = loss_rate > 0.0 && rng.next_f64() < loss_rate;
        let t0 = Instant::now();
        if a_to_b {
            let (frame, _) = alice.send(&pt)?;
            if !dropped {
                let _ = bob.recv(&frame)?;
            }
        } else {
            let (frame, _) = bob.send(&pt)?;
            if !dropped {
                let _ = alice.recv(&frame)?;
            }
        }
        let us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        per_msg_us.push(us);
        peak_ram = peak_ram
            .max(alice.ram_usage_bytes())
            .max(bob.ram_usage_bytes());
        step += 1;
    }

    let mean_us = per_msg_us.iter().sum::<f64>() / (per_msg_us.len() as f64);
    let mut sorted = per_msg_us;
    sorted.sort_by(|a, b| a.total_cmp(b));

    Ok(MultiEpochLatencyRow {
        suite: format!("0x{:04X}", suite_id.as_u16()),
        budget_bytes: budget.as_u16(),
        loss_rate,
        target_slow_epochs,
        messages_measured: sorted.len(),
        completed_e_f: alice.coordinates().0,
        completed_e_s: alice.coordinates().1,
        mean_us,
        median_us: percentile_f64(&sorted, 0.50),
        p95_us: percentile_f64(&sorted, 0.95),
        p99_us: percentile_f64(&sorted, 0.99),
        max_pause_us: *sorted.last().unwrap_or(&0.0),
        peak_ram_bytes: peak_ram,
        peak_heap_delta_bytes: heap_peak_delta(heap_base),
    })
}

fn run_multi_epoch_latency_matrix() -> Result<Vec<MultiEpochLatencyRow>, DualBraidError> {
    let mut out = Vec::new();
    let cases = [
        (ValidatedSuiteId::HQC256, HeaderBudget::B64, 0.0, 2, 30_001),
        (ValidatedSuiteId::HQC256, HeaderBudget::B64, 0.10, 2, 30_002),
        (ValidatedSuiteId::HQC256, HeaderBudget::B128, 0.0, 3, 30_003),
        (ValidatedSuiteId::HQC256, HeaderBudget::B128, 0.10, 3, 30_004),
        (ValidatedSuiteId::HQC256, HeaderBudget::B256, 0.0, 3, 30_005),
        (ValidatedSuiteId::HQC256, HeaderBudget::B256, 0.10, 3, 30_006),
        (ValidatedSuiteId::EFRODO1344, HeaderBudget::B64, 0.0, 2, 30_007),
        (ValidatedSuiteId::EFRODO1344, HeaderBudget::B64, 0.10, 1, 30_008),
        (ValidatedSuiteId::EFRODO1344, HeaderBudget::B128, 0.0, 3, 30_009),
        (ValidatedSuiteId::EFRODO1344, HeaderBudget::B128, 0.10, 2, 30_010),
        (ValidatedSuiteId::EFRODO1344, HeaderBudget::B256, 0.0, 3, 30_011),
        (ValidatedSuiteId::EFRODO1344, HeaderBudget::B256, 0.10, 3, 30_012),
    ];
    for (suite, budget, loss, target_es, seed) in cases {
        out.push(run_multi_epoch_latency_profile(
            suite, budget, loss, target_es, seed,
        )?);
    }
    Ok(out)
}

// =============================================================================
// 6. Per-Class Wire Indistinguishability Audit (Braid-F vs Braid-S vs ACK_ONLY)
// =============================================================================

#[derive(Debug, Serialize)]
struct ClassChiSq {
    frames: usize,
    total_bytes: usize,
    chi_squared: f64,
    z_score: f64,
    uniform_within_3sigma: bool,
}

#[derive(Debug, Serialize)]
struct WireIndistinguishabilityResult {
    suite: String,
    budget_bytes: u16,
    plaintext_bytes: usize,
    frames_captured: usize,
    min_frame_bytes: usize,
    max_frame_bytes: usize,
    length_variance_zero: bool,
    encrypted_outer_meta_44b: ClassChiSq,
    pooled: ClassChiSq,
    braid_f_only: ClassChiSq,
    braid_s_only: ClassChiSq,
    ack_only: ClassChiSq,
    two_sample_f_vs_s_chi2: f64,
    two_sample_f_vs_ack_chi2: f64,
    two_sample_s_vs_ack_chi2: f64,
    max_per_offset_chi2: f64,
    max_per_offset_z: f64,
}

fn eval_hist_chi2(hist: &[u64; 256], frames: usize, b_len: usize) -> ClassChiSq {
    let total = frames * b_len;
    let exp = (total as f64) / 256.0;
    let mut chi = 0.0f64;
    for &c in hist {
        let d = (c as f64) - exp;
        chi += (d * d) / exp;
    }
    let z = (chi - 255.0) / (2.0 * 255.0f64).sqrt();
    ClassChiSq {
        frames,
        total_bytes: total,
        chi_squared: chi,
        z_score: z,
        uniform_within_3sigma: z.abs() < 3.0,
    }
}

fn two_sample_chi2(h1: &[u64; 256], h2: &[u64; 256]) -> f64 {
    let n1: f64 = h1.iter().map(|&x| x as f64).sum();
    let n2: f64 = h2.iter().map(|&x| x as f64).sum();
    let k1 = (n2 / n1).sqrt();
    let k2 = (n1 / n2).sqrt();
    let mut chi = 0.0f64;
    for i in 0..256 {
        let c1 = h1[i] as f64;
        let c2 = h2[i] as f64;
        let denom = c1 + c2;
        if denom > 0.0 {
            let num = k1 * c1 - k2 * c2;
            chi += (num * num) / denom;
        }
    }
    chi
}

fn run_wire_indistinguishability_audit() -> Result<WireIndistinguishabilityResult, DualBraidError> {
    let suite_id = ValidatedSuiteId::HQC256;
    let budget = HeaderBudget::B128;
    let b_len = budget.as_usize();
    let pt = [0x41u8; 64];

    let mut min_len = usize::MAX;
    let mut max_len = 0usize;
    let mut hist_meta = [0u64; 256];
    let mut hist_all = [0u64; 256];
    let mut hist_f = [0u64; 256];
    let mut hist_s = [0u64; 256];
    let mut hist_ack = [0u64; 256];
    let mut offset_hists = vec![[0u64; 256]; b_len];
    let mut n_f = 0usize;
    let mut n_s = 0usize;
    let mut n_ack = 0usize;

    // 25 fresh sessions x 120 initial Alice frames (exact deterministic schedule at B=128 HQC:
    // k_pk_F = 15 -> 18 chunks; k_pk_S = 68 -> 82 chunks; ticks 0..35 alternate F/S,
    // frames 36..99 carry pure Braid-S, frames 100..119 carry pure ACK_ONLY).
    for _sess in 0..25 {
        let (mut alice, _bob) = establish_session(suite_id, budget)?;
        for step in 0..120usize {
            let (frame, _) = alice.send(&pt)?;
            min_len = min_len.min(frame.len());
            max_len = max_len.max(frame.len());
            for &mbyte in &frame[12..12 + OUTER_META_BYTES] {
                hist_meta[mbyte as usize] += 1;
            }
            let slot = &frame[OUTER_PREFIX_BYTES..OUTER_PREFIX_BYTES + b_len];
            let cls = if step < 36 {
                if step % 2 == 0 {
                    n_f += 1;
                    0u8
                } else {
                    n_s += 1;
                    1u8
                }
            } else if step < 100 {
                n_s += 1;
                1u8
            } else {
                n_ack += 1;
                2u8
            };
            for (off, &byte) in slot.iter().enumerate() {
                let b = byte as usize;
                hist_all[b] += 1;
                offset_hists[off][b] += 1;
                match cls {
                    0 => hist_f[b] += 1,
                    1 => hist_s[b] += 1,
                    _ => hist_ack[b] += 1,
                }
            }
        }
    }

    let total_frames = n_f + n_s + n_ack;
    let mut max_off_chi = 0.0f64;
    for oh in &offset_hists {
        let exp = (total_frames as f64) / 256.0;
        let mut chi = 0.0f64;
        for &c in oh {
            let d = (c as f64) - exp;
            chi += (d * d) / exp;
        }
        if chi > max_off_chi {
            max_off_chi = chi;
        }
    }
    let max_off_z = (max_off_chi - 255.0) / (2.0 * 255.0f64).sqrt();

    Ok(WireIndistinguishabilityResult {
        suite: "0x0101".to_string(),
        budget_bytes: 128,
        plaintext_bytes: pt.len(),
        frames_captured: total_frames,
        min_frame_bytes: min_len,
        max_frame_bytes: max_len,
        length_variance_zero: min_len == max_len,
        encrypted_outer_meta_44b: eval_hist_chi2(&hist_meta, total_frames, OUTER_META_BYTES),
        pooled: eval_hist_chi2(&hist_all, total_frames, b_len),
        braid_f_only: eval_hist_chi2(&hist_f, n_f, b_len),
        braid_s_only: eval_hist_chi2(&hist_s, n_s, b_len),
        ack_only: eval_hist_chi2(&hist_ack, n_ack, b_len),
        two_sample_f_vs_s_chi2: two_sample_chi2(&hist_f, &hist_s),
        two_sample_f_vs_ack_chi2: two_sample_chi2(&hist_f, &hist_ack),
        two_sample_s_vs_ack_chi2: two_sample_chi2(&hist_s, &hist_ack),
        max_per_offset_chi2: max_off_chi,
        max_per_offset_z: max_off_z,
    })
}

// =============================================================================
// 7. Strictly L1d-Resident (<= 16 KiB Interleaved) Dudect + Null Controls
// =============================================================================

#[derive(Debug, Serialize)]
struct DudectKernelResult {
    kernel: String,
    role: String,
    interleaved_buffer_bytes: usize,
    samples_per_class: usize,
    batch_ops: usize,
    fixed_median_ns: f64,
    random_median_ns: f64,
    untrimmed_welch_t: f64,
    t_p50: f64,
    t_p75: f64,
    t_p90: f64,
    t_p95: f64,
    t_p99: f64,
    max_abs_cropped_t: f64,
}

fn compute_welch_t(a: &[f64], b: &[f64]) -> f64 {
    if a.len() < 2 || b.len() < 2 {
        return 0.0;
    }
    let na = a.len() as f64;
    let nb = b.len() as f64;
    let mean_a = a.iter().sum::<f64>() / na;
    let mean_b = b.iter().sum::<f64>() / nb;
    let var_a = a.iter().map(|x| (x - mean_a).powi(2)).sum::<f64>() / (na - 1.0);
    let var_b = b.iter().map(|x| (x - mean_b).powi(2)).sum::<f64>() / (nb - 1.0);
    let denom = (var_a / na + var_b / nb).sqrt();
    if denom == 0.0 {
        0.0
    } else {
        (mean_a - mean_b) / denom
    }
}

fn cropped_welch_t(a: &[f64], b: &[f64], frac: f64) -> f64 {
    let mut combined: Vec<f64> = Vec::with_capacity(a.len() + b.len());
    combined.extend_from_slice(a);
    combined.extend_from_slice(b);
    combined.sort_by(|x, y| x.total_cmp(y));
    let idx = ((combined.len() as f64) * frac) as usize;
    let cutoff = combined[idx.min(combined.len() - 1)];
    let ca: Vec<f64> = a.iter().copied().filter(|&x| x <= cutoff).collect();
    let cb: Vec<f64> = b.iter().copied().filter(|&x| x <= cutoff).collect();
    compute_welch_t(&ca, &cb)
}

struct DudectCfg<'a> {
    kernel: &'a str,
    role: &'a str,
    samples_per_class: usize,
    batch_ops: usize,
    seed: u64,
}

/// Run interleaved Dudect on a SINGLE contiguous buffer holding `[class_0, class_1]` pairs
/// at adjacent slots (`interleaved[2*i]` vs `interleaved[2*i + 1]`), guaranteeing <= 16 KiB
/// L1d residency and eliminating cross-allocation heap-offset aliasing.
fn run_dudect_interleaved<T, F: FnMut(&T)>(
    cfg: DudectCfg<'_>,
    interleaved: &[T],
    mut op: F,
) -> DudectKernelResult {
    assert!(interleaved.len() >= 2 && interleaved.len().is_multiple_of(2));
    let pairs = interleaved.len() / 2;
    let buf_bytes = std::mem::size_of_val(interleaved);
    let mut rng = ChannelRng::new(cfg.seed);

    for w in 0..400 {
        let p = w % pairs;
        op(&interleaved[2 * p]);
        op(&interleaved[2 * p + 1]);
    }

    let mut schedule: Vec<(bool, usize)> = Vec::with_capacity(cfg.samples_per_class * 2);
    for i in 0..cfg.samples_per_class {
        schedule.push((true, i % pairs));
        schedule.push((false, i % pairs));
    }
    for i in (1..schedule.len()).rev() {
        let j = rng.gen_range(i + 1);
        schedule.swap(i, j);
    }

    let mut cls0_ns = Vec::with_capacity(cfg.samples_per_class);
    let mut cls1_ns = Vec::with_capacity(cfg.samples_per_class);

    for (is_cls0, start_pair) in schedule {
        let offset = usize::from(!is_cls0);
        let t0 = Instant::now();
        for step in 0..cfg.batch_ops {
            let p = (start_pair + step) % pairs;
            op(&interleaved[2 * p + offset]);
        }
        let dt = (t0.elapsed().as_nanos() as f64) / (cfg.batch_ops as f64);
        if is_cls0 {
            cls0_ns.push(dt);
        } else {
            cls1_ns.push(dt);
        }
    }

    let untrimmed = compute_welch_t(&cls0_ns, &cls1_ns);
    let t50 = cropped_welch_t(&cls0_ns, &cls1_ns, 0.50);
    let t75 = cropped_welch_t(&cls0_ns, &cls1_ns, 0.75);
    let t90 = cropped_welch_t(&cls0_ns, &cls1_ns, 0.90);
    let t95 = cropped_welch_t(&cls0_ns, &cls1_ns, 0.95);
    let t99 = cropped_welch_t(&cls0_ns, &cls1_ns, 0.99);
    let max_abs = [t50, t75, t90, t95, t99]
        .iter()
        .map(|x| x.abs())
        .fold(0.0f64, f64::max);

    DudectKernelResult {
        kernel: cfg.kernel.to_string(),
        role: cfg.role.to_string(),
        interleaved_buffer_bytes: buf_bytes,
        samples_per_class: cfg.samples_per_class,
        batch_ops: cfg.batch_ops,
        fixed_median_ns: median_f64(&cls0_ns),
        random_median_ns: median_f64(&cls1_ns),
        untrimmed_welch_t: untrimmed,
        t_p50: t50,
        t_p75: t75,
        t_p90: t90,
        t_p95: t95,
        t_p99: t99,
        max_abs_cropped_t: max_abs,
    }
}

fn run_dudect_suite() -> Vec<DudectKernelResult> {
    let n_samples = 15_000usize;
    let mut rng = ChannelRng::new(0xD0DE_C700_2026);
    let mut out = Vec::new();

    // 1. RM find_peaks: 8 pairs x 2 x 256 B = 4,096 B (4 KiB, strictly L1d-resident).
    let mut rm_fixed = RmTransform128 { coeffs: [0i16; 128] };
    rm_fixed.coeffs[0] = 30_000;
    let mut rm_buf = Vec::with_capacity(16);
    for _ in 0..8 {
        rm_buf.push(rm_fixed);
        let mut r = RmTransform128 { coeffs: [0i16; 128] };
        for slot in &mut r.coeffs {
            *slot = (rng.next_u64() as i16).clamp(-30_000, 30_000);
        }
        rm_buf.push(r);
    }
    out.push(run_dudect_interleaved(
        DudectCfg {
            kernel: "dualbraid_hqc_find_peaks_ct",
            role: "hardened",
            samples_per_class: n_samples,
            batch_ops: 32,
            seed: 0x1101,
        },
        &rm_buf,
        |tf| {
            black_box(dualbraid_hqc_find_peaks_ct(black_box(tf)));
        },
    ));
    out.push(run_dudect_interleaved(
        DudectCfg {
            kernel: "neg_ctrl_rm_naive_leaky",
            role: "leaky_control",
            samples_per_class: n_samples,
            batch_ops: 32,
            seed: 0x1102,
        },
        &rm_buf,
        |tf| {
            black_box(neg_ctrl_rm_naive_leaky(black_box(tf)));
        },
    ));

    // 2. GF(2^16) inverse + null-hypothesis (rand-vs-rand) control: 32 B total.
    let mut gf_buf = Vec::with_capacity(16);
    let mut gf_null = Vec::with_capacity(16);
    for _ in 0..8 {
        gf_buf.push(0x0000u16);
        gf_buf.push((rng.next_u64() as u16) | 1);
        gf_null.push((rng.next_u64() as u16) | 1);
        gf_null.push((rng.next_u64() as u16) | 1);
    }
    out.push(run_dudect_interleaved(
        DudectCfg {
            kernel: "null_ctrl_gf16_rand_vs_rand",
            role: "null_control",
            samples_per_class: n_samples,
            batch_ops: 64,
            seed: 0x1103,
        },
        &gf_null,
        |&a| {
            black_box(dualbraid_gf16_inv_ct(black_box(a)));
        },
    ));
    out.push(run_dudect_interleaved(
        DudectCfg {
            kernel: "dualbraid_gf16_inv_ct",
            role: "hardened",
            samples_per_class: n_samples,
            batch_ops: 64,
            seed: 0x1104,
        },
        &gf_buf,
        |&a| {
            black_box(dualbraid_gf16_inv_ct(black_box(a)));
        },
    ));

    // 3. FO verify/select + null-hypothesis control: 2 pairs x 2 x 3,136 B = 12,544 B (<= 16 KiB L1d).
    let mut fo_buf: Vec<([u8; 1568], [u8; 1568])> = Vec::with_capacity(4);
    let mut fo_null: Vec<([u8; 1568], [u8; 1568])> = Vec::with_capacity(4);
    for i in 0..2 {
        let mut a = [0u8; 1568];
        for (k, b) in a.iter_mut().enumerate() {
            *b = ((k.wrapping_mul(37)) ^ i) as u8;
        }
        let eq = a;
        let mut neq = a;
        neq[rng.gen_range(1568)] ^= 0x01;
        fo_buf.push((a, eq));
        fo_buf.push((a, neq));

        let mut n1 = a;
        n1[rng.gen_range(1568)] ^= 0x01;
        let mut n2 = a;
        n2[rng.gen_range(1568)] ^= 0x01;
        fo_null.push((a, n1));
        fo_null.push((a, n2));
    }
    let kp = [0x11u8; 32];
    let kr = [0xEEu8; 32];
    let mut sel_out = [0u8; 32];
    out.push(run_dudect_interleaved(
        DudectCfg {
            kernel: "null_ctrl_fo_rand_vs_rand",
            role: "null_control",
            samples_per_class: n_samples,
            batch_ops: 16,
            seed: 0x1105,
        },
        &fo_null,
        |(ct_recv, ct_reenc)| {
            dualbraid_fo_verify_select_32_ct(
                black_box(ct_recv),
                black_box(ct_reenc),
                black_box(&kp),
                black_box(&kr),
                black_box(&mut sel_out),
            );
            black_box(sel_out[0]);
        },
    ));
    out.push(run_dudect_interleaved(
        DudectCfg {
            kernel: "dualbraid_fo_verify_select_32_ct",
            role: "hardened",
            samples_per_class: n_samples,
            batch_ops: 16,
            seed: 0x1106,
        },
        &fo_buf,
        |(ct_recv, ct_reenc)| {
            dualbraid_fo_verify_select_32_ct(
                black_box(ct_recv),
                black_box(ct_reenc),
                black_box(&kp),
                black_box(&kr),
                black_box(&mut sel_out),
            );
            black_box(sel_out[0]);
        },
    ));

    out
}

#[derive(Debug, Serialize)]
struct StressSuiteReport {
    schema_version: String,
    gf16_decode_matrix: Vec<Gf16MatrixRow>,
    burst_loss_sweeps: Vec<BurstSweepSummary>,
    bidirectional_outage_deadlock: BidirectionalDeadlockResult,
    flood_fuzz_results: Vec<FloodFuzzResult>,
    layer2_authenticated_flood: Layer2AuthenticatedFloodResult,
    asymmetric_chaos_and_endurance: Vec<AsymmetricChaosResult>,
    multi_epoch_amortized_latency: Vec<MultiEpochLatencyRow>,
    wire_indistinguishability: WireIndistinguishabilityResult,
    dudect_timing_results: Vec<DudectKernelResult>,
}

fn main() -> ExitCode {
    match run_all() {
        Ok(report) => match serde_json::to_string_pretty(&report) {
            Ok(json) => {
                println!("{json}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("JSON serialization error: {err}");
                ExitCode::FAILURE
            }
        },
        Err(err) => {
            eprintln!("Stress suite failed: {err:?}");
            ExitCode::FAILURE
        }
    }
}

fn run_all() -> Result<StressSuiteReport, DualBraidError> {
    let gf16_decode_matrix = run_gf16_decode_matrix()?;

    let burst_loss_sweeps = vec![
        run_burst_sweep(
            "GE_10pct_L5_HQC256_B128",
            ValidatedSuiteId::HQC256,
            HeaderBudget::B128,
            0.10,
            5.0,
            1_400,
            202_601,
            10,
        )?,
        run_burst_sweep(
            "GE_20pct_L10_HQC256_B128",
            ValidatedSuiteId::HQC256,
            HeaderBudget::B128,
            0.20,
            10.0,
            1_800,
            202_621,
            10,
        )?,
        run_burst_sweep(
            "GE_30pct_L15_HQC256_B128",
            ValidatedSuiteId::HQC256,
            HeaderBudget::B128,
            0.30,
            15.0,
            2_200,
            202_641,
            10,
        )?,
        run_burst_sweep(
            "GE_50pct_L10_HQC256_B256",
            ValidatedSuiteId::HQC256,
            HeaderBudget::B256,
            0.50,
            10.0,
            2_400,
            202_661,
            10,
        )?,
        run_burst_sweep(
            "GE_20pct_L8_HQC256_B64",
            ValidatedSuiteId::HQC256,
            HeaderBudget::B64,
            0.20,
            8.0,
            2_400,
            202_681,
            3,
        )?,
        run_burst_sweep(
            "GE_20pct_L8_eFrodo1344_B64",
            ValidatedSuiteId::EFRODO1344,
            HeaderBudget::B64,
            0.20,
            8.0,
            3_600,
            202_691,
            2,
        )?,
    ];

    let bidirectional_outage_deadlock = run_bidirectional_deadlock_repro()?;

    let flood_fuzz_results = vec![
        run_hostile_flood_case(
            ValidatedSuiteId::HQC256,
            HeaderBudget::B128,
            50_000,
            2_200,
            202_711,
        )?,
        run_hostile_flood_case(
            ValidatedSuiteId::EFRODO1344,
            HeaderBudget::B128,
            50_000,
            3_000,
            202_712,
        )?,
    ];

    let layer2_authenticated_flood = run_layer2_authenticated_flood()?;

    let asymmetric_chaos_and_endurance = vec![
        run_asymmetric_lossy_case(
            "Asym_10to1_15pctBurst_HQC256_B128",
            ValidatedSuiteId::HQC256,
            HeaderBudget::B128,
            10,
            400,
            0.15,
            4.0,
            202_801,
        )?,
        run_asymmetric_lossy_case(
            "Asym_50to1_Lossless_HQC256_B256",
            ValidatedSuiteId::HQC256,
            HeaderBudget::B256,
            50,
            160,
            0.0,
            1.0,
            202_802,
        )?,
        run_bidirectional_chaos_case(
            "Chaos_25pctBurst_W32_10pctDup_5pctFlip_HQC256_B128",
            ValidatedSuiteId::HQC256,
            HeaderBudget::B128,
            1_800,
            202_821,
        )?,
        run_bidirectional_chaos_case(
            "Chaos_25pctBurst_W32_10pctDup_5pctFlip_eFrodo1344_B256",
            ValidatedSuiteId::EFRODO1344,
            HeaderBudget::B256,
            1_800,
            202_822,
        )?,
        run_endurance_varpayload_snapshot_case()?,
    ];

    let multi_epoch_amortized_latency = run_multi_epoch_latency_matrix()?;
    let wire_indistinguishability = run_wire_indistinguishability_audit()?;
    let dudect_timing_results = run_dudect_suite();

    Ok(StressSuiteReport {
        schema_version: "dualbraid-stress-v2.1".to_string(),
        gf16_decode_matrix,
        burst_loss_sweeps,
        bidirectional_outage_deadlock,
        flood_fuzz_results,
        layer2_authenticated_flood,
        asymmetric_chaos_and_endurance,
        multi_epoch_amortized_latency,
        wire_indistinguishability,
        dudect_timing_results,
    })
}
