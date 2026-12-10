"""Comprehensive pytest verification suite for EXP-001 DualBraid discrete-event simulator."""

from __future__ import annotations

import math
import random

import pytest

from .params import (
    DUALBRAID_FRAMING_BYTES,
    KEMS,
    SCHEMES,
    SPQR_FRAMING_BYTES,
    SimulationConfig,
    X25519_SHARE_BYTES,
)
from .rs_codec import decode_chunks_gf16, encode_chunk_gf16
from .simulator import run_simulation


def test_verified_nist_level5_byte_constants_and_rs_thresholds() -> None:
    """Verify exact NIST Level 5 KEM byte constants, framing sizes, and GF(2^8) overflow cliff."""
    assert X25519_SHARE_BYTES == 32
    assert KEMS["ML-KEM-1024"].pk_bytes == 1568
    assert KEMS["ML-KEM-1024"].ct_bytes == 1568
    assert KEMS["HQC-256"].pk_bytes == 7237
    assert KEMS["HQC-256"].ct_bytes == 14421
    assert KEMS["FrodoKEM-1344"].pk_bytes == 21520
    assert KEMS["FrodoKEM-1344"].ct_bytes == 21696
    assert KEMS["eFrodoKEM-1344"].pk_bytes == 21520
    assert KEMS["eFrodoKEM-1344"].ct_bytes == 21632

    assert SPQR_FRAMING_BYTES == 16
    assert DUALBRAID_FRAMING_BYTES == 20

    # At 64 B DualBraid budget (20 B framing -> 44 B payload):
    # ML-KEM-1024 fits in GF(2^8) (k = 36), while HQC-256 (k_ct = 328) and FrodoKEM (k_ct = 494)
    # exceed GF(2^8)'s hard codeword limit n = 255 even before parity symbols!
    p64_dual = SCHEMES["DualBraid-HQC256"].payload_bytes(64)
    assert p64_dual == 44
    assert KEMS["ML-KEM-1024"].chunks_required(p64_dual) == (36, 36)
    assert not KEMS["ML-KEM-1024"].requires_gf16(p64_dual)

    assert KEMS["HQC-256"].chunks_required(p64_dual) == (165, 328)
    assert KEMS["HQC-256"].requires_gf16(p64_dual)

    assert KEMS["FrodoKEM-1344"].chunks_required(p64_dual) == (490, 494)
    assert KEMS["FrodoKEM-1344"].requires_gf16(p64_dual)

    assert KEMS["eFrodoKEM-1344"].chunks_required(p64_dual) == (490, 492)
    assert KEMS["eFrodoKEM-1344"].requires_gf16(p64_dual)

    # At 128 B DualBraid budget (108 B payload): FrodoKEM-1344 k_ct = 201 -> 1.5x parity = 302 > 255.
    p128_dual = SCHEMES["DualBraid-Frodo1344"].payload_bytes(128)
    assert p128_dual == 108
    assert KEMS["HQC-256"].chunks_required(p128_dual) == (68, 134)
    assert KEMS["FrodoKEM-1344"].chunks_required(p128_dual) == (200, 201)
    assert KEMS["FrodoKEM-1344"].requires_gf16(p128_dual)


def test_gf16_reed_solomon_mds_recovery_beyond_gf256_limit() -> None:
    """Verify real GF(2^16) systematic + Cauchy parity MDS reconstruction for k > 255."""
    rng = random.Random(42)

    # Case 1: ML-KEM-1024 exact 1,568 B object over 108 B payload (k = 15) with 50% erasures.
    mlkem_obj = rng.randbytes(1568)
    k_ml = math.ceil(len(mlkem_obj) / 108)
    assert k_ml == 15
    # Drop 7 systematic chunks and replace with parity chunks 15..29.
    selected_idx = [0, 2, 4, 6, 8, 10, 12, 14, 15, 17, 19, 21, 23, 25, 29]
    chunks_ml = {}
    for idx in selected_idx:
        k_out, ch = encode_chunk_gf16(mlkem_obj, 108, idx)
        assert k_out == k_ml
        chunks_ml[idx] = ch
    recovered_ml = decode_chunks_gf16(chunks_ml, k_ml, len(mlkem_obj), 108)
    assert recovered_ml == mlkem_obj

    # Case 2: k = 270 > 255 (strictly impossible in single-stripe GF(2^8)!), 4-byte payload stride
    # to keep Gauss-Jordan inversion fast while exercising exact indices beyond 255.
    large_k_obj = rng.randbytes(270 * 4 - 1)
    k_big = math.ceil(len(large_k_obj) / 4)
    assert k_big == 270
    # Drop 4 systematic chunks across the block and recover using parity indices 270..275.
    dropped = {0, 127, 255, 269}
    recv_big = {}
    for idx in range(k_big):
        if idx not in dropped:
            _, ch = encode_chunk_gf16(large_k_obj, 4, idx)
            recv_big[idx] = ch
    for p_idx in (270, 271, 273, 275):
        _, ch = encode_chunk_gf16(large_k_obj, 4, p_idx)
        recv_big[p_idx] = ch
    recovered_big = decode_chunks_gf16(recv_big, k_big, len(large_k_obj), 4)
    assert recovered_big == large_k_obj


def test_deterministic_seed_reproducibility() -> None:
    """Identical RNG seeds must produce bit-for-bit identical simulation metrics."""
    cfg = SimulationConfig(
        scheme_name="DualBraid-HQC256",
        header_budget=128,
        policy="adaptive",
        loss_rate=0.15,
        reorder_window=25,
        traffic_profile="bidirectional_turns",
        seed=20261205,
        target_slow_epochs=10,
        target_fast_epochs=20,
        flood_chunks=1000,
    )
    r1 = run_simulation(cfg)
    r2 = run_simulation(cfg)
    assert r1.to_dict() == r2.to_dict()


@pytest.mark.parametrize("scheme_name", list(SCHEMES.keys()))
@pytest.mark.parametrize("header_budget", [64, 128, 256])
def test_strict_bounded_ram_invariant_under_5000_chunk_adversarial_flood(
    scheme_name: str,
    header_budget: int,
) -> None:
    """Adversarial 5,000-chunk floods must never breach per-braid or session RAM caps."""
    policy = "single_braid" if scheme_name == "SPQR-MLKEM1024" else "adaptive"
    cfg = SimulationConfig(
        scheme_name=scheme_name,
        header_budget=header_budget,
        policy=policy,
        loss_rate=0.15,
        reorder_window=50,
        traffic_profile="bidirectional_turns",
        seed=20261205,
        target_slow_epochs=8,
        target_fast_epochs=15,
        flood_chunks=5000,
    )
    res = run_simulation(cfg)
    assert res.ram_invariant_holds is True
    assert res.peak_ram_braid_a_bytes <= res.cap_ram_braid_a_bytes
    assert res.peak_ram_braid_b_bytes <= res.cap_ram_braid_b_bytes
    assert res.peak_ram_session_bytes <= res.cap_ram_session_bytes
    assert res.flood_chunks_rejected > 4000
    assert res.fast_epochs_completed >= 15
    if scheme_name != "SPQR-MLKEM1024":
        assert res.slow_epochs_completed >= 8


@pytest.mark.parametrize("scheme_name", ["DualBraid-HQC256", "DualBraid-Frodo1344", "DualBraid-eFrodo1344"])
@pytest.mark.parametrize("policy", ["static_50_50", "adaptive"])
def test_cross_braid_non_interference_under_permanent_braid_a_poison(
    scheme_name: str,
    policy: str,
) -> None:
    """Permanent Braid-A poisoning/stall must never prevent Braid-B dual-family healing."""
    cfg = SimulationConfig(
        scheme_name=scheme_name,
        header_budget=128,
        policy=policy,
        loss_rate=0.15,
        reorder_window=10,
        traffic_profile="bidirectional_turns",
        seed=20261205,
        target_slow_epochs=8,
        target_fast_epochs=0,
        poison_braid_a_at_msg=0,
    )
    res = run_simulation(cfg)
    assert res.fast_epochs_completed == 0
    assert res.fast_epochs_post_poison == 0
    assert res.braid_a_poison_flushes > 0
    assert res.braid_b_poison_flushes == 0
    assert res.slow_epochs_completed >= 8
    assert res.slow_epochs_post_poison >= 8
    assert res.ram_invariant_holds is True
    assert res.cross_braid_non_interference_holds is True


def test_adaptive_idle_slot_multiplexing_beats_static_splits() -> None:
    """Adaptive multiplexing must strictly reduce slow healing latency vs static 75/25 and 50/50."""
    for profile in ("bidirectional_turns", "asymmetric_bursts"):
        res_75 = run_simulation(
            SimulationConfig(
                scheme_name="DualBraid-HQC256",
                header_budget=128,
                policy="static_75_25",
                loss_rate=0.05,
                reorder_window=10,
                traffic_profile=profile,
                seed=20261205,
                target_slow_epochs=12,
                target_fast_epochs=25,
            )
        )
        res_50 = run_simulation(
            SimulationConfig(
                scheme_name="DualBraid-HQC256",
                header_budget=128,
                policy="static_50_50",
                loss_rate=0.05,
                reorder_window=10,
                traffic_profile=profile,
                seed=20261205,
                target_slow_epochs=12,
                target_fast_epochs=25,
            )
        )
        res_adp = run_simulation(
            SimulationConfig(
                scheme_name="DualBraid-HQC256",
                header_budget=128,
                policy="adaptive",
                loss_rate=0.05,
                reorder_window=10,
                traffic_profile=profile,
                seed=20261205,
                target_slow_epochs=12,
                target_fast_epochs=25,
            )
        )
        # Adaptive must beat both static 75/25 and static 50/50 on slow-braid PCS healing
        # while ALSO beating static 50/50 on fast-braid PCS healing!
        assert res_adp.slow_heal_cycle_median_msgs < res_75.slow_heal_cycle_median_msgs
        assert res_adp.slow_heal_cycle_median_msgs < res_50.slow_heal_cycle_median_msgs
        assert res_adp.fast_heal_cycle_median_msgs < res_50.fast_heal_cycle_median_msgs


def test_scka_metric_invariants_and_loss_monotonicity() -> None:
    """Verify exact SCKA metric bounds: median <= p95, overhead >= RS lower bound, loss monotonicity."""
    results = []
    for loss in (0.00, 0.05, 0.15, 0.30):
        res = run_simulation(
            SimulationConfig(
                scheme_name="DualBraid-HQC256",
                header_budget=128,
                policy="adaptive",
                loss_rate=loss,
                reorder_window=10,
                traffic_profile="bidirectional_turns",
                seed=20261205,
                target_slow_epochs=15,
                target_fast_epochs=30,
            )
        )
        assert res.fast_heal_cycle_median_msgs <= res.fast_heal_cycle_p95_msgs
        assert res.slow_heal_cycle_median_msgs <= res.slow_heal_cycle_p95_msgs
        # Lower bound: a healed epoch must transmit at least (k_pk + k_ct) * header_budget bytes.
        min_fast_bytes = (res.fast_k_pk + res.fast_k_ct) * res.header_budget
        min_slow_bytes = (res.slow_k_pk + res.slow_k_ct) * res.header_budget
        assert res.fast_header_bytes_per_healed_epoch >= min_fast_bytes
        assert res.slow_header_bytes_per_healed_epoch >= min_slow_bytes
        assert res.ram_invariant_holds is True
        results.append(res)

    # Higher packet loss must increase median slow-braid healing messages from 0% to 30%.
    assert results[0].slow_heal_cycle_median_msgs < results[2].slow_heal_cycle_median_msgs
    assert results[2].slow_heal_cycle_median_msgs < results[3].slow_heal_cycle_median_msgs


def test_hqc256_strictly_dominates_frodo_and_efrodo_pareto() -> None:
    """Verify HQC-256 strictly dominates FrodoKEM-1344 and eFrodoKEM-1344 on latency and RAM."""
    hqc = run_simulation(
        SimulationConfig(
            scheme_name="DualBraid-HQC256",
            header_budget=128,
            policy="adaptive",
            loss_rate=0.05,
            reorder_window=10,
            seed=20261205,
            target_slow_epochs=10,
            target_fast_epochs=25,
        )
    )
    frodo = run_simulation(
        SimulationConfig(
            scheme_name="DualBraid-Frodo1344",
            header_budget=128,
            policy="adaptive",
            loss_rate=0.05,
            reorder_window=10,
            seed=20261205,
            target_slow_epochs=10,
            target_fast_epochs=25,
        )
    )
    efrodo = run_simulation(
        SimulationConfig(
            scheme_name="DualBraid-eFrodo1344",
            header_budget=128,
            policy="adaptive",
            loss_rate=0.05,
            reorder_window=10,
            seed=20261205,
            target_slow_epochs=10,
            target_fast_epochs=25,
        )
    )
    assert hqc.slow_heal_cycle_median_msgs < efrodo.slow_heal_cycle_median_msgs
    assert hqc.slow_heal_cycle_median_msgs < frodo.slow_heal_cycle_median_msgs
    assert hqc.peak_ram_session_bytes < efrodo.peak_ram_session_bytes
    assert hqc.peak_ram_session_bytes < frodo.peak_ram_session_bytes
    assert efrodo.slow_header_bytes_per_healed_epoch <= frodo.slow_header_bytes_per_healed_epoch + 256


@pytest.mark.parametrize("scheme_name", list(SCHEMES.keys()))
def test_extreme_combined_stress_30pct_loss_w50_reorder_5000_flood(scheme_name: str) -> None:
    """Simultaneous 30% packet loss, W=50 burst reordering, and 5,000-chunk flood never deadlock or breach RAM."""
    policy = "single_braid" if scheme_name == "SPQR-MLKEM1024" else "adaptive"
    res = run_simulation(
        SimulationConfig(
            scheme_name=scheme_name,
            header_budget=128,
            policy=policy,
            loss_rate=0.30,
            reorder_window=50,
            traffic_profile="asymmetric_bursts",
            seed=20261205,
            target_slow_epochs=6,
            target_fast_epochs=10,
            flood_chunks=5000,
        )
    )
    assert res.ram_invariant_holds is True
    assert res.peak_ram_session_bytes <= res.cap_ram_session_bytes
    assert res.fast_epochs_completed >= 10
    if scheme_name != "SPQR-MLKEM1024":
        assert res.slow_epochs_completed >= 6


def test_mid_session_braid_a_poison_isolation() -> None:
    """Mid-session Braid-A poison freezes Braid-A after drain while Braid-B heals uninterrupted."""
    res = run_simulation(
        SimulationConfig(
            scheme_name="DualBraid-HQC256",
            header_budget=128,
            policy="adaptive",
            loss_rate=0.15,
            reorder_window=10,
            traffic_profile="bidirectional_turns",
            seed=20261205,
            target_slow_epochs=8,
            target_fast_epochs=0,
            poison_braid_a_at_msg=300,
        )
    )
    # Braid-A completed at least 2 epochs before msg 300, then permanently stalled.
    assert res.fast_epochs_completed >= 2
    assert res.fast_epochs_post_poison <= 1  # At most one already-in-flight CT may drain.
    assert res.braid_a_poison_flushes > 0
    assert res.braid_b_poison_flushes == 0
    assert res.slow_epochs_post_poison >= 8
    assert res.ram_invariant_holds is True


def test_simultaneous_peak_session_ram_ge_per_braid_peaks() -> None:
    """Verify peak_ram_session_bytes >= max(peak_a, peak_b) across normal, flood, and poison runs."""
    # Single-braid SPQR at 128 B (112 B payload + 4 B meta = 116 B/chunk, k = 14):
    # Generator holding sk_seed (64 B) + fixed (128 B) + 14 CT chunks (1,624 B) = 1,816 B exact peak.
    spqr_128 = run_simulation(
        SimulationConfig(
            scheme_name="SPQR-MLKEM1024",
            header_budget=128,
            policy="single_braid",
            loss_rate=0.0,
            reorder_window=0,
            seed=20261205,
            target_fast_epochs=10,
        )
    )
    assert spqr_128.peak_ram_braid_a_bytes == 1816
    assert spqr_128.peak_ram_session_bytes == 1816
    assert spqr_128.peak_ram_session_bytes >= max(spqr_128.peak_ram_braid_a_bytes, spqr_128.peak_ram_braid_b_bytes)

    for flood, poison in ((0, None), (5000, None), (0, 0)):
        res = run_simulation(
            SimulationConfig(
                scheme_name="DualBraid-HQC256",
                header_budget=128,
                policy="adaptive",
                loss_rate=0.15,
                reorder_window=10,
                seed=20261205,
                target_slow_epochs=6,
                target_fast_epochs=0 if poison is not None else 12,
                flood_chunks=flood,
                poison_braid_a_at_msg=poison,
            )
        )
        assert res.ram_invariant_holds is True
        assert res.peak_ram_session_bytes >= max(res.peak_ram_braid_a_bytes, res.peak_ram_braid_b_bytes)


def test_gf16_high_chunk_index_65534_and_decode_validation() -> None:
    """Verify GF(2^16) encodes/decodes max valid chunk_index=65534 and validates fast/slow paths."""
    rng = random.Random(1337)
    data = rng.randbytes(1568)
    k = math.ceil(len(data) / 108)
    assert k == 15

    # Replace systematic chunk 0 with parity chunk at max valid uint16 index 65534.
    chunks = {}
    for idx in range(1, k):
        _, ch = encode_chunk_gf16(data, 108, idx)
        chunks[idx] = ch
    k_high, ch_high = encode_chunk_gf16(data, 108, 65534)
    assert k_high == k
    chunks[65534] = ch_high
    assert decode_chunks_gf16(chunks, k, len(data), 108) == data

    # Fast-path decode must reject mismatched chunk byte length and out-of-range indices.
    sys_chunks = {idx: encode_chunk_gf16(data, 108, idx)[1] for idx in range(k)}
    bad_len = dict(sys_chunks)
    bad_len[0] = bad_len[0][:-2]
    with pytest.raises(ValueError, match="length mismatch"):
        decode_chunks_gf16(bad_len, k, len(data), 108)

    bad_idx = dict(sys_chunks)
    bad_idx[65535] = b"\x00" * 108
    with pytest.raises(ValueError, match="out of GF\\(2\\^16\\) bounds"):
        decode_chunks_gf16(bad_idx, k, len(data), 108)

    with pytest.raises(ValueError, match="out of GF\\(2\\^16\\) bounds"):
        encode_chunk_gf16(data, 108, 65535)


def test_lookahead_wrong_phase_rejected() -> None:
    """Verify lookahead epoch (e + 1) rejects wrong-role phase chunks before buffer admission."""
    from .simulator import ACK_NONE, BraidEndpointState, ChunkPacket, PHASE_CT, PHASE_PK

    # Peer 0 at epoch 0: epoch 1 is odd, so Peer 1 generates epoch 1 PK and Peer 0 receives PHASE_PK.
    # Sending PHASE_CT for lookahead epoch 1 to Peer 0 must be rejected as invalid metadata.
    kem = KEMS["ML-KEM-1024"]
    braid = BraidEndpointState(
        peer_id=0,
        braid_id=0,
        kem=kem,
        payload_bytes=108,
        ram_cap_bytes=SCHEMES["DualBraid-HQC256"].braid_ram_cap_bytes(kem, 128),
        proactive_parity_ratio=0.20,
        stall_backoff_multiplier=3.0,
    )
    bad_lookahead = ChunkPacket(
        msg_id=1,
        sender=1,
        receiver=0,
        sent_at=1,
        braid_id=0,
        epoch_id=1,
        phase=PHASE_CT,
        chunk_index=0,
        k_chunks=braid.k_ct,
        object_bytes=kem.ct_bytes,
        ack_a=(-1, ACK_NONE),
        ack_b=(-1, ACK_NONE),
        header_bytes=128,
    )
    assert braid.ingest_chunk(bad_lookahead, current_msg=1) is None
    assert braid.rejected_invalid_meta == 1
    assert 1 not in braid.recv_ring

    # Valid lookahead PHASE_PK for epoch 1 is admitted cleanly.
    ok_lookahead = ChunkPacket(
        msg_id=2,
        sender=1,
        receiver=0,
        sent_at=2,
        braid_id=0,
        epoch_id=1,
        phase=PHASE_PK,
        chunk_index=0,
        k_chunks=braid.k_pk,
        object_bytes=kem.pk_bytes,
        ack_a=(-1, ACK_NONE),
        ack_b=(-1, ACK_NONE),
        header_bytes=128,
    )
    assert braid.ingest_chunk(ok_lookahead, current_msg=2) is None
    assert 1 in braid.recv_ring


def test_persisted_results_json_integrity_and_no_local_paths() -> None:
    """Verify persisted results_exp001.json invariants and hygiene (zero local paths)."""
    import json
    from pathlib import Path

    json_path = Path(__file__).resolve().parent / "results_exp001.json"
    assert json_path.exists(), "Run python -m experiments.exp001_dualbraid_sim.run_sweeps first."
    raw = json_path.read_text(encoding="utf-8")
    assert "C:\\" not in raw and "Users\\" not in raw and "Users/" not in raw
    data = json.loads(raw)
    assert data["experiment"] == "EXP-001"
    assert data["total_runs"] == 350
    assert data["all_ram_invariants_hold"] is True
    assert data["all_cross_braid_non_interference_hold"] is True
    assert data["pareto_summary"]["hqc_strictly_dominates_frodo1344_across_all_48_cells"] is True
    assert data["pareto_summary"]["hqc_strictly_dominates_efrodo1344_across_all_48_cells"] is True
    for r in data["runs"]:
        assert r["peak_ram_session_bytes"] >= max(r["peak_ram_braid_a_bytes"], r["peak_ram_braid_b_bytes"])
        assert r["peak_ram_session_bytes"] <= r["cap_ram_session_bytes"]

