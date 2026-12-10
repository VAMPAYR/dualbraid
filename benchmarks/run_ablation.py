"""Apples-to-apples baseline ablation using the exact EXP-001 discrete-event engine.

Evaluates six schemes under identical channel, turn-burst, reordering (W=10),
and seed (20261205) conditions without modifying `experiments/exp001_dualbraid_sim/`:
  1. SPQR-MLKEM1024 (single-PQ lattice baseline, 16 B framing)
  2. SinglePQ-HQC256-Only (single-family code-based sparse ratchet, 16 B framing)
  3. NaiveMono-HQC256 (monolithic ML-KEM-1024 + HQC-256 single braid, 16 B framing)
  4. NaiveMono-eFrodo1344 (monolithic ML-KEM-1024 + eFrodoKEM-1344 single braid, 16 B framing)
  5. DualBraid-HQC256 (adaptive dual-cadence, 20 B dual-ACK framing)
  6. DualBraid-eFrodo1344 (adaptive dual-cadence, 20 B dual-ACK framing)

Sweeps both the bandwidth-constrained regime B in {64, 128, 256} B and the
high-budget regime B in {512, 1024} B across packet loss in {0%, 5%, 15%, 30%}.
All X25519 ephemeral shares are carried identically in the outer Layer-1 header
(never double-counted inside erasure-coded KEM payloads).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from experiments.exp001_dualbraid_sim import params as exp_params  # noqa: E402
from experiments.exp001_dualbraid_sim.simulator import run_simulation  # noqa: E402

EXP001_JSON = REPO_ROOT / "experiments" / "exp001_dualbraid_sim" / "results_exp001.json"
OUT_JSON = REPO_ROOT / "benchmarks" / "results_ablation.json"

FIXED_SEED = 20261205
REORDER_WINDOW = 10
CORE_BUDGETS = (64, 128, 256)
ALL_BUDGETS = (64, 128, 256, 512, 1024)
LOSS_RATES = (0.00, 0.05, 0.15, 0.30)


def register_ablation_schemes() -> None:
    """Register fair single-braid baselines (16 B framing, no X25519 double-count) in memory."""
    mlk = exp_params.KEMS["ML-KEM-1024"]
    hqc = exp_params.KEMS["HQC-256"]
    efrodo = exp_params.KEMS["eFrodoKEM-1344"]

    mono_hqc_kem = exp_params.KEMSpec(
        name="ML-KEM-1024+HQC-256",
        family="monolithic_hybrid_lwe_hqc",
        pk_bytes=mlk.pk_bytes + hqc.pk_bytes,
        ct_bytes=mlk.ct_bytes + hqc.ct_bytes,
        sk_seed_bytes=exp_params.BRAID_SEED_SK_BYTES * 2,
    )
    mono_efrodo_kem = exp_params.KEMSpec(
        name="ML-KEM-1024+eFrodoKEM-1344",
        family="monolithic_hybrid_lwe_efrodo",
        pk_bytes=mlk.pk_bytes + efrodo.pk_bytes,
        ct_bytes=mlk.ct_bytes + efrodo.ct_bytes,
        sk_seed_bytes=exp_params.BRAID_SEED_SK_BYTES * 2,
    )

    exp_params.SCHEMES["SinglePQ-HQC256-Only"] = exp_params.SchemeConfig(
        name="SinglePQ-HQC256-Only",
        fast_kem=hqc,
        slow_kem=None,
        framing_bytes=exp_params.SPQR_FRAMING_BYTES,
    )
    exp_params.SCHEMES["NaiveMono-HQC256"] = exp_params.SchemeConfig(
        name="NaiveMono-HQC256",
        fast_kem=mono_hqc_kem,
        slow_kem=None,
        framing_bytes=exp_params.SPQR_FRAMING_BYTES,
    )
    exp_params.SCHEMES["NaiveMono-eFrodo1344"] = exp_params.SchemeConfig(
        name="NaiveMono-eFrodo1344",
        fast_kem=mono_efrodo_kem,
        slow_kem=None,
        framing_bytes=exp_params.SPQR_FRAMING_BYTES,
    )


def load_exp001_lookup() -> Dict[tuple[str, str, int, float], Dict[str, Any]]:
    data = json.loads(EXP001_JSON.read_text(encoding="utf-8"))
    out: Dict[tuple[str, str, int, float], Dict[str, Any]] = {}
    for row in data["runs"]:
        if row.get("sweep_group") != "core_bidirectional":
            continue
        key = (
            row["scheme_name"],
            row["policy"],
            int(row["header_budget"]),
            round(float(row["loss_rate"]), 4),
        )
        out[key] = row
    return out


def run_one(scheme_name: str, policy: str, budget: int, loss: float) -> Dict[str, Any]:
    cfg = exp_params.SimulationConfig(
        scheme_name=scheme_name,
        header_budget=budget,
        policy=policy,
        loss_rate=loss,
        reorder_window=REORDER_WINDOW,
        traffic_profile="bidirectional_turns",
        seed=FIXED_SEED,
        target_slow_epochs=25,
        target_fast_epochs=40,
    )
    return run_simulation(cfg).to_dict()


def main() -> None:
    register_ablation_schemes()
    exp001_lookup = load_exp001_lookup()

    rows: List[Dict[str, Any]] = []
    parity_checks = 0

    for budget in ALL_BUDGETS:
        for loss in LOSS_RATES:
            spqr = run_one("SPQR-MLKEM1024", "single_braid", budget, loss)
            hqc_only = run_one("SinglePQ-HQC256-Only", "single_braid", budget, loss)
            mono_hqc = run_one("NaiveMono-HQC256", "single_braid", budget, loss)
            mono_efrodo = run_one("NaiveMono-eFrodo1344", "single_braid", budget, loss)
            db_hqc = run_one("DualBraid-HQC256", "adaptive", budget, loss)
            db_efrodo = run_one("DualBraid-eFrodo1344", "adaptive", budget, loss)

            # Verify bit-exact parity against frozen EXP-001 JSON on overlapping core cells.
            if budget in CORE_BUDGETS:
                for res in (spqr, db_hqc, db_efrodo):
                    key = (
                        str(res["scheme_name"]),
                        str(res["policy"]),
                        int(budget),
                        round(loss, 4),
                    )
                    ref = exp001_lookup[key]
                    assert res["fast_heal_cycle_median_msgs"] == ref["fast_heal_cycle_median_msgs"], (
                        f"Parity mismatch fast_med on {key}: {res['fast_heal_cycle_median_msgs']} != {ref['fast_heal_cycle_median_msgs']}"
                    )
                    assert res["slow_heal_cycle_median_msgs"] == ref["slow_heal_cycle_median_msgs"], (
                        f"Parity mismatch slow_med on {key}: {res['slow_heal_cycle_median_msgs']} != {ref['slow_heal_cycle_median_msgs']}"
                    )
                    assert res["peak_ram_session_bytes"] == ref["peak_ram_session_bytes"], (
                        f"Parity mismatch RAM on {key}: {res['peak_ram_session_bytes']} != {ref['peak_ram_session_bytes']}"
                    )
                    parity_checks += 1

            spqr_med = float(spqr["fast_heal_cycle_median_msgs"])
            hqc_only_med = float(hqc_only["fast_heal_cycle_median_msgs"])
            mono_hqc_med = float(mono_hqc["fast_heal_cycle_median_msgs"])
            mono_efrodo_med = float(mono_efrodo["fast_heal_cycle_median_msgs"])
            db_hqc_fast = float(db_hqc["fast_heal_cycle_median_msgs"])
            db_hqc_slow = float(db_hqc["slow_heal_cycle_median_msgs"])
            db_efrodo_fast = float(db_efrodo["fast_heal_cycle_median_msgs"])
            db_efrodo_slow = float(db_efrodo["slow_heal_cycle_median_msgs"])

            rows.append(
                {
                    "header_budget": budget,
                    "loss_rate": loss,
                    "regime": "bandwidth_constrained" if budget in CORE_BUDGETS else "high_budget_extended",
                    "spqr_fast_med": spqr_med,
                    "spqr_peak_ram_bytes": int(spqr["peak_ram_session_bytes"]),
                    "single_pq_hqc_only_med": hqc_only_med,
                    "single_pq_hqc_only_peak_ram_bytes": int(hqc_only["peak_ram_session_bytes"]),
                    "mono_hqc_med": mono_hqc_med,
                    "mono_hqc_p95": float(mono_hqc["fast_heal_cycle_p95_msgs"]),
                    "mono_hqc_peak_ram_bytes": int(mono_hqc["peak_ram_session_bytes"]),
                    "mono_hqc_ram_cap_bytes": int(mono_hqc["cap_ram_session_bytes"]),
                    "mono_efrodo_med": mono_efrodo_med,
                    "mono_efrodo_p95": float(mono_efrodo["fast_heal_cycle_p95_msgs"]),
                    "mono_efrodo_peak_ram_bytes": int(mono_efrodo["peak_ram_session_bytes"]),
                    "mono_efrodo_ram_cap_bytes": int(mono_efrodo["cap_ram_session_bytes"]),
                    "db_hqc_fast_med": db_hqc_fast,
                    "db_hqc_slow_med": db_hqc_slow,
                    "db_hqc_peak_ram_bytes": int(db_hqc["peak_ram_session_bytes"]),
                    "db_efrodo_fast_med": db_efrodo_fast,
                    "db_efrodo_slow_med": db_efrodo_slow,
                    "db_efrodo_peak_ram_bytes": int(db_efrodo["peak_ram_session_bytes"]),
                    "fast_speedup_hqc_vs_mono": round(mono_hqc_med / db_hqc_fast, 3),
                    "fast_speedup_efrodo_vs_mono": round(mono_efrodo_med / db_efrodo_fast, 3),
                    "fast_speedup_hqc_vs_single_hqc_only": round(hqc_only_med / db_hqc_fast, 3),
                    "slow_ratio_hqc_vs_single_hqc_only": round(db_hqc_slow / hqc_only_med, 3),
                    "slow_ratio_hqc_vs_mono": round(db_hqc_slow / mono_hqc_med, 3),
                    "slow_ratio_efrodo_vs_mono": round(db_efrodo_slow / mono_efrodo_med, 3),
                    "fast_overhead_hqc_vs_spqr": round(db_hqc_fast / spqr_med, 3),
                    "fast_overhead_efrodo_vs_spqr": round(db_efrodo_fast / spqr_med, 3),
                }
            )

    core_rows = [r for r in rows if r["regime"] == "bandwidth_constrained"]
    ext_rows = [r for r in rows if r["regime"] == "high_budget_extended"]

    summary = {
        "schema_version": "dualbraid-ablation-v2.0",
        "simulator_engine": "experiments/exp001_dualbraid_sim/simulator.py (unmodified, bit-exact parity)",
        "exp001_parity_cells_verified": parity_checks,
        "seed": FIXED_SEED,
        "reorder_window": REORDER_WINDOW,
        "traffic_profile": "bidirectional_turns (3..12 msgs/turn)",
        "framing_bytes": {
            "single_braid_baselines": exp_params.SPQR_FRAMING_BYTES,
            "dualbraid": exp_params.DUALBRAID_FRAMING_BYTES,
        },
        "x25519_placement": "outer Layer-1 header (32 B) for all schemes; zero double-counting",
        "core_regime_64_to_256_summary": {
            "hqc_fast_speedup_vs_mono_min": min(r["fast_speedup_hqc_vs_mono"] for r in core_rows),
            "hqc_fast_speedup_vs_mono_max": max(r["fast_speedup_hqc_vs_mono"] for r in core_rows),
            "efrodo_fast_speedup_vs_mono_min": min(r["fast_speedup_efrodo_vs_mono"] for r in core_rows),
            "efrodo_fast_speedup_vs_mono_max": max(r["fast_speedup_efrodo_vs_mono"] for r in core_rows),
            "hqc_fast_overhead_vs_spqr_min": min(r["fast_overhead_hqc_vs_spqr"] for r in core_rows),
            "hqc_fast_overhead_vs_spqr_max": max(r["fast_overhead_hqc_vs_spqr"] for r in core_rows),
            "hqc_slow_ratio_vs_mono_min": min(r["slow_ratio_hqc_vs_mono"] for r in core_rows),
            "hqc_slow_ratio_vs_mono_max": max(r["slow_ratio_hqc_vs_mono"] for r in core_rows),
            "hqc_fast_speedup_vs_single_hqc_only_min": min(r["fast_speedup_hqc_vs_single_hqc_only"] for r in core_rows),
            "hqc_fast_speedup_vs_single_hqc_only_max": max(r["fast_speedup_hqc_vs_single_hqc_only"] for r in core_rows),
        },
        "extended_regime_512_to_1024_summary": {
            "hqc_fast_speedup_vs_mono_min": min(r["fast_speedup_hqc_vs_mono"] for r in ext_rows),
            "hqc_fast_speedup_vs_mono_max": max(r["fast_speedup_hqc_vs_mono"] for r in ext_rows),
            "efrodo_fast_speedup_vs_mono_min": min(r["fast_speedup_efrodo_vs_mono"] for r in ext_rows),
            "efrodo_fast_speedup_vs_mono_max": max(r["fast_speedup_efrodo_vs_mono"] for r in ext_rows),
        },
        "rows": rows,
    }

    OUT_JSON.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"Verified {parity_checks}/36 EXP-001 parity cells.")
    print("Core 64-256 B summary:", json.dumps(summary["core_regime_64_to_256_summary"], indent=2))
    print("Extended 512-1024 B summary:", json.dumps(summary["extended_regime_512_to_1024_summary"], indent=2))
    print("\n5% loss sweep across all budgets (64..1024 B):")
    for r in rows:
        if r["loss_rate"] == 0.05:
            print(
                f"B={r['header_budget']:4d} | SPQR={r['spqr_fast_med']:6.1f} "
                f"| HQC-Only={r['single_pq_hqc_only_med']:6.1f} (RAM {r['single_pq_hqc_only_peak_ram_bytes']:5d}) "
                f"| MonoHQC={r['mono_hqc_med']:6.1f} (RAM {r['mono_hqc_peak_ram_bytes']:5d}) "
                f"| DB-HQC=({r['db_hqc_fast_med']:5.1f}/{r['db_hqc_slow_med']:6.1f}, {r['fast_speedup_hqc_vs_mono']:.2f}x) "
                f"| MonoEF={r['mono_efrodo_med']:6.1f} (RAM {r['mono_efrodo_peak_ram_bytes']:5d}) "
                f"| DB-EF=({r['db_efrodo_fast_med']:5.1f}/{r['db_efrodo_slow_med']:6.1f}, {r['fast_speedup_efrodo_vs_mono']:.2f}x)"
            )


if __name__ == "__main__":
    main()
