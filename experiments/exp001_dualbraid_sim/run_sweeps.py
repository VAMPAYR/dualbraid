"""Reproducible CLI sweep runner for EXP-001 (DualBraid discrete-event Reed-Solomon simulator)."""

from __future__ import annotations

import csv
import json
import math
from pathlib import Path
from typing import Any, Dict, List

from .params import KEMS, SCHEMES, SimulationConfig
from .simulator import SimulationResult, run_simulation

FIXED_SEED = 20261205
HEADER_BUDGETS = (64, 128, 256)
LOSS_RATES = (0.00, 0.05, 0.15, 0.30)
DUAL_POLICIES = ("static_75_25", "static_50_50", "static_25_75", "adaptive")


def build_sweep_configs(seed: int = FIXED_SEED) -> List[tuple[str, SimulationConfig]]:
    """Construct the complete deterministic EXP-001 experiment matrix."""
    configs: List[tuple[str, SimulationConfig]] = []

    # 1. Core Pareto sweep: bidirectional turns with realistic burst reordering (W=10).
    for budget in HEADER_BUDGETS:
        for loss in LOSS_RATES:
            configs.append((
                "core_bidirectional",
                SimulationConfig(
                    scheme_name="SPQR-MLKEM1024",
                    header_budget=budget,
                    policy="single_braid",
                    loss_rate=loss,
                    reorder_window=10,
                    traffic_profile="bidirectional_turns",
                    seed=seed,
                    target_fast_epochs=40,
                ),
            ))
            for scheme_name in ("DualBraid-HQC256", "DualBraid-Frodo1344", "DualBraid-eFrodo1344"):
                for policy in DUAL_POLICIES:
                    configs.append((
                        "core_bidirectional",
                        SimulationConfig(
                            scheme_name=scheme_name,
                            header_budget=budget,
                            policy=policy,
                            loss_rate=loss,
                            reorder_window=10,
                            traffic_profile="bidirectional_turns",
                            seed=seed,
                            target_slow_epochs=25,
                            target_fast_epochs=40,
                        ),
                    ))

    # 2. Burst reordering sensitivity sweep: W in {0, 10, 25, 50} at 128 B budget.
    for w in (0, 10, 25, 50):
        for loss in (0.05, 0.15):
            configs.append((
                "reorder_sensitivity",
                SimulationConfig(
                    scheme_name="SPQR-MLKEM1024",
                    header_budget=128,
                    policy="single_braid",
                    loss_rate=loss,
                    reorder_window=w,
                    traffic_profile="bidirectional_turns",
                    seed=seed,
                    target_fast_epochs=40,
                ),
            ))
            for scheme_name in ("DualBraid-HQC256", "DualBraid-Frodo1344", "DualBraid-eFrodo1344"):
                for policy in ("static_50_50", "adaptive"):
                    configs.append((
                        "reorder_sensitivity",
                        SimulationConfig(
                            scheme_name=scheme_name,
                            header_budget=128,
                            policy=policy,
                            loss_rate=loss,
                            reorder_window=w,
                            traffic_profile="bidirectional_turns",
                            seed=seed,
                            target_slow_epochs=25,
                            target_fast_epochs=40,
                        ),
                    ))

    # 3. Asymmetric bursty traffic sweep across budgets and policies.
    for budget in HEADER_BUDGETS:
        for loss in (0.00, 0.15):
            configs.append((
                "asymmetric_bursts",
                SimulationConfig(
                    scheme_name="SPQR-MLKEM1024",
                    header_budget=budget,
                    policy="single_braid",
                    loss_rate=loss,
                    reorder_window=10,
                    traffic_profile="asymmetric_bursts",
                    seed=seed,
                    target_fast_epochs=40,
                ),
            ))
            for scheme_name in ("DualBraid-HQC256", "DualBraid-Frodo1344", "DualBraid-eFrodo1344"):
                for policy in ("static_75_25", "static_50_50", "adaptive"):
                    configs.append((
                        "asymmetric_bursts",
                        SimulationConfig(
                            scheme_name=scheme_name,
                            header_budget=budget,
                            policy=policy,
                            loss_rate=loss,
                            reorder_window=10,
                            traffic_profile="asymmetric_bursts",
                            seed=seed,
                            target_slow_epochs=25,
                            target_fast_epochs=40,
                        ),
                    ))

    # 4. Adversarial chunk-flood DoS sweep (5,000 injected adversarial chunks).
    for budget in HEADER_BUDGETS:
        for loss in (0.00, 0.15):
            configs.append((
                "adversarial_flood_dos",
                SimulationConfig(
                    scheme_name="SPQR-MLKEM1024",
                    header_budget=budget,
                    policy="single_braid",
                    loss_rate=loss,
                    reorder_window=25,
                    traffic_profile="bidirectional_turns",
                    seed=seed,
                    target_fast_epochs=40,
                    flood_chunks=5000,
                ),
            ))
            for scheme_name in ("DualBraid-HQC256", "DualBraid-Frodo1344", "DualBraid-eFrodo1344"):
                configs.append((
                    "adversarial_flood_dos",
                    SimulationConfig(
                        scheme_name=scheme_name,
                        header_budget=budget,
                        policy="adaptive",
                        loss_rate=loss,
                        reorder_window=25,
                        traffic_profile="bidirectional_turns",
                        seed=seed,
                        target_slow_epochs=25,
                        target_fast_epochs=40,
                        flood_chunks=5000,
                    ),
                ))

    # 5. Permanent Braid-A poison / stall fault-injection sweep proving cross-braid isolation.
    for budget in HEADER_BUDGETS:
        for loss in (0.00, 0.15, 0.30):
            for scheme_name in ("DualBraid-HQC256", "DualBraid-Frodo1344", "DualBraid-eFrodo1344"):
                for policy in ("static_50_50", "adaptive"):
                    configs.append((
                        "adversarial_braid_a_poison",
                        SimulationConfig(
                            scheme_name=scheme_name,
                            header_budget=budget,
                            policy=policy,
                            loss_rate=loss,
                            reorder_window=10,
                            traffic_profile="bidirectional_turns",
                            seed=seed,
                            target_slow_epochs=20,
                            target_fast_epochs=0,
                            poison_braid_a_at_msg=0,
                        ),
                    ))

    return configs


def compute_pareto_summary(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compute exact Pareto dominance statistics from core bidirectional runs."""
    core = [r for r in records if r["sweep_group"] == "core_bidirectional"]
    by_key = {
        (r["scheme_name"], r["header_budget"], r["policy"], r["loss_rate"]): r
        for r in core
    }

    hqc_dominates_frodo_all = True
    hqc_dominates_efrodo_all = True
    hqc_vs_efrodo_ratios: List[Dict[str, Any]] = []
    adaptive_vs_static50_gains: List[Dict[str, Any]] = []
    adaptive_vs_static75_gains: List[Dict[str, Any]] = []
    adaptive_fast_penalty_vs_spqr: List[Dict[str, Any]] = []

    for budget in HEADER_BUDGETS:
        for loss in LOSS_RATES:
            spqr = by_key[("SPQR-MLKEM1024", budget, "single_braid", loss)]
            for policy in DUAL_POLICIES:
                hqc = by_key[("DualBraid-HQC256", budget, policy, loss)]
                frodo = by_key[("DualBraid-Frodo1344", budget, policy, loss)]
                efrodo = by_key[("DualBraid-eFrodo1344", budget, policy, loss)]

                # Strict dominance check across slow heal cycle median, slow epoch bytes, and peak RAM.
                if not (
                    hqc["slow_heal_cycle_median_msgs"] < frodo["slow_heal_cycle_median_msgs"]
                    and hqc["slow_header_bytes_per_healed_epoch"] < frodo["slow_header_bytes_per_healed_epoch"]
                    and hqc["peak_ram_session_bytes"] < frodo["peak_ram_session_bytes"]
                ):
                    hqc_dominates_frodo_all = False
                if not (
                    hqc["slow_heal_cycle_median_msgs"] < efrodo["slow_heal_cycle_median_msgs"]
                    and hqc["slow_header_bytes_per_healed_epoch"] < efrodo["slow_header_bytes_per_healed_epoch"]
                    and hqc["peak_ram_session_bytes"] < efrodo["peak_ram_session_bytes"]
                ):
                    hqc_dominates_efrodo_all = False

                if policy == "adaptive":
                    hqc_vs_efrodo_ratios.append({
                        "header_budget": budget,
                        "loss_rate": loss,
                        "hqc_slow_cycle_median_msgs": hqc["slow_heal_cycle_median_msgs"],
                        "efrodo_slow_cycle_median_msgs": efrodo["slow_heal_cycle_median_msgs"],
                        "slow_heal_speedup_x": round(
                            efrodo["slow_heal_cycle_median_msgs"] / hqc["slow_heal_cycle_median_msgs"], 3
                        ),
                        "hqc_peak_ram_bytes": hqc["peak_ram_session_bytes"],
                        "efrodo_peak_ram_bytes": efrodo["peak_ram_session_bytes"],
                        "ram_reduction_x": round(
                            efrodo["peak_ram_session_bytes"] / hqc["peak_ram_session_bytes"], 3
                        ),
                    })
                    adaptive_fast_penalty_vs_spqr.append({
                        "header_budget": budget,
                        "loss_rate": loss,
                        "spqr_fast_cycle_median_msgs": spqr["fast_heal_cycle_median_msgs"],
                        "hqc_adaptive_fast_cycle_median_msgs": hqc["fast_heal_cycle_median_msgs"],
                        "fast_penalty_ratio": round(
                            hqc["fast_heal_cycle_median_msgs"] / spqr["fast_heal_cycle_median_msgs"], 3
                        ),
                    })

            for scheme_name in ("DualBraid-HQC256", "DualBraid-Frodo1344", "DualBraid-eFrodo1344"):
                adp = by_key[(scheme_name, budget, "adaptive", loss)]
                s50 = by_key[(scheme_name, budget, "static_50_50", loss)]
                s75 = by_key[(scheme_name, budget, "static_75_25", loss)]
                adaptive_vs_static50_gains.append({
                    "scheme_name": scheme_name,
                    "header_budget": budget,
                    "loss_rate": loss,
                    "static50_slow_median": s50["slow_heal_cycle_median_msgs"],
                    "adaptive_slow_median": adp["slow_heal_cycle_median_msgs"],
                    "slow_speedup_vs_static50_x": round(
                        s50["slow_heal_cycle_median_msgs"] / adp["slow_heal_cycle_median_msgs"], 3
                    ),
                    "static50_fast_median": s50["fast_heal_cycle_median_msgs"],
                    "adaptive_fast_median": adp["fast_heal_cycle_median_msgs"],
                    "fast_speedup_vs_static50_x": round(
                        s50["fast_heal_cycle_median_msgs"] / adp["fast_heal_cycle_median_msgs"], 3
                    ),
                })
                adaptive_vs_static75_gains.append({
                    "scheme_name": scheme_name,
                    "header_budget": budget,
                    "loss_rate": loss,
                    "static75_slow_median": s75["slow_heal_cycle_median_msgs"],
                    "adaptive_slow_median": adp["slow_heal_cycle_median_msgs"],
                    "slow_speedup_vs_static75_x": round(
                        s75["slow_heal_cycle_median_msgs"] / adp["slow_heal_cycle_median_msgs"], 3
                    ),
                })

    return {
        "hqc_strictly_dominates_frodo1344_across_all_48_cells": hqc_dominates_frodo_all,
        "hqc_strictly_dominates_efrodo1344_across_all_48_cells": hqc_dominates_efrodo_all,
        "hqc_vs_efrodo_adaptive_table": hqc_vs_efrodo_ratios,
        "adaptive_fast_penalty_vs_spqr": adaptive_fast_penalty_vs_spqr,
        "adaptive_vs_static50_gains": adaptive_vs_static50_gains,
        "adaptive_vs_static75_gains": adaptive_vs_static75_gains,
    }


def run_all_sweeps(output_dir: Path, seed: int = FIXED_SEED) -> Dict[str, Any]:
    """Run all EXP-001 sweeps and persist reproducible JSON and CSV summaries."""
    configs = build_sweep_configs(seed=seed)
    records: List[Dict[str, Any]] = []

    for group_name, cfg in configs:
        res: SimulationResult = run_simulation(cfg)
        row = {"sweep_group": group_name}
        row.update(res.to_dict())
        records.append(row)

    # GF(2^8) vs GF(2^16) Reed-Solomon threshold audit table.
    rs_audit: List[Dict[str, Any]] = []
    for scheme_name, scheme in SCHEMES.items():
        for budget in HEADER_BUDGETS:
            payload = scheme.payload_bytes(budget)
            fk_pk, fk_ct = scheme.fast_kem.chunks_required(payload)
            entry: Dict[str, Any] = {
                "scheme_name": scheme_name,
                "header_budget": budget,
                "framing_bytes": scheme.framing_bytes,
                "payload_bytes": payload,
                "fast_k_pk": fk_pk,
                "fast_k_ct": fk_ct,
                "fast_requires_gf16": scheme.fast_kem.requires_gf16(payload),
                "session_ram_cap_bytes": scheme.session_ram_cap_bytes(budget),
            }
            if scheme.slow_kem is not None:
                sk_pk, sk_ct = scheme.slow_kem.chunks_required(payload)
                entry["slow_k_pk"] = sk_pk
                entry["slow_k_ct"] = sk_ct
                entry["slow_requires_gf16"] = scheme.slow_kem.requires_gf16(payload)
                entry["slow_exceeds_gf256_systematic_alone"] = max(sk_pk, sk_ct) > 255
            else:
                entry["slow_k_pk"] = 0
                entry["slow_k_ct"] = 0
                entry["slow_requires_gf16"] = False
                entry["slow_exceeds_gf256_systematic_alone"] = False
            rs_audit.append(entry)

    pareto = compute_pareto_summary(records)

    # Verify global security invariants across every single run.
    all_ram_ok = all(r["ram_invariant_holds"] for r in records)
    all_isolation_ok = all(r["cross_braid_non_interference_holds"] for r in records)

    payload_out: Dict[str, Any] = {
        "experiment": "EXP-001",
        "seed": seed,
        "total_runs": len(records),
        "all_ram_invariants_hold": all_ram_ok,
        "all_cross_braid_non_interference_hold": all_isolation_ok,
        "kem_constants_bytes": {
            name: {"pk_bytes": k.pk_bytes, "ct_bytes": k.ct_bytes, "round_trip_bytes": k.round_trip_bytes}
            for name, k in KEMS.items()
        },
        "rs_threshold_audit": rs_audit,
        "pareto_summary": pareto,
        "runs": records,
    }

    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "results_exp001.json"
    csv_path = output_dir / "results_exp001.csv"

    with json_path.open("w", encoding="utf-8", newline="\n") as fh:
        json.dump(payload_out, fh, indent=2, sort_keys=False)
        fh.write("\n")

    if records:
        fieldnames = list(records[0].keys())
        with csv_path.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(records)

    return payload_out


def main() -> None:
    out_dir = Path(__file__).resolve().parent
    summary = run_all_sweeps(out_dir, seed=FIXED_SEED)
    print(f"EXP-001 complete: total_runs={summary['total_runs']}")
    print(f"all_ram_invariants_hold={summary['all_ram_invariants_hold']}")
    print(f"all_cross_braid_non_interference_hold={summary['all_cross_braid_non_interference_hold']}")
    pareto = summary["pareto_summary"]
    print(
        f"HQC-256 strictly dominates FrodoKEM-1344 across all 48 cells: "
        f"{pareto['hqc_strictly_dominates_frodo1344_across_all_48_cells']}"
    )
    print(
        f"HQC-256 strictly dominates eFrodoKEM-1344 across all 48 cells: "
        f"{pareto['hqc_strictly_dominates_efrodo1344_across_all_48_cells']}"
    )
    print("\n--- Headline 128 B Budget, 5% Loss, W=10 Bidirectional Turns ---")
    for r in summary["runs"]:
        if (
            r["sweep_group"] == "core_bidirectional"
            and r["header_budget"] == 128
            and math.isclose(r["loss_rate"], 0.05)
            and r["policy"] in ("single_braid", "static_75_25", "static_50_50", "adaptive")
        ):
            print(
                f"{r['scheme_name']:22s} | {r['policy']:12s} | "
                f"fast_med={str(r['fast_heal_cycle_median_msgs']):>6s} (p95={str(r['fast_heal_cycle_p95_msgs']):>6s}) | "
                f"slow_med={str(r['slow_heal_cycle_median_msgs']):>7s} (p95={str(r['slow_heal_cycle_p95_msgs']):>7s}) | "
                f"peak_ram={r['peak_ram_session_bytes']:>6d} B"
            )


if __name__ == "__main__":
    main()
