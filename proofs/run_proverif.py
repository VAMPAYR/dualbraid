#!/usr/bin/env python3
"""Deterministic ProVerif 2.05 runner for DualBraid v1.1 (DEC-012) PBI-005.

Invokes the pinned local Docker image ``dualbraid-proverif:2.05`` over all
seven positive formal goal models (FG-01..FG-07) and all eight negative
vulnerability-reproduction controls (NEG-01..NEG-08), verifies every
verbatim RESULT line against expected verdicts, enforces zero
``cannot be proved`` outcomes, and writes repo-relative SHA-256 digests and
machine-checked results to ``proofs/results_pbi005.json``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

IMAGE_TAG = "dualbraid-proverif:2.05"
PROVERIF_TARBALL_SHA256 = (
    "4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4"
)

# Ordered specification of all 15 DualBraid v1.1 (DEC-012) ProVerif models.
MODEL_SPECS: list[dict[str, Any]] = [
    {
        "model_id": "FG-01",
        "title": "Dual-Family Forward Secrecy (Inter-Epoch and Intra-Epoch)",
        "category": "formal_goal",
        "file": "proofs/fg01_dual_family_fs.pv",
        "linked_threats": ["TM-012", "TM-018"],
        "linked_spec_sections": [
            "SPEC-Sec.4.1",
            "SPEC-Sec.5.1",
            "SPEC-Sec.5.2",
            "SPEC-Sec.6.1",
            "SPEC-Sec.6.2",
            "SPEC-Sec.7.1",
            "SPEC-Sec.9.2",
            "SPEC-Sec.9.3",
        ],
        "expected_queries": [
            {"role": "inductive_lemma", "label": "Sender CK_s(n) FS induction lemma", "expected": "true"},
            {"role": "inductive_lemma", "label": "Receiver CK_r(n) FS induction lemma", "expected": "true"},
            {"role": "security_query", "label": "MKSKIPPED_ins non-duplicate insertion soundness", "expected": "true"},
            {"role": "security_query", "label": "In-order vs skipped slot disjointness", "expected": "true"},
            {"role": "security_query", "label": "Sender plaintext inter-epoch and intra-epoch FS", "expected": "true"},
            {"role": "security_query", "label": "Sender message-key inter-epoch and intra-epoch FS", "expected": "true"},
            {"role": "security_query", "label": "Receiver in-order plaintext FS", "expected": "true"},
            {"role": "security_query", "label": "Receiver skipped-message plaintext FS", "expected": "true"},
            {"role": "reachability_sanity", "label": "Reachable RecvInOrder(0,0,0)", "expected": "false"},
            {"role": "reachability_sanity", "label": "Reachable RecvInOrder(0,0,1)", "expected": "false"},
            {"role": "reachability_sanity", "label": "Reachable RecvSkipped(0,0,0)", "expected": "false"},
            {"role": "reachability_sanity", "label": "Reachable RecvInOrder(1,0,0)", "expected": "false"},
            {"role": "reachability_sanity", "label": "Reachable RecvInOrder(1,1,0)", "expected": "false"},
        ],
    },
    {
        "model_id": "FG-02",
        "title": "PCS under Braid-F Break (Braid-S Backup KEM Heals)",
        "category": "formal_goal",
        "file": "proofs/fg02_pcs_braid_s_heals.pv",
        "linked_threats": ["TM-003", "TM-004", "TM-009", "TM-015"],
        "linked_spec_sections": [
            "SPEC-Sec.4.1",
            "SPEC-Sec.4.2",
            "SPEC-Sec.5.1",
            "SPEC-Sec.5.2",
            "SPEC-Sec.6.2",
            "SPEC-Sec.9.2",
            "SPEC-Sec.9.3",
        ],
        "expected_queries": [
            {"role": "inductive_lemma", "label": "Generator Braid-S cell-linearity lemma", "expected": "true"},
            {"role": "inductive_lemma", "label": "Responder Braid-S cell-linearity lemma", "expected": "true"},
            {"role": "security_query", "label": "Healed Braid-S plaintext secrecy and post-heal intra-epoch FS", "expected": "true"},
            {"role": "security_query", "label": "Healed Braid-S message secrecy under adversarial Braid-F", "expected": "true"},
            {"role": "security_query", "label": "Healed Braid-S injective agreement under adversarial Braid-F", "expected": "true"},
            {"role": "reachability_sanity", "label": "Reachable PreHealCompromised", "expected": "false"},
            {"role": "reachability_sanity", "label": "Reachable BraidSHealed", "expected": "false"},
            {"role": "reachability_sanity", "label": "Reachable RecvHealedS", "expected": "false"},
        ],
    },
    {
        "model_id": "FG-03",
        "title": "PCS under Braid-S Break (Braid-F ML-KEM + X25519 Heals)",
        "category": "formal_goal",
        "file": "proofs/fg03_pcs_braid_f_heals.pv",
        "linked_threats": ["TM-008", "TM-009", "TM-015"],
        "linked_spec_sections": [
            "SPEC-Sec.4.1",
            "SPEC-Sec.4.2",
            "SPEC-Sec.5.1",
            "SPEC-Sec.5.2",
            "SPEC-Sec.6.2",
            "SPEC-Sec.9.2",
            "SPEC-Sec.9.3",
        ],
        "expected_queries": [
            {"role": "inductive_lemma", "label": "Generator Braid-F cell-linearity lemma", "expected": "true"},
            {"role": "inductive_lemma", "label": "Responder Braid-F cell-linearity lemma", "expected": "true"},
            {"role": "security_query", "label": "Healed Braid-F plaintext secrecy and post-heal intra-epoch FS", "expected": "true"},
            {"role": "security_query", "label": "Healed Braid-F message secrecy under adversarial Braid-S", "expected": "true"},
            {"role": "security_query", "label": "Healed Braid-F injective agreement under adversarial Braid-S", "expected": "true"},
            {"role": "reachability_sanity", "label": "Reachable PreHealCompromisedF", "expected": "false"},
            {"role": "reachability_sanity", "label": "Reachable BraidFHealed", "expected": "false"},
            {"role": "reachability_sanity", "label": "Reachable RecvHealedF", "expected": "false"},
        ],
    },
    {
        "model_id": "FG-04",
        "title": "Cross-Braid Non-Interference and Concurrent Commutativity",
        "category": "formal_goal",
        "file": "proofs/fg04_cross_braid_noninterference.pv",
        "linked_threats": ["TM-008", "TM-015", "TM-016"],
        "linked_spec_sections": [
            "SPEC-Sec.4.1",
            "SPEC-Sec.4.2",
            "SPEC-Sec.5.1",
            "SPEC-Sec.5.2",
            "SPEC-Sec.9.2",
            "SPEC-Sec.9.3",
        ],
        "expected_queries": [
            {"role": "security_query", "label": "Braid-F secrecy under poisoned Braid-S flush and resync", "expected": "true"},
            {"role": "security_query", "label": "Braid-F injective agreement under poisoned Braid-S", "expected": "true"},
            {"role": "security_query", "label": "Braid-S secrecy under poisoned Braid-F flush and resync", "expected": "true"},
            {"role": "security_query", "label": "Braid-S injective agreement under poisoned Braid-F", "expected": "true"},
            {"role": "security_query", "label": "Concurrent commutativity T_S(T_F) = T_F(T_S) keys and live CF/CS state", "expected": "true"},
            {"role": "security_query", "label": "Post-convergence plaintext secrecy", "expected": "true"},
            {"role": "security_query", "label": "Post-convergence injective agreement", "expected": "true"},
            {"role": "reachability_sanity", "label": "Reachable PoisonedBraidSFlushedAndResynced", "expected": "false"},
            {"role": "reachability_sanity", "label": "Reachable PoisonedBraidFFlushedAndResynced", "expected": "false"},
            {"role": "reachability_sanity", "label": "Reachable RecvUnderPoisonS", "expected": "false"},
            {"role": "reachability_sanity", "label": "Reachable RecvUnderPoisonF", "expected": "false"},
            {"role": "reachability_sanity", "label": "Reachable RecvPostConverge", "expected": "false"},
        ],
    },
    {
        "model_id": "FG-05",
        "title": "Downgrade Resistance and Mandatory Suite/Budget Binding",
        "category": "formal_goal",
        "file": "proofs/fg05_downgrade_suite_binding.pv",
        "linked_threats": ["TM-010"],
        "linked_spec_sections": [
            "SPEC-Sec.2.1",
            "SPEC-Sec.2.2",
            "SPEC-Sec.2.3",
            "SPEC-Sec.5.1",
            "SPEC-Sec.5.2",
            "SPEC-Sec.6.2",
            "SPEC-Sec.7.1",
            "SPEC-Sec.7.2",
            "SPEC-Sec.9.3",
        ],
        "expected_queries": [
            {"role": "security_query", "label": "Responder-side injective downgrade-resilient mutual agreement", "expected": "true"},
            {"role": "security_query", "label": "Initiator-side injective downgrade-resilient mutual agreement", "expected": "true"},
            {"role": "security_query", "label": "Forbidden suite and FIXED_PAD=0 unconfirmability", "expected": "true"},
            {"role": "reachability_sanity", "label": "Reachable ConfirmedSessionResp(0x0101 HQC-256)", "expected": "false"},
            {"role": "reachability_sanity", "label": "Reachable ConfirmedSessionResp(0x0102 eFrodoKEM-1344)", "expected": "false"},
            {"role": "reachability_sanity", "label": "Reachable ConfirmedSessionInit", "expected": "false"},
        ],
    },
    {
        "model_id": "FG-06",
        "title": "CMT-4 Context Commitment and MAL-BIND-K-PK Combiner Binding",
        "category": "formal_goal",
        "file": "proofs/fg06_cmt4_malbind_commitment.pv",
        "linked_threats": ["TM-001", "TM-002", "TM-003", "TM-004"],
        "linked_spec_sections": [
            "SPEC-Sec.5.1",
            "SPEC-Sec.5.2",
            "SPEC-Sec.5.3",
            "SPEC-Sec.6.1",
            "SPEC-Sec.6.2",
            "SPEC-Sec.9.3",
        ],
        "expected_queries": [
            {"role": "security_query", "label": "256-bit CTX CMT-4 commitment under Salamander AEAD model", "expected": "true"},
            {"role": "security_query", "label": "DualBraid-v1-Init full-transcript key/ct/pk binding", "expected": "true"},
            {"role": "security_query", "label": "DualBraid-v1-RK-F MAL-BIND-K-PK and DH binding", "expected": "true"},
            {"role": "security_query", "label": "DualBraid-v1-RK-S Leak-Bind-K-PK HQC binding", "expected": "true"},
            {"role": "security_query", "label": "DualBraid-v1-Combine subkey and coordinate binding", "expected": "true"},
            {"role": "security_query", "label": "ML-KEM-1024 seed-only d||z binding uniqueness", "expected": "true"},
            {"role": "reachability_sanity", "label": "Reachable CtxValid", "expected": "false"},
            {"role": "reachability_sanity", "label": "Reachable InitDerived", "expected": "false"},
            {"role": "reachability_sanity", "label": "Reachable BraidFDerived", "expected": "false"},
            {"role": "reachability_sanity", "label": "Reachable BraidSDerived", "expected": "false"},
            {"role": "reachability_sanity", "label": "Reachable CombineDerived", "expected": "false"},
            {"role": "reachability_sanity", "label": "Reachable MlKemSeedBound", "expected": "false"},
        ],
    },
    {
        "model_id": "FG-07",
        "title": "Signal 2026/727 Structural State-Machine Safety",
        "category": "formal_goal",
        "file": "proofs/fg07_signal2026_727_safety.pv",
        "linked_threats": ["TM-012", "TM-013", "TM-014"],
        "linked_spec_sections": [
            "SPEC-Sec.4.1",
            "SPEC-Sec.5.1",
            "SPEC-Sec.5.2",
            "SPEC-Sec.7.1",
            "SPEC-Sec.7.2",
            "SPEC-Sec.7.3",
            "SPEC-Sec.9.3",
        ],
        "expected_queries": [
            {"role": "security_query", "label": "Weak-state SPK_sk_R secrecy under unconfirmed abort", "expected": "true"},
            {"role": "security_query", "label": "Every PersistedSession implies prior SessionConfirmedKey", "expected": "true"},
            {"role": "security_query", "label": "Every PersistedSession implies prior verified RecvInitMsg", "expected": "true"},
            {"role": "security_query", "label": "Initial message secrecy", "expected": "true"},
            {"role": "security_query", "label": "Torsion-mangled X25519 key rejected before session confirm", "expected": "true"},
            {"role": "security_query", "label": "No duplicate confirmed session sharing (RK_F, RK_S)", "expected": "true"},
            {"role": "security_query", "label": "KDF_CK never invoked on NONE_CK sentinel", "expected": "true"},
            {"role": "security_query", "label": "Initial message injective authentication (DEC-012 mutual DH)", "expected": "true"},
            {"role": "reachability_sanity", "label": "Reachable RecvInitMsg", "expected": "false"},
            {"role": "reachability_sanity", "label": "Reachable PendingDiscarded", "expected": "false"},
            {"role": "reachability_sanity", "label": "Reachable PersistedSession", "expected": "false"},
        ],
    },
    {
        "model_id": "NEG-01",
        "title": "Negative Control: Raw XChaCha20-Poly1305 Without 256-Bit CTX",
        "category": "negative_control",
        "file": "proofs/neg01_noncommitting_aead.pv",
        "linked_threats": ["TM-001"],
        "linked_spec_sections": ["SPEC-Sec.5.1", "SPEC-Sec.5.3", "SPEC-Sec.6.2"],
        "expected_queries": [
            {"role": "negative_attack", "label": "Salamander multi-key opening breaks raw AEAD commitment", "expected": "false"},
        ],
    },
    {
        "model_id": "NEG-02",
        "title": "Negative Control: HQC Combiner Omitting pk_backup Binding",
        "category": "negative_control",
        "file": "proofs/neg02_hqc_missing_pk_binding.pv",
        "linked_threats": ["TM-004"],
        "linked_spec_sections": ["SPEC-Sec.5.2", "SPEC-Sec.5.3"],
        "expected_queries": [
            {"role": "negative_attack", "label": "MAL-BIND-K-PK breaks Braid-S public-key binding", "expected": "false"},
        ],
    },
    {
        "model_id": "NEG-03",
        "title": "Negative Control: Handshake Omitting suite_id and Budget B Binding",
        "category": "negative_control",
        "file": "proofs/neg03_downgrade_missing_suite_binding.pv",
        "linked_threats": ["TM-010"],
        "linked_spec_sections": ["SPEC-Sec.2.1", "SPEC-Sec.5.1", "SPEC-Sec.7.1"],
        "expected_queries": [
            {"role": "negative_attack", "label": "MITM silently downgrades suite_id and budget B", "expected": "false"},
        ],
    },
    {
        "model_id": "NEG-04",
        "title": "Negative Control: Persisting Unconfirmed PendingSession (Weak States)",
        "category": "negative_control",
        "file": "proofs/neg04_weak_state_pending_persist.pv",
        "linked_threats": ["TM-012"],
        "linked_spec_sections": ["SPEC-Sec.7.1"],
        "expected_queries": [
            {"role": "negative_attack", "label": "Persisted pending fallback compromises SPK_sk_R", "expected": "false"},
            {"role": "negative_attack", "label": "Unconfirmed PendingSession reaches durable storage", "expected": "false"},
        ],
    },
    {
        "model_id": "NEG-05",
        "title": "Negative Control: X25519 Small-Subgroup Mangle Replay (No Validator)",
        "category": "negative_control",
        "file": "proofs/neg05_x25519_mangle_replay.pv",
        "linked_threats": ["TM-013"],
        "linked_spec_sections": ["SPEC-Sec.7.2"],
        "expected_queries": [
            {"role": "negative_attack", "label": "Mangled EK_I bypasses dedup and duplicates (RK_F, RK_S)", "expected": "false"},
        ],
    },
    {
        "model_id": "NEG-06",
        "title": "Negative Control: KDF_CK Invoked on Public NONE_CK Sentinel",
        "category": "negative_control",
        "file": "proofs/neg06_none_key_kdf_ck.pv",
        "linked_threats": ["TM-014"],
        "linked_spec_sections": ["SPEC-Sec.4.1", "SPEC-Sec.7.3"],
        "expected_queries": [
            {"role": "negative_attack", "label": "KDF_CK executes on NONE_CK sentinel", "expected": "false"},
            {"role": "negative_attack", "label": "Attacker decrypts message encrypted under NONE_CK", "expected": "false"},
        ],
    },
    {
        "model_id": "NEG-07",
        "title": "DualBraid v1.0 Regression Control: Raw (RK_F, RK_S) Intra-Epoch FS Break",
        "category": "negative_control",
        "file": "proofs/neg07_v10_raw_rk_intra_epoch_fs.pv",
        "linked_threats": ["TM-012", "TM-018"],
        "linked_spec_sections": ["SPEC-Sec.4.1", "SPEC-Sec.5.1", "SPEC-Sec.5.2"],
        "expected_queries": [
            {"role": "negative_attack", "label": "v1.0 CompromiseRK recomputes CK_0 and decrypts prior msg 0", "expected": "false"},
        ],
    },
    {
        "model_id": "NEG-08",
        "title": "DualBraid v1.0 Regression Control: Missing Initiator Identity Auth",
        "category": "negative_control",
        "file": "proofs/neg08_v10_missing_initiator_auth.pv",
        "linked_threats": ["TM-010"],
        "linked_spec_sections": ["SPEC-Sec.5.1", "SPEC-Sec.7.1"],
        "expected_queries": [
            {"role": "negative_attack", "label": "v1.0 active adversary impersonates Initiator to Responder", "expected": "false"},
        ],
    },
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_verdict(result_line: str) -> str:
    stripped = result_line.strip()
    if stripped.endswith("is true."):
        return "true"
    if stripped.endswith("is false."):
        return "false"
    if stripped.endswith("cannot be proved."):
        return "cannot be proved"
    return "unknown"


def get_tool_provenance() -> dict[str, str]:
    banner_proc = subprocess.run(
        ["docker", "run", "--rm", IMAGE_TAG, "proverif", "-help"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    banner_line = ""
    for line in (banner_proc.stdout + "\n" + banner_proc.stderr).splitlines():
        if line.strip().startswith("Proverif "):
            banner_line = line.strip()
            break
    if not banner_line:
        raise RuntimeError(
            f"Failed to read ProVerif banner from {IMAGE_TAG}: exit={banner_proc.returncode}"
        )

    img_proc = subprocess.run(
        ["docker", "image", "inspect", IMAGE_TAG, "--format", "{{.Id}}"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    image_id = img_proc.stdout.strip() if img_proc.returncode == 0 else "unknown"

    ver_proc = subprocess.run(
        ["docker", "version", "--format", "{{.Server.Version}}"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    docker_version = ver_proc.stdout.strip() if ver_proc.returncode == 0 else "unknown"

    return {
        "docker_image": IMAGE_TAG,
        "docker_image_id": image_id,
        "docker_server_version": docker_version,
        "proverif_version": "2.05",
        "proverif_tarball_sha256": PROVERIF_TARBALL_SHA256,
        "proverif_banner": banner_line,
    }


def run_single_model(repo_root: Path, spec: dict[str, Any]) -> dict[str, Any]:
    proofs_dir = repo_root / "proofs"
    pv_path = repo_root / spec["file"]
    pv_name = pv_path.name
    mount_spec = f"{proofs_dir.as_posix()}:/work:ro"

    cmd = [
        "docker",
        "run",
        "--rm",
        "--volume",
        mount_spec,
        "--workdir",
        "/work",
        IMAGE_TAG,
        "proverif",
        pv_name,
    ]
    t0 = time.perf_counter()
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    elapsed_s = round(time.perf_counter() - t0, 3)

    combined = proc.stdout + ("\n" + proc.stderr if proc.stderr else "")
    primary_lines: list[str] = []
    secondary_lines: list[str] = []
    error_lines: list[str] = []

    for raw_line in combined.splitlines():
        line = raw_line.strip()
        if line.startswith("RESULT ("):
            secondary_lines.append(line)
        elif line.startswith("RESULT "):
            primary_lines.append(line)
        elif re.match(r"^(Error|Syntax error|File .* line )", line):
            error_lines.append(line)

    cannot_be_proved_count = sum(
        1 for line in primary_lines if parse_verdict(line) == "cannot be proved"
    )
    expected_queries = spec["expected_queries"]
    query_records: list[dict[str, Any]] = []
    all_matched = (
        proc.returncode == 0
        and len(error_lines) == 0
        and cannot_be_proved_count == 0
        and len(primary_lines) == len(expected_queries)
    )

    for idx, exp in enumerate(expected_queries):
        if idx < len(primary_lines):
            res_line = primary_lines[idx]
            actual = parse_verdict(res_line)
        else:
            res_line = "<MISSING RESULT LINE>"
            actual = "missing"
        matched = actual == exp["expected"]
        if not matched:
            all_matched = False
        query_records.append(
            {
                "index": idx + 1,
                "role": exp["role"],
                "label": exp["label"],
                "expected": exp["expected"],
                "actual": actual,
                "matched": matched,
                "result_line": res_line,
            }
        )

    if len(primary_lines) > len(expected_queries):
        for extra_idx in range(len(expected_queries), len(primary_lines)):
            res_line = primary_lines[extra_idx]
            all_matched = False
            query_records.append(
                {
                    "index": extra_idx + 1,
                    "role": "unexpected",
                    "label": "Unexpected extra RESULT line",
                    "expected": "none",
                    "actual": parse_verdict(res_line),
                    "matched": False,
                    "result_line": res_line,
                }
            )

    return {
        "model_id": spec["model_id"],
        "title": spec["title"],
        "category": spec["category"],
        "file": spec["file"],
        "sha256": sha256_file(pv_path),
        "linked_threats": spec["linked_threats"],
        "linked_spec_sections": spec["linked_spec_sections"],
        "exit_code": proc.returncode,
        "elapsed_seconds": elapsed_s,
        "primary_result_count": len(primary_lines),
        "expected_result_count": len(expected_queries),
        "cannot_be_proved_count": cannot_be_proved_count,
        "error_lines": error_lines,
        "secondary_result_lines": secondary_lines,
        "queries": query_records,
        "passed": all_matched,
    }


def collect_file_digests(repo_root: Path) -> dict[str, str]:
    targets = [
        "spec/SPEC_V1.md",
        "proofs/Dockerfile",
        "proofs/run_proverif.py",
    ]
    if (repo_root / "proofs/test_proverif_suite.py").exists():
        targets.append("proofs/test_proverif_suite.py")
    for spec in MODEL_SPECS:
        targets.append(spec["file"])

    digests: dict[str, str] = {}
    for rel in sorted(set(targets)):
        full = repo_root / rel
        if full.exists():
            digests[rel] = sha256_file(full)
    return digests


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run DualBraid v1.1 (DEC-012) ProVerif 2.05 verification suite."
    )
    parser.add_argument(
        "--only",
        nargs="*",
        default=None,
        help="Optional subset of model IDs (e.g., FG-01 NEG-07); skips writing results JSON.",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=1,
        help="Concurrent Docker invocations (default: 1 for deterministic sequential runs).",
    )
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    provenance = get_tool_provenance()

    selected = MODEL_SPECS
    if args.only:
        wanted = set(args.only)
        selected = [s for s in MODEL_SPECS if s["model_id"] in wanted]
        if not selected:
            print(f"No models matched --only={args.only}", file=sys.stderr)
            return 2

    suite_t0 = time.perf_counter()
    results_by_id: dict[str, dict[str, Any]] = {}

    if args.workers <= 1:
        for spec in selected:
            rec = run_single_model(repo_root, spec)
            results_by_id[rec["model_id"]] = rec
            status = "PASS" if rec["passed"] else "FAIL"
            print(
                f"[{status}] {rec['model_id']} ({rec['file']}): "
                f"{rec['primary_result_count']}/{rec['expected_result_count']} results, "
                f"cannot_be_proved={rec['cannot_be_proved_count']}, "
                f"{rec['elapsed_seconds']:.2f}s"
            )
    else:
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            fut_map = {
                pool.submit(run_single_model, repo_root, spec): spec["model_id"]
                for spec in selected
            }
            for fut in as_completed(fut_map):
                rec = fut.result()
                results_by_id[rec["model_id"]] = rec
                status = "PASS" if rec["passed"] else "FAIL"
                print(
                    f"[{status}] {rec['model_id']} ({rec['file']}): "
                    f"{rec['primary_result_count']}/{rec['expected_result_count']} results, "
                    f"cannot_be_proved={rec['cannot_be_proved_count']}, "
                    f"{rec['elapsed_seconds']:.2f}s"
                )

    ordered_results = [results_by_id[s["model_id"]] for s in selected]
    total_elapsed = round(time.perf_counter() - suite_t0, 3)

    fg_models = [r for r in ordered_results if r["category"] == "formal_goal"]
    neg_models = [r for r in ordered_results if r["category"] == "negative_control"]

    total_queries = sum(r["primary_result_count"] for r in ordered_results)
    total_true = sum(
        1 for r in ordered_results for q in r["queries"] if q["actual"] == "true"
    )
    total_false = sum(
        1 for r in ordered_results for q in r["queries"] if q["actual"] == "false"
    )
    total_cannot = sum(r["cannot_be_proved_count"] for r in ordered_results)
    all_passed = all(r["passed"] for r in ordered_results) and total_cannot == 0

    summary = {
        "protocol_version": "DualBraid v1.1 (DEC-012)",
        "pbi_id": "PBI-005",
        "models_run": len(ordered_results),
        "formal_goal_models": len(fg_models),
        "negative_control_models": len(neg_models),
        "models_passed": sum(1 for r in ordered_results if r["passed"]),
        "total_primary_queries": total_queries,
        "total_true": total_true,
        "total_false": total_false,
        "total_cannot_be_proved": total_cannot,
        "total_elapsed_seconds": total_elapsed,
        "all_passed": all_passed,
    }

    payload = {
        "schema_version": "1.0",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "provenance": provenance,
        "summary": summary,
        "file_digests_sha256": collect_file_digests(repo_root),
        "models": ordered_results,
    }

    if not args.only:
        out_path = repo_root / "proofs" / "results_pbi005.json"
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {out_path.relative_to(repo_root).as_posix()}")

    print(
        f"SUMMARY: passed={summary['models_passed']}/{summary['models_run']} "
        f"queries={summary['total_primary_queries']} "
        f"(true={summary['total_true']}, false={summary['total_false']}, "
        f"cannot_be_proved={summary['total_cannot_be_proved']}) "
        f"elapsed={summary['total_elapsed_seconds']:.2f}s"
    )
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
