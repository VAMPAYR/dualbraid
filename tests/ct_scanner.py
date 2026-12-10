"""Upgraded SPEC-Sec.8.3 dual-profile Rust LLVM IR and Intel x86_64 assembly constant-time scanner.

Compiles `impl/dualbraid-core` with `--release --features ct-audit-exports` across two profiles:
  1. `baseline_x86_64` (`-C codegen-units=1 -C panic=abort`)
  2. `avx2_x86_64` (`-C codegen-units=1 -C panic=abort -C target-feature=+avx2`)

Enforces all EXP-003 invariants plus all three SPEC-Sec.8.3 hardening upgrades:
  - Rule 1: Rejects both scalar `select i1` and vectorized `select <N x i1>` in hardened symbols.
  - Rule 2: Flags unscaled `[base + reg]` byte-table memory loads (excluding register-only ALU
    `lea` and stack `[rsp + imm]` / `[rbp + imm]` spills), Intel/AT&T scaled indexed
    `[base + scale*idx]` / `[base + idx*scale]` loads, and `[rip + ...]` LUT loads including
    static table address materialization (`lea reg, [rip + ...]`).
  - Rule 3: Validates every loop-header `phi` back-edge in LLVM IR to require a constant integer
    literal stride before classifying any `br i1` as `loop_counter_br_i1`.
  - Whole-crate `CT-REQ-07` zero floating-point verification across every emitted IR/ASM function
    and every `impl/dualbraid-core/src/*.rs` source file.
  - Active target supply-chain and `Cargo.lock` verification (`CT-REQ-08`, `DEC-014`).
  - Live compiled negative-control non-vacuity checks plus synthetic IR/ASM self-tests.

Writes machine-readable audit receipts to `tests/results_v2_ct.json` using strictly relative
repository paths (`DIR-004`).
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
IMPL_DIR = REPO_ROOT / "impl"
CARGO_TOML_PATH = IMPL_DIR / "Cargo.toml"
CARGO_LOCK_PATH = IMPL_DIR / "Cargo.lock"
CORE_SRC_DIR = IMPL_DIR / "dualbraid-core" / "src"
TARGET_AUDIT_ROOT = IMPL_DIR / "target" / "ct_audit"
RESULTS_JSON_PATH = TESTS_DIR / "results_v2_ct.json"

HARDENED_SYMBOLS: List[str] = [
    "dualbraid_gf16_mul_ct",
    "dualbraid_gf16_inv_ct",
    "dualbraid_hqc_find_peaks_ct",
    "dualbraid_hqc_rm_decode_ct",
    "dualbraid_hqc_rs_decode_ct",
    "dualbraid_hqc_gf256_mul_ct",
    "dualbraid_hqc_gf256_inv_ct",
    "dualbraid_hqc_scatter_bit_ct",
    "dualbraid_hqc_sample_rej_fixed_ct",
    "dualbraid_hqc_sample_mod_ct",
    "dualbraid_hqc_poly_mul_mod_ct",
    "dualbraid_hqc_fo_verify_select_32_ct",
    "dualbraid_efrodo_sample_ct",
    "dualbraid_efrodo_decode_ct",
    "dualbraid_fo_verify_select_32_ct",
    "dualbraid_ct_eq_32",
    "dualbraid_x25519_canonical_lt_p_ct",
]

# Scalar / fixed-size kernels that MUST emit zero indexed or unscaled memory loads and zero LUTs.
TABLE_FREE_HARDENED_SYMBOLS: Set[str] = {
    "dualbraid_gf16_mul_ct",
    "dualbraid_gf16_inv_ct",
    "dualbraid_hqc_gf256_mul_ct",
    "dualbraid_hqc_gf256_inv_ct",
    "dualbraid_efrodo_sample_ct",
    "dualbraid_ct_eq_32",
    "dualbraid_x25519_canonical_lt_p_ct",
}

# Array-input kernels that iterate linearly with public constant-step counters over pointer args
# (zero `[rip + ...]` LUT loads, zero secret branches, zero `select`, zero `cmov`, zero `div`).
LINEAR_SCAN_HARDENED_SYMBOLS: Set[str] = {
    "dualbraid_hqc_find_peaks_ct",
    "dualbraid_hqc_rm_decode_ct",
    "dualbraid_hqc_rs_decode_ct",
    "dualbraid_hqc_scatter_bit_ct",
    "dualbraid_hqc_sample_rej_fixed_ct",
    "dualbraid_hqc_sample_mod_ct",
    "dualbraid_hqc_poly_mul_mod_ct",
    "dualbraid_hqc_fo_verify_select_32_ct",
    "dualbraid_efrodo_decode_ct",
    "dualbraid_fo_verify_select_32_ct",
}

NEGATIVE_CONTROL_SYMBOLS: List[str] = [
    "neg_ctrl_rm_naive_leaky",
    "neg_ctrl_div",
    "neg_ctrl_var_step_phi_loop",
    "neg_ctrl_unscaled_table_load",
    "neg_ctrl_vector_select",
    "neg_ctrl_scaled_u16_lut",
]

ALL_SYMBOLS: List[str] = HARDENED_SYMBOLS + NEGATIVE_CONTROL_SYMBOLS

PROFILES: Dict[str, List[str]] = {
    "baseline_x86_64": [
        "--emit=llvm-ir,asm",
        "-C",
        "codegen-units=1",
        "-C",
        "panic=abort",
        "-C",
        "llvm-args=-x86-asm-syntax=intel",
    ],
    "avx2_x86_64": [
        "--emit=llvm-ir,asm",
        "-C",
        "codegen-units=1",
        "-C",
        "panic=abort",
        "-C",
        "target-feature=+avx2",
        "-C",
        "llvm-args=-x86-asm-syntax=intel",
    ],
}

BANNED_CRATES: Set[str] = {
    "pqc_kyber",
    "cosmian_kyber",
    "pqcrypto-hqc",
    "pqcrypto-classicmceliece",
    "classic-mceliece-rust",
    "ic-frodokem",
    "backbone-hqc",
}

FORBIDDEN_ACTIVE_BUILD_CRATES: Set[str] = {
    "cc",
    "cmake",
    "bindgen",
    "clang-sys",
    "oqs-sys",
    "crabgrind",
}

# -----------------------------------------------------------------------------
# Intel-syntax x86_64 assembly regexes (EXP-003 + SPEC-Sec.8.3 Rule 2)
# -----------------------------------------------------------------------------
RE_ASM_JCC = re.compile(
    r"^\s+(j(?:e|ne|z|nz|l|le|g|ge|a|ae|b|be|s|ns|o|no|p|np|c|nc|pe|po))\s+(\S+)"
)
RE_ASM_CMOV = re.compile(r"^\s+(cmov\w+)\s+")
RE_ASM_DIV = re.compile(r"^\s+(div|idiv)\s+")
RE_ASM_FLOAT = re.compile(
    r"^\s+("
    r"v?(?:add|sub|mul|div|sqrt|rcp|rsqrt|min|max|cmp|ucomi|comi|round|hadd|hsub|addsub|dp|"
    r"fmadd\w*|fmsub\w*|fnmadd\w*|fnmsub\w*|cvt\w*)(?:ss|sd|ps|pd)"
    r"|f(?:ld\w*|st\w*|add\w*|sub\w*|mul\w*|div\w*|com\w*|ucom\w*|sqrt|abs|chs|scale|prem\w*)"
    r")\b"
)
RE_ASM_CALL = re.compile(r"^\s+call\s+(\S+)")
RE_ASM_LEA = re.compile(r"^\s+lea\b")
RE_ASM_FLAG_SETTER = re.compile(r"^\s+(cmp|test|dec|inc|sub|add|and|or|xor|vptest|ptest)\b(.*)$")
RE_ASM_CMP_REG_IMM = re.compile(
    r"^\s+cmp\s+(?:r(?:ax|bx|cx|dx|si|di|bp|sp|8|9|10|11|12|13|14|15)[dwb]?|"
    r"e(?:ax|bx|cx|dx|si|di|bp|sp)|[abcd][xlh]|si|di|bp|sp),\s*-?\d+$"
)
RE_ASM_DEC_REG = re.compile(
    r"^\s+dec\s+(?:r(?:ax|bx|cx|dx|si|di|bp|sp|8|9|10|11|12|13|14|15)[dwb]?|"
    r"e(?:ax|bx|cx|dx|si|di|bp|sp)|[abcd][xlh]|si|di|bp|sp)$"
)
# Constant-stride loop-counter updates emitted by LLVM LSR (e.g. `add rax, -2`, `add rcx, -1`).
RE_ASM_CONST_STEP_REG = re.compile(
    r"^\s+(?:add|sub)\s+(?:r(?:ax|bx|cx|dx|si|di|bp|sp|8|9|10|11|12|13|14|15)[dwb]?|"
    r"e(?:ax|bx|cx|dx|si|di|bp|sp)|[abcd][xlh]|si|di|bp|sp),\s*-?(?:1|2|4|8|16|32|64)$"
)
# Match both LLVM Intel syntax (`[base + 2*reg]`) and `*`-before-scale (`[base + reg*2]`).
RE_ASM_SCALED_MEM = re.compile(r"\[[^\]]*(?:\b[1248]\s*\*|\*\s*[1248]\b)[^\]]*\]")
# SPEC-Sec.8.3 Rule 2: unscaled [base + reg (+ disp)] byte-table memory operand across all 32/64-bit
# GP registers (including rbp/ebp and r8d..r15d; excluding rsp/esp/rip).
_GP_REG = r"(?:r(?:ax|bx|cx|dx|si|di|bp|(?:1[0-5]|[89])d?)|e(?:ax|bx|cx|dx|si|di|bp))"
RE_ASM_UNSCALED_REG_MEM = re.compile(
    rf"\[\s*{_GP_REG}\s*\+\s*{_GP_REG}(?:\s*[+-]\s*(?:0x[0-9a-fA-F]+|\d+))?\s*\]"
)
RE_ASM_RIP_REL = re.compile(r"\[rip\s*[+-]")
RE_ASM_LLVM_CONST_POOL = re.compile(r"\[rip\s*\+\s*(?:__(?:x|y)mm@[0-9a-fA-F]+|\.LCPI\d+_\d+)\]")

# -----------------------------------------------------------------------------
# LLVM IR regexes (EXP-003 + SPEC-Sec.8.3 Rules 1 and 3)
# -----------------------------------------------------------------------------
RE_IR_BR_I1 = re.compile(
    r"^\s+br\s+i1\s+(%[A-Za-z0-9_.-]+),\s+label\s+(%[A-Za-z0-9_.-]+),\s+label\s+(%[A-Za-z0-9_.-]+)"
)
RE_IR_ICMP_DEF = re.compile(
    r"^\s+(%[A-Za-z0-9_.-]+)\s*=\s*icmp\s+(\w+)\s+(i\d+)\s+([^,]+),\s*([^\s;]+)"
)
RE_IR_PHI_FULL = re.compile(r"^\s+(%[A-Za-z0-9_.-]+)\s*=\s*phi\s+i\d+\s+(.*)$")
RE_IR_PHI_INCOMING = re.compile(r"\[\s*([^,\]]+?)\s*,\s*(%[A-Za-z0-9_.-]+)\s*\]")
RE_IR_ARITH_OP = re.compile(
    r"^\s+(%[A-Za-z0-9_.-]+)\s*=\s*(add|sub)\s+(?:nuw\s+|nsw\s+)*i\d+\s+([^,]+),\s*([^\s;]+)"
)
RE_IR_INT_LIT = re.compile(r"^-?\d+$")
RE_IR_SELECT_SCALAR = re.compile(r"\bselect\s+i1\b")
# SPEC-Sec.8.3 Rule 1: vectorized select <N x i1> (including scalable <vscale x N x i1>).
RE_IR_SELECT_VECTOR = re.compile(r"\bselect\s+<\s*(?:vscale\s+x\s+)?\d+\s*x\s*i1\s*>")
RE_IR_DIV_REM = re.compile(r"=\s*(?:u|s)(?:div|rem)\b")
RE_IR_FLOAT_OP = re.compile(
    r"\b(?:fadd|fsub|fmul|fdiv|frem|fcmp|fneg|fpext|fptrunc|sitofp|uitofp|fptosi|fptoui)\b"
)
RE_IR_FLOAT_TYPE = re.compile(r"\b(?:float|double|half|bfloat|fp128)\b")
RE_IR_MINMAX = re.compile(r"@llvm\.[us](?:max|min)\.[A-Za-z0-9_.]+")
RE_IR_ABS = re.compile(r"@llvm\.abs\.[A-Za-z0-9_.]+")
RE_IR_CALL_TARGET = re.compile(r"call\b[^\n]*@([A-Za-z0-9_$.\"-]+)")
RE_RUST_FLOAT_TOKEN = re.compile(r"\b(?:f32|f64)\b")


def _run_checked(cmd: List[str], cwd: Path | None = None) -> str:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd is not None else None,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (exit={proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc.stdout


def get_toolchain_metadata() -> Dict[str, str]:
    rustc_v = _run_checked(["rustc", "--version"]).strip()
    rustc_vv = _run_checked(["rustc", "-vV"]).strip()
    cargo_v = _run_checked(["cargo", "--version"]).strip()
    parsed: Dict[str, str] = {
        "rustc_version": rustc_v,
        "cargo_version": cargo_v,
    }
    for line in rustc_vv.splitlines()[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            norm_key = re.sub(r"[\s-]+", "_", k.strip().lower())
            parsed[norm_key] = v.strip()
    return parsed


def _newest_artifact(deps_dir: Path, suffix: str) -> Path:
    candidates = sorted(
        deps_dir.glob(f"dualbraid_core-*.{suffix}"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    if not candidates:
        raise FileNotFoundError(f"Expected dualbraid_core-*.{suffix} missing in {deps_dir}")
    return candidates[0]


def compile_profiles() -> Dict[str, Dict[str, Path]]:
    outputs: Dict[str, Dict[str, Path]] = {}
    for profile_name, rustc_flags in PROFILES.items():
        target_dir = TARGET_AUDIT_ROOT / profile_name
        target_dir.mkdir(parents=True, exist_ok=True)
        cmd = [
            "cargo",
            "rustc",
            "--manifest-path",
            str(CARGO_TOML_PATH),
            "--package",
            "dualbraid-core",
            "--lib",
            "--release",
            "--features",
            "ct-audit-exports",
            "--target-dir",
            str(target_dir),
            "--",
            *rustc_flags,
        ]
        _run_checked(cmd, cwd=REPO_ROOT)
        deps_dir = target_dir / "release" / "deps"
        ll_path = _newest_artifact(deps_dir, "ll")
        s_path = _newest_artifact(deps_dir, "s")
        outputs[profile_name] = {"ll": ll_path, "s": s_path}
    return outputs


def extract_llvm_ir_functions(ll_text: str, symbols: List[str] | None = None) -> Dict[str, List[str]]:
    target_set = set(symbols) if symbols is not None else set(ALL_SYMBOLS)
    funcs: Dict[str, List[str]] = {}
    lines = ll_text.splitlines()
    cur_sym: str | None = None
    buf: List[str] = []
    for line in lines:
        if cur_sym is None:
            if line.startswith("define "):
                for sym in target_set:
                    if f"@{sym}(" in line:
                        cur_sym = sym
                        buf = [line]
                        break
        else:
            buf.append(line)
            if line == "}":
                funcs[cur_sym] = buf
                cur_sym = None
                buf = []
    return funcs


def _extract_all_ir_definitions(ll_text: str) -> List[Tuple[str, List[str]]]:
    defs: List[Tuple[str, List[str]]] = []
    cur_name: str | None = None
    buf: List[str] = []
    for line in ll_text.splitlines():
        if cur_name is None:
            if line.startswith("define "):
                m = re.search(r"@(?:\"([^\"]+)\"|([A-Za-z0-9_$.-]+))\(", line)
                cur_name = (m.group(1) or m.group(2)) if m else "unknown"
                buf = [line]
        else:
            buf.append(line)
            if line == "}":
                defs.append((cur_name, buf))
                cur_name = None
                buf = []
    return defs


def _validate_constant_step_ivs(body_lines: List[str]) -> Tuple[Set[str], Dict[str, bool]]:
    """SPEC-Sec.8.3 Rule 3: prove each phi induction variable steps by a constant integer literal."""
    phi_defs: Dict[str, List[Tuple[str, str]]] = {}
    arith_defs: Dict[str, Tuple[str, str, str]] = {}

    for line in body_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith(";"):
            continue
        pm = RE_IR_PHI_FULL.match(line)
        if pm:
            var = pm.group(1)
            incoming = [(v.strip(), b.strip()) for v, b in RE_IR_PHI_INCOMING.findall(pm.group(2))]
            phi_defs[var] = incoming
            continue
        am = RE_IR_ARITH_OP.match(line)
        if am:
            arith_defs[am.group(1)] = (am.group(2), am.group(3).strip(), am.group(4).strip())

    def _is_const_step_of(val: str, phi_var: str) -> bool:
        info = arith_defs.get(val)
        if info is None:
            return False
        op, lhs, rhs = info
        if op == "add":
            if lhs == phi_var and RE_IR_INT_LIT.fullmatch(rhs) and int(rhs) != 0:
                return True
            if rhs == phi_var and RE_IR_INT_LIT.fullmatch(lhs) and int(lhs) != 0:
                return True
            return False
        if op == "sub":
            return lhs == phi_var and RE_IR_INT_LIT.fullmatch(rhs) and int(rhs) != 0
        return False

    valid_ivs: Set[str] = set()
    phi_validation: Dict[str, bool] = {}

    for phi_var, incoming in phi_defs.items():
        if not incoming:
            phi_validation[phi_var] = False
            continue
        has_const_init = False
        has_backedge_step = False
        all_ok = True
        # Validate every incoming SSA value regardless of LLVM basic-block textual layout order:
        # each edge MUST be either a constant integer literal (entry init) or a constant non-zero
        # arithmetic step of `phi_var` (latch back-edge).
        for val, _pred_bb in incoming:
            if RE_IR_INT_LIT.fullmatch(val):
                has_const_init = True
            elif _is_const_step_of(val, phi_var):
                has_backedge_step = True
            else:
                all_ok = False
        is_valid = all_ok and has_const_init and has_backedge_step
        phi_validation[phi_var] = is_valid
        if is_valid:
            valid_ivs.add(phi_var)
            for val, _pred_bb in incoming:
                if _is_const_step_of(val, phi_var):
                    valid_ivs.add(val)

    return valid_ivs, phi_validation


def analyze_llvm_ir_function(sym: str, lines: List[str]) -> Dict[str, Any]:
    body_lines = lines[1:-1] if len(lines) >= 2 else lines
    valid_ivs, phi_validation = _validate_constant_step_ivs(body_lines)

    icmp_defs: Dict[str, Tuple[str, str, str, str, str]] = {}
    seen_labels: Set[str] = set()
    br_records: List[Dict[str, Any]] = []

    select_scalar_count = 0
    select_vector_count = 0
    div_rem_count = 0
    float_op_count = 0
    float_type_count = 0
    black_box_asm_count = 0
    minmax_calls: List[str] = []
    abs_calls: List[str] = []
    non_llvm_calls: List[str] = []
    panic_calls: List[str] = []

    for line in body_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith(";"):
            continue
        lbl_match = re.match(r"^([A-Za-z0-9_.-]+):", line)
        if lbl_match:
            seen_labels.add(f"%{lbl_match.group(1)}")
            continue

        im = RE_IR_ICMP_DEF.match(line)
        if im:
            icmp_defs[im.group(1)] = (
                im.group(2),
                im.group(3),
                im.group(4).strip(),
                im.group(5).strip(),
                stripped,
            )

        bm = RE_IR_BR_I1.match(line)
        if bm:
            cond_var, t_lbl, f_lbl = bm.group(1), bm.group(2), bm.group(3)
            icmp_info = icmp_defs.get(cond_var)
            has_backedge = (t_lbl in seen_labels) or (f_lbl in seen_labels)
            is_const_loop = False
            icmp_line = ""
            if icmp_info is not None:
                pred, _ty, lhs, rhs, icmp_line = icmp_info
                lhs_is_iv = lhs in valid_ivs
                rhs_is_const = bool(RE_IR_INT_LIT.fullmatch(rhs))
                if has_backedge and lhs_is_iv and rhs_is_const and pred in {"eq", "ne", "ult", "slt"}:
                    is_const_loop = True
            br_records.append(
                {
                    "cond": cond_var,
                    "true_label": t_lbl,
                    "false_label": f_lbl,
                    "has_backedge": has_backedge,
                    "icmp": icmp_line,
                    "classification": "loop_counter_br_i1" if is_const_loop else "secret_or_data_br_i1",
                }
            )

        select_scalar_count += len(RE_IR_SELECT_SCALAR.findall(line))
        select_vector_count += len(RE_IR_SELECT_VECTOR.findall(line))
        div_rem_count += len(RE_IR_DIV_REM.findall(line))
        float_op_count += len(RE_IR_FLOAT_OP.findall(line))
        float_type_count += len(RE_IR_FLOAT_TYPE.findall(line))
        if "asm sideeffect" in line:
            black_box_asm_count += 1
        minmax_calls.extend(RE_IR_MINMAX.findall(line))
        abs_calls.extend(RE_IR_ABS.findall(line))

        for target in RE_IR_CALL_TARGET.findall(line):
            clean_target = target.strip('"')
            if "panic" in clean_target.lower() or "expect_failed" in clean_target.lower():
                panic_calls.append(clean_target)
            if not clean_target.startswith("llvm."):
                non_llvm_calls.append(clean_target)

    loop_br_count = sum(1 for r in br_records if r["classification"] == "loop_counter_br_i1")
    secret_br_count = sum(1 for r in br_records if r["classification"] == "secret_or_data_br_i1")

    return {
        "symbol": sym,
        "ir_line_count": len(lines),
        "total_br_i1": len(br_records),
        "loop_counter_br_i1": loop_br_count,
        "secret_or_data_br_i1": secret_br_count,
        "br_i1_details": br_records,
        "phi_constant_step_validation": phi_validation,
        "select_i1_count": select_scalar_count,
        "select_vec_i1_count": select_vector_count,
        "total_select_count": select_scalar_count + select_vector_count,
        "minmax_intrinsic_count": len(minmax_calls),
        "minmax_intrinsics": minmax_calls,
        "abs_intrinsic_count": len(abs_calls),
        "div_rem_count": div_rem_count,
        "float_op_count": float_op_count,
        "float_type_count": float_type_count,
        "black_box_asm_count": black_box_asm_count,
        "panic_call_count": len(panic_calls),
        "non_llvm_calls": non_llvm_calls,
    }


def extract_x86_asm_functions(asm_text: str, symbols: List[str] | None = None) -> Dict[str, List[str]]:
    target_set = set(symbols) if symbols is not None else set(ALL_SYMBOLS)
    funcs: Dict[str, List[str]] = {}
    lines = asm_text.splitlines()
    cur_sym: str | None = None
    buf: List[str] = []
    for line in lines:
        stripped = line.strip()
        if cur_sym is not None:
            is_new_directive = (
                stripped.startswith(".section")
                or stripped.startswith(".def ")
                or stripped.startswith(".globl ")
                or stripped.startswith(".text")
                or stripped.startswith(".data")
                or stripped.startswith(".rdata")
            )
            is_new_top_label = bool(re.match(r"^[^.\s][A-Za-z0-9_$.@]*:$", line))
            if is_new_directive or is_new_top_label:
                funcs[cur_sym] = buf
                cur_sym = None
                buf = []
                # Fall through so this line can start another target symbol if matching.
            else:
                buf.append(line)
                if stripped == ".seh_endproc":
                    funcs[cur_sym] = buf
                    cur_sym = None
                    buf = []
                continue
        m = re.match(r"^([A-Za-z0-9_$.@]+):$", line)
        if m and m.group(1) in target_set:
            cur_sym = m.group(1)
            buf = [line]
    if cur_sym is not None and buf:
        funcs[cur_sym] = buf
    return funcs


def analyze_x86_asm_function(sym: str, lines: List[str]) -> Dict[str, Any]:
    labels_seen: Set[str] = set()
    jcc_records: List[Dict[str, Any]] = []
    cmov_instructions: List[str] = []
    div_instructions: List[str] = []
    float_instructions: List[str] = []
    call_targets: List[str] = []
    rip_rel_loads: List[str] = []
    non_const_pool_rip_rel_loads: List[str] = []
    scaled_mem_loads: List[str] = []
    unscaled_reg_mem_loads: List[str] = []
    recent_instructions: List[str] = []

    for line in lines[1:]:
        stripped = line.strip()
        if (
            not stripped
            or stripped.startswith("#")
            or stripped.startswith(".seh_")
            or stripped.startswith(".p2align")
        ):
            continue
        lm = re.match(r"^(\.L\w+):", line)
        if lm:
            labels_seen.add(lm.group(1))
            continue

        jm = RE_ASM_JCC.match(line)
        if jm:
            mnemonic, target = jm.group(1), jm.group(2)
            direction = "backward" if target in labels_seen else "forward"
            flag_setter = ""
            for prev in reversed(recent_instructions[-4:]):
                if RE_ASM_FLAG_SETTER.match(prev):
                    flag_setter = prev.strip()
                    break
            is_fixed_loop_backedge = (
                direction == "backward"
                and mnemonic in {"jne", "jnz", "jb", "jl"}
                and (
                    bool(RE_ASM_CMP_REG_IMM.match(" " + flag_setter))
                    or bool(RE_ASM_DEC_REG.match(" " + flag_setter))
                    or bool(RE_ASM_CONST_STEP_REG.match(" " + flag_setter))
                )
            )
            jcc_records.append(
                {
                    "instruction": stripped,
                    "mnemonic": mnemonic,
                    "target": target,
                    "direction": direction,
                    "flag_setter": flag_setter,
                    "classification": (
                        "fixed_loop_backedge_jcc"
                        if is_fixed_loop_backedge
                        else "secret_or_nonloop_jcc"
                    ),
                }
            )

        if RE_ASM_CMOV.match(line):
            cmov_instructions.append(stripped)
        if RE_ASM_DIV.match(line):
            div_instructions.append(stripped)
        if RE_ASM_FLOAT.match(line):
            float_instructions.append(stripped)
        cm = RE_ASM_CALL.match(line)
        if cm:
            call_targets.append(cm.group(1))

        # Rule 2 memory/table checks:
        # Always flag `[rip + ...]` even on `lea` (static table address materialization such as
        # `lea rcx, [rip + __unnamed_gf16_log]`), keeping the `lea` exemption strictly for
        # register-only ALU address arithmetic (`lea r8, [rcx + rdx]`).
        if RE_ASM_RIP_REL.search(line):
            rip_rel_loads.append(stripped)
            if not RE_ASM_LLVM_CONST_POOL.search(line):
                non_const_pool_rip_rel_loads.append(stripped)
        is_lea = bool(RE_ASM_LEA.match(line))
        if not is_lea:
            if RE_ASM_SCALED_MEM.search(line):
                scaled_mem_loads.append(stripped)
            if RE_ASM_UNSCALED_REG_MEM.search(line):
                unscaled_reg_mem_loads.append(stripped)

        recent_instructions.append(line)

    loop_jcc = sum(1 for r in jcc_records if r["classification"] == "fixed_loop_backedge_jcc")
    secret_jcc = sum(1 for r in jcc_records if r["classification"] == "secret_or_nonloop_jcc")
    rotated_const_exit_jcc = sum(
        1
        for r in jcc_records
        if r["classification"] == "secret_or_nonloop_jcc"
        and r["direction"] == "forward"
        and r["mnemonic"] in {"je", "jz"}
        and bool(RE_ASM_CMP_REG_IMM.match(" " + r["flag_setter"]))
    )
    secret_data_cmp_jcc = secret_jcc - rotated_const_exit_jcc

    return {
        "symbol": sym,
        "asm_line_count": len(lines),
        "total_jcc": len(jcc_records),
        "fixed_loop_backedge_jcc": loop_jcc,
        "secret_or_nonloop_jcc": secret_jcc,
        "rotated_const_exit_jcc": rotated_const_exit_jcc,
        "secret_data_cmp_jcc": secret_data_cmp_jcc,
        "jcc_details": jcc_records,
        "cmov_count": len(cmov_instructions),
        "cmov_instructions": cmov_instructions,
        "div_idiv_count": len(div_instructions),
        "div_instructions": div_instructions,
        "float_instruction_count": len(float_instructions),
        "float_instructions": float_instructions,
        "call_count": len(call_targets),
        "call_targets": call_targets,
        "rip_rel_load_count": len(rip_rel_loads),
        "rip_rel_loads": rip_rel_loads,
        "non_const_pool_rip_rel_load_count": len(non_const_pool_rip_rel_loads),
        "non_const_pool_rip_rel_loads": non_const_pool_rip_rel_loads,
        "scaled_mem_load_count": len(scaled_mem_loads),
        "scaled_mem_loads": scaled_mem_loads,
        "unscaled_reg_mem_load_count": len(unscaled_reg_mem_loads),
        "unscaled_reg_mem_loads": unscaled_reg_mem_loads,
    }


def scan_whole_crate_zero_float(ll_text: str, asm_text: str) -> Dict[str, Any]:
    """CT-REQ-07: prove zero floating-point operations or types exist anywhere in dualbraid-core."""
    ir_defs = _extract_all_ir_definitions(ll_text)
    ir_float_funcs: List[Dict[str, Any]] = []
    for name, body in ir_defs:
        f_ops = sum(len(RE_IR_FLOAT_OP.findall(ln)) for ln in body)
        f_types = sum(len(RE_IR_FLOAT_TYPE.findall(ln)) for ln in body)
        if f_ops > 0 or f_types > 0:
            ir_float_funcs.append({"symbol": name, "float_ops": f_ops, "float_types": f_types})

    asm_float_lines: List[str] = []
    for line in asm_text.splitlines():
        if RE_ASM_FLOAT.match(line):
            asm_float_lines.append(line.strip())

    src_float_hits: List[Dict[str, Any]] = []
    for rs_path in sorted(CORE_SRC_DIR.glob("*.rs")):
        text = rs_path.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), start=1):
            # Strip line comments to inspect actual code tokens while keeping rustdoc clean too.
            code = line.split("//", 1)[0]
            if RE_RUST_FLOAT_TOKEN.search(code):
                src_float_hits.append(
                    {
                        "file": rs_path.relative_to(REPO_ROOT).as_posix(),
                        "line": lineno,
                        "text": code.strip(),
                    }
                )

    return {
        "total_ir_functions_scanned": len(ir_defs),
        "ir_float_function_count": len(ir_float_funcs),
        "ir_float_functions": ir_float_funcs,
        "asm_float_instruction_count": len(asm_float_lines),
        "asm_float_instructions": asm_float_lines[:20],
        "src_float_token_count": len(src_float_hits),
        "src_float_tokens": src_float_hits,
        "pass": (len(ir_float_funcs) == 0 and len(asm_float_lines) == 0 and len(src_float_hits) == 0),
    }


def verify_supply_chain() -> Dict[str, Any]:
    """CT-REQ-08 / DEC-014: verify Cargo.lock and active target dependency trees."""
    lock_data = tomllib.loads(CARGO_LOCK_PATH.read_text(encoding="utf-8"))
    lock_packages = [pkg["name"] for pkg in lock_data.get("package", [])]
    lock_banned = sorted(set(lock_packages) & BANNED_CRATES)
    lock_inactive_c_crates = sorted(set(lock_packages) & FORBIDDEN_ACTIVE_BUILD_CRATES)

    active_graphs: Dict[str, Dict[str, Any]] = {}
    for target in ["x86_64-pc-windows-msvc", "wasm32-unknown-unknown"]:
        out = _run_checked(
            [
                "cargo",
                "tree",
                "--manifest-path",
                str(CARGO_TOML_PATH),
                "--edges",
                "normal,build",
                "--target",
                target,
                "--prefix",
                "none",
            ],
            cwd=REPO_ROOT,
        )
        names = {
            line.strip().split(" ", 1)[0]
            for line in out.splitlines()
            if line.strip()
        }
        forbidden_active = sorted(names & (BANNED_CRATES | FORBIDDEN_ACTIVE_BUILD_CRATES))
        active_graphs[target] = {
            "unique_crate_count": len(names),
            "forbidden_active_crates": forbidden_active,
            "pass": len(forbidden_active) == 0,
        }

    return {
        "lockfile_package_count": len(lock_packages),
        "lockfile_banned_crates": lock_banned,
        "lockfile_inactive_cfg_only_crates": lock_inactive_c_crates,
        "active_target_graphs": active_graphs,
        "pass": (
            len(lock_banned) == 0
            and all(g["pass"] for g in active_graphs.values())
        ),
    }


def run_synthetic_non_vacuity_checks() -> Dict[str, Any]:
    """Verify SPEC-Sec.8.3 Rules 1, 2, 3 and CT-REQ-07 fire deterministically on synthetic samples."""
    syn_rule1_ir = [
        "define void @syn_vec_select() {",
        "entry:",
        "  %cmp = icmp ugt <8 x i16> %a, %b",
        "  %sel = select <8 x i1> %cmp, <8 x i16> %a, <8 x i16> %b",
        "  ret void",
        "}",
    ]
    r1 = analyze_llvm_ir_function("syn_vec_select", syn_rule1_ir)

    syn_rule2_asm = [
        "syn_byte_lut:",
        "  movzx eax, byte ptr [rcx + rdx]",
        "  movzx ebx, byte ptr [rbp + r8d]",
        "  lea r8, [rcx + rdx]",
        "  lea rcx, [rip + __unnamed_gf16_log]",
        "  movzx eax, word ptr [rcx + 2*rdx]",
        "  ret",
        ".seh_endproc",
    ]
    r2 = analyze_x86_asm_function("syn_byte_lut", syn_rule2_asm)

    syn_rule3_ir = [
        "define void @syn_var_phi(i64 %step) {",
        "entry:",
        "  br label %loop",
        "loop:",
        "  %iv = phi i64 [ 0, %entry ], [ %next, %loop ]",
        "  %next = add i64 %iv, %step",
        "  %cond = icmp ult i64 %next, 128",
        "  br i1 %cond, label %loop, label %exit",
        "exit:",
        "  ret void",
        "}",
    ]
    r3 = analyze_llvm_ir_function("syn_var_phi", syn_rule3_ir)

    syn_float_ir = [
        "define double @syn_float(double %a, double %b) {",
        "entry:",
        "  %r = fadd double %a, %b",
        "  ret double %r",
        "}",
    ]
    rf_ir = analyze_llvm_ir_function("syn_float", syn_float_ir)
    syn_float_asm = [
        "syn_float:",
        "  mulsd xmm0, xmm1",
        "  ret",
        ".seh_endproc",
    ]
    rf_asm = analyze_x86_asm_function("syn_float", syn_float_asm)

    checks = {
        "rule1_vector_select_detected": r1["select_vec_i1_count"] == 1,
        "rule2_unscaled_load_detected_and_lea_ignored": r2["unscaled_reg_mem_load_count"] == 2,
        "rule2_lea_rip_and_intel_scaled_load_detected": (
            r2["rip_rel_load_count"] == 1
            and r2["non_const_pool_rip_rel_load_count"] == 1
            and r2["scaled_mem_load_count"] == 1
        ),
        "rule3_variable_step_phi_flagged_as_secret_br": (
            r3["secret_or_data_br_i1"] == 1 and r3["loop_counter_br_i1"] == 0
        ),
        "ct_req_07_float_ir_and_asm_detected": (
            rf_ir["float_op_count"] == 1
            and rf_ir["float_type_count"] >= 1
            and rf_asm["float_instruction_count"] == 1
        ),
    }
    return {"checks": checks, "pass": all(checks.values())}


def evaluate_profile_verdicts(
    ir_results: Dict[str, Dict[str, Any]],
    asm_results: Dict[str, Dict[str, Any]],
) -> Dict[str, Any]:
    hardened_verdicts: Dict[str, Dict[str, Any]] = {}
    all_hardened_pass = True

    for sym in HARDENED_SYMBOLS:
        ir = ir_results[sym]
        asm = asm_results[sym]
        is_table_free = sym in TABLE_FREE_HARDENED_SYMBOLS

        reasons: List[str] = []
        if ir["secret_or_data_br_i1"] != 0:
            reasons.append(f"ir.secret_or_data_br_i1={ir['secret_or_data_br_i1']}")
        if ir["total_select_count"] != 0:
            reasons.append(
                f"ir.select_i1={ir['select_i1_count']},select_vec={ir['select_vec_i1_count']}"
            )
        if ir["minmax_intrinsic_count"] != 0:
            reasons.append(f"ir.minmax={ir['minmax_intrinsic_count']}")
        if ir["abs_intrinsic_count"] != 0:
            reasons.append(f"ir.abs={ir['abs_intrinsic_count']}")
        if ir["div_rem_count"] != 0:
            reasons.append(f"ir.div_rem={ir['div_rem_count']}")
        if ir["float_op_count"] != 0 or ir["float_type_count"] != 0:
            reasons.append(f"ir.float=({ir['float_op_count']},{ir['float_type_count']})")
        if ir["panic_call_count"] != 0:
            reasons.append(f"ir.panic_calls={ir['panic_call_count']}")
        if asm["secret_or_nonloop_jcc"] != 0:
            reasons.append(f"asm.secret_or_nonloop_jcc={asm['secret_or_nonloop_jcc']}")
        if asm["cmov_count"] != 0:
            reasons.append(f"asm.cmov={asm['cmov_count']}")
        if asm["div_idiv_count"] != 0:
            reasons.append(f"asm.div_idiv={asm['div_idiv_count']}")
        if asm["float_instruction_count"] != 0:
            reasons.append(f"asm.float={asm['float_instruction_count']}")
        if asm["call_count"] != 0:
            reasons.append(f"asm.calls={asm['call_count']}")
        if asm["non_const_pool_rip_rel_load_count"] != 0:
            reasons.append(
                f"asm.non_const_pool_rip_rel_loads={asm['non_const_pool_rip_rel_load_count']}"
            )
        if is_table_free:
            if asm["rip_rel_load_count"] != 0:
                reasons.append(f"asm.rip_rel_loads={asm['rip_rel_load_count']}")
            if asm["scaled_mem_load_count"] != 0:
                reasons.append(f"asm.scaled_mem_loads={asm['scaled_mem_load_count']}")
            if asm["unscaled_reg_mem_load_count"] != 0:
                reasons.append(f"asm.unscaled_reg_mem_loads={asm['unscaled_reg_mem_load_count']}")

        passed = len(reasons) == 0
        if not passed:
            all_hardened_pass = False
        hardened_verdicts[sym] = {
            "category": "table_free" if is_table_free else "linear_scan",
            "pass": passed,
            "failure_reasons": reasons,
        }

    # Verify all 6 live negative controls trigger their exact expected non-vacuity detections.
    neg_checks = {
        "neg_ctrl_rm_naive_leaky": (
            ir_results["neg_ctrl_rm_naive_leaky"]["total_select_count"] > 0
            or ir_results["neg_ctrl_rm_naive_leaky"]["minmax_intrinsic_count"] > 0
            or ir_results["neg_ctrl_rm_naive_leaky"]["secret_or_data_br_i1"] > 0
            or asm_results["neg_ctrl_rm_naive_leaky"]["secret_or_nonloop_jcc"] > 0
            or asm_results["neg_ctrl_rm_naive_leaky"]["cmov_count"] > 0
        ),
        "neg_ctrl_div": (
            ir_results["neg_ctrl_div"]["div_rem_count"] > 0
            and asm_results["neg_ctrl_div"]["div_idiv_count"] > 0
        ),
        "neg_ctrl_var_step_phi_loop": (
            ir_results["neg_ctrl_var_step_phi_loop"]["secret_or_data_br_i1"] > 0
        ),
        "neg_ctrl_unscaled_table_load": (
            asm_results["neg_ctrl_unscaled_table_load"]["unscaled_reg_mem_load_count"] > 0
        ),
        "neg_ctrl_vector_select": (
            ir_results["neg_ctrl_vector_select"]["select_vec_i1_count"] > 0
            or ir_results["neg_ctrl_vector_select"]["select_i1_count"] > 0
        ),
        "neg_ctrl_scaled_u16_lut": (
            asm_results["neg_ctrl_scaled_u16_lut"]["scaled_mem_load_count"] > 0
            and asm_results["neg_ctrl_scaled_u16_lut"]["non_const_pool_rip_rel_load_count"] > 0
        ),
    }

    return {
        "hardened_verdicts": hardened_verdicts,
        "all_hardened_pass": all_hardened_pass,
        "negative_control_detections": neg_checks,
        "all_negative_controls_detected": all(neg_checks.values()),
    }


def run_audit(write_json: bool = True) -> Dict[str, Any]:
    toolchain = get_toolchain_metadata()
    compiled = compile_profiles()
    supply_chain = verify_supply_chain()
    synthetic = run_synthetic_non_vacuity_checks()

    profiles_report: Dict[str, Any] = {}
    overall_pass = supply_chain["pass"] and synthetic["pass"]

    for profile_name, paths in compiled.items():
        ll_text = paths["ll"].read_text(encoding="utf-8")
        asm_text = paths["s"].read_text(encoding="utf-8")

        ir_funcs = extract_llvm_ir_functions(ll_text)
        asm_funcs = extract_x86_asm_functions(asm_text)

        missing_ir = [s for s in ALL_SYMBOLS if s not in ir_funcs]
        missing_asm = [s for s in ALL_SYMBOLS if s not in asm_funcs]
        if missing_ir or missing_asm:
            raise RuntimeError(
                f"Profile {profile_name} missing symbols: ir={missing_ir} asm={missing_asm}"
            )

        ir_results = {s: analyze_llvm_ir_function(s, ir_funcs[s]) for s in ALL_SYMBOLS}
        asm_results = {s: analyze_x86_asm_function(s, asm_funcs[s]) for s in ALL_SYMBOLS}
        verdicts = evaluate_profile_verdicts(ir_results, asm_results)
        whole_crate_float = scan_whole_crate_zero_float(ll_text, asm_text)

        profile_pass = (
            verdicts["all_hardened_pass"]
            and verdicts["all_negative_controls_detected"]
            and whole_crate_float["pass"]
        )
        if not profile_pass:
            overall_pass = False

        profiles_report[profile_name] = {
            "rustc_flags": PROFILES[profile_name],
            "ll_sha256": hashlib.sha256(ll_text.encode("utf-8")).hexdigest(),
            "asm_sha256": hashlib.sha256(asm_text.encode("utf-8")).hexdigest(),
            "ll_bytes": len(ll_text.encode("utf-8")),
            "asm_bytes": len(asm_text.encode("utf-8")),
            "llvm_ir": ir_results,
            "x86_64_asm": asm_results,
            "verdicts": verdicts,
            "whole_crate_zero_float": whole_crate_float,
            "profile_pass": profile_pass,
        }

    report: Dict[str, Any] = {
        "schema_version": "pbi006-ct-scanner-v1.1",
        "spec_reference": "spec/SPEC_V1.md#SPEC-Sec.8.3",
        "toolchain": toolchain,
        "hardened_symbol_count": len(HARDENED_SYMBOLS),
        "negative_control_symbol_count": len(NEGATIVE_CONTROL_SYMBOLS),
        "supply_chain": supply_chain,
        "synthetic_non_vacuity": synthetic,
        "profiles": profiles_report,
        "overall_pass": overall_pass,
    }

    if write_json:
        RESULTS_JSON_PATH.write_text(
            json.dumps(report, indent=2, sort_keys=False) + "\n",
            encoding="utf-8",
        )
    return report


def main() -> int:
    report = run_audit(write_json=True)
    for prof_name, prof in report["profiles"].items():
        v = prof["verdicts"]
        zf = prof["whole_crate_zero_float"]
        print(
            f"[{prof_name}] profile_pass={prof['profile_pass']} "
            f"hardened={sum(1 for x in v['hardened_verdicts'].values() if x['pass'])}/{len(HARDENED_SYMBOLS)} "
            f"neg_ctrl={sum(1 for x in v['negative_control_detections'].values() if x)}/{len(NEGATIVE_CONTROL_SYMBOLS)} "
            f"whole_crate_float_ir={zf['ir_float_function_count']} "
            f"whole_crate_float_asm={zf['asm_float_instruction_count']}"
        )
        for sym, info in v["hardened_verdicts"].items():
            if not info["pass"]:
                print(f"  FAIL hardened {sym}: {info['failure_reasons']}")
        for sym, detected in v["negative_control_detections"].items():
            if not detected:
                print(f"  FAIL neg_ctrl {sym}: not detected")
    print(f"[supply_chain] pass={report['supply_chain']['pass']}")
    print(f"[synthetic_non_vacuity] pass={report['synthetic_non_vacuity']['pass']}")
    print(f"[OVERALL] pass={report['overall_pass']}")
    return 0 if report["overall_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
