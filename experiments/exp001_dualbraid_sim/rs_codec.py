"""Self-contained zero-dependency GF(2^16) MDS Reed-Solomon codec verifying k-of-n recovery.

Single-PQ SPQR (ML-KEM-1024, k <= 33 chunks) fits inside GF(2^8) (n <= 255).
Heterogeneous DualBraid backup KEMs (HQC-256: k = 328 at 64 B; FrodoKEM-1344: k = 494 at 64 B
with 20 B DualBraid framing and 44 B chunk payload) exceed n = 255 and require GF(2^16)
(n <= 65,535) to maintain single-stripe MDS recovery without multi-stripe coupon-collector loss.
"""

from __future__ import annotations

import struct
from typing import Dict, List, Sequence, Tuple

# Primitive polynomial over GF(2)[x] of degree 16: x^16 + x^12 + x^3 + x + 1.
GF16_POLY: int = 0x1100B
GF16_ORDER: int = 65536
GF16_MAX: int = 65535

_EXP_TABLE: List[int] = []
_LOG_TABLE: List[int] = []


def _init_tables() -> None:
    if _EXP_TABLE:
        return
    exp_tbl = [0] * (2 * GF16_MAX)
    log_tbl = [0] * GF16_ORDER
    x = 1
    for i in range(GF16_MAX):
        exp_tbl[i] = x
        exp_tbl[i + GF16_MAX] = x
        log_tbl[x] = i
        x <<= 1
        if x & GF16_ORDER:
            x ^= GF16_POLY
    _EXP_TABLE.extend(exp_tbl)
    _LOG_TABLE.extend(log_tbl)


def gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP_TABLE[_LOG_TABLE[a] + _LOG_TABLE[b]]


def gf_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("Cannot invert 0 in GF(2^16).")
    return _EXP_TABLE[GF16_MAX - _LOG_TABLE[a]]


def _cauchy_coeff(row: int, col: int, k: int) -> int:
    """Entry of a systematic Cauchy matrix: 1 / (x_row ^ y_col) with disjoint x, y."""
    # Systematic rows use indices 0..k-1; parity row r >= 0 uses x = k + r, y = col.
    x = k + row
    y = col
    if x >= GF16_ORDER or y >= GF16_ORDER or x == y:
        raise ValueError("Cauchy index out of GF(2^16) range.")
    return gf_inv(x ^ y)


def _invert_matrix_gf16(mat: List[List[int]]) -> List[List[int]]:
    """Gauss-Jordan matrix inversion over GF(2^16)."""
    n = len(mat)
    aug = [row[:] + [1 if i == j else 0 for j in range(n)] for i, row in enumerate(mat)]
    for col in range(n):
        pivot = -1
        for r in range(col, n):
            if aug[r][col] != 0:
                pivot = r
                break
        if pivot == -1:
            raise ValueError("Singular matrix in GF(2^16) inversion.")
        if pivot != col:
            aug[col], aug[pivot] = aug[pivot], aug[col]
        inv_p = gf_inv(aug[col][col])
        row_c = aug[col]
        for j in range(col, 2 * n):
            row_c[j] = gf_mul(row_c[j], inv_p)
        for r in range(n):
            if r == col:
                continue
            factor = aug[r][col]
            if factor != 0:
                row_r = aug[r]
                for j in range(col, 2 * n):
                    if row_c[j] != 0:
                        row_r[j] ^= gf_mul(factor, row_c[j])
    return [row[n:] for row in aug]


def encode_chunk_gf16(data: bytes, chunk_payload_bytes: int, chunk_index: int) -> Tuple[int, bytes]:
    """Encode systematic or Cauchy-parity chunk `chunk_index` over GF(2^16).

    Returns `(k_chunks, chunk_bytes)` where `len(chunk_bytes) == chunk_payload_bytes`.
    """
    _init_tables()
    if chunk_payload_bytes <= 0 or chunk_payload_bytes % 2 != 0:
        raise ValueError("chunk_payload_bytes must be a positive even integer for GF(2^16).")
    if chunk_index < 0 or chunk_index >= GF16_MAX:
        raise ValueError(f"chunk_index out of GF(2^16) bounds: {chunk_index}")

    k = (len(data) + chunk_payload_bytes - 1) // chunk_payload_bytes
    if k == 0:
        raise ValueError("Cannot encode empty payload.")
    if k > GF16_MAX:
        raise ValueError("Required systematic chunk count exceeds GF(2^16) limit.")

    padded_len = k * chunk_payload_bytes
    padded = data + b"\x00" * (padded_len - len(data))

    if chunk_index < k:
        start = chunk_index * chunk_payload_bytes
        return k, padded[start : start + chunk_payload_bytes]

    # Parity chunk using Cauchy row r = chunk_index - k.
    parity_row = chunk_index - k
    n_syms = chunk_payload_bytes // 2
    fmt = f"<{n_syms}H"
    acc = [0] * n_syms
    exp_tbl = _EXP_TABLE
    log_tbl = _LOG_TABLE
    for col in range(k):
        coeff = _cauchy_coeff(parity_row, col, k)
        log_c = log_tbl[coeff]
        block = struct.unpack_from(fmt, padded, col * chunk_payload_bytes)
        for s_idx, sym in enumerate(block):
            if sym != 0:
                acc[s_idx] ^= exp_tbl[log_c + log_tbl[sym]]
    return k, struct.pack(fmt, *acc)


def decode_chunks_gf16(
    chunks: Dict[int, bytes],
    k: int,
    original_len: int,
    chunk_payload_bytes: int,
) -> bytes:
    """Reconstruct exact original bytes from any `k` distinct systematic or parity chunks."""
    _init_tables()
    if chunk_payload_bytes <= 0 or chunk_payload_bytes % 2 != 0:
        raise ValueError("chunk_payload_bytes must be a positive even integer for GF(2^16).")
    if k <= 0 or k > GF16_MAX:
        raise ValueError(f"Invalid systematic threshold k: {k}")
    if original_len < 0 or original_len > k * chunk_payload_bytes:
        raise ValueError(f"original_len {original_len} out of range for k={k}, payload={chunk_payload_bytes}.")
    if len(chunks) < k:
        raise ValueError(f"Insufficient chunks: need {k}, have {len(chunks)}.")
    for idx, chunk_b in chunks.items():
        if idx < 0 or idx >= GF16_MAX:
            raise ValueError(f"Chunk index out of GF(2^16) bounds: {idx}")
        if len(chunk_b) != chunk_payload_bytes:
            raise ValueError(f"Chunk {idx} length mismatch: {len(chunk_b)} != {chunk_payload_bytes}")

    selected_indices: Sequence[int] = sorted(chunks.keys())[:k]
    n_syms = chunk_payload_bytes // 2
    fmt = f"<{n_syms}H"

    # Fast path: all k systematic chunks present.
    if list(selected_indices) == list(range(k)):
        raw = b"".join(chunks[i] for i in range(k))
        return raw[:original_len]

    # Build k x k encoding submatrix corresponding to selected_indices.
    mat: List[List[int]] = []
    recv_syms: List[Tuple[int, ...]] = []
    for idx in selected_indices:
        chunk_b = chunks[idx]
        recv_syms.append(struct.unpack(fmt, chunk_b))
        if idx < k:
            row = [0] * k
            row[idx] = 1
            mat.append(row)
        else:
            parity_row = idx - k
            mat.append([_cauchy_coeff(parity_row, col, k) for col in range(k)])

    inv_mat = _invert_matrix_gf16(mat)
    exp_tbl = _EXP_TABLE
    log_tbl = _LOG_TABLE
    out_parts: List[bytes] = []
    for r in range(k):
        inv_row = inv_mat[r]
        acc = [0] * n_syms
        for c in range(k):
            coeff = inv_row[c]
            if coeff == 0:
                continue
            log_c = log_tbl[coeff]
            syms = recv_syms[c]
            for s_idx, sym in enumerate(syms):
                if sym != 0:
                    acc[s_idx] ^= exp_tbl[log_c + log_tbl[sym]]
        out_parts.append(struct.pack(fmt, *acc))
    return b"".join(out_parts)[:original_len]
