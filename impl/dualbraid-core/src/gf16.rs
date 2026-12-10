//! Constant-time table-free `GF(2^16)` arithmetic and systematic Cauchy MDS Reed-Solomon codec
//! (`SPEC-Sec.3.1`, `SPEC-Sec.3.2`, `SPEC-Sec.3.3`, `CT-REQ-06`).
//!
//! Uses primitive polynomial `P(x) = x^16 + x^12 + x^3 + x + 1` (`0x1100B`) with zero lookup
//! tables and big-endian 16-bit symbol packing (`u16::from_be_bytes` / `u16::to_be_bytes`).

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use core::hint::black_box;

use crate::error::DualBraidError;
use crate::types::GF16_MAX_CHUNKS;

/// Primitive polynomial over `GF(2)[x]` of degree 16: `x^16 + x^12 + x^3 + x + 1`.
pub const GF16_POLY: u32 = 0x1_100B;

/// Constant-time table-free multiplication in `GF(2^16)` modulo `0x1100B` (`CT-REQ-06`).
#[inline(always)]
pub fn gf16_mul_ct(a: u16, b: u16) -> u16 {
    let mut acc: u32 = 0;
    let mut aa: u32 = u32::from(black_box(a));
    let mut bb: u32 = u32::from(black_box(b));

    let mut bit = 0u32;
    while bit < 16 {
        let bit_mask = black_box(bb & 1).wrapping_neg();
        acc ^= aa & bit_mask;
        aa <<= 1;
        let carry_mask = black_box((aa >> 16) & 1).wrapping_neg();
        aa ^= GF16_POLY & carry_mask;
        bb >>= 1;
        bit += 1;
    }

    (acc & 0xFFFF) as u16
}

/// Constant-time table-free multiplicative inverse in `GF(2^16)` via Fermat exponentiation (`a^65534`).
///
/// Maps `0` to `0` without branching or panicking (`CT-REQ-06`).
#[inline(always)]
pub fn gf16_inv_ct(a: u16) -> u16 {
    let mut sq = gf16_mul_ct(a, a);
    let mut acc = sq;
    let mut step = 1u32;
    while step < 15 {
        sq = gf16_mul_ct(sq, sq);
        acc = gf16_mul_ct(acc, sq);
        step += 1;
    }
    acc
}

/// Evaluate Cauchy matrix coefficient `C_{r, c} = ((k + r) XOR c)^(-1)` in `GF(2^16)`.
#[inline]
fn cauchy_coeff(parity_row: u16, col: u16, k: u16) -> Result<u16, DualBraidError> {
    let x = k
        .checked_add(parity_row)
        .ok_or(DualBraidError::InvalidInput)?;
    if x == GF16_MAX_CHUNKS || col >= k || x == col {
        return Err(DualBraidError::InvalidInput);
    }
    Ok(gf16_inv_ct(x ^ col))
}

/// Encode one systematic or Cauchy-parity chunk over `GF(2^16)` (`SPEC-Sec.3.2`).
///
/// Returns `(k_chunks, chunk_bytes)` where `chunk_bytes.len() == chunk_payload_bytes`.
/// Symbol serialization uses 16-bit big-endian byte order (`u16::from_be_bytes` / `to_be_bytes`).
pub fn encode_chunk_gf16(
    data: &[u8],
    chunk_payload_bytes: usize,
    chunk_index: u16,
) -> Result<(u16, Vec<u8>), DualBraidError> {
    if chunk_payload_bytes == 0 || !chunk_payload_bytes.is_multiple_of(2) {
        return Err(DualBraidError::InvalidInput);
    }
    if chunk_index == GF16_MAX_CHUNKS || data.is_empty() {
        return Err(DualBraidError::InvalidInput);
    }

    let k_usize = data.len().div_ceil(chunk_payload_bytes);
    if k_usize == 0 || k_usize >= usize::from(GF16_MAX_CHUNKS) {
        return Err(DualBraidError::InvalidInput);
    }
    let k = k_usize as u16;
    let padded_len = k_usize
        .checked_mul(chunk_payload_bytes)
        .ok_or(DualBraidError::InvalidInput)?;

    // Systematic chunk fast path: raw padded slice without matrix multiplication.
    if chunk_index < k {
        let start = usize::from(chunk_index) * chunk_payload_bytes;
        let end = start + chunk_payload_bytes;
        let mut out = vec![0u8; chunk_payload_bytes];
        if start < data.len() {
            let copy_end = end.min(data.len());
            out[..copy_end - start].copy_from_slice(&data[start..copy_end]);
        }
        return Ok((k, out));
    }

    let parity_row = chunk_index - k;
    let n_syms = chunk_payload_bytes / 2;
    let mut padded = vec![0u8; padded_len];
    padded[..data.len()].copy_from_slice(data);

    let mut acc = vec![0u16; n_syms];
    for col in 0..k {
        let coeff = cauchy_coeff(parity_row, col, k)?;
        let block_start = usize::from(col) * chunk_payload_bytes;
        let block = &padded[block_start..block_start + chunk_payload_bytes];
        for (s_idx, pair) in block.as_chunks::<2>().0.iter().enumerate() {
            let sym = u16::from_be_bytes(*pair);
            acc[s_idx] ^= gf16_mul_ct(coeff, sym);
        }
    }

    let mut out = Vec::with_capacity(chunk_payload_bytes);
    for sym in acc {
        out.extend_from_slice(&sym.to_be_bytes());
    }
    Ok((k, out))
}

/// Reconstruct the exact original byte slice from `k` distinct valid chunks using block
/// elimination and Schechter's closed-form Cauchy submatrix inverse (`O(s^2 + s*k*w)` time,
/// `O(s*w)` auxiliary memory instead of `O(k^3)` time and `O(k^2)` Gauss-Jordan heap).
///
/// Chunks are passed as `(chunk_index, payload_bytes)` pairs. Duplicate or out-of-range indices
/// or inconsistent lengths return [`DualBraidError::InvalidInput`].
pub fn decode_chunks_gf16(
    chunks: &[(u16, &[u8])],
    k: u16,
    original_len: usize,
    chunk_payload_bytes: usize,
) -> Result<Vec<u8>, DualBraidError> {
    if chunk_payload_bytes == 0 || !chunk_payload_bytes.is_multiple_of(2) {
        return Err(DualBraidError::InvalidInput);
    }
    let k_usize = usize::from(k);
    if k == 0 || k == GF16_MAX_CHUNKS {
        return Err(DualBraidError::InvalidInput);
    }
    let max_len = k_usize
        .checked_mul(chunk_payload_bytes)
        .ok_or(DualBraidError::InvalidInput)?;
    if original_len > max_len || chunks.len() < k_usize {
        return Err(DualBraidError::InvalidInput);
    }

    let mut sorted: Vec<(u16, &[u8])> = Vec::with_capacity(chunks.len());
    for &(idx, bytes) in chunks {
        if idx == GF16_MAX_CHUNKS || bytes.len() != chunk_payload_bytes {
            return Err(DualBraidError::InvalidInput);
        }
        sorted.push((idx, bytes));
    }
    sorted.sort_unstable_by_key(|&(idx, _)| idx);

    // Reject duplicate indices and take the first `k` distinct chunks.
    let mut selected: Vec<(u16, &[u8])> = Vec::with_capacity(k_usize);
    for (idx, bytes) in sorted {
        if let Some(&(prev, _)) = selected.last()
            && prev == idx
        {
            return Err(DualBraidError::InvalidInput);
        }
        selected.push((idx, bytes));
        if selected.len() == k_usize {
            break;
        }
    }
    if selected.len() < k_usize {
        return Err(DualBraidError::InvalidInput);
    }

    // Fast path: all `k` systematic chunks `0..k` are present.
    let all_systematic = selected
        .iter()
        .enumerate()
        .all(|(pos, &(idx, _))| usize::from(idx) == pos);
    if all_systematic {
        let mut raw = Vec::with_capacity(max_len);
        for &(_, bytes) in &selected {
            raw.extend_from_slice(bytes);
        }
        raw.truncate(original_len);
        return Ok(raw);
    }

    // Partition `selected` into received systematic chunks `S` and parity chunks `R` (`|R| = s`).
    let mut present = vec![false; k_usize];
    let mut sys_chunks: Vec<(u16, &[u8])> = Vec::with_capacity(k_usize);
    let mut parity_chunks: Vec<(u16, &[u8])> = Vec::new();
    for &(idx, bytes) in &selected {
        if idx < k {
            present[usize::from(idx)] = true;
            sys_chunks.push((idx, bytes));
        } else {
            parity_chunks.push((idx, bytes));
        }
    }

    let mut missing: Vec<u16> = Vec::with_capacity(parity_chunks.len());
    for (col, &is_present) in present.iter().enumerate() {
        if !is_present {
            missing.push(col as u16);
        }
    }
    let s = missing.len();
    if s == 0 || s != parity_chunks.len() {
        return Err(DualBraidError::InvalidInput);
    }

    let n_syms = chunk_payload_bytes / 2;

    // 1. Initialize reduced parity RHS (`s * n_syms` symbols) and subtract known systematic chunks.
    let mut rhs: Vec<Vec<u16>> = Vec::with_capacity(s);
    for &(_, bytes) in &parity_chunks {
        let mut syms = Vec::with_capacity(n_syms);
        for pair in bytes.as_chunks::<2>().0 {
            syms.push(u16::from_be_bytes(*pair));
        }
        rhs.push(syms);
    }

    let mut sys_syms = vec![0u16; n_syms];
    for &(col, bytes) in &sys_chunks {
        for (dst, pair) in sys_syms.iter_mut().zip(bytes.as_chunks::<2>().0) {
            *dst = u16::from_be_bytes(*pair);
        }
        for (i, &(x_i, _)) in parity_chunks.iter().enumerate() {
            let coeff = cauchy_coeff(x_i - k, col, k)?;
            let rhs_row = &mut rhs[i];
            for (dst, &sym) in rhs_row.iter_mut().zip(sys_syms.iter()) {
                *dst ^= gf16_mul_ct(coeff, sym);
            }
        }
    }

    // 2. Precompute Schechter closed-form Cauchy inverse scaling factors in `O(s^2)` time, `O(s)` RAM:
    //    For M_{i,j} = (x_i XOR y_j)^(-1) over GF(2^16):
    //      (M^(-1))_{j,i} = row_scale[j] * col_scale[i] * (x_i XOR y_j)^(-1),
    //    where row_scale[j] = prod_u (y_j XOR x_u) / prod_{v != j} (y_j XOR y_v),
    //          col_scale[i] = prod_v (x_i XOR y_v) / prod_{u != i} (x_i XOR x_u).
    let mut row_scale = vec![0u16; s];
    for (j, &y_j) in missing.iter().enumerate() {
        let mut p_yj = 1u16;
        for &(x_u, _) in &parity_chunks {
            p_yj = gf16_mul_ct(p_yj, y_j ^ x_u);
        }
        let mut q_prime_yj = 1u16;
        for (v, &y_v) in missing.iter().enumerate() {
            if v != j {
                q_prime_yj = gf16_mul_ct(q_prime_yj, y_j ^ y_v);
            }
        }
        row_scale[j] = gf16_mul_ct(p_yj, gf16_inv_ct(q_prime_yj));
    }

    let mut col_scale = vec![0u16; s];
    for (i, &(x_i, _)) in parity_chunks.iter().enumerate() {
        let mut q_xi = 1u16;
        for &y_v in &missing {
            q_xi = gf16_mul_ct(q_xi, x_i ^ y_v);
        }
        let mut p_prime_xi = 1u16;
        for (u, &(x_u, _)) in parity_chunks.iter().enumerate() {
            if u != i {
                p_prime_xi = gf16_mul_ct(p_prime_xi, x_i ^ x_u);
            }
        }
        col_scale[i] = gf16_mul_ct(q_xi, gf16_inv_ct(p_prime_xi));
    }

    // 3. Reassemble full output directly without allocating any `k x k` or `s x s` inverse matrix.
    let mut out = vec![0u8; max_len];
    for &(col, bytes) in &sys_chunks {
        let off = usize::from(col) * chunk_payload_bytes;
        out[off..off + chunk_payload_bytes].copy_from_slice(bytes);
    }

    let mut acc = vec![0u16; n_syms];
    for (j, &y_j) in missing.iter().enumerate() {
        acc.fill(0);
        let rs_j = row_scale[j];
        for (i, &(x_i, _)) in parity_chunks.iter().enumerate() {
            let inv_ji = gf16_mul_ct(gf16_mul_ct(rs_j, col_scale[i]), gf16_inv_ct(x_i ^ y_j));
            let rhs_row = &rhs[i];
            for (dst, &sym) in acc.iter_mut().zip(rhs_row.iter()) {
                *dst ^= gf16_mul_ct(inv_ji, sym);
            }
        }
        let off = usize::from(y_j) * chunk_payload_bytes;
        for (s_idx, &sym) in acc.iter().enumerate() {
            let be = sym.to_be_bytes();
            out[off + 2 * s_idx] = be[0];
            out[off + 2 * s_idx + 1] = be[1];
        }
    }

    out.truncate(original_len);
    Ok(out)
}
